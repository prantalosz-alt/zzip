package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"chazip/core"

	"golang.org/x/sys/windows"
)

// runWipeDiskHelper is "Zzip.exe --wipe-disk …", started elevated by
// startWipeDiskElevated. All the checks are done again inside (core.WipeDisk), and the
// user confirms the disk again inside (elevatedConfirm): any program of this user could
// have started it, with arguments of its choosing.
func runWipeDiskHelper(args []string) int {
	core.ElevatedConfirm = elevatedConfirm
	return core.RunWipeDiskHelper(args)
}

// elevatedConfirm is core.ElevatedConfirm for the elevated helpers: a system-modal
// warning box on top of everything, «Όχι» by default; true only on «Ναι».
func elevatedConfirm(text string) bool {
	t, err1 := windows.UTF16PtrFromString(text)
	c, err2 := windows.UTF16PtrFromString(Tf("%s (διαχειριστής): επιβεβαίωση", appName))
	if err1 != nil || err2 != nil {
		return false
	}
	const idYes = 6
	r, _ := windows.MessageBox(0, t, c, windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2|
		windows.MB_SYSTEMMODAL|windows.MB_SETFOREGROUND|windows.MB_TOPMOST)
	return r == idYes
}

// wipeRun is one whole-disk wipe running in the elevated helper process.
type wipeRun struct {
	dir, id  string
	proc     windows.Handle // the helper process (0 if Windows gave none)
	last     core.WipeDiskStatus
	have     bool
	finished bool
}

// startWipeDiskElevated starts the elevated helper (UAC prompt) that wipes disk d with
// method m, in a fresh run folder. The error is windows.ERROR_CANCELLED when the user
// says no to UAC. Call Poll every second or so, Stop to cancel, Close when done.
func startWipeDiskElevated(d core.Disk, m core.WipeMethod) (*wipeRun, error) {
	if d.System {
		return nil, errors.New(Tf("ο δίσκος προστατεύεται και δεν σβήνεται: %s", d.Reason))
	}
	dir, id, err := core.NewWipeRun()
	if err != nil {
		return nil, err
	}
	h, err := launchElevated(core.WipeHelperArgs(d, m, dir, id))
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return &wipeRun{dir: dir, id: id, proc: h}, nil
}

// launchElevated starts this Zzip.exe with args through UAC ("runas"), hidden, and
// returns its process (0 if Windows gave none). The error is windows.ERROR_CANCELLED
// when the user says no.
func launchElevated(args []string) (windows.Handle, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = syscall.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err1 := windows.UTF16PtrFromString(exe)
	params, err2 := windows.UTF16PtrFromString(strings.Join(q, " "))
	if err1 != nil || err2 != nil {
		return 0, syscall.EINVAL
	}
	sei := shellExecuteInfo{fMask: seeMaskNoCloseProcess, lpVerb: verb, lpFile: file, lpParameters: params, nShow: windows.SW_HIDE}
	sei.cbSize = uint32(unsafe.Sizeof(sei))
	if r, _, e := procShellExecExW.Call(uintptr(unsafe.Pointer(&sei))); r == 0 {
		if e != nil && e != syscall.Errno(0) {
			return 0, e
		}
		return 0, syscall.EINVAL
	}
	return sei.hProcess, nil
}

// Poll returns the progress. finished is true once the helper exited (its exit code
// decides the final state) or reported done/stopped/error. state: starting, running,
// done, stopped, error; errMsg is set for error.
func (r *wipeRun) Poll() (done, total int64, state, errMsg string, finished bool) {
	if !r.finished {
		if st, ok := core.ReadWipeStatus(r.dir, r.id); ok {
			r.last, r.have = st, true
		}
		if r.proc != 0 {
			if ev, err := windows.WaitForSingleObject(r.proc, 0); err == nil && ev == windows.WAIT_OBJECT_0 {
				var code uint32
				if windows.GetExitCodeProcess(r.proc, &code) != nil {
					code = 1
				}
				if st, ok := core.ReadWipeStatus(r.dir, r.id); ok { // its very last status
					r.last, r.have = st, true
				}
				r.last, r.finished = core.FinishWipeStatus(r.last, r.have, code), true
			}
		}
		switch r.last.State {
		case "done", "stopped", "error":
			r.finished = true
		}
	}
	st := r.last
	if st.State == "" {
		st.State = "starting"
	}
	return st.Done, st.Total, st.State, st.Error, r.finished
}

// Stop asks the helper to stop (it notices within about a second).
func (r *wipeRun) Stop() { core.StopWipe(r.dir) }

// Close releases the process handle and, once finished, removes the run folder.
func (r *wipeRun) Close() {
	if r.proc != 0 {
		windows.CloseHandle(r.proc)
		r.proc = 0
	}
	if r.finished {
		os.RemoveAll(r.dir)
	}
}
