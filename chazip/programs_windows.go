package main

// Closing the programs that have our unlocked files open, without touching anything
// else: WM_CLOSE goes only to windows of processes that hold one of the files (Restart
// Manager RmGetList), or whose title shows the random name of one of our temporary
// copies; only processes Zzip itself started are ever force-closed.

import (
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procRmGetList = rstrtmgr.NewProc("RmGetList")

// rmProcessInfo is RM_PROCESS_INFO.
type rmProcessInfo struct {
	pid              uint32
	start            windows.Filetime
	appName          [256]uint16
	serviceShortName [64]uint16
	appType          uint32
	appStatus        uint32
	tsSessionID      uint32
	restartable      int32
}

// pidsHolding returns the processes that have one of files open.
func pidsHolding(files []string) map[uint32]bool {
	out := map[uint32]bool{}
	if len(files) == 0 {
		return out
	}
	var session uint32
	key := make([]uint16, 64)
	if r, _, _ := procRmStart.Call(uintptr(unsafe.Pointer(&session)), 0, uintptr(unsafe.Pointer(&key[0]))); r != 0 {
		return out
	}
	defer procRmEnd.Call(uintptr(session))
	ptrs := make([]*uint16, 0, len(files))
	for _, f := range files {
		if p, err := windows.UTF16PtrFromString(f); err == nil {
			ptrs = append(ptrs, p)
		}
	}
	if len(ptrs) == 0 {
		return out
	}
	if r, _, _ := procRmRegister.Call(uintptr(session), uintptr(len(ptrs)), uintptr(unsafe.Pointer(&ptrs[0])), 0, 0, 0, 0); r != 0 {
		return out
	}
	const errorMoreData = 234
	n := uint32(16)
	for tries := 0; tries < 3; tries++ {
		infos := make([]rmProcessInfo, n)
		var needed, reasons uint32
		have := n
		r, _, _ := procRmGetList.Call(uintptr(session), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&have)), uintptr(unsafe.Pointer(&infos[0])), uintptr(unsafe.Pointer(&reasons)))
		if r == errorMoreData {
			n = needed + 4
			continue
		}
		if r == 0 {
			for _, p := range infos[:have] {
				out[p.pid] = true
			}
		}
		break
	}
	delete(out, uint32(windows.GetCurrentProcessId()))
	return out
}

// Window list for closeHolders (it runs off the UI thread, so it has its own state;
// callbacks made by NewCallback are never freed, so there is one).
type visWindow struct {
	h     windows.HWND
	pid   uint32
	title string // lower case
}

var (
	chMu   sync.Mutex
	chList []visWindow
	chBuf  = make([]uint16, 512)
	chCB   = syscall.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
		if !windows.IsWindowVisible(h) {
			return 1
		}
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(h, &pid); err != nil || pid == wsOwn {
			return 1
		}
		n, _, _ := procGetWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(&chBuf[0])), uintptr(len(chBuf)))
		chList = append(chList, visWindow{h, pid, strings.ToLower(windows.UTF16ToString(chBuf[:n]))})
		return 1
	})
	procPostMessage = user32w.NewProc("PostMessageW")
)

// visibleWindows lists the visible top-level windows of other programs.
func visibleWindows() []visWindow {
	chMu.Lock()
	defer chMu.Unlock()
	chList = nil
	windows.EnumWindows(chCB, nil)
	out := chList
	chList = nil
	return out
}

func titleHas(t string, keys []string) bool {
	for _, k := range keys {
		if strings.Contains(t, k) {
			return true
		}
	}
	return false
}

// windowsToClose finds the windows that show one of files: of a process that holds
// one of them, with its name in the title; or with a temporary copy's random name.
func windowsToClose(files, tempCopies []string) []windows.HWND {
	hold := pidsHolding(files)
	var keys, strong []string
	for _, f := range files {
		keys = append(keys, titleKeys(f)...)
	}
	for _, f := range tempCopies {
		strong = append(strong, titleKeys(f)...)
	}
	var out []windows.HWND
	for _, w := range visibleWindows() {
		if w.title != "" && (titleHas(w.title, strong) || hold[w.pid] && titleHas(w.title, keys)) {
			out = append(out, w.h)
		}
	}
	return out
}

// closeHolders asks the programs showing files to close them (WM_CLOSE), waits up to
// wait for the files to be free, then force-closes ONLY processes in ours (started by
// Zzip for those files), and only if they show no window at all (closeOurs). It returns
// the files still open (the caller reports them).
func closeHolders(files, tempCopies []string, ours []windows.Handle, wait time.Duration) []string {
	return closeHoldersEx(files, tempCopies, ours, wait, false).open
}

// holdersResult is what closeHoldersEx did.
type holdersResult struct {
	open   []string                // files still open
	kept   map[windows.Handle]bool // ours left running: they still show a window (maybe asking to save)
	killed map[windows.Handle]bool // ours ended by force: not closed cleanly
}

// closeHoldersEx is closeHolders; force (Panic) also ends a program Zzip started that
// still shows windows. Without force a program of ours that shows ANY visible window
// (its document, a «Save changes?» dialog, the user's other documents) is never ended:
// it may hold unsaved work (rev24 #8).
func closeHoldersEx(files, tempCopies []string, ours []windows.Handle, wait time.Duration, force bool) holdersResult {
	res := holdersResult{kept: map[windows.Handle]bool{}, killed: map[windows.Handle]bool{}}
	all := append(append([]string{}, files...), tempCopies...)
	if len(all) == 0 {
		return res
	}
	const wmClose = 0x0010
	for _, h := range windowsToClose(all, tempCopies) {
		procPostMessage.Call(uintptr(h), wmClose, 0, 0)
	}
	open := func() []string {
		var out []string
		for _, f := range all {
			if isLocked(f) {
				out = append(out, f)
			}
		}
		return out
	}
	deadline := time.Now().Add(wait)
	for len(open()) > 0 && time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
	}
	for _, h := range ours {
		if !procAlive(h) {
			continue
		}
		shows := 0
		if pid, err := windows.GetProcessId(h); err == nil {
			shows = windowsOfProcess(pid)
		}
		if !closeOurs(force, shows) {
			res.kept[h] = true // reported («… ρωτά αν θα αποθηκεύσεις»), never killed
			continue
		}
		windows.TerminateProcess(h, 1)
		res.killed[h] = true
	}
	if len(res.killed) > 0 {
		for i := 0; i < 8 && len(open()) > 0; i++ {
			time.Sleep(250 * time.Millisecond)
		}
	}
	res.open = open()
	return res
}

// windowsOfProcess counts the visible top-level windows of pid, titled or not (a
// dialog may have no title).
func windowsOfProcess(pid uint32) int {
	n := 0
	for _, w := range visibleWindows() {
		if w.pid == pid {
			n++
		}
	}
	return n
}

// procShowsFile: process h shows a visible window whose title names file (its
// document, still open; Word's «Save changes?» keeps it up).
func procShowsFile(h windows.Handle, file string) bool {
	pid, err := windows.GetProcessId(h)
	if err != nil {
		return false
	}
	keys := titleKeys(file)
	for _, w := range visibleWindows() {
		if w.pid == pid && titleHas(w.title, keys) {
			return true
		}
	}
	return false
}

// procProgramName: the program a process runs, as people call it («Word»).
func procProgramName(h windows.Handle) string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return programDisplayName(windows.UTF16ToString(buf[:n]))
}
