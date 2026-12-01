package main

// Starting the locked browser inside a job object (so we know exactly which processes are
// OURS), and chromeLockNow: closing and relocking it when the work session ends.

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// chromeProcs: the job object and the first process of one locked-browser run.
type chromeProcs struct {
	job         windows.Handle // 0 if Windows refused one: then only the PID tree is used
	rootPID     uint32
	rootCreated int64
	exe         string // base name, e.g. chrome.exe
}

// chromeStartInJob starts exe suspended, puts it in the job, then lets it run, so every child
// it ever starts is in the job too. Returns the process handle (caller closes it).
func chromeStartInJob(job windows.Handle, exe string, args []string) (windows.Handle, uint32, error) {
	cmd := windows.ComposeCommandLine(append([]string{exe}, args...))
	exe16, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, 0, err
	}
	cmd16, err := windows.UTF16PtrFromString(cmd)
	if err != nil {
		return 0, 0, err
	}
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(exe16, cmd16, nil, nil, false, windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT, nil, nil, &si, &pi); err != nil {
		return 0, 0, err
	}
	if job != 0 {
		windows.AssignProcessToJobObject(job, pi.Process) // if refused, the PID tree still finds it
	}
	windows.ResumeThread(pi.Thread)
	windows.CloseHandle(pi.Thread)
	return pi.Process, pi.ProcessId, nil
}

func processCreated(h windows.Handle) int64 {
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0
	}
	return int64(c.HighDateTime)<<32 | int64(c.LowDateTime)
}

// launchChrome starts the locked browser for a profile folder in a new job.
func launchChrome(exe, live string, extra []string) (*chromeProcs, windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		job = 0
	}
	h, pid, err := chromeStartInJob(job, exe, chromeArgs(live, extra))
	if err != nil {
		if job != 0 {
			windows.CloseHandle(job)
		}
		return nil, 0, err
	}
	return &chromeProcs{job: job, rootPID: pid, rootCreated: processCreated(h), exe: winBase(exe)}, h, nil
}

const jobObjectBasicProcessIDList = 3

// jobPIDs lists the live processes in the job.
func (p *chromeProcs) jobPIDs() map[uint32]bool {
	out := map[uint32]bool{}
	if p == nil || p.job == 0 {
		return out
	}
	type list struct {
		Assigned, InList uint32
		PIDs             [1024]uintptr
	}
	var l list
	if windows.QueryInformationJobObject(p.job, jobObjectBasicProcessIDList, uintptr(unsafe.Pointer(&l)), uint32(unsafe.Sizeof(l)), nil) != nil {
		return out
	}
	for i := uint32(0); i < l.InList && i < uint32(len(l.PIDs)); i++ {
		out[uint32(l.PIDs[i])] = true
	}
	return out
}

func snapshotProcs() []procEntry {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var out []procEntry
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		p := procEntry{PID: e.ProcessID, PPID: e.ParentProcessID, Exe: windows.UTF16ToString(e.ExeFile[:])}
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.PID); err == nil {
			p.Created = processCreated(h)
			windows.CloseHandle(h)
		}
		out = append(out, p)
	}
	return out
}

// tree: the PIDs of OUR browser instance (never another Chrome on the PC).
func (p *chromeProcs) tree() []uint32 {
	if p == nil {
		return nil
	}
	return chromeTree(snapshotProcs(), p.rootPID, p.rootCreated, p.jobPIDs(), p.exe)
}

// otherBrowserProcesses counts processes with the browser's exe name that are NOT ours
// (a hint for «close your normal Chrome»; the lockfile says which user-data-dir is busy).
func otherBrowserProcesses(exe string, ours *chromeProcs) int {
	mine := map[uint32]bool{}
	for _, pid := range ours.tree() {
		mine[pid] = true
	}
	n := 0
	for _, p := range snapshotProcs() {
		if strings.EqualFold(p.Exe, exe) && !mine[p.PID] {
			n++
		}
	}
	return n
}

var (
	enumOnce  sync.Once
	enumCB    uintptr
	enumMu    sync.Mutex
	enumPIDs  map[uint32]bool
	enumFound []win.HWND
)

// topWindows: visible, unowned top-level windows of the given processes.
func topWindows(pids []uint32) []win.HWND {
	enumOnce.Do(func() { // Windows callbacks are a limited resource: make it once
		enumCB = windows.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
			var pid uint32
			windows.GetWindowThreadProcessId(h, &pid)
			if enumPIDs[pid] && windows.IsWindowVisible(h) && win.GetWindow(win.HWND(h), win.GW_OWNER) == 0 {
				enumFound = append(enumFound, win.HWND(h))
			}
			return 1
		})
	})
	enumMu.Lock()
	defer enumMu.Unlock()
	enumPIDs, enumFound = map[uint32]bool{}, nil
	for _, p := range pids {
		enumPIDs[p] = true
	}
	windows.EnumWindows(enumCB, nil)
	return append([]win.HWND{}, enumFound...)
}

// closeWindows asks OUR browser windows to close, like clicking ✕ (tabs are saved by
// the browser itself and come back at the next unlock if it is set to do so).
func (p *chromeProcs) closeWindows() int {
	ws := topWindows(p.tree())
	for _, h := range ws {
		win.PostMessage(h, win.WM_CLOSE, 0, 0)
	}
	return len(ws)
}

// terminate ends OUR browser processes: the whole job, plus any of our tree outside it.
func (p *chromeProcs) terminate() {
	if p == nil {
		return
	}
	pids := p.tree()
	if p.job != 0 {
		windows.TerminateJobObject(p.job, 1)
	}
	for _, pid := range pids {
		if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
			windows.TerminateProcess(h, 1)
			windows.CloseHandle(h)
		}
	}
}

func (p *chromeProcs) close() {
	if p != nil && p.job != 0 {
		windows.CloseHandle(p.job)
		p.job = 0
	}
}

// alive: some process of ours still runs.
func (r *chromeRun) alive() bool {
	if r.procs == nil {
		return !r.exited.Load()
	}
	return len(r.procs.tree()) > 0
}

// chromeLockNow closes the locked browser and encrypts its profile again. The work
// session calls it on exit, Win+L and idle (force=false: windows asked to close, ~5 s,
// asked again, then ended) and on Panic (force=true: our processes are ended at once,
// and if relocking fails the plaintext profile is shredded anyway). Only processes Zzip
// started for the locked profile are touched. Call it on the UI thread; the returned
// channel gets the result (nil also when nothing was open) and is then closed.
func (a *app) chromeLockNow(force bool) <-chan error {
	done := make(chan error, 1)
	r := a.chrome
	if r == nil {
		done <- nil
		close(done)
		return done
	}
	if !r.locking.CompareAndSwap(false, true) {
		safeGoRecover("browser relock wait", nil, func() { <-r.relocked; done <- r.lockErr; close(done) }) // already relocking
		return done
	}
	name := browserByID(r.browser).name
	safeGo("browser relock", func() {
		finished := false
		defer func() {
			if !finished { // panicked: waiters (the session end) are released with an error
				err := errors.New(Tf("Το %s ΔΕΝ κλειδώθηκε (σφάλμα στο Zzip)", name))
				r.finish(err)
				done <- err
				close(done)
			}
		}()
		start := time.Now()
		closes, terminatedAt := 0, time.Duration(-1)
	steps:
		for {
			el := time.Since(start)
			switch chromeLockStep(force, r.alive(), el, closes, terminatedAt) {
			case lockRelock:
				break steps
			case lockSendClose:
				r.procs.closeWindows()
				closes++
			case lockTerminate:
				r.procs.terminate()
				terminatedAt = el
			case lockWait:
				time.Sleep(200 * time.Millisecond)
			}
		}
		lockfile := filepath.Join(r.vault.live(), "lockfile")
		for i := 0; i < 20 && isLocked(lockfile); i++ {
			time.Sleep(250 * time.Millisecond)
		}
		err := r.vault.lock(context.Background(), r.id, nil)
		if err != nil && force {
			wipeTree(r.vault.live()) // Panic: no plaintext stays; changes since unlocking are lost
			err = errors.New(Tf("Το %s δεν ξανακρυπτογραφήθηκε (%s): το ξεκλείδωτο αντίγραφο σβήστηκε, οι αλλαγές από το τελευταίο ξεκλείδωμα χάθηκαν", name, errText(err)))
		} else if err != nil {
			err = errors.New(Tf("Το %s ΔΕΝ κλειδώθηκε: %s", name, errText(err)))
		}
		r.finish(err)
		a.mw.Synchronize(func() {
			if a.chrome == r {
				a.chrome = nil
				chromePendingURL = chromePending{}
				a.refreshChrome()
			}
			if a.tray != nil {
				msg := Tf("Το %s κλειδώθηκε.", name)
				if err != nil {
					msg = errText(err)
				}
				a.tray.ShowInfo(appName, msg)
			}
		})
		finished = true
		done <- err
		close(done)
	})
	return done
}

// finish records the end of a run: the vault key leaves memory, waiters are released.
func (r *chromeRun) finish(err error) {
	r.finishOnce.Do(func() {
		r.lockErr = err
		r.id = nil
		r.procs.close()
		close(r.relocked)
	})
}
