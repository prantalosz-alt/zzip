package main

// Panic key (Ctrl+Alt+Z, works from any program): closes every program that has an
// unlocked Zzip file open (Word, Excel, PDF viewers, the locked Chrome), locks those
// files again, wipes the temporary copies, forgets passwords, clears the clipboard,
// hides Zzip and (optionally) locks Windows.

import (
	"runtime"
	"unsafe"

	"chazip/core"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

const panicHotkeyText = "Ctrl + Alt + Z"

var (
	user32p             = windows.NewLazySystemDLL("user32.dll")
	procRegisterHotKey  = user32p.NewProc("RegisterHotKey")
	procGetMessage      = user32p.NewProc("GetMessageW")
	procLockWorkStation = user32p.NewProc("LockWorkStation")
	rstrtmgr            = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStart         = rstrtmgr.NewProc("RmStartSession")
	procRmRegister      = rstrtmgr.NewProc("RmRegisterResources")
	procRmEnd           = rstrtmgr.NewProc("RmEndSession")
)

// startPanicKey registers the global hotkey on its own thread and message loop.
func (a *app) startPanicKey() {
	safeGoRecover("panic-key", func() {
		a.mw.Synchronize(func() {
			a.setStatus(Tf("Το κουμπί πανικού (%s) σταμάτησε να λειτουργεί· ξεκίνα ξανά το Zzip.", panicHotkeyText))
		})
	}, func() {
		runtime.LockOSThread()
		const modAlt, modCtrl, modNoRepeat, wmHotkey = 0x1, 0x2, 0x4000, 0x0312
		r, _, _ := procRegisterHotKey.Call(0, 1, modCtrl|modAlt|modNoRepeat, 'Z')
		if r == 0 {
			a.mw.Synchronize(func() {
				a.setStatus(Tf("Το κουμπί πανικού (%s) χρησιμοποιείται ήδη από άλλο πρόγραμμα.", panicHotkeyText))
			})
			return
		}
		var msg win.MSG
		for {
			r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			if msg.Message == wmHotkey && settingOn("PanicKey", false) {
				a.mw.Synchronize(a.panicLock)
			}
		}
	})
}

// panicLock is the panic key: everything closes and locks at once, with no question
// (lockEverything in session_windows.go; Windows is locked too if so set).
func (a *app) panicLock() {
	a.lockEverything(lockOpts{reason: endPanic})
}

var (
	procShutdownBlockReasonCreate  = user32p.NewProc("ShutdownBlockReasonCreate")
	procShutdownBlockReasonDestroy = user32p.NewProc("ShutdownBlockReasonDestroy")
	prevWndProc                    uintptr
	shutdownApp                    *app
)

// watchShutdown: when Windows shuts down / restarts / logs off while files are open
// unlocked (or the locked Chrome is open), Zzip asks Windows to wait, locks everything
// back exactly as closing Zzip does (unsaved viewer text saved, no question, no screen
// lock) and then exits; what stays open elsewhere is kept in the relock journal.
func (a *app) watchShutdown() {
	shutdownApp = a
	prevWndProc = win.SetWindowLongPtr(a.mw.Handle(), win.GWLP_WNDPROC, windows.NewCallback(shutdownWndProc))
	// be told when Windows locks the screen (Win+L, lid closed…)
	windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSRegisterSessionNotification").Call(uintptr(a.mw.Handle()), 0)
}

// lockSecrets: the screen locks or the PC goes to sleep: the password vault and the
// sharing identity lock at once (the identity only if no shared file is open for editing).
// suspend: the PC goes to sleep / hibernates (the session's keys are wiped first).
func (a *app) lockSecrets(why string, suspend bool) {
	if a.sessionActive() && settingOn("SessionEndOnLock", true) {
		a.lockEverything(lockOpts{reason: endScreenLock, why: why, suspend: suspend})
		return
	}
	a.lockGen++
	a.autofillDropConns()
	closeViewers() // in-memory text/PDF windows: closed unsaved, memory zeroed
	bkLockViewers()
	a.pwLock()
	a.cvLock("") // «Φάκελος cloud»
	if a.identity != nil && len(a.sessions) == 0 {
		core.SetActiveIdentity(nil)
		a.identity, a.identityPw = nil, ""
		a.refreshIdentity()
	}
	a.clearPasswordFields()
	clearOurClipboard(a.mw)
	a.setStatus(Tf("Οι κωδικοί κλείδωσαν: %s.", why))
}

func shutdownWndProc(hwnd win.HWND, msg uint32, wp, lp uintptr) uintptr {
	const (
		wmQueryEndSession  = 0x0011
		wmPowerBroadcast   = 0x0218
		pbtApmSuspend      = 0x0004
		wmWtsSessionChange = 0x02B1
		wtsSessionLock     = 0x7
		wtsSessionUnlock   = 0x8
	)
	// the minimize button: Zzip leaves the taskbar and goes to the clock instead of
	// being iconified (traymin_windows.go). Windows never sees the SC_MINIMIZE, so no
	// WM_SIZE / relayout storm comes out of it.
	if a := shutdownApp; a != nil && msg == win.WM_SYSCOMMAND && wp&0xFFF0 == win.SC_MINIMIZE {
		a.minimizeToTray()
		return 0
	}
	if a := shutdownApp; a != nil {
		switch {
		case msg == wmWtsSessionChange && wp == wtsSessionUnlock:
			a.screenLocked = false // the «κι άλλη ώρα;» question may come up again
		case msg == wmPowerBroadcast && wp == pbtApmSuspend:
			a.lockSecrets(T("ο υπολογιστής μπήκε σε αναστολή"), true)
		case msg == wmWtsSessionChange && wp == wtsSessionLock:
			a.screenLocked = true
			a.lockSecrets(T("κλείδωσε η οθόνη των Windows"), false)
		case msg == wmQueryEndSession:
			a.pwLock() // saves unsaved edits and forgets the key before Windows ends
			a.cvLock("")
			clearOurClipboard(a.mw)
		case msg == 0x0016: // WM_ENDSESSION: wp TRUE = the session really ends
			runShutdownClean(hwnd, wp, lp)
		case msg == 0x0219: // WM_DEVICECHANGE: the backup disk may have been plugged in
			backupDeviceChange(a, wp, lp)
		}
	}
	if msg == wmQueryEndSession && shutdownApp != nil && (shutdownApp.needsLockOnExit() || shutdownApp.chrome != nil) {
		a := shutdownApp
		if !a.shuttingDown {
			a.shuttingDown = true
			reason, _ := windows.UTF16PtrFromString(T("Το Zzip κλειδώνει ξανά τα ανοιχτά αρχεία…"))
			procShutdownBlockReasonCreate.Call(uintptr(hwnd), uintptr(unsafe.Pointer(reason)))
			if !a.panicking {
				a.exitAndLock() // as closing Zzip: unsaved viewer text saved, no question; a running end exits when done
			}
		}
		return 0 // not yet: Windows waits (and shows the reason) until Zzip has exited
	}
	return win.CallWindowProc(prevWndProc, hwnd, msg, wp, lp)
}
