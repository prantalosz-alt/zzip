package main

// «Ελαχιστοποίηση στο ρολόι»: the window's minimize button does not put Zzip on the
// taskbar, it hides it completely and leaves only the icon next to the clock. The
// session goes on running exactly as before — minimizing never locks anything — but
// nothing is painted while the window is hidden (the 25 ms animator slows down to the
// rate the safety watchers need, which is also a battery fix).
//
// Closing the window still locks everything, as it did (main_windows.go, Closing).

import (
	"sync/atomic"

	"github.com/lxn/win"
)

// uiHidden mirrors «the window is not on screen» for the animator's goroutine
// (fx_windows.go): hidden next to the clock, hidden by ✕ with
// «Ελαχιστοποίηση στην περιοχή ειδοποιήσεων», or started with --tray.
var uiHidden atomic.Bool

// setUIHidden is called on the UI thread whenever the window is hidden or shown.
func setUIHidden(hidden bool) { uiHidden.Store(hidden) }

// ensureTray: the notification-area icon must exist whenever the window can be hidden,
// whatever «Ελαχιστοποίηση στην περιοχή ειδοποιήσεων» is set to, or the window would
// be unreachable. setupTray already runs at every start (main_windows.go, Starting), so
// this only steps in when that failed; the icon it makes for a hidden window is thrown
// away again when the window comes back. false: no icon could be made.
func (a *app) ensureTray() bool {
	if a.tray != nil {
		return true
	}
	a.setupTray()
	if a.tray == nil {
		return false
	}
	a.trayTemp = true // only for the hidden window: disposed on the way back
	return true
}

// minimizeToTray hides the window: off the taskbar, only the clock icon left. It is
// called for SC_MINIMIZE before Windows iconifies the window (panic_windows.go) and as
// a backstop when something else minimized it (Win+D, the taskbar, ShowWindow).
func (a *app) minimizeToTray() {
	if a.mw == nil || a.mw.IsDisposed() || a.exitReady || a.trayHidden {
		return
	}
	h := a.mw.Handle()
	if !a.ensureTray() { // no icon: a plain minimize, never a window nobody can reach
		if !win.IsIconic(h) {
			win.ShowWindow(h, win.SW_MINIMIZE)
		}
		return
	}
	a.trayHidden = true
	setUIHidden(true)
	// minimizing locks nothing: the session goes on, and so do all its rules (idle,
	// Win+L, sleep, Panic, exit). Only closing the window locks everything.
	win.ShowWindow(h, win.SW_HIDE)
	if getSetting(trayTipSetting) == "" { // once per install
		setSetting(trayTipSetting, "done")
		a.tray.ShowInfo(appName, trayMinimizedTip)
	}
}

// restoreFromTray brings the window back and to the front (the clock icon, its
// «Άνοιγμα Zzip», a balloon, a second copy of Zzip started by a double click).
func (a *app) restoreFromTray() {
	if a.mw == nil || a.mw.IsDisposed() {
		return
	}
	h := a.mw.Handle()
	a.trayHidden = false
	setUIHidden(false)
	if !a.mw.Visible() {
		a.mw.Show() // walk's own bookkeeping (the ✕-to-tray path hides through it)
	}
	win.ShowWindow(h, win.SW_SHOW)
	if win.IsIconic(h) {
		win.ShowWindow(h, win.SW_RESTORE)
	}
	win.SetForegroundWindow(h)
	if a.trayTemp { // the icon existed only for the hidden window
		a.trayTemp = false
		ni := a.tray
		a.tray = nil
		a.mw.Synchronize(func() { ni.Dispose() }) // not from inside its own message
	}
}
