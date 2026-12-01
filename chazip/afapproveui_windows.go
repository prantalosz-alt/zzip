package main

// The approval question of browser autofill (core/autofill.go, GetApproved): the
// extension's identity can be copied, so the first fill of an entry on a host is
// confirmed here, in Zzip's own window, never in the browser.

import (
	"sync"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// afAskMu: one question at a time (another request meanwhile is answered "busy").
var afAskMu sync.Mutex

// afAskFill asks on the window thread whether entry title may be filled on host. still
// reports whether the question still makes sense (the vault is open, the connection not
// dropped): when it stops, the dialog closes as «Όχι». busy is true when another
// question is open or the window thread did not answer in time.
func (a *app) afAskFill(s *afServer, title, host string, still func() bool) (ans core.FillAnswer, busy bool) {
	if !afAskMu.TryLock() {
		return core.FillNo, true
	}
	defer afAskMu.Unlock()
	ans = core.FillNo
	if !a.onGUI(s, func() { ans = a.afApproveDialog(title, host, still) }) {
		return core.FillNo, true
	}
	return ans, false
}

// afApproveDialog shows «Να συμπληρωθεί ο κωδικός …;» in front of everything. «Όχι» is
// the default (Enter, Esc, closing the window, no answer within afApproveTimeout).
func (a *app) afApproveDialog(title, host string, still func() bool) core.FillAnswer {
	if !still() {
		return core.FillNo
	}
	a.restoreFromTray()
	ans := core.FillNo
	var dlg *walk.Dialog
	var no *walk.PushButton
	var left *walk.Label
	deadline := time.Now().Add(afApproveTimeout)
	muted := walk.RGB(0x5B, 0x64, 0x72)
	err := Dialog{
		AssignTo: &dlg, Title: afAskWinTitle, MinSize: Size{Width: 520},
		Background:    bgBrush{Color: gdiColor(uiPage)},
		Font:          Font{Family: fontRegular, PointSize: 10},
		DefaultButton: &no, CancelButton: &no,
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			TextLabel{Text: afAskQuestion(title, host), Font: Font{Family: fontSemibold, PointSize: 12}, MinSize: Size{Width: 480}},
			TextLabel{Text: afAskNote, TextColor: muted, MinSize: Size{Width: 480}},
			TextLabel{Text: afAskAlwaysNote, TextColor: muted, MinSize: Size{Width: 480}},
			Label{AssignTo: &left, Text: afAskLeft(afApproveTimeout), TextColor: muted},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				HSpacer{},
				PushButton{Text: afAskAlways, OnClicked: func() { ans = core.FillAlways; dlg.Accept() }},
				PushButton{Text: afAskOnce, OnClicked: func() { ans = core.FillOnce; dlg.Accept() }},
				PushButton{AssignTo: &no, Text: afAskNo, OnClicked: func() { ans = core.FillNo; dlg.Cancel() }},
			}},
		},
	}.Create(a.mw)
	if err != nil {
		return core.FillNo
	}
	dlg.Starting().Attach(func() {
		no.SetFocus()
		win.SetForegroundWindow(dlg.Handle())
	})
	// stop ends the countdown goroutine. It runs when the dialog starts closing, not
	// after Run() returned: between those two the dialog is destroyed, and a
	// Synchronize on a destroyed dialog is a call into a window that is no longer
	// there. close is once-only because both the Closing handler and the line after
	// Run() call it.
	done := make(chan struct{})
	closed := false
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			closed = true
			close(done)
		})
	}
	dlg.Closing().Attach(func(*bool, walk.CloseReason) { stop() })
	safeGoRecover("autofill-ask", nil, func() {
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			select { // closed meanwhile: nothing more is queued on the dialog
			case <-done:
				return
			default:
			}
			dlg.Synchronize(func() {
				if closed || dlg.IsDisposed() {
					return
				}
				rest := time.Until(deadline)
				if rest <= 0 || !still() {
					ans = core.FillNo
					dlg.Cancel()
					return
				}
				left.SetText(afAskLeft(rest))
			})
		}
	})
	if dlg.Run() != walk.DlgCmdOK {
		ans = core.FillNo
	}
	stop() // already done by the Closing handler in the normal case
	if time.Now().After(deadline) || !still() {
		return core.FillNo // a click in the very last moment, or locked meanwhile
	}
	return ans
}

// afApprovalSaved: an «Πάντα» answer was kept in v; save the vault (window thread).
func (a *app) afApprovalSaved(v *core.PwVault) {
	if a.vaultPw != v {
		return // locked meanwhile: the approval was not saved, the next fill asks again
	}
	if err := v.Save(); err != nil {
		a.setStatus(Tf("Η έγκριση για τον browser δεν αποθηκεύτηκε: %s", errText(err)))
		return
	}
	rememberPwCounter(v)
	a.pwApprovalsRefresh()
}

// pwApprovalsRefresh shows the approvals of the selected entry.
func (a *app) pwApprovalsRefresh() {
	p := &a.pw
	if p.approvals == nil {
		return
	}
	var hosts []string
	if a.vaultPw != nil && p.cur != "" {
		hosts = a.vaultPw.FillApprovals(p.cur)
	}
	p.approvals.SetText(pwApprovalsText(hosts))
	p.forget.SetEnabled(len(hosts) > 0)
}

// pwForgetApprovals drops the browser approvals of entry id ("" = every entry) and
// saves the vault: the next fill asks again.
func (a *app) pwForgetApprovals(id string) {
	v := a.vaultPw
	if v == nil || a.busy {
		return
	}
	n := v.ForgetFillApprovals(id)
	if n > 0 {
		if err := v.Save(); err != nil {
			a.fail(err)
			return
		}
		rememberPwCounter(v)
	}
	a.pwApprovalsRefresh()
	a.setStatus(T("Οι εγκρίσεις ξεχάστηκαν: ο browser θα ξαναρωτήσει πριν συμπληρώσει."))
}
