package main

// «Πόσο να μείνει ξεκλείδωτη η συνεδρία;» — asked once when a session starts, and
// again in its last two minutes («Θες κι άλλη ώρα;»). The decisions are pure functions
// in sessionplan.go (which duration applies, when to ask, what no answer means); this
// file only shows them and never changes what a session end does.

import (
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// esPassword: the keyboard is in a password box, so no question may take its focus.
const esPassword = 0x0020

// focusInPassword reports whether the focused control is a password box (any of them:
// the pages, the dialogs, the viewers).
func focusInPassword() bool {
	h := win.GetFocus()
	if h == 0 {
		return false
	}
	return win.GetWindowLong(h, win.GWL_STYLE)&esPassword != 0
}

// askMoment is what the pure planners need to know about this moment.
func (a *app) askMoment(left time.Duration, expired bool) extendAskIn {
	own := win.GetActiveWindow()
	return extendAskIn{
		active:     a.sessionActive(),
		limited:    a.sess.plan.limited(),
		left:       left,
		expired:    expired,
		screenLock: a.screenLocked,
		busy:       a.busy || userJobs.running() > 0,
		pwFocus:    focusInPassword(),
		dialogUp:   a.sess.asking || shredAsking > 0 || (own != 0 && own != a.mw.Handle()),
		ending:     a.panicking,
	}
}

// sessionAskTick (every session tick): the start question, then the «κι άλλη ώρα;» one.
// A bad moment only postpones them; with no answer at all nothing changes and the
// session expires exactly as it does today.
func (a *app) sessionAskTick(left time.Duration) {
	if a.sess.asking {
		return
	}
	if a.sess.askPlan {
		in := a.askMoment(left, false)
		in.asked = !a.sess.askPlan
		if planStartAsk(in) == extendAskNow {
			a.sess.askPlan = false
			a.askSessionDuration(false, 0)
		}
		return // one question at a time
	}
	in := a.askMoment(left, false)
	in.asked = a.sess.extendAsked
	if planExtendAsk(in) == extendAskNow {
		a.sess.extendAsked = true
		a.askSessionDuration(true, left)
	}
}

// askSessionDuration shows the choice and applies the answer. end: the version shown in
// the last two minutes, with «Όχι, κλείδωσε».
func (a *app) askSessionDuration(end bool, left time.Duration) {
	if a.sess.asking || !a.sessionActive() {
		return
	}
	a.sess.asking = true
	defer func() { a.sess.asking = false }()

	var dlg *walk.Dialog
	var ok, cancel, lockNowBtn *walk.PushButton
	var remember *walk.CheckBox
	rbs := make([]*walk.RadioButton, len(sessionTimeouts))
	start := sessionTimeoutIndex(getSetting("SessionIdleMin")) // the remembered default
	ans := extendAnswer{}
	head, note, title := sessionAskHead, sessionAskNote, sessionAskWinTitle
	if end {
		head, note, title = sessionExpiringText(left), sessionEndNote, sessionEndWinTitle
	}
	choices := make([]Widget, 0, len(sessionTimeouts))
	for i := range sessionTimeouts {
		choices = append(choices, RadioButton{
			Alignment: AlignHNearVCenter,
			AssignTo:  &rbs[i],
			Text:      sessionTimeouts[i].label,
		})
	}
	card := []Widget{secLabel(head)}
	card = append(card, choices...)
	if !end {
		card = append(card, CheckBox{Alignment: AlignHNearVCenter, AssignTo: &remember, Text: sessionAskRemember})
	}
	buttons := []Widget{
		HSpacer{},
		PushButton{AssignTo: &ok, Text: sessionAskOK, OnClicked: func() {
			for i, rb := range rbs {
				if rb != nil && rb.Checked() {
					ans = extendAnswer{choice: sessionTimeouts[i].d, picked: true}
					if remember != nil && remember.Checked() {
						setSetting("SessionIdleMin", sessionTimeoutSetting(i))
						boolSetting(sessionAskDurSetting, false)
					}
					break
				}
			}
			dlg.Accept()
		}},
	}
	if end {
		// «Όχι, κλείδωσε» locks now; closing the window answers nothing, so the session
		// expires exactly at the moment it would have. Esc is not that button: the
		// dialog has no cancel button, so it cannot lock everything by accident.
		buttons = append(buttons, PushButton{AssignTo: &lockNowBtn, Text: sessionEndLockNow, OnClicked: func() {
			ans = extendAnswer{lock: true}
			dlg.Accept()
		}})
	} else {
		buttons = append(buttons, PushButton{AssignTo: &cancel, Text: T("Άκυρο"), OnClicked: func() {
			ans = extendAnswer{} // the remembered default stays
			dlg.Cancel()
		}})
	}
	d := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         title,
		DefaultButton: &ok,
		MinSize:       Size{Width: 520},
		Layout:        VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 16}, Spacing: 12},
		Children: []Widget{
			uiCardBox(nil, card...),
			TextLabel{Text: note, TextColor: gdiColor(cMuted), MinSize: Size{Width: 470}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: buttons},
		},
	}
	if !end {
		d.CancelButton = &cancel
	}
	if err := d.Create(a.mw); err != nil {
		return
	}
	if rbs[start] != nil {
		rbs[start].SetChecked(true) // «30 λεπτά» by default, already selected
	}
	dlg.Starting().Attach(func() { win.SetForegroundWindow(dlg.Handle()) })
	dlg.Run()
	plan, lockNow := applyExtend(a.sess.plan, ans, sessionTimeout(), time.Now())
	if lockNow {
		a.lockEverything(lockOpts{reason: endButton, why: sessionEndLockNow})
		return
	}
	if ans.picked {
		a.sess.plan = plan
		a.sess.extendAsked = false // the new plan gets its own «κι άλλη ώρα;» question
		a.refreshSessionUI()
		left, _ := sessionPlanLeft(plan, time.Now(), systemIdle())
		_, sub := sessionFooter(true, left, !plan.limited())
		a.setStatus(Tf("🔓 Συνεδρία ενεργή · %s.", sub))
	}
}
