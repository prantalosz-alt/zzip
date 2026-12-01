package main

// Previews of the two session-duration questions (sessiondur_windows.go):
// /tmp/screen-sessiondur*.png — «Πόσο να μείνει ξεκλείδωτη η συνεδρία;» when a session
// starts, and «Η συνεδρία λήγει σε 2′. Θες κι άλλη ώρα;» shortly before it ends, each
// at 100 %, 130 % and 175 % so the Greek texts can be read and checked.

import (
	"fmt"
	"testing"
	"time"
)

func sessionDurScene(m *textMeasure, end bool, fs float64) *uiScene {
	title, head, note := sessionAskWinTitle, sessionAskHead, sessionAskNote
	closeText := "Άκυρο"
	if end {
		title, head, note = sessionEndWinTitle, sessionExpiringText(2*time.Minute), sessionEndNote
		closeText = sessionEndLockNow
	}
	return window(title, 560, fs, m, uiPage, func(p *mockPage, y float64) float64 {
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec(head, x, y, w) + p.gap()
			for i, t := range sessionTimeouts {
				p.radio(t.label, i == 1, x, y) // «30 λεπτά» pre-selected
				y += p.b.lh(dfBody) + 6*p.sc()
			}
			if !end {
				_, y = p.check(sessionAskRemember, false, x, y+2*p.sc(), w)
			}
			return y
		}) + 12*p.sc()
		y = p.muted(note, p.x, y, p.w, 5) + 12*p.sc()
		return p.pills([]pl{{sessionAskOK, rolePrimary}, {closeText, 0}}, p.x, y, p.w, true)
	})
}

func TestPreviewSessionDuration(t *testing.T) {
	m := newTextMeasure()
	for _, c := range []struct {
		end  bool
		name string
	}{{false, "sessiondur"}, {true, "sessiondur-end"}} {
		renderScene(t, sessionDurScene(m, c.end, 1), m, "/tmp/screen-"+c.name+".png")
		renderScene(t, sessionDurScene(m, c.end, 1.3), m, "/tmp/screen-"+c.name+"-130.png")
		renderScene(t, sessionDurScene(m, c.end, 1.75), m, "/tmp/screen-"+c.name+"-175.png")
	}
}

// TestSessionDurationFits: every Greek text stays inside the dialog at A+ sizes, and no
// two of them are drawn over each other.
func TestSessionDurationFits(t *testing.T) {
	m := newTextMeasure()
	for _, end := range []bool{false, true} {
		for _, fs := range []float64{1, 1.3, 1.75} {
			what := fmt.Sprintf("sessiondur end=%v fs=%.2f", end, fs)
			s := sessionDurScene(m, end, fs)
			sceneFits(t, what, s, m)
			textsApart(t, what, s, m)
		}
	}
}
