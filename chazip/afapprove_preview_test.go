package main

// Preview of the browser-fill approval (afapproveui_windows.go): /tmp/screen-afapprove.png
// and, at A+ size, /tmp/screen-afapprove-130.png.

import (
	"fmt"
	"testing"
)

func afApproveScene(m *textMeasure, fs float64) *uiScene {
	return window(afAskWinTitle, 540, fs, m, uiPage, func(p *mockPage, y float64) float64 {
		y += p.b.lines(afAskQuestion("Τράπεζα Πειραιώς · maria", "www.winbank.gr"), dfSemi, uiInk, p.x, y, p.w, 3, alignLeft) + 10*p.sc()
		y = p.muted(afAskNote, p.x, y, p.w, 4) + 8*p.sc()
		y = p.muted(afAskAlwaysNote, p.x, y, p.w, 4) + 8*p.sc()
		y = p.muted(afAskLeft(afApproveTimeout), p.x, y, p.w, 1) + 12*p.sc()
		return p.pills([]pl{{afAskAlways, 0}, {afAskOnce, 0}, {afAskNo, rolePrimary}}, p.x, y, p.w, true)
	})
}

func TestPreviewAfApprove(t *testing.T) {
	m := newTextMeasure()
	renderScene(t, afApproveScene(m, 1), m, "/tmp/screen-afapprove.png")
	renderScene(t, afApproveScene(m, 1.3), m, "/tmp/screen-afapprove-130.png")
}

// TestAfApproveFits: the question's texts stay inside the dialog at A+ sizes.
func TestAfApproveFits(t *testing.T) {
	m := newTextMeasure()
	for _, fs := range []float64{1, 1.3} {
		sceneFits(t, fmt.Sprintf("afapprove fs=%.1f", fs), afApproveScene(m, fs), m)
	}
}

func TestAfAskTexts(t *testing.T) {
	if got := afAskQuestion("  ", "bank.gr"); got != "Να συμπληρωθεί ο κωδικός «(χωρίς τίτλο)» στο bank.gr;" {
		t.Fatal(got)
	}
	long := afAskQuestion(string(make([]rune, 0))+fmt.Sprintf("%0200d", 0), "x.gr")
	if len([]rune(long)) > 120 {
		t.Fatalf("title not cut: %d", len([]rune(long)))
	}
	if afAskLeft(59500*1e6) != "Χωρίς απάντηση σε 60″ σημαίνει «Όχι»." || afAskLeft(-1) != "Χωρίς απάντηση σε 0″ σημαίνει «Όχι»." {
		t.Fatal(afAskLeft(59500 * 1e6))
	}
}
