package main

import "testing"

func run(st *sessionState, seq []sessionSigns) int {
	for i, s := range seq {
		if st.step(s) {
			return i + 1
		}
	}
	return -1
}

func rep(s sessionSigns, n int) []sessionSigns {
	out := make([]sessionSigns, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func TestSessionRule(t *testing.T) {
	open := sessionSigns{titled: true, ageSec: 10}
	gone := sessionSigns{ageSec: 20}
	// Word / Notepad: shown, then closed -> re-locked on the 2nd free check (~4 s)
	if n := run(&sessionState{}, append(rep(open, 5), rep(gone, 5)...)); n != 7 {
		t.Fatal("closed file not re-locked quickly:", n)
	}
	// Edge: PDF tab closed but the browser keeps running with other windows
	edgeGone := sessionSigns{procAlive: true, procWin: true, ageSec: 30}
	if n := run(&sessionState{}, append(rep(open, 3), rep(edgeGone, 5)...)); n != 5 {
		t.Fatal("browser still running blocked the re-lock:", n)
	}
	// a viewer with no file name in the title: open while its window shows
	viewer := sessionSigns{procAlive: true, procWin: true, ageSec: 10}
	if n := run(&sessionState{}, rep(viewer, 100)); n != -1 {
		t.Fatal("re-locked while the viewer was open")
	}
	if n := run(&sessionState{}, append(rep(viewer, 10), rep(gone, 3)...)); n != 12 {
		t.Fatal("viewer closed, not re-locked:", n)
	}
	// nothing ever showed it: the 1-minute safety net
	if n := run(&sessionState{}, rep(gone, 40)); n != silentChecks {
		t.Fatal("safety net:", n)
	}
	// a launcher that handed the file over and quit at once does not count
	launcher := sessionSigns{procAlive: true, procWin: true, ageSec: 1}
	if n := run(&sessionState{}, append(rep(launcher, 1), rep(gone, 40)...)); n != silentChecks { // the launcher check itself counts as a free one
		t.Fatal("launcher counted:", n)
	}
	// in use (Word keeps the file open even without a title match)
	word := sessionSigns{inUse: true, ageSec: 10}
	if n := run(&sessionState{}, append(rep(word, 50), rep(gone, 3)...)); n != 52 {
		t.Fatal("word:", n)
	}
}
