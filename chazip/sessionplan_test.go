package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"chazip/core"
)

func TestChooseUnlock(t *testing.T) {
	cases := []struct {
		typed  string
		n      int
		known  bool
		probed bool
		want   unlockChoice
	}{
		{"typed", 2, true, false, useTyped}, // what the user typed always wins
		{"", 2, true, false, useSession},    // known: no prompt, no probe
		{"", 2, false, false, probeSession}, // try the session first, silently
		{"", 2, false, true, askPassword},   // tried, none opens it: ask
		{"", 0, false, false, askPassword},  // no session
		{"", 0, true, false, askPassword},   // stale knowledge without passwords
		{"typed", 0, false, false, useTyped},
	}
	for _, c := range cases {
		if got := chooseUnlock(c.typed, c.n, c.known, c.probed); got != c.want {
			t.Errorf("%+v: got %d", c, got)
		}
	}
}

func TestFindSessionPassword(t *testing.T) {
	var tried []int
	try := func(ok int) func(int) error {
		return func(i int) error {
			tried = append(tried, i)
			if i == ok {
				return nil
			}
			return core.ErrWrongPassword
		}
	}
	if i, err := findSessionPassword(3, try(2)); i != 2 || err != nil || len(tried) != 3 {
		t.Fatalf("found %d %v tried %v", i, err, tried)
	}
	tried = nil
	if i, err := findSessionPassword(3, try(9)); i != -1 || err != nil || len(tried) != 3 {
		t.Fatalf("none: %d %v", i, err)
	}
	// not a wrong password (e.g. damaged file): stop, do not try the others
	tried = nil
	if i, err := findSessionPassword(3, func(i int) error { tried = append(tried, i); return core.ErrCorrupt }); i != -1 || !errors.Is(err, core.ErrCorrupt) || len(tried) != 1 {
		t.Fatalf("stop on other error: %d %v %v", i, err, tried)
	}
}

func TestSessionTimeout(t *testing.T) {
	if l, exp := sessionRemaining(3*time.Minute, 30*time.Minute); exp || l != 27*time.Minute {
		t.Fatal(l, exp)
	}
	if _, exp := sessionRemaining(30*time.Minute, 30*time.Minute); !exp {
		t.Fatal("must expire at the limit")
	}
	if _, exp := sessionRemaining(100*time.Hour, 0); exp {
		t.Fatal("never must never expire")
	}
	if _, s := sessionFooter(true, 26*time.Minute+10*time.Second, false); s != "λήγει σε 27′" {
		t.Fatal(s)
	}
	if _, s := sessionFooter(true, 5*time.Second, false); s != "λήγει σε 1′" {
		t.Fatal(s)
	}
	if ti, _ := sessionFooter(false, 0, false); ti != "Κλειδωμένο" {
		t.Fatal(ti)
	}
	for set, want := range map[string]int{"": 1, "10": 0, "30": 1, "60": 2, "120": 3, "0": 4, "x": 1} {
		if got := sessionTimeoutIndex(set); got != want {
			t.Errorf("setting %q: %d", set, got)
		}
	}
}

func TestPlanEnd(t *testing.T) {
	p := planEnd(endPanic, true)
	if p.autoSave || p.progress || !p.hideWindow || !p.lockWindows || !p.quiet {
		t.Fatalf("panic must be immediate: no saving, no progress: %+v", p)
	}
	if planEnd(endPanic, false).lockWindows {
		t.Fatal("panic without locking Windows")
	}
	// exit: saves the viewers' edits, shows only the progress window, quits, no box
	if e := planEnd(endExit, true); !e.autoSave || !e.quit || !e.progress || !e.quiet || e.lockWindows || e.hideWindow {
		t.Fatalf("exit: %+v", e)
	}
	for _, r := range []endReason{endScreenLock, endIdle} {
		if e := planEnd(r, true); e.autoSave || e.quit || e.hideWindow {
			t.Fatalf("away (%d): %+v", r, e)
		}
	}
	if b := planEnd(endButton, true); !b.autoSave || b.quit {
		t.Fatalf("button: %+v", b)
	}
}

// 2.4: closing Zzip asks nothing. The plan has no "ask" step at all; edits are saved
// (Ctrl+S) and only a failed save may keep Zzip open, never on shutdown.
func TestExitPlanNoPrompts(t *testing.T) {
	for _, r := range []endReason{endButton, endExit, endPanic, endScreenLock, endIdle} {
		e := planEnd(r, true)
		if r == endExit && !e.quiet {
			t.Errorf("exit must not show a box afterwards: %+v", e)
		}
	}
	if !exitAfterSaves(0, false) || !exitAfterSaves(2, true) {
		t.Fatal("no failure, or shutting down: go on")
	}
	if exitAfterSaves(1, false) {
		t.Fatal("a failed save keeps that text's window (and Zzip) open")
	}
	// closing the window = exit, unless the user chose the notification area
	if closeToTray(false, false) || closeToTray(false, true) || closeToTray(true, true) || !closeToTray(true, false) {
		t.Fatal("closeToTray")
	}
	if n := len([]rune(trayToolTip("2.4.0"))); n > 127 {
		t.Fatalf("tooltip %d characters: Windows cuts at 127", n)
	}
	if !strings.Contains(trayStillRunning, "μέχρι να το κλείσεις ή να πατήσεις Κλείδωμα όλων") {
		t.Fatal(trayStillRunning)
	}
	s := pendingNoticeText([]string{`C:.docx`, `C:.xlsx`})
	for _, w := range []string{"2 αρχεία", `C:.docx`, `C:.xlsx`, "Κλείδωσέ τα τώρα"} {
		if !strings.Contains(s, w) {
			t.Errorf("notice lacks %q", w)
		}
	}
}

func TestViewerAutoSave(t *testing.T) {
	cases := []struct {
		gone, ro, dirty, saving bool
		want                    viewerExit
	}{
		{false, false, false, false, viewerJustClose}, // nothing unsaved
		{false, false, true, false, viewerSaveNow},    // unsaved: Ctrl+S
		{false, false, true, true, viewerWaitSave},    // saving and edited since: wait, then again
		{false, false, false, true, viewerWaitSave},   // a save runs: never cut it off
		{false, true, true, false, viewerJustClose},   // read-only: nothing could be edited
		{true, false, true, false, viewerJustClose},   // already closed
	}
	for _, c := range cases {
		if got := planViewerExit(c.gone, c.ro, c.dirty, c.saving); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
	// no question: mixed line ends → CRLF, characters outside Windows-1253 → UTF-8
	if crlf, utf8 := autoSaveChoices(true, false); !crlf || !utf8 {
		t.Fatal("auto choices")
	}
	if crlf, utf8 := autoSaveChoices(false, true); crlf || utf8 {
		t.Fatal("nothing to change")
	}
}

func TestRelockSummary(t *testing.T) {
	if relockSummary(core.RelockReport{}, 0) != "" {
		t.Fatal("nothing to say")
	}
	s := relockSummary(core.RelockReport{Shredded: []string{"a"}, WrittenBack: []string{"b"}, Kept: []core.KeptFile{{Path: `C:\x.docx`, Reason: "είναι ανοιχτό"}}, Waiting: 3, Gone: []string{`C:\out\old.docx`}, Moved: []string{"m"}}, 1)
	for _, w := range []string{`C:\out\old.docx`, "1 αρχεία δεν βρέθηκαν", "μετονομαστεί", "3 ξεκλείδωτα αρχεία από προηγούμενη", "Ξανακλειδώθηκαν 2", "1 με αλλαγές", `C:\x.docx: είναι ανοιχτό`, "ΔΕΝ κλειδώθηκαν", "1 ανοιχτά"} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in %q", w, s)
		}
	}
}

// QA: GetTickCount wrap, sleep counted as idle, footer never shows 0′.
func TestSessionClockQA(t *testing.T) {
	idle := func(now, last uint32) time.Duration { return time.Duration(now-last) * time.Millisecond }
	last := uint32(0xFFFF_FF00) // near the 49.7-day wrap
	now := last + 1000*60*29    // wraps
	if l, exp := sessionRemaining(idle(now, last), 30*time.Minute); exp || l != time.Minute {
		t.Errorf("wrap: %v %v", l, exp)
	}
	if _, exp := sessionRemaining(idle(now+8*3600*1000, last), 30*time.Minute); !exp {
		t.Error("sleep not counted as idle")
	}
	for _, left := range []time.Duration{time.Millisecond, 59 * time.Second, time.Minute, 29*time.Minute + 59*time.Second, 30 * time.Minute} {
		if _, sub := sessionFooter(true, left, false); strings.Contains(sub, " 0′") || strings.Contains(sub, " 31′") {
			t.Errorf("left %v -> %s", left, sub)
		}
	}
	if sessionTimeouts[sessionTimeoutIndex("45")].d != 30*time.Minute {
		t.Error("unknown setting must fall back to 30 minutes")
	}
}

type plainProt struct{}

func (plainProt) Protect(b []byte) ([]byte, error)   { return append([]byte("P"), b...), nil }
func (plainProt) Unprotect(b []byte) ([]byte, error) { return append([]byte(nil), b[1:]...), nil }

// «Νέα αρχεία στον φάκελο εξαγωγής»: the summary, the short text, the list kept for the
// next opening (sealed, checked again) and the result of «Κλείδωσέ τα» / «Σβήσ' τα».
func TestNewFilesAtSessionEnd(t *testing.T) {
	nf := core.NewFile{Path: `C:\out\έκθεση (1).docx`, Size: 2048, ModTime: time.Unix(1700000000, 0), Root: `C:\out`}
	rep := core.RelockReport{Shredded: []string{"a"}, NewFiles: []core.NewFile{nf}}
	if s := relockSummary(rep, 0); !strings.Contains(s, core.NewFilesTitle) || !strings.Contains(s, nf.Path) {
		t.Fatal(s)
	}
	if rep.AllLocked() || !onlyNewFilesLeft(rep, 0) || onlyNewFilesLeft(rep, 1) {
		t.Fatal("only new files left: wrong")
	}
	rep.Kept = []core.KeptFile{{Path: "k", Reason: "r"}}
	if onlyNewFilesLeft(rep, 0) || onlyNewFilesLeft(core.RelockReport{}, 0) {
		t.Fatal("kept files are not «only new files»")
	}

	// sealed between runs; never stored in the clear
	enc, err := encodeNewFiles([]core.NewFile{nf}, true, plainProt{})
	if err != nil || enc == "" {
		t.Fatal(err)
	}
	if strings.Contains(enc, "out") {
		t.Fatal("path visible in the setting")
	}
	files, more, err := decodeNewFiles(enc, plainProt{})
	if err != nil || !more || len(files) != 1 || files[0].Path != nf.Path || !files[0].ModTime.Equal(nf.ModTime) || files[0].Root != nf.Root {
		t.Fatal(files, more, err)
	}
	if e, _ := encodeNewFiles(nil, false, plainProt{}); e != "" {
		t.Fatal("empty list stored")
	}
	if _, _, err := decodeNewFiles("!!", plainProt{}); err == nil {
		t.Fatal("garbage accepted")
	}
	// a file that is not there any more is not shown again
	if len(stillNewFiles(files)) != 0 {
		t.Fatal("missing file kept")
	}

	// merge: same path once (newer wins), capped
	other := nf
	other.Size = 9
	m, dropped := mergeNewFiles([]core.NewFile{nf}, []core.NewFile{other})
	if len(m) != 1 || m[0].Size != 9 || dropped {
		t.Fatal(m)
	}
	var many []core.NewFile
	for i := 0; i < maxPendingNewFiles+3; i++ {
		many = append(many, core.NewFile{Path: fmt.Sprintf(`C:\out\%d`, i)})
	}
	if m, dropped := mergeNewFiles(nil, many); len(m) != maxPendingNewFiles || !dropped {
		t.Fatal(len(m), dropped)
	}

	kept := []core.KeptFile{{Path: strings.ToUpper(nf.Path), Reason: "είναι ανοιχτό σε άλλο πρόγραμμα"}}
	if k := keptNewFiles([]core.NewFile{nf, other}, kept); len(k) != 2 {
		t.Fatal(k)
	}
	if !strings.Contains(newFilesListText([]core.NewFile{nf}, true), "2 KB") && !strings.Contains(newFilesListText([]core.NewFile{nf}, true), "2,0 KB") {
		t.Fatal(newFilesListText([]core.NewFile{nf}, true))
	}
	r := newFilesResult(true, []string{`C:\out\έκθεση (1).docx.zzip`}, kept)
	if !strings.Contains(r, "Κλειδώθηκαν 1") || !strings.Contains(r, "έμειναν ως έχουν") || !strings.Contains(r, "είναι ανοιχτό") {
		t.Fatal(r)
	}
	if r := newFilesResult(false, nil, nil); !strings.Contains(r, "Δεν σβήστηκε") {
		t.Fatal(r)
	}
}

// ---- the session's duration: asked at the start, extended near the end ----

func TestNewSessionPlan(t *testing.T) {
	now := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	// «μέχρι να κλείσω το Zzip»: nothing expires, exactly as «ποτέ» did before
	p := newSessionPlan(0, 30*time.Minute, now)
	if p.limited() {
		t.Fatal("«μέχρι να κλείσω το Zzip» must not expire")
	}
	if left, exp := sessionPlanLeft(p, now.Add(10*time.Hour), 9*time.Hour); left != 0 || exp {
		t.Fatalf("no expiry: %v %v", left, exp)
	}
	// a chosen duration is a budget counted from the answer
	b := newSessionPlan(2*time.Hour, 0, now)
	if !b.limited() {
		t.Fatal("limited")
	}
	if left, exp := sessionPlanLeft(b, now.Add(time.Minute), 0); left != 2*time.Hour-time.Minute || exp {
		t.Fatalf("budget: %v %v", left, exp)
	}
	// busy at the keyboard: the budget is what is left, it is not reset by typing
	if left, _ := sessionPlanLeft(b, now.Add(119*time.Minute), 0); left != time.Minute {
		t.Fatalf("budget not reset by input: %v", left)
	}
	if _, exp := sessionPlanLeft(b, now.Add(2*time.Hour), 0); !exp {
		t.Fatal("the budget must run out")
	}
	// the idle rule is the second rule and it still locks first when it is shorter
	p = newSessionPlan(2*time.Hour, 30*time.Minute, now)
	if left, _ := sessionPlanLeft(p, now.Add(time.Minute), 20*time.Minute); left != 10*time.Minute {
		t.Fatalf("idle wins when shorter: %v", left)
	}
	if left, _ := sessionPlanLeft(p, now.Add(110*time.Minute), time.Minute); left != 10*time.Minute {
		t.Fatalf("the budget wins when shorter: %v", left)
	}
	if _, exp := sessionPlanLeft(p, now.Add(time.Minute), 30*time.Minute); !exp {
		t.Fatal("idle must still expire the session (no lowered security)")
	}
	// the idle setting «μέχρι να κλείσω το Zzip»: only the chosen budget applies
	p = newSessionPlan(10*time.Minute, 0, now)
	if left, exp := sessionPlanLeft(p, now, 9*time.Hour); left != 10*time.Minute || exp {
		t.Fatalf("no idle rule: %v %v", left, exp)
	}
	// the footer keeps showing the remaining time, rounded up
	if _, sub := sessionFooter(true, 90*time.Second, false); sub != "λήγει σε 2′" {
		t.Fatal(sub)
	}
	if _, sub := sessionFooter(true, 0, !newSessionPlan(0, 0, now).limited()); sub != "χωρίς λήξη" {
		t.Fatal(sub)
	}
}

func TestPlanExtendAsk(t *testing.T) {
	ok := extendAskIn{active: true, limited: true, left: time.Minute}
	if planExtendAsk(ok) != extendAskNow {
		t.Fatal("the last 2′ of a session that expires: ask")
	}
	if planExtendAsk(extendAskIn{active: true, limited: true, left: sessionWarnBefore}) != extendAskNow {
		t.Fatal("exactly 2′ left: ask")
	}
	// too early, no session, no expiry, already asked, already out of time: silence
	for _, in := range []extendAskIn{
		{active: true, limited: true, left: sessionWarnBefore + time.Second},
		{active: false, limited: true, left: time.Minute},
		{active: true, limited: false, left: time.Minute},
		{active: true, limited: true, left: time.Minute, asked: true},
		{active: true, limited: true, left: 0},
		{active: true, limited: true, left: time.Minute, expired: true},
		{active: true, limited: true, left: time.Minute, ending: true},
	} {
		if got := planExtendAsk(in); got != extendAskNo {
			t.Errorf("%+v: got %d", in, got)
		}
	}
	// never over a password box, a running job, another dialog or the locked screen:
	// postponed, not dropped
	for _, bad := range []func(*extendAskIn){
		func(in *extendAskIn) { in.screenLock = true },
		func(in *extendAskIn) { in.busy = true },
		func(in *extendAskIn) { in.pwFocus = true },
		func(in *extendAskIn) { in.dialogUp = true },
	} {
		in := ok
		bad(&in)
		if got := planExtendAsk(in); got != extendAskWait {
			t.Errorf("%+v: got %d, want wait", in, got)
		}
	}
}

func TestApplyExtend(t *testing.T) {
	now := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	p := newSessionPlan(30*time.Minute, 30*time.Minute, now)
	later := now.Add(28 * time.Minute)
	// no answer at all: the plan is untouched and the session expires as it would have
	got, lockNow := applyExtend(p, extendAnswer{}, 30*time.Minute, later)
	if got != p || lockNow {
		t.Fatalf("no answer must change nothing: %+v %v", got, lockNow)
	}
	if _, exp := sessionPlanLeft(got, now.Add(30*time.Minute), 0); !exp {
		t.Fatal("no answer: the session still expires at its time")
	}
	// «Όχι, κλείδωσε»: now
	if _, lockNow := applyExtend(p, extendAnswer{lock: true}, 30*time.Minute, later); !lockNow {
		t.Fatal("«Όχι, κλείδωσε» must lock")
	}
	// another hour: a fresh budget from the answer, idle rule kept
	got, lockNow = applyExtend(p, extendAnswer{choice: time.Hour, picked: true}, 0, later)
	if lockNow {
		t.Fatal("picked a duration: no lock")
	}
	if left, exp := sessionPlanLeft(got, later, 0); left != time.Hour || exp {
		t.Fatalf("extended: %v %v", left, exp)
	}
	got, _ = applyExtend(p, extendAnswer{choice: time.Hour, picked: true}, 30*time.Minute, later)
	if _, exp := sessionPlanLeft(got, later.Add(time.Minute), 30*time.Minute); !exp {
		t.Fatal("the idle rule still applies after an extension")
	}
	// «μέχρι να κλείσω το Zzip» as the answer: no expiry left
	got, _ = applyExtend(p, extendAnswer{choice: 0, picked: true}, 30*time.Minute, later)
	if got.limited() {
		t.Fatal("«μέχρι να κλείσω το Zzip» after an extension")
	}
}

func TestSessionDurationTexts(t *testing.T) {
	if got := sessionExpiringText(90 * time.Second); got != "Η συνεδρία λήγει σε 2′. Θες κι άλλη ώρα;" {
		t.Fatal(got)
	}
	if got := sessionExpiringText(0); got != "Η συνεδρία λήγει σε 1′. Θες κι άλλη ώρα;" {
		t.Fatal(got) // never «σε 0′»
	}
	if sessionTimeouts[len(sessionTimeouts)-1].d != 0 {
		t.Fatal("«μέχρι να κλείσω το Zzip» must be the no-expiry choice")
	}
	for i, want := range map[int]string{0: "10", 1: "30", 2: "60", 3: "120", 4: "0"} {
		if got := sessionTimeoutSetting(i); got != want {
			t.Errorf("%d: %q", i, got)
		}
		if sessionTimeoutIndex(want) != i {
			t.Errorf("round trip %d", i)
		}
	}
	if sessionTimeoutSetting(99) != "30" {
		t.Fatal("out of range falls back to the 30′ default")
	}
}

func TestPlanStartAsk(t *testing.T) {
	ok := extendAskIn{active: true}
	if planStartAsk(ok) != extendAskNow {
		t.Fatal("a session just started: ask how long it should last")
	}
	// the start question has no time condition: no limit at all is still asked about
	if planStartAsk(extendAskIn{active: true, left: 9 * time.Hour}) != extendAskNow {
		t.Fatal("the start question does not wait for the end")
	}
	for _, in := range []extendAskIn{{}, {active: true, asked: true}, {active: true, ending: true}} {
		if planStartAsk(in) != extendAskNo {
			t.Errorf("%+v", in)
		}
	}
	for _, bad := range []extendAskIn{
		{active: true, screenLock: true}, {active: true, busy: true},
		{active: true, pwFocus: true}, {active: true, dialogUp: true},
	} {
		if planStartAsk(bad) != extendAskWait {
			t.Errorf("%+v: must wait for a good moment", bad)
		}
	}
}
