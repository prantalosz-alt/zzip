package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSafeGoRecoversAndCallsHook(t *testing.T) {
	got := make(chan string, 2)
	setEmergencyHook(func(job string) { got <- job })
	defer setEmergencyHook(nil)
	before := bgPanics.Load()
	safeGo("relock", func() { panic(errors.New(`C:\secret\πελάτης.docx: password Kx9#mQ2`)) })
	select {
	case j := <-got:
		if j != "relock" {
			t.Fatal(j)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hook not called")
	}
	if bgPanics.Load() != before+1 {
		t.Fatal("not counted")
	}
	// safeGoRecover: onPanic, no emergency
	done := make(chan bool, 1)
	safeGoRecover("update", func() { done <- true }, func() { var m map[string]int; m["x"] = 1 })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("onPanic not called")
	}
	select {
	case j := <-got:
		t.Fatal("emergency hook called for", j)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestPanicReportHasNoSecrets(t *testing.T) {
	var rep string
	func() {
		defer func() { rep = panicReport("job", recover()) }()
		panic("the password is Kx9#mQ2 for C:\\secret.docx")
	}()
	if strings.Contains(rep, "Kx9") || strings.Contains(rep, "secret") || !strings.Contains(rep, `"job"`) || !strings.Contains(rep, "string") {
		t.Fatal(rep)
	}
	func() {
		defer func() { rep = panicReport("job", recover()) }()
		var a []int
		_ = a[3]
	}()
	if !strings.Contains(rep, "index out of range") {
		t.Fatal(rep)
	}
}

// A panic in one step of the session end is logged, never calls the emergency hook, and
// the next steps still run.
func TestEndStepGoesOn(t *testing.T) {
	called := false
	setEmergencyHook(func(string) { called = true })
	defer setEmergencyHook(nil)
	ran := 0
	if endStep("relock", func() { panic("C:\\secret.docx") }) {
		t.Fatal("a panicking step reported ok")
	}
	if !endStep("wipe", func() { ran++ }) || ran != 1 {
		t.Fatal("the next step did not run")
	}
	if called {
		t.Fatal("endStep called the emergency hook")
	}
}

// fix25 #1: the exit's wait on the running jobs always returns, even for a job that
// never finishes (a dead network drive, a file another program holds, a hung shellOpen,
// a removable drive pulled out): otherwise a.exitReady was never set, mw.Closing() kept
// cancelling the close and the tray «Έξοδος» did nothing. While it waits, the note
// names the job; on expiry what was left is recorded.
func TestExitWaitCapWithStuckJob(t *testing.T) {
	if d := exitJobWait(true, false); d < 60*time.Second || d > 120*time.Second {
		t.Fatalf("the exit path has no real cap: %v", d)
	}
	old := exitJobWaitMax
	exitJobWaitMax = 400 * time.Millisecond
	defer func() { exitJobWaitMax = old }()
	takeJobsLeftText() // start clean

	var j jobTracker
	stuck := make(chan struct{})
	defer close(stuck)
	safeGoRecoverJob(&j, "recycle bin auto empty", nil, func() { <-stuck }) // never finishes
	safeGoRecoverJob(&j, "job", nil, func() { <-stuck })

	var notes []string
	st := time.Now()
	ok := j.waitNote(exitJobWait(true, false), func(names []string, left time.Duration) {
		notes = append(notes, jobWaitText(names, left))
	})
	took := time.Since(st)
	if ok {
		t.Fatal("the stuck job was reported as finished")
	}
	if took < 300*time.Millisecond || took > 30*time.Second {
		t.Fatalf("the wait took %v, cap %v", took, exitJobWaitMax)
	}
	if j.running() != 2 {
		t.Fatalf("running %d", j.running())
	}
	// the note names the job that blocks (the one started first) and the seconds left
	if len(notes) == 0 || !strings.Contains(notes[0], "Κάδου") || !strings.Contains(notes[0], "+1 ακόμα") ||
		!strings.Contains(notes[0], "απομένουν") {
		t.Fatalf("note %q", notes)
	}
	// what was left is recorded for the report, in Greek, once
	noteJobsLeft(j.blocking())
	left := takeJobsLeftText()
	if !strings.Contains(left, "Κάδου") || !strings.Contains(left, "η εργασία του παραθύρου") ||
		!strings.Contains(left, "επόμενο άνοιγμα") {
		t.Fatalf("jobs left: %q", left)
	}
	if takeJobsLeftText() != "" {
		t.Fatal("reported twice")
	}
	// the names of the running jobs are in the order they started
	if got := j.blocking(); len(got) != 2 || got[0] != "recycle bin auto empty" || got[1] != "job" {
		t.Fatalf("blocking %v", got)
	}
	// no job: the plain note, no deadline
	var idle jobTracker
	if !idle.waitNote(time.Second, func([]string, time.Duration) { t.Error("called with no job") }) {
		t.Fatal("idle tracker")
	}
	if s := jobWaitText(nil, 0); !strings.Contains(s, "Περιμένω") || strings.Contains(s, "απομένουν") {
		t.Fatalf("%q", s)
	}
}

func TestJobDisplayName(t *testing.T) {
	for in, want := range map[string]string{
		"Αποσυμπίεση…":           "Αποσυμπίεση",
		"Κλείδωμα 3 αρχείων…":    "Κλείδωμα 3 αρχείων",
		"Έλεγχος: C:\\Users\\μ":  "Έλεγχος",
		"Αντίγραφο (δίσκος E:)…": "Αντίγραφο",
		"":    "η εργασία του παραθύρου",
		"   ": "η εργασία του παραθύρου",
	} {
		if got := jobDisplayName(in); got != want {
			t.Errorf("jobDisplayName(%q) = %q, want %q", in, got, want)
		}
	}
}
