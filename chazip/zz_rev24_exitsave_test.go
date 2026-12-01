package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// rev24 B1 + should-fix 1: exit saves of one archive run one after another; a save
// still running at the time limit counts as failed and later results are ignored.
func TestRev24ExitSavesSequentialPerArchive(t *testing.T) {
	var log []string
	dones := map[string]func(error){}
	mk := func(name, group string, needs bool) exitSaver {
		return exitSaver{name: name, group: group, start: func(done func(error)) bool {
			if !needs {
				return false
			}
			log = append(log, "start "+name)
			dones[name] = done
			return true
		}}
	}
	var got []string
	called := 0
	expire, left := runExitSaves([]exitSaver{
		mk("a1", "A", true), mk("b1", "B", true), mk("a2", "A", true), mk("lo", "", true), mk("a3", "A", false), mk("a4", "A", true),
	}, func(failed []string) { called++; got = failed })
	if want := []string{"start a1", "start b1", "start lo"}; !reflect.DeepEqual(log, want) {
		t.Fatalf("first wave %v", log)
	}
	if left() != 6 { // a1 b1 lo running, a2 a3 a4 waiting their turn
		t.Fatalf("left %d", left())
	}
	dones["a1"](nil) // a2 starts only now, from what a1 wrote
	if log[len(log)-1] != "start a2" {
		t.Fatalf("a2 not started after a1: %v", log)
	}
	dones["b1"](errors.New("x"))
	dones["lo"](nil)
	dones["a2"](nil) // a3 has nothing to save: a4 starts
	if log[len(log)-1] != "start a4" {
		t.Fatalf("%v", log)
	}
	if called != 0 {
		t.Fatal("finished early")
	}
	expire() // a4 still saving at the limit: failed
	if called != 1 || !reflect.DeepEqual(got, []string{"b1", "a4"}) {
		t.Fatalf("called %d failed %v", called, got)
	}
	dones["a4"](nil) // too late: ignored
	expire()
	if called != 1 {
		t.Fatal("next called twice")
	}
}

func TestRev24ExitSavesNothing(t *testing.T) {
	called := 0
	_, left := runExitSaves(nil, func(failed []string) { called++ })
	if called != 1 || left() != 0 {
		t.Fatal(called, left())
	}
	// a save that reports at once, and one whose start panics
	_, left = runExitSaves([]exitSaver{
		{name: "x", group: "A", start: func(done func(error)) bool { done(nil); return true }},
		{name: "y", group: "A", start: func(done func(error)) bool { panic("bug") }},
		{name: "z", group: "A", start: func(done func(error)) bool { done(errors.New("e")); return true }},
	}, func(failed []string) {
		called++
		if !reflect.DeepEqual(failed, []string{"z"}) {
			t.Fatal(failed)
		}
	})
	if called != 2 || left() != 0 {
		t.Fatal(called, left())
	}
}

// rev24 B2: the exit waits for every running job, also one started while it waits,
// and a job that panics is never waited for forever.
func TestRev24JobTracker(t *testing.T) {
	var j jobTracker
	if !j.wait(time.Millisecond) {
		t.Fatal("idle tracker")
	}
	release := make(chan struct{})
	second := make(chan struct{})
	safeGoRecoverJob(&j, "a", nil, func() {
		<-release
		safeGoRecoverJob(&j, "b", nil, func() { <-second }) // starts while someone waits
	})
	if j.wait(20 * time.Millisecond) {
		t.Fatal("did not wait")
	}
	done := make(chan bool)
	go func() { done <- j.wait(0) }()
	close(release)
	select {
	case <-done:
		if j.running() != 0 {
			t.Fatal("returned while b runs")
		}
	case <-time.After(50 * time.Millisecond):
	}
	close(second)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal(ok)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wait never returned")
	}
	reset := false
	safeGoRecoverJob(&j, "panics", func() { reset = true }, func() { panic("bug") })
	if !j.wait(5*time.Second) || !reset {
		t.Fatal("a panicked job kept the exit waiting / onPanic not run")
	}
	// every path has a real cap: the exit's is the longest, the shutdown's the shortest
	// (fix25 #1: an exit with no cap hung for ever on one stuck job)
	ex, sd, other := exitJobWait(true, false), exitJobWait(true, true), exitJobWait(false, false)
	if ex < 60*time.Second || ex > 120*time.Second || sd <= 0 || sd >= ex || other <= 0 || other > ex {
		t.Fatalf("exitJobWait: exit %v, shutdown %v, other %v", ex, sd, other)
	}
}

// rev24 #2: a bug in Zzip relocks what it can but keeps the user's unsaved work: it
// saves first, goes on even if a save failed (that window stays open), never
// force-closes programs and never locks the screen.
func TestRev24EmergencyEnd(t *testing.T) {
	e := planEnd(endEmergency, true)
	if !e.autoSave || e.lockWindows || e.hideWindow || e.quit {
		t.Fatalf("%+v", e)
	}
	if forceClose(endEmergency) || !forceClose(endPanic) || forceClose(endExit) || forceClose(endButton) {
		t.Fatal("forceClose")
	}
	if !lockAfterSaves(endEmergency, 2, false) || lockAfterSaves(endButton, 1, false) || lockAfterSaves(endExit, 1, false) || !lockAfterSaves(endExit, 1, true) {
		t.Fatal("lockAfterSaves")
	}
	if emergencyText != "Σφάλμα στο Zzip: κλείδωσα ό,τι μπορούσα." {
		t.Fatal(emergencyText)
	}
}

// rev24 #8: a program Zzip started is force-closed only on Panic or when it shows no
// window at all (Word's «Save changes?» dialog counts).
func TestRev24NeverKillProgramShowingWindow(t *testing.T) {
	if closeOurs(false, 1) || closeOurs(false, 3) {
		t.Fatal("a normal end killed a program that shows a window")
	}
	if !closeOurs(false, 0) || !closeOurs(true, 2) {
		t.Fatal("closeOurs")
	}
	for img, want := range map[string]string{`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`: "Word",
		`C:\x\EXCEL.EXE`: "Excel", `C:\x\POWERPNT.EXE`: "PowerPoint", `C:\x\notepad.exe`: "notepad", "": ""} {
		if got := programDisplayName(img); got != want {
			t.Errorf("%q: %q", img, got)
		}
	}
	if got := askingText([]string{"Word", "Word"}); got != "Το Word ρωτά αν θα αποθηκεύσεις· απάντησε και το Zzip θα το κλειδώσει την επόμενη φορά." {
		t.Fatal(got)
	}
	if askingText(nil) != "" || !strings.Contains(askingText([]string{"Word", "Excel"}), "Word, Excel ρωτούν") {
		t.Fatal(askingText([]string{"Word", "Excel"}))
	}
}
