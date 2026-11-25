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
