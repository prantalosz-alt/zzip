package main

import (
	"testing"
	"time"
)

// rev24 #5: the release tool refuses to sign with a clock that looks wrong.
func TestClockProblems(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	if p := clockProblems(now, "2026-11-20", now.Add(-time.Hour)); len(p) != 0 {
		t.Fatal(p)
	}
	if p := clockProblems(now, "2026-11-22", time.Time{}); len(p) != 1 {
		t.Fatal("date before the previous manifest", p)
	}
	if p := clockProblems(now, "", now.Add(-49*time.Hour)); len(p) != 1 {
		t.Fatal("clock ahead of the build", p)
	}
	if p := clockProblems(now, "", now.Add(49*time.Hour)); len(p) != 1 {
		t.Fatal("clock behind the build", p)
	}
	if p := clockProblems(now, "", time.Time{}); len(p) != 0 {
		t.Fatal(p)
	}
}
