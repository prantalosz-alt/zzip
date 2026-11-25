package main

import (
	"bufio"
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixture = "testdata/fixture"

// TestFixture runs the walker over testdata/fixture and compares what it reports with
// the lines marked «// want» there.
func TestFixture(t *testing.T) {
	p := &prog{fset: token.NewFileSet(), nodes: map[string]*node{}, byName: map[string][]string{}, ok: map[string]bool{}}
	if err := p.load(fixture); err != nil {
		t.Fatal(err)
	}
	got := map[int]bool{}
	for _, f := range p.report(nil) {
		if f.warn {
			t.Errorf("nothing is allowlisted here, but %q is a warning", f.text)
		}
		var line int
		if _, err := fmt.Sscanf(f.text[strings.Index(f.text, ".go:")+4:], "%d", &line); err != nil {
			t.Fatalf("cannot read the line out of %q", f.text)
		}
		got[line] = true
	}
	for line, want := range wantLines(t) {
		switch {
		case want && !got[line]:
			t.Errorf("%s:%d: wanted a report, got none", fixture, line)
		case !want && got[line]:
			t.Errorf("%s:%d: reported, but not wanted", fixture, line)
		}
	}
}

// wantLines: every line of the fixture, true where it carries a «// want» marker.
func wantLines(t *testing.T) map[int]bool {
	f, err := os.Open(filepath.Join(fixture, "fixture.go"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[int]bool{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		out[n] = strings.HasSuffix(strings.TrimSpace(sc.Text()), "// want")
	}
	return out
}

// A //uicheck:ok comment silences its own line and the one under it, and nothing else.
func TestAllowlist(t *testing.T) {
	for _, c := range []struct {
		list     []string
		file, fn string
		want     bool
	}{
		{[]string{"ui_windows.go:relayout"}, "ui_windows.go", "relayout", true},
		{[]string{"ui_windows.go:relayout"}, "ui_windows.go", "reflow", false},
		{[]string{"ui_windows.go:relayout"}, "dash_windows.go", "relayout", false},
		{[]string{"ui_windows.go"}, "ui_windows.go", "anything", true},
		{[]string{" ui_windows.go:relayout "}, "ui_windows.go", "relayout (func literal)", true},
		{nil, "ui_windows.go", "relayout", false},
		{[]string{""}, "ui_windows.go", "relayout", false},
	} {
		if got := allowed(c.list, c.file, c.fn); got != c.want {
			t.Errorf("allowed(%q, %q, %q) = %v, want %v", c.list, c.file, c.fn, got, c.want)
		}
	}
}
