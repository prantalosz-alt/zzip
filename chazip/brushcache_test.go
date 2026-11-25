package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeBrush behaves like a walk brush: windows attach to it, and it is disposed when
// the last one detaches.
type fakeBrush struct {
	col      uint32
	refs     int
	disposed bool
}

func (b *fakeBrush) attach() { b.refs++ }
func (b *fakeBrush) detach() {
	if b.refs--; b.refs == 0 {
		b.disposed = true
	}
}

func newFakeCache() *colorCache[uint32, *fakeBrush] {
	return &colorCache[uint32, *fakeBrush]{
		mk:    func(c uint32) (*fakeBrush, error) { return &fakeBrush{col: c}, nil },
		alive: func(b *fakeBrush) bool { return !b.disposed },
	}
}

const (
	tPage uint32 = 0xF5F4FB
	tCard uint32 = 0xFFFFFF
)

// buildDialog is what a dialog declaration does: a page background, two cards,
// and they all go when the dialog closes.
func buildDialog(t *testing.T, c *colorCache[uint32, *fakeBrush]) (close func()) {
	var got []*fakeBrush
	for _, col := range []uint32{tPage, tCard, tCard} {
		b, err := c.get(col)
		if err != nil || b.disposed {
			t.Fatalf("get(%x) = %v, %v", col, b, err)
		}
		b.attach()
		got = append(got, b)
	}
	return func() {
		for _, b := range got {
			b.detach()
		}
	}
}

func TestBrushCacheOnePerColourAcrossDialogs(t *testing.T) {
	c := newFakeCache()
	main := buildDialog(t, c) // the main window keeps its brushes for the whole run
	for range 200 {
		buildDialog(t, c)()
	}
	nested := buildDialog(t, c)
	inner := buildDialog(t, c)
	inner()
	nested()
	if c.made != 2 {
		t.Fatalf("made %d brushes for 2 colours over 203 dialogs, want 2", c.made)
	}
	main()
}

func TestBrushCacheRemakesOnlyAfterDispose(t *testing.T) {
	c := newFakeCache()
	for range 50 { // no main window yet (e.g. the password dialog at start)
		buildDialog(t, c)()
	}
	if c.made != 100 {
		t.Fatalf("made %d, want 100 (one per colour per closed dialog)", c.made)
	}
	// never two live brushes of one colour
	a, b := buildDialog(t, c), buildDialog(t, c)
	if c.made != 102 {
		t.Fatalf("made %d, want 102: two open dialogs must share", c.made)
	}
	a()
	b()
}

// No declaration may make a brush of its own: backgrounds go through bgBrush.
func TestNoPerDialogSolidBrushes(t *testing.T) {
	files, _ := filepath.Glob("*_windows.go")
	if len(files) == 0 {
		t.Skip("no sources")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "SolidColorBrush{") {
				t.Errorf("%s:%d: declared SolidColorBrush (use bgBrush): %s", f, i+1, strings.TrimSpace(l))
			}
		}
	}
}
