package main

// The header row's layout mode (headerMode, ui_pages.go) decided as a pure function:
// the Windows headerFit feeds it the row's width on every OnSizeChanged, and each
// change it makes asks for another layout, so a decision that flips on a one-pixel
// difference relayouts the header for ever — the constant flicker of 2.6.1.

import "testing"

func TestHeaderModeNoPills(t *testing.T) {
	for _, w := range []int{0, 100, 586, 1100, 4000} {
		for _, prev := range []int{0, 1, 2} {
			if m := headerMode(w, 500, 0, prev); m != 1 {
				t.Fatalf("no pills, width %d, prev %d: mode %d, want 1", w, prev, m)
			}
		}
	}
}

func TestHeaderModeWide(t *testing.T) {
	const need, actsW = 600, 240
	if m := headerMode(1100, need, actsW, 0); m != 1 {
		t.Fatalf("wide: mode %d, want 1", m)
	}
	if m := headerMode(400, need, actsW, 0); m != 2 {
		t.Fatalf("narrow: mode %d, want 2", m)
	}
}

// Inside the dead band the mode never changes, whichever mode is in force.
func TestHeaderModeDeadBand(t *testing.T) {
	const need, actsW = 600, 240
	for w := need - hdrFitBand; w <= need+hdrFitBand; w++ {
		for _, prev := range []int{1, 2} {
			if m := headerMode(w, need, actsW, prev); m != prev {
				t.Fatalf("width %d (need %d), prev %d: mode %d, want %d", w, need, prev, m, prev)
			}
		}
	}
}

// A width walked up and across the threshold and back down again settles: the mode
// changes at most once in each direction, and never twice for the same width.
func TestHeaderModeDoesNotOscillate(t *testing.T) {
	const need, actsW = 600, 240
	sweep := func(from, to, step int, mode int) (int, int) {
		changes := 0
		for w := from; (step > 0 && w <= to) || (step < 0 && w >= to); w += step {
			m := headerMode(w, need, actsW, mode)
			if m != mode {
				changes++
				mode = m
			}
			// the same width, asked again with the mode it just gave (what a
			// relayout caused by the change itself does): the answer must hold
			for i := 0; i < 4; i++ {
				if again := headerMode(w, need, actsW, mode); again != mode {
					t.Fatalf("width %d: mode %d then %d — it oscillates", w, mode, again)
				}
			}
		}
		return mode, changes
	}
	mode := headerMode(need+200, need, actsW, 0)
	if mode != 1 {
		t.Fatalf("start wide: mode %d, want 1", mode)
	}
	mode, down := sweep(need+200, need-200, -1, mode) // narrowing
	if mode != 2 || down != 1 {
		t.Fatalf("narrowing: mode %d after %d changes, want mode 2 after 1", mode, down)
	}
	mode, up := sweep(need-200, need+200, +1, mode) // widening again
	if mode != 1 || up != 1 {
		t.Fatalf("widening: mode %d after %d changes, want mode 1 after 1", mode, up)
	}
	// and a width that sits on the threshold, nudged by a pixel each way for a while
	mode = 1
	for i := 0; i < 200; i++ {
		w := need
		if i%2 == 0 {
			w = need - 1
		}
		if m := headerMode(w, need, actsW, mode); m != mode {
			t.Fatalf("threshold wobble at %d: mode %d became %d", w, mode, m)
		}
	}
}

// The hysteresis is one-sided in each mode: stacked only well below need, back beside
// the title only well above it.
func TestHeaderModeThresholds(t *testing.T) {
	const need, actsW = 600, 240
	if m := headerMode(need-hdrFitBand-1, need, actsW, 1); m != 2 {
		t.Fatalf("well below need, prev 1: mode %d, want 2", m)
	}
	if m := headerMode(need+hdrFitBand+1, need, actsW, 2); m != 1 {
		t.Fatalf("well above need, prev 2: mode %d, want 1", m)
	}
}
