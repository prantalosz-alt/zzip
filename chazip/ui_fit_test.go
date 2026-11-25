package main

// The three other layout decisions that come back as a new size — the dashboard's
// height (dashHeight, dash_windows.go), the locked folders' columns (lfGridCols,
// lockfolderui_windows.go) and the card grid's columns (gridColsFit, ui_style.go) —
// decided as pure functions, like headerMode (ui_pages.go, ui_headerfit_test.go).
//
// Each of them runs from a SizeChanged handler and each change it makes asks for
// another layout: a decision that flips on a one-pixel difference relayouts for ever
// (the flicker of 2.6.1), so every one of them must be a fixpoint and must change at
// most once per direction when the width is walked across its threshold.

import "testing"

// ---- the dashboard's height ----

func TestDashHeightFirstTime(t *testing.T) {
	if h := dashHeight(1200, 0); h != 1200 {
		t.Fatalf("no height yet: %d, want 1200", h)
	}
	if h := dashHeight(0, 800); h != 800 { // no scene: keep what is set
		t.Fatalf("empty scene: %d, want 800", h)
	}
}

// Growing is never held back: nothing may be cut off at the bottom of the page.
func TestDashHeightGrowsAtOnce(t *testing.T) {
	for _, d := range []int{1, 2, dashFitBand - 1, dashFitBand, dashFitBand + 1, 500} {
		if h := dashHeight(1000+d, 1000); h != 1000+d {
			t.Fatalf("want %d taller: %d, want %d", d, h, 1000+d)
		}
	}
}

// A scene that came out a little shorter keeps the height in force: that is the
// scrollbar appearing, taking ~17 px of width and asking for a new layout.
func TestDashHeightDeadBand(t *testing.T) {
	const prev = 1000
	for d := 1; d < dashFitBand; d++ {
		if h := dashHeight(prev-d, prev); h != prev {
			t.Fatalf("%d px shorter: %d, want %d", d, h, prev)
		}
	}
	if h := dashHeight(prev-dashFitBand, prev); h != prev-dashFitBand {
		t.Fatalf("a whole dead band shorter: %d, want %d", h, prev-dashFitBand)
	}
}

// Fixpoint: the height it gives, asked again, is the height it gives.
func TestDashHeightIsFixpoint(t *testing.T) {
	for want := 400; want < 2000; want += 7 {
		for _, prev := range []int{0, 390, 400, 410, 1000, 2000} {
			h := dashHeight(want, prev)
			if again := dashHeight(want, h); again != h {
				t.Fatalf("want %d, prev %d: %d then %d — it oscillates", want, prev, h, again)
			}
		}
	}
}

// The scrollbar loop: the page is laid out for a width, the height makes the scrollbar
// come or go, the width changes by the scrollbar's 17 px and the height changes back.
// With the dead band it settles after one change.
func TestDashHeightScrollbarDoesNotOscillate(t *testing.T) {
	// the scene is ~10 px shorter without the scrollbar than with it
	tall, short := 1000, 990
	h := dashHeight(tall, 0)
	changes := 0
	for i := 0; i < 200; i++ {
		want := tall
		if i%2 == 0 {
			want = short
		}
		if n := dashHeight(want, h); n != h {
			changes++
			h = n
		}
	}
	if changes != 0 {
		t.Fatalf("the height changed %d times inside the dead band", changes)
	}
}

// ---- the locked folders' grid ----

func TestLFGridColsFirstTime(t *testing.T) {
	const cell = 212
	if c := lfGridCols(3*cell+5, cell, 0); c != 3 {
		t.Fatalf("three cells fit: %d", c)
	}
	if c := lfGridCols(10, cell, 0); c != 1 {
		t.Fatalf("narrower than one cell: %d, want 1", c)
	}
	if c := lfGridCols(5*cell, 0, 2); c != 2 { // no DPI yet: keep what is in force
		t.Fatalf("cell 0: %d, want 2", c)
	}
}

func TestLFGridColsDeadBand(t *testing.T) {
	const cell = 212
	for prev := 1; prev <= 4; prev++ {
		for d := -lfColsBand + 1; d < lfColsBand; d++ {
			w := prev*cell + d // right at the edge where column prev starts to fit
			if c := lfGridCols(w, cell, prev); c != prev {
				t.Fatalf("width %d (prev %d): %d, want %d", w, prev, c, prev)
			}
			w = (prev+1)*cell + d // and at the edge above it
			if c := lfGridCols(w, cell, prev); c != prev {
				t.Fatalf("width %d (prev %d): %d, want %d", w, prev, c, prev)
			}
		}
	}
}

func TestLFGridColsDoesNotOscillate(t *testing.T) {
	const cell = 212
	sweep := func(from, to, step, cols int) (int, int) {
		changes := 0
		for w := from; (step > 0 && w <= to) || (step < 0 && w >= to); w += step {
			c := lfGridCols(w, cell, cols)
			if c != cols {
				changes++
				cols = c
			}
			for i := 0; i < 4; i++ { // the relayout the change itself causes
				if again := lfGridCols(w, cell, cols); again != cols {
					t.Fatalf("width %d: %d then %d — it oscillates", w, cols, again)
				}
			}
		}
		return cols, changes
	}
	// across one edge only (3 columns to 2 and back)
	cols := lfGridCols(3*cell+100, cell, 0)
	if cols != 3 {
		t.Fatalf("start: %d columns, want 3", cols)
	}
	cols, down := sweep(3*cell+100, 3*cell-100, -1, cols)
	if cols != 2 || down != 1 {
		t.Fatalf("narrowing: %d columns after %d changes, want 2 after 1", cols, down)
	}
	cols, up := sweep(3*cell-100, 3*cell+100, +1, cols)
	if cols != 3 || up != 1 {
		t.Fatalf("widening: %d columns after %d changes, want 3 after 1", cols, up)
	}
	// and the scrollbar wobble: 17 px on and off, right on the edge
	cols = 3
	for i := 0; i < 200; i++ {
		w := 3 * cell
		if i%2 == 0 {
			w -= 17
		}
		if c := lfGridCols(w, cell, cols); c != cols {
			t.Fatalf("scrollbar wobble at %d: %d columns became %d", w, cols, c)
		}
	}
}

// Whatever the width, the count is never 0 (it divides) and never flips twice.
func TestLFGridColsSweepWide(t *testing.T) {
	const cell = 212
	cols := 0
	for w := 0; w < 4000; w++ {
		c := lfGridCols(w, cell, cols)
		if c < 1 {
			t.Fatalf("width %d: %d columns", w, c)
		}
		if c < cols {
			t.Fatalf("width %d: %d columns after %d — it went down while widening", w, c, cols)
		}
		cols = c
	}
}

// ---- the card grid (uiFlowGrid.reflow) ----

func TestGridColsFitFirstTime(t *testing.T) {
	const need, gap = 170.0, 10.0
	if c := gridColsFit(546, gap, need, 3, 0); c != gridCols(546, gap, need, 3) {
		t.Fatalf("no previous count: %d, want %d", c, gridCols(546, gap, need, 3))
	}
	if c := gridColsFit(546, gap, need, 3, 9); c != 3 { // a count out of range is ignored
		t.Fatalf("prev out of range: %d, want 3", c)
	}
}

func TestGridColsFitDeadBand(t *testing.T) {
	const need, gap = 170.0, 10.0
	for prev := 1; prev <= 3; prev++ {
		for _, c := range []int{prev, prev + 1} {
			edge := gridColsEdge(c, gap, need)
			for d := -gridColsBand + 1; d < gridColsBand; d++ {
				if got := gridColsFit(edge+float64(d), gap, need, 3, prev); got != prev {
					t.Fatalf("edge %v%+d (prev %d): %d columns, want %d", edge, d, prev, got, prev)
				}
			}
		}
	}
}

func TestGridColsFitDoesNotOscillate(t *testing.T) {
	const need, gap, maxCols = 170.0, 10.0, 3
	edge := gridColsEdge(3, gap, need) // the width at which the third column fits
	sweep := func(from, to, step float64, cols int) (int, int) {
		changes := 0
		for w := from; (step > 0 && w <= to) || (step < 0 && w >= to); w += step {
			c := gridColsFit(w, gap, need, maxCols, cols)
			if c != cols {
				changes++
				cols = c
			}
			for i := 0; i < 4; i++ {
				if again := gridColsFit(w, gap, need, maxCols, cols); again != cols {
					t.Fatalf("width %v: %d then %d — it oscillates", w, cols, again)
				}
			}
		}
		return cols, changes
	}
	cols := gridColsFit(edge+100, gap, need, maxCols, 0)
	if cols != 3 {
		t.Fatalf("start: %d columns, want 3", cols)
	}
	cols, down := sweep(edge+100, edge-100, -1, cols)
	if cols != 2 || down != 1 {
		t.Fatalf("narrowing: %d columns after %d changes, want 2 after 1", cols, down)
	}
	cols, up := sweep(edge-100, edge+100, +1, cols)
	if cols != 3 || up != 1 {
		t.Fatalf("widening: %d columns after %d changes, want 3 after 1", cols, up)
	}
	// one pixel either side of the threshold, for a while
	cols = 3
	for i := 0; i < 200; i++ {
		w := edge
		if i%2 == 0 {
			w--
		}
		if c := gridColsFit(w, gap, need, maxCols, cols); c != cols {
			t.Fatalf("threshold wobble at %v: %d columns became %d", w, cols, c)
		}
	}
}

// gridColsFit never reports more columns than fit by more than the dead band, and
// never more than maxCols: the cards must not be narrower than they need.
func TestGridColsFitStaysInRange(t *testing.T) {
	const need, gap, maxCols = 170.0, 10.0, 3
	for prev := 0; prev <= maxCols; prev++ {
		for w := 0.0; w < 1200; w++ {
			c := gridColsFit(w, gap, need, maxCols, prev)
			if c < 1 || c > maxCols {
				t.Fatalf("width %v prev %d: %d columns", w, prev, c)
			}
			if c > 1 && w+gridColsBand < gridColsEdge(c, gap, need) {
				t.Fatalf("width %v prev %d: %d columns need %v", w, prev, c, gridColsEdge(c, gap, need))
			}
		}
	}
}
