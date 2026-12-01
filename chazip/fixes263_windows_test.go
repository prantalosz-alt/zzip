package main

// Tests for the 2.6.3 stability fixes of the window code. The code they cover lives in
// the _windows files, so they are built (and vetted) for Windows only; they touch no
// widget and no window, so they run anywhere Windows runs.

import (
	"fmt"
	"strings"
	"testing"
)

// addPath must keep a.files free of duplicates whatever the case of the path, and must
// do it without scanning the slice: 50 000 paths used to be O(n²).
func TestAddPathDedup(t *testing.T) {
	a := &app{}
	if !a.addPath(`C:\a\b.txt`) {
		t.Fatal("the first path was not added")
	}
	for _, p := range []string{`C:\a\b.txt`, `c:\A\B.TXT`} {
		if a.addPath(p) {
			t.Errorf("%q was added twice", p)
		}
	}
	if !a.addPath(`C:\a\c.txt`) || len(a.files) != 2 {
		t.Fatalf("files = %v, want the two different paths", a.files)
	}
	if len(a.fileKeys) != 2 || a.fileKeysN != 2 {
		t.Errorf("keys = %v (n=%d), want 2", a.fileKeys, a.fileKeysN)
	}
}

// Other pages replace a.files without knowing about the key map («Καθαρισμός», the
// hidden-part page, locking which empties the list): the next addPath must notice.
func TestAddPathResyncsAfterOutsideChange(t *testing.T) {
	a := &app{}
	a.addPath(`C:\a.txt`)
	a.addPath(`C:\b.txt`)
	a.fileLabel[`C:\a.txt`] = "label"
	a.files = nil // what btnClear and lockEverything do
	if !a.addPath(`C:\a.txt`) {
		t.Error("after the list was emptied the path was refused as a duplicate")
	}
	if len(a.files) != 1 || len(a.fileKeys) != 1 {
		t.Errorf("files = %v, keys = %v, want one of each", a.files, a.fileKeys)
	}
	a.files = []string{`C:\z.txt`}
	a.fileKeysSync()
	if _, stale := a.fileLabel[`C:\a.txt`]; stale {
		t.Error("the label of a path that is gone was kept")
	}
}

func TestFileListLabel(t *testing.T) {
	dir := t.TempDir()
	if got := fileListLabel(dir); !strings.HasPrefix(got, "[φάκελος]") {
		t.Errorf("fileListLabel(dir) = %q, want the folder mark", got)
	}
	if got := fileListLabel(dir + `\nothing-here.txt`); strings.HasPrefix(got, "[") {
		t.Errorf("fileListLabel(file) = %q, want the plain path", got)
	}
}

// navRowOf: every page the sidebar shows must land on a row, and the pages that are
// shown under another row must land on that row.
func TestNavRowOf(t *testing.T) {
	for _, c := range []struct{ page, want int }{
		{pageOverview, 0},
		{0, 1}, {1, 2},
		{pageShare, 3}, {pageCloud, 4}, {pagePasswords, 5}, {pageChrome, 6},
		{2, 7}, {3, 8},
		{pageMyFiles, 2},       // under «Ξεκλείδωμα»
		{pageLockedFolders, 4}, // under «Φάκελος cloud»
		{pageRecycleBin, 8}, {pageBackup, 8},
		{pageAbout, -1}, // in the sidebar footer: no row
	} {
		if got := navRowOf(c.page); got != c.want {
			t.Errorf("navRowOf(%d) = %d, want %d", c.page, got, c.want)
		}
	}
}

// The text viewer refuses what a Win32 edit control cannot hold, with a Greek message
// that says what to do instead.
func TestTextViewTooBig(t *testing.T) {
	if err := textViewTooBig(maxTextView); err != nil {
		t.Errorf("%d bytes refused: %v", maxTextView, err)
	}
	err := textViewTooBig(maxTextView + 1)
	if err == nil {
		t.Fatal("a text over the limit was accepted")
	}
	for _, want := range []string{"πολύ μεγάλο", "Άνοιγμα με πρόγραμμα"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message %q does not mention %q", err, want)
		}
	}
	if maxTextView >= 50<<20 {
		t.Errorf("maxTextView = %d: no lower than core.MaxMemText", maxTextView)
	}
}

// The thumbnail cache must stay at its limit and must never throw away a thumbnail
// that was just drawn (that was the blinking of 2.6.2): the one taken away is the one
// longest unused.
func TestEvictThumbsKeepsTheOnesOnScreen(t *testing.T) {
	defer func() { lfForgetThumbs() }()
	lfForgetThumbs()
	for i := 0; i < lfThumbMax+20; i++ {
		k := fmt.Sprintf("file-%04d", i)
		lfs.thumbs[k] = nil // no bitmap: eviction must cope with that too
		lfUse(k)
		if i%3 == 0 {
			lfs.queued[k] = true
		}
		lfEvictThumbs()
		// every third one is "drawn" again, so it may not be the next to go
		lfUse("file-0000")
		if len(lfs.thumbs) > lfThumbMax {
			t.Fatalf("%d thumbnails kept, limit %d", len(lfs.thumbs), lfThumbMax)
		}
	}
	if _, ok := lfs.thumbs["file-0000"]; !ok {
		t.Error("the thumbnail that was drawn all along was thrown away")
	}
	if _, ok := lfs.thumbs["file-0001"]; ok {
		t.Error("the oldest unused thumbnail was kept")
	}
	if _, ok := lfs.queued["file-0001"]; ok {
		t.Error("an evicted file stayed marked as asked for: it would never come back")
	}
	if len(lfs.used) != len(lfs.thumbs) {
		t.Errorf("used = %d, thumbs = %d: the two must describe the same set", len(lfs.used), len(lfs.thumbs))
	}
}
