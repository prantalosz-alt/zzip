package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// PoC: an intermediate folder of the restore target is a symlink/junction to outside.
func TestRev24RestoreThroughIntermediateLink(t *testing.T) {
	b := newFakeBin(t)
	outside := t.TempDir()
	os.MkdirAll(filepath.Join(b.orig, "Users", "u"), 0o700)
	os.Symlink(outside, filepath.Join(b.orig, "Users", "u", "J"))
	b.info("X1.txt", 2, 3, time.Now(), `C:\Users\u\J\sub\evil.txt`)
	b.write("$RX1.txt", []byte("abc"))
	it := b.items()["X1.TXT"]
	got, err := RestoreRecycleItem(it, "")
	if err == nil {
		t.Fatalf("restored through an intermediate link: %q", got)
	}
	if _, e := os.Stat(filepath.Join(outside, "sub")); e == nil {
		t.Fatal("a folder was created through the link")
	}
	if _, e := os.Stat(filepath.Join(b.dir, "$RX1.txt")); e != nil {
		t.Fatal("the item left the bin")
	}
}

// PoC: immediate parent is a link -> refused.
func TestRev24RestoreParentLink(t *testing.T) {
	b := newFakeBin(t)
	outside := t.TempDir()
	os.MkdirAll(filepath.Join(b.orig, "Users", "u"), 0o700)
	os.Symlink(outside, filepath.Join(b.orig, "Users", "u", "J"))
	b.info("X2.txt", 2, 3, time.Now(), `C:\Users\u\J\evil.txt`)
	b.write("$RX2.txt", []byte("abc"))
	_, err := RestoreRecycleItem(b.items()["X2.TXT"], "")
	if err == nil {
		t.Fatal("restored through a linked parent")
	}
	if _, e := os.Stat(filepath.Join(outside, "evil.txt")); e == nil {
		t.Fatal("landed outside")
	}
}

// PoC: target exists as a dangling symlink -> never replaced / followed.
func TestRev24RestoreOntoDanglingLink(t *testing.T) {
	b := newFakeBin(t)
	outside := filepath.Join(t.TempDir(), "victim")
	os.MkdirAll(filepath.Join(b.orig, "d"), 0o700)
	os.Symlink(outside, filepath.Join(b.orig, "d", "f.txt"))
	b.info("X3.txt", 2, 3, time.Now(), `C:\d\f.txt`)
	b.write("$RX3.txt", []byte("abc"))
	got, err := RestoreRecycleItem(b.items()["X3.TXT"], "")
	if _, e := os.Stat(outside); e == nil {
		t.Fatal("wrote through dangling link")
	}
	if !strings.HasSuffix(got, "f (2).txt") {
		t.Fatalf("%q %v", got, err)
	}
}

// PoC: shred a $R folder holding a symlink to an outside dir, a symlink to an
// outside file and a hard link to an outside file.
func TestRev24ShredLinksInsideR(t *testing.T) {
	defer func(m WipeMethod) { Method = m }(Method)
	Method = WipeDoD7
	b := newFakeBin(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "a.txt"), []byte("keepA"), 0o600)
	os.WriteFile(filepath.Join(outside, "hard.txt"), []byte("keepH"), 0o600)
	os.MkdirAll(filepath.Join(outside, "dir"), 0o700)
	os.WriteFile(filepath.Join(outside, "dir", "b.txt"), []byte("keepB"), 0o600)
	b.info("Y1", 2, 3, time.Now(), `C:\folder`)
	b.write(filepath.Join("$RY1", "own.txt"), []byte("mine"))
	os.Symlink(filepath.Join(outside, "dir"), filepath.Join(b.dir, "$RY1", "dlink"))
	os.Symlink(filepath.Join(outside, "a.txt"), filepath.Join(b.dir, "$RY1", "flink"))
	if err := os.Link(filepath.Join(outside, "hard.txt"), filepath.Join(b.dir, "$RY1", "hard.txt")); err != nil {
		t.Log("hardlink:", err)
	}
	os.MkdirAll(filepath.Join(b.dir, "$RY1", "deep"), 0o700)
	os.Symlink(outside, filepath.Join(b.dir, "$RY1", "deep", "up"))
	// whole $R a link to outside
	os.Symlink(outside, filepath.Join(b.dir, "$RY2"))
	b.info("Y2", 2, 3, time.Now(), `C:\folder2`)
	items, _ := ScanRecycleBin(context.Background())
	res, err := ShredRecycleItems(context.Background(), items, WipeDoD7, nil, nil)
	t.Logf("res=%+v err=%v", res, err)
	for _, f := range []string{"a.txt", "hard.txt", "dir/b.txt"} {
		d, e := os.ReadFile(filepath.Join(outside, f))
		if e != nil || !strings.HasPrefix(string(d), "keep") {
			t.Errorf("outside %s damaged: %q %v", f, d, e)
		}
	}
}

func TestRev24ReservedSuperscript(t *testing.T) {
	for _, p := range []string{`C:\a\COM¹`, `C:\a\LPT².txt`, `C:\a\com³.log`, `C:\a\CON .txt`, `C:\a\b::$DATA`, `C:\a\nul `, `C:\a\ＣＯＮ.txt`, `C:\a\COM9`} {
		if ValidRestorePath(p) {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{`C:\a\COM10.txt`, `C:\a\COMa`, `C:\a\console.txt`, `C:\a\LPT`, `C:\Users\u\Έγγραφα\x.txt`} {
		if !ValidRestorePath(p) {
			t.Errorf("%q refused", p)
		}
	}
}
