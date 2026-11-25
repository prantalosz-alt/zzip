//go:build unix

package core

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// swapFixture is the audit's proof of concept (HIGH-1): a shared folder (anyone may
// write in it) and the victim's private folder, with a file of the same name in each.
type swapFixture struct {
	shared, victim  string
	decoy, precious string
}

func newSwapFixture(t *testing.T) swapFixture {
	t.Helper()
	base := t.TempDir()
	fx := swapFixture{shared: filepath.Join(base, "shared", "proj"), victim: filepath.Join(base, "victim", "Documents")}
	os.MkdirAll(filepath.Join(fx.shared, "sub"), 0o777)
	os.MkdirAll(fx.victim, 0o700)
	fx.decoy = filepath.Join(fx.shared, "sub", "thesis.docx")
	fx.precious = filepath.Join(fx.victim, "thesis.docx")
	if err := os.WriteFile(fx.decoy, []byte("junk in shared folder"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.precious, []byte("VICTIM PRECIOUS DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	return fx
}

// walk records the shared tree the way the wipe does (ShredTarget per file).
func (fx swapFixture) walk(t *testing.T) []ShredTarget {
	t.Helper()
	var out []ShredTarget
	filepath.WalkDir(fx.shared, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			st, err := NewShredTarget(fx.shared, p)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, st)
		}
		return nil
	})
	if len(out) != 1 {
		t.Fatalf("walk found %d files", len(out))
	}
	return out
}

func (fx swapFixture) victimIntact(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(fx.precious)
	if err != nil || string(b) != "VICTIM PRECIOUS DATA" {
		t.Fatalf("the victim's file was destroyed through the swapped link: %q, %v", b, err)
	}
}

// The parent folder is swapped for a link to the victim's folder after the walk.
func TestShredTargetsParentSwappedForLink(t *testing.T) {
	fx := newSwapFixture(t)
	targets := fx.walk(t)
	sub := filepath.Join(fx.shared, "sub")
	if err := os.Rename(sub, sub+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fx.victim, sub); err != nil {
		t.Fatal(err)
	}
	outs, err := ShredTargets(t.Context(), targets, nil)
	if err != nil {
		t.Fatal(err)
	}
	fx.victimIntact(t)
	if len(outs) != 1 || !errors.Is(outs[0].Err, ErrShredSwapped) || outs[0].Overwritten {
		t.Fatalf("not refused: %+v", outs)
	}
	if _, err := os.Lstat(filepath.Join(sub+".old", "thesis.docx")); err != nil {
		t.Fatal("the decoy was touched although its path no longer leads to it")
	}
}

// A folder higher up is swapped (the parent itself stays a real folder).
func TestShredTargetsGrandparentSwapped(t *testing.T) {
	fx := newSwapFixture(t)
	targets := fx.walk(t)
	// the victim's folder gets the same inner layout through a link one level up
	inner := filepath.Join(filepath.Dir(fx.victim), "sub")
	if err := os.Symlink(fx.victim, inner); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(fx.shared, fx.shared+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(fx.victim), fx.shared); err != nil {
		t.Fatal(err)
	}
	outs, _ := ShredTargets(t.Context(), targets, nil)
	fx.victimIntact(t)
	if len(outs) != 1 || outs[0].Err == nil {
		t.Fatalf("not refused: %+v", outs)
	}
}

// The file itself is replaced by another file (or a link to one) after the walk.
func TestShredTargetsFileReplaced(t *testing.T) {
	for _, mode := range []string{"link", "copy"} {
		t.Run(mode, func(t *testing.T) {
			fx := newSwapFixture(t)
			targets := fx.walk(t)
			// moved away, not deleted: its inode number cannot be reused meanwhile
			os.Rename(fx.decoy, fx.decoy+".old")
			if mode == "link" {
				os.Symlink(fx.precious, fx.decoy)
			} else {
				os.WriteFile(fx.decoy, []byte("another file, same name"), 0o666)
			}
			outs, _ := ShredTargets(t.Context(), targets, nil)
			fx.victimIntact(t)
			if len(outs) != 1 || !errors.Is(outs[0].Err, ErrShredSwapped) {
				t.Fatalf("not refused: %+v", outs)
			}
			if _, err := os.Lstat(fx.decoy); err != nil {
				t.Fatal("the replacement was deleted")
			}
		})
	}
}

// Nothing swapped: the walked file (read-only too) is destroyed as before.
func TestShredTargetsUnchanged(t *testing.T) {
	fx := newSwapFixture(t)
	os.Chmod(fx.decoy, 0o444)
	targets := fx.walk(t)
	outs, err := ShredTargets(t.Context(), targets, nil)
	if err != nil || len(outs) != 1 || outs[0].Err != nil || !outs[0].Overwritten {
		t.Fatalf("%+v %v", outs, err)
	}
	if _, err := os.Lstat(fx.decoy); !os.IsNotExist(err) {
		t.Fatal("not deleted")
	}
	fx.victimIntact(t)
}

// shredTree (a failed extraction) records its files during its walk too.
func TestShredTreeSwapAfterWalk(t *testing.T) {
	fx := newSwapFixture(t)
	sub := filepath.Join(fx.shared, "sub")
	afterTreeWalkHook = func() {
		os.Rename(sub, sub+".old")
		os.Symlink(fx.victim, sub)
	}
	defer func() { afterTreeWalkHook = nil }()
	shredTree(fx.shared)
	fx.victimIntact(t)
}

// The audit's proof of concept as it was: a stale path list given to ShredPaths after
// the parent was swapped for a link (before the fix the victim's file was destroyed).
func TestShredPathsStaleListAfterSwap(t *testing.T) {
	fx := newSwapFixture(t)
	paths := []string{fx.decoy}
	sub := filepath.Join(fx.shared, "sub")
	os.Rename(sub, sub+".old")
	if err := os.Symlink(fx.victim, sub); err != nil {
		t.Fatal(err)
	}
	outs, err := ShredPaths(t.Context(), paths, nil)
	if err != nil {
		t.Fatal(err)
	}
	fx.victimIntact(t)
	if len(outs) != 1 || !errors.Is(outs[0].Err, ErrShredSwapped) {
		t.Fatalf("not refused: %+v", outs)
	}
	if _, err := os.Lstat(filepath.Join(sub+".old", "thesis.docx")); err != nil {
		t.Fatal("decoy touched")
	}
}
