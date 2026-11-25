//go:build linux

package core

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// The re-review's race (r45, H1): the walk records a file while a folder on its way is
// swapped for a link to the victim's folder (and back), then the folder keeps flipping
// while ShredTargets runs. The victim's file must never be touched, and an outcome that
// says "δεν πειράχτηκε" (ErrShredSwapped) must mean the decoy was not written either.
func TestShredTargetsRaceFlippingFolder(t *testing.T) {
	iters := 400
	if testing.Short() {
		iters = 50
	}
	recorded, refusedAtWalk := 0, 0
	for it := 0; it < iters; it++ {
		fx := newSwapFixture(t)
		sub := filepath.Join(fx.shared, "sub")
		alt := filepath.Join(fx.shared, "alt")
		if err := os.Symlink(fx.victim, alt); err != nil {
			t.Fatal(err)
		}
		exchange := func() error { return unix.Renameat2(unix.AT_FDCWD, sub, unix.AT_FDCWD, alt, unix.RENAME_EXCHANGE) }
		// race 1, at the walk: the folder was read, then swapped for the link
		if err := exchange(); err != nil {
			t.Skipf("renameat2(RENAME_EXCHANGE) not supported here: %v", err)
		}
		st, err := NewShredTarget(fx.shared, fx.decoy)
		exchange() // back to the real folder
		if err == nil {
			recorded++
			if st.Final != filepath.Join(evalReal(t, fx.shared), "sub", "thesis.docx") {
				t.Fatalf("recorded a file that is not below the walked folder: %+v", st)
			}
		} else {
			refusedAtWalk++
			if !errors.Is(err, ErrShredSwapped) {
				t.Fatalf("refused with %v", err)
			}
			// a walk that was not raced records it: race 2 still gets its turn
			if st, err = NewShredTarget(fx.shared, fx.decoy); err != nil {
				t.Fatal(err)
			}
		}
		// race 2: the folder flips while the file is destroyed
		var stop atomic.Bool
		done := make(chan struct{})
		go func() {
			for !stop.Load() {
				exchange()
			}
			close(done)
		}()
		outs, _ := ShredTargets(t.Context(), []ShredTarget{st}, nil)
		stop.Store(true)
		<-done
		fx.victimIntact(t)
		if len(outs) != 1 {
			t.Fatalf("outcomes: %+v", outs)
		}
		if errors.Is(outs[0].Err, ErrShredSwapped) {
			if outs[0].Overwritten {
				t.Fatalf("iteration %d: reported as untouched but overwritten: %+v", it, outs[0])
			}
			if b, err := os.ReadFile(realDecoy(t, fx)); err != nil || string(b) != "junk in shared folder" {
				t.Fatalf("iteration %d: reported as untouched (%v) but the decoy changed: %q %v", it, outs[0].Err, b, err)
			}
		}
	}
	t.Logf("%d iterations: %d recorded through the swapped folder were refused at the walk, %d recorded normally", iters, refusedAtWalk, recorded)
}

func evalReal(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// realDecoy: the decoy in whichever of sub/alt is the real folder when the flipping stopped.
func realDecoy(t *testing.T, fx swapFixture) string {
	t.Helper()
	for _, n := range []string{"sub", "alt"} {
		d := filepath.Join(fx.shared, n)
		if fi, err := os.Lstat(d); err == nil && fi.IsDir() {
			return filepath.Join(d, "thesis.docx")
		}
	}
	t.Fatal("no real folder left")
	return ""
}

// A walked folder reached through a link (a junctioned profile, M2) is fine: the files
// are compared with its real path, and only folders below it are checked.
func TestShredRootThroughLink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "D", "Users", "maria", "AppData")
	os.MkdirAll(filepath.Join(real, "Profile", "Default"), 0o700)
	os.WriteFile(filepath.Join(real, "Profile", "Default", "Login Data"), []byte("secret"), 0o600)
	os.MkdirAll(filepath.Join(base, "C", "Users", "maria"), 0o700)
	if err := os.Symlink(real, filepath.Join(base, "C", "Users", "maria", "AppData")); err != nil {
		t.Fatal(err)
	}
	prof := filepath.Join(base, "C", "Users", "maria", "AppData", "Profile")
	p := filepath.Join(prof, "Default", "Login Data")
	sr := NewShredRoot(prof)
	st, err := sr.Target(p)
	if err != nil {
		t.Fatal(err)
	}
	outs, err := ShredTargets(t.Context(), []ShredTarget{st}, nil)
	if err != nil || len(outs) != 1 || outs[0].Err != nil || !outs[0].Overwritten {
		t.Fatalf("%+v %v", outs, err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("not deleted")
	}
	// the same file given by path only (checked up to the volume root) is refused
	os.WriteFile(p, []byte("secret"), 0o600)
	outs, _ = ShredPaths(t.Context(), []string{p}, nil)
	if len(outs) != 1 || !errors.Is(outs[0].Err, ErrShredSwapped) {
		t.Fatalf("%+v", outs)
	}
	// a file outside the walked folder is refused
	if _, err := sr.Target(filepath.Join(real, "elsewhere")); err == nil {
		t.Fatal("recorded a file outside the walked folder")
	}
}

// After the overwrite the folder holding the file changes: the outcome must not say
// "δεν πειράχτηκε" (r45, H1).
func TestShredNameKeptAfterWrite(t *testing.T) {
	fx := newSwapFixture(t)
	targets := fx.walk(t)
	sub := filepath.Join(fx.shared, "sub")
	afterPassHook = func(pass int, f *os.File) {
		if pass == len(Method.Passes())-1 {
			os.Rename(sub, sub+".old")
			os.Symlink(fx.victim, sub)
		}
	}
	defer func() { afterPassHook = nil }()
	outs, _ := ShredTargets(t.Context(), targets, nil)
	fx.victimIntact(t)
	if len(outs) != 1 || errors.Is(outs[0].Err, ErrShredSwapped) || !errors.Is(outs[0].Err, ErrShredNameKept) || !outs[0].Overwritten {
		t.Fatalf("%+v", outs)
	}
}
