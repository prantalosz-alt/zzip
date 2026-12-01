//go:build !windows

package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The mode of a read-only file is changed only through a handle already checked to be
// the file to shred: never by path, which would follow a symlink to another file.

func permOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// victim: a 0400 file outside, and a symlink to it named like the file to shred.
func permVictim(t *testing.T) (dir, victim, link string) {
	dir = t.TempDir()
	victim = filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("του χρήστη"), 0o400); err != nil {
		t.Fatal(err)
	}
	os.Chmod(victim, 0o400)
	link = filepath.Join(dir, "a.txt")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	return dir, victim, link
}

func victimKept(t *testing.T, victim string) {
	t.Helper()
	if m := permOf(t, victim); m != 0o400 {
		t.Fatalf("the link's target changed mode: %v", m)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "του χρήστη" {
		t.Fatalf("the link's target changed: %q %v", b, err)
	}
}

func forEachOpenMode(t *testing.T, f func(t *testing.T)) {
	for _, deny := range []bool{false, true} {
		name := "open"
		if deny {
			name = "readonly-path"
		}
		t.Run(name, func(t *testing.T) {
			shredDenyFirstOpen = deny
			t.Cleanup(func() { shredDenyFirstOpen = false })
			f(t)
		})
	}
}

func TestShredOpenForShredSymlinkKeepsTargetMode(t *testing.T) {
	forEachOpenMode(t, func(t *testing.T) {
		_, victim, link := permVictim(t)
		if f, _, err := openForShred(link, nil); err == nil {
			f.Close()
			t.Fatal("a symlink was opened for shredding")
		}
		victimKept(t, victim)
	})
}

func TestShredOpenForShredReadOnlyFile(t *testing.T) {
	forEachOpenMode(t, func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "ro.txt")
		os.WriteFile(p, []byte("δεδομένα"), 0o400)
		os.Chmod(p, 0o400)
		// refused by the identity check: not opened, mode as it was
		if f0, _, err := openForShred(p, func(*os.File) bool { return false }); err == nil {
			f0.Close() // opened directly (writable for root): the caller checks it itself
			if shredDenyFirstOpen {
				t.Fatal("opened despite the failed identity check")
			}
		}
		if m := permOf(t, p); m != 0o400 {
			t.Fatalf("mode changed by a refused open: %v", m)
		}
		// accepted, then kept by the caller: the old mode comes back
		f, keep, err := openForShred(p, func(*os.File) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		keep()
		f.Close()
		if m := permOf(t, p); m != 0o400 {
			t.Fatalf("mode not restored for a kept file: %v", m)
		}
		// accepted and shredded
		f, _, err = openForShred(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := shredOpenEx(f, p); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("read-only file not deleted")
		}
	})
}

func TestShredVerifiedSymlinkKeepsTargetMode(t *testing.T) {
	forEachOpenMode(t, func(t *testing.T) {
		dir, victim, _ := permVictim(t)
		a := filepath.Join(dir, "b.txt")
		os.WriteFile(a, []byte("BBBB"), 0o400)
		arc := filepath.Join(dir, "x.zzip")
		pw := "Zq8#vL2!pX9@mR4$wT6^nB1&kD7*"
		if _, err := Create(context.Background(), arc, []string{a}, pw, fast, nil); err != nil {
			t.Fatal(err)
		}
		// after the verification, the original is swapped for a link to the victim
		afterVerifyHook = func() {
			os.Rename(a, a+".moved")
			os.Symlink(victim, a)
		}
		t.Cleanup(func() { afterVerifyHook = nil })
		res, err := ShredVerified(context.Background(), arc, pw, []string{a}, nil)
		if err != nil || len(res.Shredded)+len(res.DeletedOnly) != 0 || len(res.Failed)+len(res.Changed) != 1 {
			t.Fatalf("%+v %v", res, err)
		}
		victimKept(t, victim)
	})
}

func TestLFShredIfIdentitySymlinkKeepsTargetMode(t *testing.T) {
	forEachOpenMode(t, func(t *testing.T) {
		_, victim, link := permVictim(t)
		vol, id := lfIdentityOf(victim)
		if id == 0 {
			t.Fatal("no identity")
		}
		if ok, _ := shredIfIdentity(link, vol, id); ok {
			t.Fatal("shredded through a link")
		}
		victimKept(t, victim)
		p := filepath.Join(t.TempDir(), "orig.txt")
		os.WriteFile(p, []byte("μισοσβησμένο"), 0o400)
		vol, id = lfIdentityOf(p)
		// another file under that name: untouched, mode as it was
		q := filepath.Join(t.TempDir(), "other.txt")
		os.WriteFile(q, []byte("άλλο"), 0o400)
		if ok, _ := shredIfIdentity(q, vol, id); ok {
			t.Fatal("another file shredded")
		}
		if m := permOf(t, q); m != 0o400 {
			t.Fatalf("mode of another file changed: %v", m)
		}
		// the real, read-only file is shredded
		if ok, err := shredIfIdentity(p, vol, id); !ok || err != nil {
			t.Fatalf("not shredded: %v", err)
		}
	})
}

func TestLFShredMatchingSymlinkKeepsTargetMode(t *testing.T) {
	forEachOpenMode(t, func(t *testing.T) {
		_, victim, link := permVictim(t)
		fi, _ := os.Stat(victim)
		out, err := shredMatching(link, verified{fi: fi})
		if out != lfUntouched {
			t.Fatalf("%v %v", out, err)
		}
		victimKept(t, victim)
	})
}

func TestRelockSymlinkKeepsTargetMode(t *testing.T) {
	forEachOpenMode(t, func(t *testing.T) {
		_, victim, link := permVictim(t)
		vol, id := lfIdentityOf(victim)
		x := LFExport{Path: link, Size: 10, SHA256: "00", Vol: vol, ID: id, Final: victim}
		ok, reason := lfRelockOne(context.Background(), x, func(string) *LockedFolder { return nil })
		if ok {
			t.Fatalf("relocked through a link: %s", reason)
		}
		victimKept(t, victim)
	})
}

// The identity is checked before the mode is touched: a different file under the
// expected name keeps its mode.
func TestShredOpenForShredSwapKeepsMode(t *testing.T) {
	shredDenyFirstOpen = true
	t.Cleanup(func() { shredDenyFirstOpen = false })
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte("x"), 0o400)
	_, _, err := openForShred(p, func(*os.File) bool { return false })
	if !errors.Is(err, errShredSwapped) {
		t.Fatalf("%v", err)
	}
	if m := permOf(t, p); m != 0o400 {
		t.Fatalf("%v", m)
	}
}
