//go:build !windows

package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The folder is swapped for a link in the instant between the last check and the
// rename (the window no portable check can close): the check after the rename finds
// it and takes the file back out of the link's target.

func TestBackupRestoreSwapAfterCheck(t *testing.T) {
	for _, conf := range []int{RestoreSkip, RestoreReplace} {
		r, _ := newTestRepo(t)
		src := t.TempDir()
		writeTree(t, src, map[string][]byte{"sub/α.txt": []byte("ένα")})
		ctx := context.Background()
		if _, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"Src", src}}}, nil); err != nil {
			t.Fatal(err)
		}
		s := latest(t, r)
		outside := t.TempDir()
		to := t.TempDir()
		swapped := false
		bkAfterCheck = func(target string) {
			if swapped {
				return
			}
			swapped = true
			dir := filepath.Dir(target)
			os.Rename(dir, dir+"-moved")
			if err := os.Symlink(outside, dir); err != nil {
				t.Skip("no symlinks:", err)
			}
			// the attacker also moves the temp file there, so the rename succeeds
			ents, _ := os.ReadDir(dir + "-moved")
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), bkTmpPrefix) {
					os.Rename(filepath.Join(dir+"-moved", e.Name()), filepath.Join(outside, e.Name()))
				}
			}
		}
		rep, err := r.Restore(ctx, s, BackupRestoreOptions{ToDir: to, Conflict: conf}, nil)
		bkAfterCheck = nil
		if err != nil || !swapped || rep.Files != 0 || len(rep.Failed) != 1 || !errors.Is(rep.Failed[0].Err, errBKLinkInPath) {
			t.Fatalf("conflict %d: %+v %v", conf, rep, err)
		}
		if _, err := os.Lstat(filepath.Join(outside, "α.txt")); !os.IsNotExist(err) {
			t.Fatalf("conflict %d: the restored file stayed in the link's target", conf)
		}
	}
}

func TestBackupRestoreHeldDir(t *testing.T) {
	dir := t.TempDir()
	hd, err := holdDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer hd.Close()
	if !hd.same() {
		t.Fatal("not the same right after holding")
	}
	os.Rename(dir, dir+"-moved")
	os.Mkdir(dir, 0o700)
	if hd.same() {
		t.Fatal("a new folder under the same name passed as the held one")
	}
	link := filepath.Join(t.TempDir(), "l")
	os.Symlink(dir, link)
	if _, err := holdDir(link); err == nil {
		t.Fatal("a link was held")
	}
}

func TestRestoreRecycleItemSwapAfterCheck(t *testing.T) {
	b := newFakeBin(t)
	b.populate()
	a := b.items()["AAAAAA.TXT"]
	outside := t.TempDir()
	swapped := false
	rbAfterCheck = func(cand string) {
		if swapped {
			return
		}
		swapped = true
		dir := filepath.Dir(cand)
		os.Rename(dir, dir+"-moved")
		if err := os.Symlink(outside, dir); err != nil {
			t.Skip("no symlinks:", err)
		}
	}
	t.Cleanup(func() { rbAfterCheck = nil })
	got, err := RestoreRecycleItem(a, "")
	if !swapped || !errors.Is(err, errLinkOnTheWay) {
		t.Fatalf("%q %v", got, err)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("left in the link's target: %v", ents)
	}
	if d, err := os.ReadFile(a.RPath); err != nil || string(d) != "hello" {
		t.Fatalf("not back in the bin: %q %v", d, err)
	}
	if _, err := os.Lstat(a.IPath); err != nil {
		t.Fatal("$I shredded although nothing was restored")
	}
}
