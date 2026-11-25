package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func TestFindArchives(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	mk := func(p string) {
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte("x"), 0o600)
	}
	mk(filepath.Join(root, "a.zzip"))
	mk(filepath.Join(root, "Έγγραφα", "b.ZZIP"))
	mk(filepath.Join(root, "Έγγραφα", "βαθιά", "c.zzip"))
	mk(filepath.Join(root, "Έγγραφα", "note.txt"))
	mk(filepath.Join(root, "AppData", "Local", "skip.zzip"))
	mk(filepath.Join(root, "node_modules", "skip.zzip"))
	mk(filepath.Join(root, "$Recycle.Bin", "skip.zzip"))
	mk(filepath.Join(outside, "outside.zzip"))
	// a loop and a link out: never followed
	if err := os.Symlink(root, filepath.Join(root, "Έγγραφα", "loop")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	os.Symlink(outside, filepath.Join(root, "link-out"))
	os.Symlink(filepath.Join(outside, "outside.zzip"), filepath.Join(root, "file-link.zzip"))

	var got []string
	if err := FindArchives(context.Background(), []string{root, filepath.Join(root, "nope")}, func(f ArchiveFile) {
		rel, _ := filepath.Rel(root, f.Path)
		got = append(got, filepath.ToSlash(rel))
		if f.Size != 1 || f.Mod.IsZero() {
			t.Errorf("size/date of %s", rel)
		}
	}); err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	want := []string{"a.zzip", "Έγγραφα/b.ZZIP", "Έγγραφα/βαθιά/c.zzip"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	// the same root twice is walked once
	n := 0
	FindArchives(context.Background(), []string{root, root}, func(ArchiveFile) { n++ })
	if n != 3 {
		t.Fatalf("root twice: %d", n)
	}
}

func TestFindArchivesCancel(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 50; i++ {
		d := filepath.Join(root, "d", string(rune('a'+i%26))+string(rune('0'+i/26)))
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "f.zzip"), nil, 0o600)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	err := FindArchives(ctx, []string{root}, func(ArchiveFile) {
		n++
		if n == 3 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || n != 3 {
		t.Fatalf("cancel: err %v after %d files", err, n)
	}
}
