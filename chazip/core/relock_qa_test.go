package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// qaArchiveTree: an archive of n files in nested folders, extracted and tracked.
func qaArchiveTree(t *testing.T, n int, nameOf func(i int) string) (arc, dest string, tr *Tracker, journal string) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "src", "ρίζα")
	for i := 0; i < n; i++ {
		p := filepath.Join(src, filepath.FromSlash(nameOf(i)))
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(fmt.Sprintf("αρχείο %d", i)), 0o600)
	}
	arc = filepath.Join(dir, "πολλά.zzip")
	if _, err := Create(context.Background(), arc, []string{src}, rpw, fast, nil); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(dir, "src"))
	dest = filepath.Join(dir, "out")
	id, _ := HeaderID(arc)
	got, err := ExtractList(context.Background(), arc, rpw, dest, nil)
	if err != nil || len(got) != n {
		t.Fatalf("ExtractList: %d %v", len(got), err)
	}
	files := TrackedFromExtract(got, arc, dest, id)
	journal = filepath.Join(dir, "state", "relock.journal")
	tr, _ = OpenTracker(journal, xorProt{})
	_ = err
	if err := tr.Track(context.Background(), files...); err != nil {
		t.Fatal(err)
	}
	return
}

func nested(i int) string {
	return fmt.Sprintf("φάκελος%d/υπο%d/έγγραφο-%04d.txt", i%10, i%7, i)
}

func TestRelockQARelock1000Unchanged(t *testing.T) {
	_, dest, tr, _ := qaArchiveTree(t, 1000, nested)
	t0 := time.Now()
	env := sessionEnv(rpw)
	rep := tr.Relock(context.Background(), env)
	t.Logf("1000 unchanged: %v, %d shredded", time.Since(t0), len(rep.Shredded))
	if len(rep.Shredded) != 1000 || tr.Len() != 0 {
		t.Fatalf("rep %d kept %d", len(rep.Shredded), len(rep.Kept))
	}
	var left int
	filepath.Walk(dest, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			left++
		}
		return nil
	})
	if left != 0 {
		t.Fatalf("%d files left", left)
	}
}

func TestRelockQARelockManyChangedSameArchive(t *testing.T) {
	n := 1000
	arc, dest, tr, _ := qaArchiveTree(t, n, nested)
	changed := 100
	for i := 0; i < changed; i++ {
		os.WriteFile(filepath.Join(dest, "ρίζα", filepath.FromSlash(nested(i))), []byte(fmt.Sprintf("αλλαγή %d", i)), 0o600)
	}
	env := sessionEnv(rpw)
	k, _ := NewKeyring()
	defer k.Wipe()
	k.Add(rpw)
	SetSessionKeyring(k)
	defer ClearSessionKeyring(k)
	CheckPassword(arc, rpw) // the session opened it before: its key is cached
	n0 := countArgon(t)
	before, _ := HeaderID(arc)
	t0 := time.Now()
	rep := tr.Relock(context.Background(), env)
	el := time.Since(t0)
	// QA #8: one rewrite for all 100, with the cached key (same salt, new nonces)
	if n0.Load() != 0 {
		t.Errorf("%d Argon2 derivations for one archive's write-back, want 0 (cached key, salt kept)", n0.Load())
	}
	if after, _ := HeaderID(arc); string(after) == string(before) {
		t.Error("the rewritten archive must get a new header (fresh nonce prefix)")
	}
	t.Logf("%d changed of %d in one archive: %v (%v per changed file)", changed, n, el, el/time.Duration(changed))
	if len(rep.WrittenBack) != changed || len(rep.Kept) != 0 {
		t.Fatalf("rep wb=%d kept=%v new=%d", len(rep.WrittenBack), rep.Kept, len(rep.NewArchives))
	}
	for i := 0; i < changed; i += 37 {
		if got := entryText(t, arc, rpw, "ρίζα/"+nested(i)); got != fmt.Sprintf("αλλαγή %d", i) {
			t.Fatalf("entry %d: %q", i, got)
		}
	}
}

func TestRelockQARelockRenamedDeleted(t *testing.T) {
	_, dest, tr, _ := qaArchiveTree(t, 3, nested)
	a := filepath.Join(dest, "ρίζα", filepath.FromSlash(nested(0)))
	b := filepath.Join(dest, "ρίζα", filepath.FromSlash(nested(1)))
	os.Rename(a, a+".renamed")
	os.Remove(b)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	// QA #11: the renamed file is found by its file ID and relocked; the deleted one is Gone
	if len(rep.Gone) != 1 || rep.Gone[0] != b || len(rep.Moved) != 1 || len(rep.Shredded) != 2 || tr.Len() != 0 {
		t.Fatalf("%+v", rep)
	}
	if _, err := os.Stat(a + ".renamed"); err == nil {
		t.Fatal("renamed plaintext stays on disk")
	}
}

// changed twice: edited, then edited again before the session end.
func TestRelockQARelockChangedTwice(t *testing.T) {
	arc, dest, tr, _ := qaArchiveTree(t, 2, nested)
	p := filepath.Join(dest, "ρίζα", filepath.FromSlash(nested(0)))
	os.WriteFile(p, []byte("v2"), 0o600)
	os.WriteFile(p, []byte("v3 μεγαλύτερο"), 0o600)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.WrittenBack) != 1 || len(rep.Shredded) != 1 {
		t.Fatalf("%+v", rep)
	}
	if got := entryText(t, arc, rpw, "ρίζα/"+nested(0)); got != "v3 μεγαλύτερο" {
		t.Fatalf("got %q", got)
	}
}

// Crash right after the write-back was verified, before the plaintext was shredded:
// the journal still has the OLD archive id and the OLD hash.
func TestRelockQARelockCrashBetweenWriteBackAndShred(t *testing.T) {
	arc, dest, tr, journal := qaArchiveTree(t, 2, nested)
	p := filepath.Join(dest, "ρίζα", filepath.FromSlash(nested(0)))
	os.WriteFile(p, []byte("επεξεργασμένο"), 0o600)
	env := sessionEnv(rpw)
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.OnShred = func(q string) {
			if q == p {
				runtime.Goexit() // the process dies here
			}
		}
		tr.Relock(context.Background(), env)
	}()
	<-done
	if got := entryText(t, arc, rpw, "ρίζα/"+nested(0)); got != "επεξεργασμένο" {
		t.Fatalf("write-back did not happen before crash: %q", got)
	}
	tr2, err := OpenTracker(journal, xorProt{})
	if err != nil {
		t.Fatal(err)
	}
	tr2.ConfirmAll()
	env.OnShred = nil
	rep := tr2.Relock(context.Background(), env)
	t.Logf("tr2.Len=%d waiting=%d gone=%v", tr2.Len(), rep.Waiting, rep.Gone)
	t.Logf("replay: shredded=%d writtenBack=%d new=%v kept=%v", len(rep.Shredded), len(rep.WrittenBack), rep.NewArchives, rep.Kept)
	if len(rep.NewArchives) != 0 || len(rep.Shredded) != 1 || len(rep.Gone) != 0 {
		t.Errorf("QA #1: replay after crash made a duplicate archive %v instead of recognising the write-back (%+v)", rep.NewArchives, rep)
	}
	if _, err := os.Stat(p); err == nil {
		t.Errorf("plaintext still there")
	}
}

func TestRelockQARelockReadOnly(t *testing.T) {
	arc, dest, tr, _ := qaArchiveTree(t, 2, nested)
	a := filepath.Join(dest, "ρίζα", filepath.FromSlash(nested(0)))
	b := filepath.Join(dest, "ρίζα", filepath.FromSlash(nested(1)))
	os.WriteFile(b, []byte("αλλαγή"), 0o600)
	os.Chmod(a, 0o400)
	os.Chmod(b, 0o400)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.Shredded) != 1 || len(rep.WrittenBack) != 1 || len(rep.Kept) != 0 {
		t.Fatalf("%+v", rep)
	}
	if entryText(t, arc, rpw, "ρίζα/"+nested(1)) != "αλλαγή" {
		t.Fatal("content")
	}
	for _, p := range []string{a, b} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s left", p)
		}
	}
}

func TestRelockQARelockLongGreekPaths(t *testing.T) {
	seg := strings.Repeat("Ελληνικά", 14) // 112 runes, 224 bytes (< 255)
	name := func(i int) string { return fmt.Sprintf("%s/%s/%s/%s-%d.txt", seg, seg, seg, seg[:100], i) }
	arc, dest, tr, _ := qaArchiveTree(t, 3, name)
	p := filepath.Join(dest, "ρίζα", filepath.FromSlash(name(1)))
	t.Logf("path length %d bytes", len(p))
	os.WriteFile(p, []byte("νέο"), 0o600)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.Shredded) != 2 || len(rep.WrittenBack) != 1 {
		t.Fatalf("%+v", rep)
	}
	if entryText(t, arc, rpw, "ρίζα/"+name(1)) != "νέο" {
		t.Fatal("content")
	}
}

// QA #4: two Wipe calls at once (panic during a session end) neither deadlock nor panic.
func TestRelockQAConcurrentWipe(t *testing.T) {
	for i := 0; i < 50; i++ {
		k, _ := NewKeyring()
		k.Add(rpw)
		done := make(chan struct{})
		for j := 0; j < 3; j++ {
			go func() { k.Wipe(); done <- struct{}{} }()
		}
		for j := 0; j < 3; j++ {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Wipe deadlocked")
			}
		}
		if !k.Closed() {
			t.Fatal("not wiped")
		}
	}
}

// QA #8: a rewrite with the same password and settings keeps the salt but never the
// nonce prefix; ReplaceChecked (other callers) still makes a fresh salt.
func TestRelockQASaltReuse(t *testing.T) {
	dir := t.TempDir()
	arc := newArchive(t, dir, "s", rpw)
	h0, _ := readHeaderFile(arc)
	src := filepath.Join(dir, "new.txt")
	os.WriteFile(src, []byte("νέο"), 0o600)
	srcs := map[string]entrySource{"s.txt": openPathSource(src)}
	if err := replaceEntriesFrom(context.Background(), arc, rpw, srcs, fast, nil, true); err != nil {
		t.Fatal(err)
	}
	h1, _ := readHeaderFile(arc)
	if string(h1.salt) != string(h0.salt) || string(h1.prefix) == string(h0.prefix) {
		t.Fatal("salt must be kept and the nonce prefix renewed")
	}
	if entryText(t, arc, rpw, "s.txt") != "νέο" {
		t.Fatal("content")
	}
	if err := ReplaceChecked(context.Background(), arc, rpw, "s.txt", src, fast, nil); err != nil {
		t.Fatal(err)
	}
	if h2, _ := readHeaderFile(arc); string(h2.salt) == string(h1.salt) {
		t.Fatal("ReplaceChecked must keep making a fresh salt")
	}
	// other settings: a fresh salt too
	p2 := fast
	p2.Time = 2
	if err := replaceEntriesFrom(context.Background(), arc, rpw, srcs, p2, nil, true); err != nil {
		t.Fatal(err)
	}
	if h3, _ := readHeaderFile(arc); h3.params.Time != 2 {
		t.Fatal("new settings not applied")
	}
}

// Disk full during write-back: the archive's folder is on a tiny tmpfs.
func TestRelockQARelockDiskFull(t *testing.T) {
	mnt := os.Getenv("QA_SMALLFS")
	if mnt == "" {
		t.Skip("QA_SMALLFS not set")
	}
	dir, _ := os.MkdirTemp(mnt, "qa")
	defer os.RemoveAll(dir)
	big := filepath.Join(t.TempDir(), "big.bin")
	os.WriteFile(big, lfRand(3<<20), 0o600)
	arc := filepath.Join(dir, "a.zzip")
	if _, err := Create(context.Background(), arc, []string{big}, rpw, fast, nil); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "out")
	id, _ := HeaderID(arc)
	got0, err := ExtractList(context.Background(), arc, rpw, dest, nil)
	if err != nil || len(got0) != 1 {
		t.Fatalf("extract %v", err)
	}
	files := TrackedFromExtract(got0, arc, dest, id)
	tr, _ := OpenTracker(filepath.Join(t.TempDir(), "j"), xorProt{})
	tr.Track(context.Background(), files...)
	p := filepath.Join(dest, "big.bin")
	os.WriteFile(p, lfRand(3<<20), 0o600) // changed, incompressible
	want, _ := os.ReadFile(p)
	// fill the small disk so that the new archive does not fit
	fill := filepath.Join(dir, "fill")
	fh, _ := os.Create(fill)
	buf := make([]byte, 1<<20)
	for {
		if _, err := fh.Write(buf); err != nil {
			break
		}
	}
	fh.Close()
	os.Truncate(fill, mustSize(fill)-(1<<20)) // 1 MB free: not enough for 3 MB
	before, _ := os.ReadFile(arc)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	t.Logf("disk full: %+v", rep.Kept)
	if len(rep.Kept) != 1 || tr.Len() != 1 {
		t.Fatalf("must be kept: %+v", rep)
	}
	after, _ := os.ReadFile(arc)
	if string(before) != string(after) {
		t.Fatal("archive changed after a failed write-back")
	}
	got, _ := os.ReadFile(p)
	if string(got) != string(want) {
		t.Fatal("plaintext edit lost")
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file left: %s", e.Name())
		}
	}
	os.Remove(fill)
	rep = tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.WrittenBack) != 1 {
		t.Fatalf("after freeing space: %+v", rep)
	}
}

func mustSize(p string) int64 {
	st, _ := os.Stat(p)
	return st.Size()
}
