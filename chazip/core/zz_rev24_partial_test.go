package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rev24 B2: an extraction folder is recorded BEFORE anything is written into it and
// forgotten only once moved into place or destroyed; a folder left by a stopped Zzip
// is shredded at the next start, and only listed folders with our name are touched.

func rv24PartialList(t *testing.T) (*PartialList, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "partial.list")
	l, err := OpenPartialList(p, xorProt{})
	if err != nil {
		t.Fatal(err)
	}
	SetPartialList(l)
	t.Cleanup(func() { SetPartialList(nil) })
	return l, p
}

func TestRev24PartialRecordedWhileWriting(t *testing.T) {
	l, _ := rv24PartialList(t)
	dir := t.TempDir()
	big := make([]byte, 3<<20)
	rand.Read(big)
	src := filepath.Join(dir, "big.bin")
	os.WriteFile(src, big, 0o600)
	arc := filepath.Join(dir, "x.zzip")
	pw := "Kx9#mQ2$vL7!pR4@wZ8&nB-Ψω"
	p := Params{MemKiB: 64, Time: 1, Threads: 1}
	if _, err := Create(context.Background(), arc, []string{src}, pw, p, nil); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	// cancelled halfway: the folder was listed while being written, then shredded and forgotten
	ctx, cancel := context.WithCancel(context.Background())
	listed := false
	dest := filepath.Join(out, "x")
	_, err := ExtractList(ctx, arc, pw, dest, func(done, total int64) {
		pend := l.Pending()
		if len(pend) == 1 && strings.Contains(filepath.Base(pend[0]), ".x.partial-") {
			if _, e := os.Stat(pend[0]); e == nil {
				listed = true
			}
		}
		if listed || done*2 > total {
			cancel()
		}
	})
	if err == nil {
		t.Fatal("not cancelled")
	}
	if !listed {
		t.Fatal("the extraction folder was not recorded while being written")
	}
	if n := len(l.Pending()); n != 0 {
		t.Fatalf("still listed after the shredding: %d", n)
	}
	left, _ := filepath.Glob(filepath.Join(out, ".x.partial-*"))
	if len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
	// success: moved into place and forgotten
	if _, err := ExtractList(context.Background(), arc, pw, dest, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "big.bin")); !bytes.Equal(got, big) {
		t.Fatal("content")
	}
	if n := len(l.Pending()); n != 0 {
		t.Fatalf("listed after success: %d", n)
	}
}

// Zzip stopped in the middle: the next start shreds what is listed, and only that.
func TestRev24PartialLeftoverWipedAtStart(t *testing.T) {
	l, path := rv24PartialList(t)
	out := t.TempDir()
	ours := filepath.Join(out, ".Έγγραφα.partial-3fa9c1d2e4b5a6f7")
	os.MkdirAll(filepath.Join(ours, "sub"), 0o700)
	os.WriteFile(filepath.Join(ours, "sub", "secret.txt"), []byte("plaintext"), 0o600)
	if err := notePartial(ours); err != nil {
		t.Fatal(err)
	}
	// not listed, same kind of name: never touched (no blind pattern matching)
	stranger := filepath.Join(out, ".other.partial-1234")
	os.MkdirAll(stranger, 0o700)
	os.WriteFile(filepath.Join(stranger, "keep.txt"), []byte("keep"), 0o600)
	// listed but not our kind of name (a forged list): never touched
	victim := filepath.Join(out, "Documents")
	os.MkdirAll(victim, 0o700)
	os.WriteFile(filepath.Join(victim, "keep.txt"), []byte("keep"), 0o600)
	notePartial(victim)
	// listed, our name, but a link to elsewhere: never followed
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("keep"), 0o600)
	link := filepath.Join(out, ".l.partial-abcd")
	if os.Symlink(outside, link) == nil {
		notePartial(link)
	}

	SetPartialList(nil)
	l2, err := OpenPartialList(path, xorProt{}) // the next start
	if err != nil {
		t.Fatal(err)
	}
	if len(l2.Pending()) < 2 {
		t.Fatalf("not kept across runs: %v", l2.Pending())
	}
	wiped, kept := l2.WipeLeftovers()
	if len(wiped) != 1 || wiped[0] != ours {
		t.Fatalf("wiped %v kept %v", wiped, kept)
	}
	if _, err := os.Stat(ours); !os.IsNotExist(err) {
		t.Fatal("our folder still there")
	}
	for _, f := range []string{filepath.Join(stranger, "keep.txt"), filepath.Join(victim, "keep.txt"), filepath.Join(outside, "keep.txt")} {
		if b, err := os.ReadFile(f); err != nil || string(b) != "keep" {
			t.Fatalf("%s touched: %q %v", f, b, err)
		}
	}
	if len(l2.Pending()) != 0 {
		t.Fatalf("still listed: %v", l2.Pending())
	}
	_ = l
}
