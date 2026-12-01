package core

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestShredVerified(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "docs")
	os.MkdirAll(filepath.Join(src, "sub"), 0o755)
	secret := bytes.Repeat([]byte("TOP-SECRET-"), 5000)
	os.WriteFile(filepath.Join(src, "a.docx"), secret, 0o644)
	os.WriteFile(filepath.Join(src, "sub", "b.pdf"), []byte("tiny"), 0o444)
	single := filepath.Join(dir, "c.xlsx")
	os.WriteFile(single, secret, 0o644)
	out := filepath.Join(dir, "x.zzip")
	pw := "correct horse battery staple 2026!Qz7#vLm2"
	if _, err := Create(context.Background(), out, []string{src, single}, pw, fast, nil); err != nil {
		t.Fatal(err)
	}
	// wrong password: nothing may be deleted
	if _, err := ShredVerified(context.Background(), out, "wrong password wrong password!!", []string{src, single}, nil); err == nil {
		t.Fatal("expected verification failure")
	}
	if _, err := os.Stat(single); err != nil {
		t.Fatal("original deleted despite failed verification")
	}
	// changed after locking: nothing may be deleted
	os.WriteFile(single, []byte("changed"), 0o644)
	if _, err := ShredVerified(context.Background(), out, pw, []string{src, single}, nil); err == nil {
		t.Fatal("expected mismatch")
	}
	os.WriteFile(single, secret, 0o644)
	res, err := ShredVerified(context.Background(), out, pw, []string{src, single}, nil)
	if err != nil || len(res.Shredded) != 3 || len(res.Failed)+len(res.Changed) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "x.zzip" {
		for _, e := range ents {
			t.Log(e.Name())
		}
		t.Fatal("leftovers")
	}
	// the archive still opens
	if err := Extract(context.Background(), out, pw, filepath.Join(dir, "back"), nil); err != nil {
		t.Fatal(err)
	}
}

func TestShredOverwrites(t *testing.T) {
	// The data itself must be overwritten: read it back through a descriptor kept open.
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	data := bytes.Repeat([]byte("SECRET"), 2000)
	os.WriteFile(p, data, 0o644)
	keep, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer keep.Close()
	if runtime.GOOS == "windows" {
		// Windows: a file open elsewhere cannot be shredded (exclusive open) - by design
		if Shred(p) == nil {
			t.Fatal("shredded a file that is open elsewhere")
		}
		keep.Close()
		if err := Shred(p); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := Shred(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("still there")
	}
	got := make([]byte, len(data))
	n, _ := keep.ReadAt(got, 0)
	if bytes.Contains(got[:n], []byte("SECRET")) {
		t.Fatal("data not overwritten")
	}
	// A hard link elsewhere shares the data: it must NOT be destroyed through this name.
	q := filepath.Join(dir, "g")
	os.WriteFile(q, data, 0o644)
	other := filepath.Join(dir, "elsewhere")
	if os.Link(q, other) == nil {
		Shred(q)
		if b, _ := os.ReadFile(other); !bytes.Equal(b, data) {
			t.Fatal("hard-linked file outside the selection was destroyed")
		}
	}
}

func TestShredSkipsChangedAndSwapped(t *testing.T) {
	dir := t.TempDir()
	pw := "correct horse battery staple 2026!Qz7#vLm2"
	a := filepath.Join(dir, "a.txt")
	b := filepath.Join(dir, "b.txt")
	os.WriteFile(a, []byte("AAAA"), 0o644)
	os.WriteFile(b, []byte("BBBB"), 0o644)
	arc := filepath.Join(dir, "x.zzip")
	if _, err := Create(context.Background(), arc, []string{a, b}, pw, fast, nil); err != nil {
		t.Fatal(err)
	}
	want, err := verifyHashes(arc, pw, map[string]string{"a.txt": a, "b.txt": b})
	if err != nil {
		t.Fatal(err)
	}
	_ = want
	// change between verification and shredding: must be kept
	afterVerifyHook = func() { os.WriteFile(b, []byte("NEW WORK"), 0o644) }
	res0, err := ShredVerified(context.Background(), arc, pw, []string{a, b}, nil)
	afterVerifyHook = nil
	if err != nil || len(res0.Shredded) != 1 || len(res0.Changed) != 1 {
		t.Fatalf("%+v %v", res0, err)
	}
	if got, _ := os.ReadFile(b); string(got) != "NEW WORK" {
		t.Fatal("changed file destroyed")
	}
	os.WriteFile(a, []byte("AAAA"), 0o644)
	// simulate a change between verification and shredding: change b after Create but
	// ShredVerified verifies first, so instead change it via a hook-free route: verify, then edit
	os.WriteFile(b, []byte("NEW WORK"), 0o644)
	res, err := ShredVerified(context.Background(), arc, pw, []string{a, b}, nil)
	if err == nil {
		t.Fatalf("changed before verification must fail verification: %+v", res)
	}
	if _, err := os.Stat(b); err != nil {
		t.Fatal("b deleted")
	}
}

func TestReplaceRefusesSwappedArchive(t *testing.T) {
	dir := t.TempDir()
	pw := "correct horse battery staple 2026!Qz7#vLm2"
	src := filepath.Join(dir, "doc.txt")
	os.WriteFile(src, []byte("v1"), 0o644)
	arc := filepath.Join(dir, "doc.zzip")
	if _, err := Create(context.Background(), arc, []string{src}, pw, fast, nil); err != nil {
		t.Fatal(err)
	}
	id, _ := HeaderID(arc)
	// attacker replaces the archive with another one (same name, same entry)
	other := filepath.Join(dir, "other.zzip")
	Create(context.Background(), other, []string{src}, pw, fast, nil)
	os.Rename(other, arc)
	os.WriteFile(src, []byte("secret edit"), 0o644)
	if err := ReplaceChecked(context.Background(), arc, pw, "doc.txt", src, fast, id); err != ErrArchiveSwapped {
		t.Fatalf("got %v", err)
	}
	id2, _ := HeaderID(arc)
	if err := ReplaceChecked(context.Background(), arc, pw, "doc.txt", src, fast, id2); err != nil {
		t.Fatal(err)
	}
}

func TestShred7Pass(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	data := bytes.Repeat([]byte("SECRET"), 300000) // > 1 MiB: several buffers per pass
	os.WriteFile(p, data, 0o644)
	defer func() { afterPassHook = nil }()
	var seen []string
	afterPassHook = func(i int, f *os.File) {
		got := make([]byte, len(data))
		if _, err := f.ReadAt(got, 0); err != nil {
			t.Fatal(err)
		}
		switch {
		case bytes.Contains(got, []byte("SECRET")):
			seen = append(seen, "plain")
		case bytes.Count(got, []byte{0}) == len(got):
			seen = append(seen, "00")
		case bytes.Count(got, []byte{0xFF}) == len(got):
			seen = append(seen, "FF")
		default:
			seen = append(seen, "rnd")
		}
	}
	if err := Shred(p); err != nil {
		t.Fatal(err)
	}
	if want := "00 FF rnd rnd 00 FF rnd"; strings.Join(seen, " ") != want {
		t.Fatalf("passes %v, want %s", seen, want)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("still there")
	}
}

func TestWipeFreeSpace(t *testing.T) {
	dir := t.TempDir()
	defer func(l int64) { freeSpaceLimit = l }(freeSpaceLimit)
	freeSpaceLimit = 3<<20 + 12345
	var last, total int64
	n, err := WipeFreeSpace(context.Background(), dir, func(d, tt int64) { last, total = d, tt })
	if err != nil || n != freeSpaceLimit {
		t.Fatal(n, err)
	}
	if last != total || total != freeSpaceLimit*int64(len(Method.Passes())) {
		t.Fatal("progress", last, total)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("filler left behind", ents)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := WipeFreeSpace(ctx, dir, nil); err == nil {
		t.Fatal("cancel ignored")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("filler left behind after cancel")
	}
}
