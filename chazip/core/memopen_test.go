package core

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestReadEntryAndReplaceBytes(t *testing.T) {
	dir := t.TempDir()
	pw := "correct horse battery staple 2026!Qz7#vLm2"
	a := filepath.Join(dir, "a.txt")
	b := filepath.Join(dir, "b.pdf")
	os.WriteFile(a, []byte("γεια σου\r\nκόσμε"), 0o644)
	os.WriteFile(b, []byte("%PDF-1.4 stand-in"), 0o644)
	arc := filepath.Join(dir, "x.zzip")
	if _, err := Create(context.Background(), arc, []string{a, b}, pw, fast, nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	data, id, err := ReadEntry(ctx, arc, pw, "a.txt", MaxMemText)
	if err != nil || string(data) != "γεια σου\r\nκόσμε" {
		t.Fatalf("read: %q %v", data, err)
	}
	if want, _ := HeaderID(arc); string(want) != string(id) {
		t.Fatal("ReadEntry returned the wrong HeaderID")
	}
	if _, _, err := ReadEntry(ctx, arc, pw, "a.txt", 4); !errors.Is(err, ErrEntryTooBig) {
		t.Fatalf("size cap: %v", err)
	}
	if _, _, err := ReadEntry(ctx, arc, "wrong password 1234567890!", "a.txt", MaxMemText); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, _, err := ReadEntry(ctx, arc, pw, "missing.txt", MaxMemText); err == nil {
		t.Fatal("missing entry found")
	}

	newID, err := ReplaceEntryBytesID(ctx, arc, pw, "a.txt", []byte("νέο κείμενο"), fast, id)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := HeaderID(arc); string(got) != string(newID) {
		t.Fatal("ReplaceEntryBytesID returned the wrong new HeaderID")
	}
	got, _, err := ReadEntry(ctx, arc, pw, "a.txt", MaxMemText)
	if err != nil || string(got) != "νέο κείμενο" {
		t.Fatalf("after replace: %q %v", got, err)
	}
	if other, _, err := ReadEntry(ctx, arc, pw, "b.pdf", MaxMemPDF); err != nil || string(other) != "%PDF-1.4 stand-in" {
		t.Fatalf("other entry changed: %q %v", other, err)
	}
	// the old ID no longer matches and a.txt itself changed since: refused (rev24: the
	// more precise ErrEntrySavedElsewhere, still an ErrArchiveSwapped), archive untouched
	if err := ReplaceEntryBytes(ctx, arc, pw, "a.txt", []byte("late"), fast, id); !errors.Is(err, ErrArchiveSwapped) {
		t.Fatalf("stale id: %v", err)
	}
	if err := ReplaceEntryBytes(ctx, arc, pw, "nope.txt", []byte("x"), fast, nil); err == nil {
		t.Fatal("missing entry replaced")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".x.zzip.*.tmp")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	b2 := []byte{1, 2, 3}
	Zero(b2)
	if b2[0]|b2[1]|b2[2] != 0 {
		t.Fatal("Zero")
	}
}

func TestReplaceBytesShared(t *testing.T) {
	dir := t.TempDir()
	me, _ := NewIdentity("Γιάννης")
	ana, _ := NewIdentity("Άννα")
	src := filepath.Join(dir, "s.txt")
	os.WriteFile(src, []byte("κοινό"), 0o644)
	arc := filepath.Join(dir, "s.zzip")
	if _, err := CreateShared(context.Background(), arc, []string{src}, [][]byte{me.Public(), ana.Public()}, me, nil); err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(me)
	defer SetActiveIdentity(nil)
	key := SignerKey(me.SignPublic())
	ctx := context.Background()
	data, id, err := ReadEntry(ctx, arc, key, "s.txt", MaxMemText)
	if err != nil || string(data) != "κοινό" {
		t.Fatalf("read shared: %q %v", data, err)
	}
	if err := ReplaceEntryBytes(ctx, arc, key, "s.txt", []byte("άλλαξε"), fast, id); err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(ana) // the other recipient reads the edit, signed by me
	got, _, err := ReadEntry(ctx, arc, key, "s.txt", MaxMemText)
	if err != nil || string(got) != "άλλαξε" {
		t.Fatalf("ana reads: %q %v", got, err)
	}
}

// writeRawArchive makes an archive holding exactly these tar entries (names may repeat).
func writeRawArchive(t *testing.T, path, pw string, names []string, bodies []string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc, err := NewEncryptWriter(f, pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	zw, _ := zstd.NewWriter(enc)
	tw := tar.NewWriter(zw)
	for i, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(bodies[i])), Format: tar.FormatPAX})
		tw.Write([]byte(bodies[i]))
	}
	for _, c := range []io.Closer{tw, zw, enc} {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMemOpenRefusesDuplicateNames(t *testing.T) {
	dir := t.TempDir()
	pw := "correct horse battery staple 2026!Qz7#vLm2"
	arc := filepath.Join(dir, "d.zzip")
	writeRawArchive(t, arc, pw, []string{"a.txt", "b.txt", "a.txt"}, []string{"shown", "other", "hidden"})
	ctx := context.Background()
	if _, _, err := ReadEntry(ctx, arc, pw, "a.txt", MaxMemText); !errors.Is(err, ErrDuplicateEntry) {
		t.Fatalf("read duplicate: %v", err)
	}
	if b, _, err := ReadEntry(ctx, arc, pw, "b.txt", MaxMemText); err != nil || string(b) != "other" {
		t.Fatalf("unique entry: %q %v", b, err)
	}
	if err := ReplaceEntryBytes(ctx, arc, pw, "a.txt", []byte("x"), fast, nil); !errors.Is(err, ErrDuplicateEntry) {
		t.Fatalf("replace duplicate: %v", err)
	}
}

func TestReplaceBytesCancelledKeepsArchive(t *testing.T) {
	dir := t.TempDir()
	pw := "correct horse battery staple 2026!Qz7#vLm2"
	arc := filepath.Join(dir, "c.zzip")
	writeRawArchive(t, arc, pw, []string{"a.txt"}, []string{"old"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ReplaceEntryBytes(ctx, arc, pw, "a.txt", []byte("new"), fast, nil); err == nil {
		t.Fatal("cancelled save was written")
	}
	if b, _, err := ReadEntry(context.Background(), arc, pw, "a.txt", MaxMemText); err != nil || string(b) != "old" {
		t.Fatalf("archive changed: %q %v", b, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".c.zzip.*.tmp")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}
