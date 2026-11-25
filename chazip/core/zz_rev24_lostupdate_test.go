package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// rev24 B1: two in-memory viewers of the SAME archive saved at the same time (closing
// Zzip) both passed the HeaderID check and the last rename won: one edit was lost while
// both reported success.

func rv24Archive(t *testing.T, names ...string) (arc, pw string, p Params) {
	t.Helper()
	p = Params{MemKiB: 64, Time: 1, Threads: 1}
	dir := t.TempDir()
	var in []string
	for _, n := range names {
		f := filepath.Join(dir, n)
		os.WriteFile(f, []byte(n+"-0"), 0o600)
		in = append(in, f)
	}
	arc = filepath.Join(dir, "x.zzip")
	pw = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ψω"
	if _, err := Create(context.Background(), arc, in, pw, p, nil); err != nil {
		t.Fatal(err)
	}
	return arc, pw, p
}

func rv24Read(t *testing.T, arc, pw, name string) string {
	t.Helper()
	d, _, err := ReadEntry(context.Background(), arc, pw, name, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return string(d)
}

func TestRev24ConcurrentViewerSavesLoseEdit(t *testing.T) {
	for round := 0; round < 3; round++ {
		arc, pw, p := rv24Archive(t, "a.txt", "b.txt")
		_, idA, err := ReadEntry(context.Background(), arc, pw, "a.txt", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		_, idB, _ := ReadEntry(context.Background(), arc, pw, "b.txt", 1<<20)
		var wg sync.WaitGroup
		var errA, errB error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, errA = ReplaceEntryBytesID(context.Background(), arc, pw, "a.txt", []byte("A1-edited"), p, idA)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, errB = ReplaceEntryBytesID(context.Background(), arc, pw, "b.txt", []byte("B1-edited"), p, idB)
		}()
		close(start)
		wg.Wait()
		if errA != nil || errB != nil {
			t.Fatalf("saves of different entries must both succeed: %v / %v", errA, errB)
		}
		if a, b := rv24Read(t, arc, pw, "a.txt"), rv24Read(t, arc, pw, "b.txt"); a != "A1-edited" || b != "B1-edited" {
			t.Fatalf("LOST UPDATE: a=%q b=%q", a, b)
		}
	}
}

// A second window of the SAME entry is refused with its own error (still an
// ErrArchiveSwapped) and nothing is written.
func TestRev24SameEntrySecondWindowRefused(t *testing.T) {
	arc, pw, p := rv24Archive(t, "a.txt", "b.txt")
	_, id, _ := ReadEntry(context.Background(), arc, pw, "a.txt", 1<<20)
	id1, err := ReplaceEntryBytesID(context.Background(), arc, pw, "a.txt", []byte("first"), p, id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ReplaceEntryBytesID(context.Background(), arc, pw, "a.txt", []byte("second"), p, id)
	var se *ErrEntrySavedElsewhere
	if !errors.As(err, &se) || !errors.Is(err, ErrArchiveSwapped) {
		t.Fatalf("second window of the same entry: %v", err)
	}
	if got := rv24Read(t, arc, pw, "a.txt"); got != "first" {
		t.Fatalf("a.txt = %q", got)
	}
	// the first window goes on saving from its own new version
	if _, err := ReplaceEntryBytesID(context.Background(), arc, pw, "a.txt", []byte("first-2"), p, id1); err != nil {
		t.Fatal(err)
	}
	// a window of b.txt opened before all this still saves (its entry was not touched)
	if err := ReplaceEntryBytes(context.Background(), arc, pw, "b.txt", []byte("b-new"), p, id); err != nil {
		t.Fatal(err)
	}
	if a, b := rv24Read(t, arc, pw, "a.txt"), rv24Read(t, arc, pw, "b.txt"); a != "first-2" || b != "b-new" {
		t.Fatalf("a=%q b=%q", a, b)
	}
}

// A version Zzip did not write (the archive was swapped) is still refused, even when a
// save of another entry came first.
func TestRev24SwappedStillRefused(t *testing.T) {
	arc, pw, p := rv24Archive(t, "a.txt", "b.txt")
	_, id, _ := ReadEntry(context.Background(), arc, pw, "a.txt", 1<<20)
	if _, err := ReplaceEntryBytesID(context.Background(), arc, pw, "a.txt", []byte("x"), p, id); err != nil {
		t.Fatal(err)
	}
	other, _, _ := rv24Archive(t, "a.txt", "b.txt")
	data, _ := os.ReadFile(other)
	os.WriteFile(arc, data, 0o600) // swapped by someone else
	_, err := ReplaceEntryBytesID(context.Background(), arc, pw, "b.txt", []byte("y"), p, id)
	var se *ErrEntrySavedElsewhere
	if !errors.Is(err, ErrArchiveSwapped) || errors.As(err, &se) {
		t.Fatalf("swapped: %v", err)
	}
}

// The file write-back (ReplaceChecked, temporary copies and the session's relock) and
// the in-memory saves share the lock and the lineage.
func TestRev24ReplaceCheckedConcurrent(t *testing.T) {
	arc, pw, p := rv24Archive(t, "a.txt", "b.txt", "c.txt")
	_, id, _ := ReadEntry(context.Background(), arc, pw, "a.txt", 1<<20)
	src := filepath.Join(t.TempDir(), "c.txt")
	os.WriteFile(src, []byte("C-file"), 0o600)
	var wg sync.WaitGroup
	errs := make([]error, 3)
	start := make(chan struct{})
	wg.Add(3)
	go func() {
		defer wg.Done()
		<-start
		errs[0] = ReplaceEntryBytes(context.Background(), arc, pw, "a.txt", []byte("A"), p, id)
	}()
	go func() {
		defer wg.Done()
		<-start
		errs[1] = ReplaceEntryBytes(context.Background(), arc, pw, "b.txt", []byte("B"), p, id)
	}()
	go func() {
		defer wg.Done()
		<-start
		errs[2] = ReplaceChecked(context.Background(), arc, pw, "c.txt", src, p, id)
	}()
	close(start)
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("save %d: %v", i, e)
		}
	}
	if a, b, c := rv24Read(t, arc, pw, "a.txt"), rv24Read(t, arc, pw, "b.txt"), rv24Read(t, arc, pw, "c.txt"); a != "A" || b != "B" || c != "C-file" {
		t.Fatalf("a=%q b=%q c=%q", a, b, c)
	}
}

// ArchiveKey: one lock for every spelling of one path.
func TestRev24ArchiveKey(t *testing.T) {
	d := t.TempDir()
	if ArchiveKey(filepath.Join(d, "x", "..", "a.zzip")) != ArchiveKey(filepath.Join(d, "a.zzip")) {
		t.Fatal("not cleaned")
	}
}

// The cloud folder editor: two windows of one file saved at once, only one wins and the
// other is told (never two copies silently).
func TestRev24CVaultConcurrentReplace(t *testing.T) {
	v, _, _ := newTestCV(t)
	e, err := v.WriteFile(context.Background(), "n.txt", []byte("0"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	start := make(chan struct{})
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = v.Replace(context.Background(), e.File, e.Ver, []byte{byte('A' + i)})
		}(i)
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if !errors.Is(err, ErrCVChanged) {
			t.Fatal(err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d saves succeeded: %v", ok, errs)
	}
	n := 0
	for _, x := range v.Entries() {
		if x.Path == "n.txt" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d copies of n.txt", n)
	}
}
