package core

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/klauspost/compress/zstd"
)

const (
	pwOuter  = "τα ορατά: correct horse battery 1 Qz7#vLm2"
	pwHidden = "τα κρυφά: correct horse battery 2 Xr8@Tn4&"
)

type denFx struct {
	dir, outerDir, hiddenDir string
}

func denSetup(t *testing.T) denFx {
	t.Helper()
	d := t.TempDir()
	fx := denFx{dir: d, outerDir: filepath.Join(d, "outer"), hiddenDir: filepath.Join(d, "hidden")}
	os.MkdirAll(fx.outerDir, 0o755)
	os.MkdirAll(fx.hiddenDir, 0o755)
	os.WriteFile(filepath.Join(fx.outerDir, "shopping.txt"), bytes.Repeat([]byte("γάλα, ψωμί\n"), 300), 0o600)
	os.WriteFile(filepath.Join(fx.outerDir, "photo.bin"), randomBytes(1500<<10), 0o600) // > 1 MiB
	os.WriteFile(filepath.Join(fx.hiddenDir, "diary.txt"), []byte("ΤΟ ΠΡΑΓΜΑΤΙΚΟ ΜΥΣΤΙΚΟ"), 0o600)
	return fx
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	newPassGen(WipePass{}).fill(b, 0)
	return b
}

func names(t *testing.T, arc, pw string) []string {
	t.Helper()
	es, err := List(arc, pw)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name)
	}
	sort.Strings(out)
	return out
}

func TestDeniableBothParts(t *testing.T) {
	fx := denSetup(t)
	arc := filepath.Join(fx.dir, "box.zzip")
	if _, err := CreateDeniable(context.Background(), arc, []string{fx.outerDir}, pwOuter, []string{fx.hiddenDir}, pwHidden, fast, nil); err != nil {
		t.Fatal(err)
	}
	if got := names(t, arc, pwOuter); !equalStrings(got, []string{"outer", "outer/photo.bin", "outer/shopping.txt"}) {
		t.Fatal(got)
	}
	if got := names(t, arc, pwHidden); !equalStrings(got, []string{"hidden", "hidden/diary.txt"}) {
		t.Fatal(got)
	}
	out := filepath.Join(fx.dir, "x")
	if err := Extract(context.Background(), arc, pwHidden, out, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "hidden", "diary.txt")); string(b) != "ΤΟ ΠΡΑΓΜΑΤΙΚΟ ΜΥΣΤΙΚΟ" {
		t.Fatal(string(b))
	}
	// a wrong password fails exactly like an ordinary archive
	for _, pw := range []string{"wrong password wrong password!!", pwOuter + "x"} {
		if _, err := List(arc, pw); !errors.Is(err, ErrWrongPassword) {
			t.Fatal(err)
		}
	}
	if _, err := List(arc, ""); !errors.Is(err, ErrNeedsPassword) {
		t.Fatal(err)
	}
	f, _ := os.Open(arc)
	if _, err := NewDecryptReader(f, pwOuter); !errors.Is(err, ErrDeniableStream) {
		t.Fatal(err)
	}
	f.Close()
	if info, _ := Inspect(arc); !info.Deniable || info.Shared {
		t.Fatal(info)
	}
	// ordinary archives are not affected
	plain := filepath.Join(fx.dir, "plain.zzip")
	Create(context.Background(), plain, []string{fx.outerDir}, pwOuter, fast, nil)
	if len(names(t, plain, pwOuter)) != 3 {
		t.Fatal("plain")
	}
	if _, err := CreateDeniable(context.Background(), arc, []string{fx.outerDir}, pwOuter, []string{fx.hiddenDir}, pwOuter, fast, nil); !errors.Is(err, ErrSamePasswords) {
		t.Fatal(err)
	}
	if _, err := CreateDeniable(context.Background(), arc, []string{fx.outerDir}, "short", nil, "", fast, nil); !errors.Is(err, ErrShortPassword) {
		t.Fatal(err)
	}
}

// compressRatio: random-looking data does not compress.
func compressRatio(b []byte) float64 {
	enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
	return float64(len(enc.EncodeAll(b, nil))) / float64(len(b))
}

func TestDeniableIndistinguishable(t *testing.T) {
	fx := denSetup(t)
	with := filepath.Join(fx.dir, "with.zzip")
	without := filepath.Join(fx.dir, "without.zzip")
	if _, err := CreateDeniable(context.Background(), with, []string{fx.outerDir}, pwOuter, []string{fx.hiddenDir}, pwHidden, fast, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateDeniable(context.Background(), without, []string{fx.outerDir}, pwOuter, nil, "", fast, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(with)
	b, _ := os.ReadFile(without)
	if len(a) != len(b) {
		t.Fatal("sizes differ:", len(a), len(b))
	}
	if !bytes.Equal(a[:denPrefixLen], b[:denPrefixLen]) {
		t.Fatal("the plaintext header differs")
	}
	// everything after the fixed prefix looks random, in both files
	_, tl := denLayout(t, with)
	if _, tl2 := denLayout(t, without); tl2 != tl {
		t.Fatal("tails differ")
	}
	for name, f := range map[string][]byte{"with": a, "without": b} {
		slots := f[denPrefixLen:denHeaderLen]
		tail := f[len(f)-tl:]
		if r := compressRatio(slots); r < 0.98 {
			t.Fatal(name, "slots compress", r)
		}
		if r := compressRatio(tail); r < 0.99 {
			t.Fatal(name, "tail compresses", r)
		}
	}
	// the decoy slot is in either position
	seen := map[int]bool{}
	for i := 0; i < 12 && len(seen) < 2; i++ {
		p := filepath.Join(fx.dir, "o.zzip")
		CreateDeniable(context.Background(), p, []string{filepath.Join(fx.outerDir, "shopping.txt")}, pwOuter, nil, "", fast, nil)
		f, _ := os.Open(p)
		h, idx, _, _, err := denOpen(f, pwOuter)
		f.Close()
		if err != nil || h == nil {
			t.Fatal(err)
		}
		seen[idx] = true
	}
	if len(seen) != 2 {
		t.Fatal("slot order not random")
	}
	// too much hidden data for the decoy
	big := filepath.Join(fx.dir, "big")
	os.MkdirAll(big, 0o755)
	os.WriteFile(filepath.Join(big, "x.bin"), randomBytes(3<<20), 0o600)
	small := filepath.Join(fx.outerDir, "shopping.txt")
	if _, err := CreateDeniable(context.Background(), filepath.Join(fx.dir, "tb.zzip"), []string{small}, pwOuter, []string{big}, pwHidden, fast, nil); !errors.Is(err, ErrHiddenTooBig) {
		t.Fatal(err)
	}
}

func TestDeniableEditKeepsOtherPart(t *testing.T) {
	fx := denSetup(t)
	for _, hidden := range []bool{true, false} {
		arc := filepath.Join(fx.dir, "e.zzip")
		hpw, hfiles := "", []string(nil)
		if hidden {
			hpw, hfiles = pwHidden, []string{fx.hiddenDir}
		}
		if _, err := CreateDeniable(context.Background(), arc, []string{fx.outerDir}, pwOuter, hfiles, hpw, fast, nil); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(arc)
		_, tl := denLayout(t, arc)
		tail := before[len(before)-tl:]
		// edit the decoy with the decoy password only: the tail region stays byte-identical
		id0, _ := HeaderID(arc)
		src := filepath.Join(fx.dir, "new.txt")
		os.WriteFile(src, bytes.Repeat([]byte("ψάρια, ντομάτες\n"), 500), 0o600)
		if err := ReplaceChecked(context.Background(), arc, pwOuter, "outer/shopping.txt", src, fast, id0); err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(arc)
		if !bytes.Equal(after[len(after)-tl:], tail) {
			t.Fatal("tail region changed by a decoy edit")
		}
		out := filepath.Join(fx.dir, "o1")
		os.RemoveAll(out)
		if err := Extract(context.Background(), arc, pwOuter, out, nil); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(filepath.Join(out, "outer", "shopping.txt")); !bytes.HasPrefix(b, []byte("ψάρια")) {
			t.Fatal("decoy edit lost")
		}
		if !hidden {
			continue
		}
		if got := names(t, arc, pwHidden); len(got) != 2 {
			t.Fatal("hidden part lost by a decoy edit", got)
		}
		// edit the hidden part (in memory): the decoy bytes stay identical
		decoyLen, _ := denLayout(t, arc)
		decoy := append([]byte{}, after[denHeaderLen:denHeaderLen+decoyLen]...)
		id1, _ := HeaderID(arc)
		if err := ReplaceEntryBytes(context.Background(), arc, pwHidden, "hidden/diary.txt", []byte("ΝΕΟ ΜΥΣΤΙΚΟ"), fast, id1); err != nil {
			t.Fatal(err)
		}
		final, _ := os.ReadFile(arc)
		if len(final) != len(after) || !bytes.Equal(final[denHeaderLen:denHeaderLen+decoyLen], decoy) {
			t.Fatal("decoy changed by a hidden edit")
		}
		data, _, err := ReadEntry(context.Background(), arc, pwHidden, "hidden/diary.txt", 1<<20)
		if err != nil || string(data) != "ΝΕΟ ΜΥΣΤΙΚΟ" {
			t.Fatal(string(data), err)
		}
		if len(names(t, arc, pwOuter)) != 3 {
			t.Fatal("decoy lost by a hidden edit")
		}
	}
}

func TestDeniableTamper(t *testing.T) {
	fx := denSetup(t)
	arc := filepath.Join(fx.dir, "t.zzip")
	if _, err := CreateDeniable(context.Background(), arc, []string{fx.outerDir}, pwOuter, []string{fx.hiddenDir}, pwHidden, fast, nil); err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(arc)
	_, tl := denLayout(t, arc)
	try := func(off int) (outerErr, hiddenErr error) {
		b := append([]byte{}, orig...)
		b[off] ^= 0x40
		os.WriteFile(arc, b, 0o600)
		_, outerErr = readPart(arc, pwOuter)
		_, hiddenErr = readPart(arc, pwHidden)
		return
	}
	// in the decoy ciphertext: the decoy fails, the hidden part still opens
	if o, h := try(denHeaderLen + 70000); o == nil || h != nil {
		t.Fatal("decoy tamper", o, h)
	}
	// in the hidden ciphertext (start of the tail): the reverse
	if o, h := try(len(orig) - tl + 100); o != nil || h == nil {
		t.Fatal("hidden tamper", o, h)
	}
	// in the shared prefix (the key settings): both fail
	if o, h := try(9); o == nil || h == nil {
		t.Fatal("prefix tamper", o, h)
	}
	// the end cut off: the hidden part (counted from the end) fails; the decoy does not
	// depend on the tail at all
	os.WriteFile(arc, orig[:len(orig)-10], 0o600)
	if _, err := readPart(arc, pwHidden); err == nil {
		t.Fatal("hidden part read from a cut file")
	}
	if _, err := readPart(arc, pwOuter); err != nil {
		t.Fatal("decoy depends on the tail:", err)
	}
	// cut inside the decoy: the decoy fails
	os.WriteFile(arc, orig[:denHeaderLen+50000], 0o600)
	if _, err := readPart(arc, pwOuter); err == nil {
		t.Fatal("truncated decoy accepted")
	}
}

// readPart lists and reads every byte of the part (authenticating it to the end).
func readPart(arc, pw string) (int, error) {
	tr, finish, closeFn, err := openTar(arc, pw, nil)
	if err != nil {
		return 0, err
	}
	defer closeFn()
	n := 0
	for {
		_, err := tr.Next()
		if err != nil {
			break
		}
		n++
	}
	return n, finish()
}

// Opening always costs two Argon2id runs, whichever slot (if any) the password opens.
func TestDeniableConstantWork(t *testing.T) {
	fx := denSetup(t)
	arc := filepath.Join(fx.dir, "c.zzip")
	if _, err := CreateDeniable(context.Background(), arc, []string{filepath.Join(fx.outerDir, "shopping.txt")}, pwOuter, []string{fx.hiddenDir}, pwHidden, fast, nil); err != nil {
		t.Fatal(err)
	}
	n := 0
	denArgonHook = func() { n++ }
	defer func() { denArgonHook = nil }()
	for _, pw := range []string{pwOuter, pwHidden, "wrong password wrong password!!"} {
		n = 0
		readPart(arc, pw)
		if n != 2 {
			t.Fatal(pw, "argon2 runs:", n)
		}
	}
}

// denLayout: the decoy ciphertext length and the tail length of a deniable archive.
func denLayout(t *testing.T, path string) (decoy, tail int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _, d, size, err := denOpen(f, pwOuter)
	if err != nil {
		t.Fatal(err)
	}
	return int(d.length), int(size) - denHeaderLen - int(d.length)
}
