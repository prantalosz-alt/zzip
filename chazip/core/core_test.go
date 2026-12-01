package core

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/klauspost/compress/zstd"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var fast = Params{MemKiB: 8 * 1024, Time: 1, Threads: 1}

const pw = "Αβγ-correct-horse-9!xQz7#vLm2" // Greek too; strong enough (CheckNewPassword)

func roundtrip(t *testing.T, data []byte) {
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.Close()
	r, err := NewDecryptReader(bytes.NewReader(buf.Bytes()), pw)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := out.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("mismatch len %d vs %d", out.Len(), len(data))
	}
}

func TestStreamSizes(t *testing.T) {
	for _, n := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3 * ChunkSize} {
		d := make([]byte, n)
		rand.Read(d)
		roundtrip(t, d)
	}
}

func enc(t *testing.T, data []byte) []byte {
	var buf bytes.Buffer
	w, _ := NewEncryptWriter(&buf, pw, fast)
	w.Write(data)
	w.Close()
	return buf.Bytes()
}

func readAll(b []byte, p string) error {
	r, err := NewDecryptReader(bytes.NewReader(b), p)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	_, err = out.ReadFrom(r)
	return err
}

func TestTamper(t *testing.T) {
	d := make([]byte, 2*ChunkSize+5)
	ct := enc(t, d)
	if err := readAll(ct, pw+"x"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong pw: %v", err)
	}
	// truncated exactly at a chunk boundary
	cut := ct[:headerLen+ChunkSize+16]
	if err := readAll(cut, pw); err == nil {
		t.Fatal("truncation not detected")
	}
	// flipped bit in the middle chunk
	bad := append([]byte{}, ct...)
	bad[headerLen+ChunkSize+16+100] ^= 1
	if err := readAll(bad, pw); err == nil {
		t.Fatal("tamper not detected")
	}
	// flipped header param
	bad = append([]byte{}, ct...)
	bad[headerLen-1] ^= 1
	if err := readAll(bad, pw); err == nil {
		t.Fatal("header tamper not detected")
	}
	// appended data
	if err := readAll(append(append([]byte{}, ct...), 1, 2, 3), pw); err == nil {
		t.Fatal("trailing data not detected")
	}
	if _, err := NewEncryptWriter(&bytes.Buffer{}, "short", fast); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestArchive(t *testing.T) {
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "φάκελος", "sub"), 0o755)
	os.MkdirAll(filepath.Join(src, "empty"), 0o755)
	big := make([]byte, 3*ChunkSize+7)
	rand.Read(big)
	os.WriteFile(filepath.Join(src, "φάκελος", "sub", "big.bin"), big, 0o644)
	os.WriteFile(filepath.Join(src, "φάκελος", "a.txt"), bytes.Repeat([]byte("hello "), 10000), 0o644)
	os.WriteFile(filepath.Join(src, "single.txt"), []byte("one"), 0o644)
	out := filepath.Join(t.TempDir(), "test.zzip")
	_, err := Create(context.Background(), out, []string{
		filepath.Join(src, "φάκελος"), filepath.Join(src, "single.txt"), filepath.Join(src, "empty"),
	}, pw, fast, nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := List(out, pw)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 6 {
		t.Fatalf("entries %d: %+v", len(list), list)
	}
	if _, err := List(out, "wrong-password-wrong-pw"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("got %v", err)
	}
	dst := filepath.Join(t.TempDir(), "out")
	if err := Extract(context.Background(), out, pw, dst, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dst, "φάκελος", "sub", "big.bin"))
	if !bytes.Equal(got, big) {
		t.Fatal("big.bin differs")
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "single.txt")); string(b) != "one" {
		t.Fatal("single differs")
	}
	if st, err := os.Stat(filepath.Join(dst, "empty")); err != nil || !st.IsDir() {
		t.Fatal("empty dir missing")
	}
}

func TestSafeJoin(t *testing.T) {
	for _, n := range []string{"../x", "a/../../x", "/etc/passwd", "C:/x", "..\\x", "a/CON", "nul.txt", "a./b", "foo ", "x/.. ", "CONIN$", "COM¹", "CON .txt", "a:stream", "a\x01b"} {
		if _, err := safeJoin("/tmp/d", n); err == nil {
			t.Errorf("accepted %q", n)
		}
	}
	if _, err := safeJoin("/tmp/d", "a/b.txt"); err != nil {
		t.Error(err)
	}
}

func TestGenerate(t *testing.T) {
	p, err := GeneratePassword(20)
	if err != nil || len(p) != 20 {
		t.Fatal(p, err)
	}
	if StrengthBits(p) < 60 {
		t.Fatalf("weak %v", StrengthBits(p))
	}
}

func TestExtractLeavesNothingOnFailure(t *testing.T) {
	src := t.TempDir()
	big := make([]byte, 3*ChunkSize)
	rand.Read(big)
	os.WriteFile(filepath.Join(src, "a.bin"), big, 0o644)
	os.WriteFile(filepath.Join(src, "b.txt"), []byte("b"), 0o644)
	out := filepath.Join(t.TempDir(), "t.zzip")
	if _, err := Create(context.Background(), out, []string{src}, pw, fast, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	os.WriteFile(out, b[:len(b)-40], 0o644) // truncate the end
	parent := t.TempDir()
	if err := Extract(context.Background(), out, pw, filepath.Join(parent, "x"), nil); err == nil {
		t.Fatal("truncated archive extracted")
	}
	if ents, _ := os.ReadDir(parent); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}
}

func TestCreateKeepsOldArchiveOnFailure(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "keep.zzip")
	os.WriteFile(out, []byte("old"), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "f"), make([]byte, 1<<20), 0o644)
	if _, err := Create(ctx, out, []string{src}, pw, fast, nil); err == nil {
		t.Fatal("cancelled create succeeded")
	}
	if b, _ := os.ReadFile(out); string(b) != "old" {
		t.Fatal("old archive destroyed")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp left: %v", ents)
	}
}

func TestHostileParamsRejected(t *testing.T) {
	ct := enc(t, []byte("x"))
	bad := append([]byte{}, ct...)
	bad[6], bad[7], bad[8], bad[9] = 0, 0x40, 0, 0 // 4 GiB memory request
	if _, err := NewDecryptReader(bytes.NewReader(bad), pw); err == nil {
		t.Fatal("huge memory accepted")
	}
}

func TestNFC(t *testing.T) {
	var buf bytes.Buffer
	composed := "καλημέρα-κόσμε-12345678"               // ά as one code point
	decomposed := "καλημε\u0301ρα-κο\u0301σμε-12345678" // ε + combining accent
	w, _ := NewEncryptWriter(&buf, composed, fast)
	w.Write([]byte("hi"))
	w.Close()
	if _, err := NewDecryptReader(bytes.NewReader(buf.Bytes()), decomposed); err != nil {
		t.Fatal("NFC not applied:", err)
	}
}

func TestStrengthConservative(t *testing.T) {
	if b := StrengthBits("Password1!Password1!"); b > 70 {
		t.Fatalf("repeated weak password scored %v", b)
	}
	if b := StrengthBits("aaaaaaaaaaaaaaaaaaaa"); b > 30 {
		t.Fatalf("run scored %v", b)
	}
	if b := StrengthBits("D[TL5x$UkJMhj*5Q/&K)"); b < 85 {
		t.Fatalf("random scored only %v", b)
	}
}

func TestText(t *testing.T) {
	msg := "Γεια σου! Το συμβόλαιο είναι έτοιμο.\nΠοσό: 12.500 €"
	a, err := EncryptText(msg, pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a, "συμβόλαιο") {
		t.Fatal("plaintext visible")
	}
	quoted := "> " + strings.ReplaceAll(a, "\r\n", "\r\n> ") // as a mail reply would quote it
	got, err := DecryptText("Δες παρακάτω:\n"+quoted, pw)
	if err != nil || got != msg {
		t.Fatalf("%q %v", got, err)
	}
	short, _ := EncryptText("ok", pw, fast)
	if len(short) != len(func() string { x, _ := EncryptText("μεγαλύτερο μήνυμα 123", pw, fast); return x }()) {
		t.Fatal("length not hidden for short messages")
	}
	if _, err := DecryptText(a, "λάθος-κωδικός-λάθος-κωδικός"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestEditFlow(t *testing.T) {
	dir := t.TempDir()
	doc := filepath.Join(dir, "συμβόλαιο.docx")
	os.WriteFile(doc, []byte("version 1"), 0o644)
	other := filepath.Join(dir, "other.pdf")
	os.WriteFile(other, []byte("pdf data"), 0o644)
	arc := filepath.Join(dir, "a.zzip")
	if _, err := Create(context.Background(), arc, []string{doc, other}, pw, fast, nil); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(t.TempDir(), "edit.docx")
	if err := ExtractEntry(arc, pw, "συμβόλαιο.docx", open); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(open, []byte("version 2 – edited in Word"), 0o644)
	if err := Replace(context.Background(), arc, pw, "συμβόλαιο.docx", open, fast); err != nil {
		t.Fatal(err)
	}
	if err := Verify(arc, pw, map[string]string{"συμβόλαιο.docx": open, "other.pdf": other}); err != nil {
		t.Fatal(err)
	}
	// in-place lock with verification and removal of the original
	out, err := EncryptFileInPlace(context.Background(), other, pw, fast, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatal("original still there")
	}
	l, err := List(out, pw)
	if err != nil || len(l) != 1 || l[0].Name != "other.pdf" {
		t.Fatal(l, err)
	}
}

func TestBombsRejected(t *testing.T) {
	mk := func(write func(tw *tar.Writer)) string {
		var plain bytes.Buffer
		zw, _ := zstd.NewWriter(&plain)
		tw := tar.NewWriter(zw)
		write(tw)
		tw.Close()
		zw.Close()
		var arc bytes.Buffer
		w, _ := NewEncryptWriter(&arc, pw, fast)
		w.Write(plain.Bytes())
		w.Close()
		p := filepath.Join(t.TempDir(), "bomb.zzip")
		os.WriteFile(p, arc.Bytes(), 0o644)
		return p
	}
	// 1 PiB claimed in a tiny file: must be refused before writing anything
	huge := mk(func(tw *tar.Writer) {
		tw.WriteHeader(&tar.Header{Name: "zeros", Size: 1 << 50, Typeflag: tar.TypeReg, Mode: 0o644})
	})
	parent := t.TempDir()
	if err := Extract(context.Background(), huge, pw, filepath.Join(parent, "x"), nil); err != ErrNoSpace {
		t.Fatalf("got %v", err)
	}
	if ents, _ := os.ReadDir(parent); len(ents) != 0 {
		t.Fatal("left files")
	}
	many := mk(func(tw *tar.Writer) {
		for i := 0; i <= MaxEntries; i++ {
			tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("d%d/", i), Typeflag: tar.TypeDir, Mode: 0o755})
		}
	})
	if _, err := List(many, pw); err != ErrTooMany {
		t.Fatalf("list got %v", err)
	}
}

func TestStrengthHumanPasswords(t *testing.T) {
	for _, p := range []string{"Mountainriverlakesea", "Thequickbrownfoxjump", "Georgiospapadopoulos",
		"Marthamaria2020Marth", "1qaz2wsx3edc4rfv5tgb", "Zxcvbnmasdfghjklqwer", "καλημερακαλησπεραγεια",
		"P@ssw0rdP@ssw0rdP@ss", "Trustno1Trustno1Trus", "Londonparisromeberln", "ΑθηναΘεσσαλονικηΠατρα"} {
		if b := StrengthBits(p); b >= MinStrengthBits {
			t.Errorf("%s scored %.0f (should be < %d)", p, b, MinStrengthBits)
		}
	}
	strong := 0
	for i := 0; i < 500; i++ {
		g, _ := GeneratePassword(20)
		if StrengthBits(g) >= MinStrengthBits {
			strong++
		}
	}
	if strong < 497 {
		t.Errorf("only %d/500 generated passwords pass the minimum", strong)
	}
}

func TestHostileMessages(t *testing.T) {
	for _, in := range []string{"-----BEGIN ZZIP MESSAGE-----END ZZIP MESSAGE-----", armorEnd + armorBegin, armorBegin, ""} {
		if _, err := DecryptText(in, pw); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	h, _ := newHeader(MaxParams)
	b := append([]byte{}, h.raw...)
	b[13], b[14] = 8, 8 // time=8 (low byte), threads=8
	if _, err := readHeader(bytes.NewReader(b)); err == nil {
		t.Error("over-cost header accepted")
	}
}

func TestHostileNames(t *testing.T) {
	for _, n := range []string{"invoice‮fdp.exe", "a​b.txt", "x y", "CON ", "ｃｏｎ", "evil.exe.", "dir/NUL", strings.Repeat("a", 5000)} {
		if _, err := safeJoin("/d", n); err == nil {
			t.Errorf("accepted %q", n)
		}
	}
	for _, n := range []string{"Σύμβαση.docx", "φάκελος/Τιμές 2026.xlsx", "naïve résumé.pdf"} {
		if _, err := safeJoin("/d", n); err != nil {
			t.Errorf("rejected %q", n)
		}
	}
}
