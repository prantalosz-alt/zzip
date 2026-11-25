package core

// Regression tests for the 2.3 security review of «Κλειδωμένοι φάκελοι» (ported PoCs).

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/image/tiff"
)

// allocated runs f and returns the bytes it allocated.
func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// sec23JPEG is a tiny JPEG whose frame header claims w×h pixels.
func sec23JPEG(t testing.TB, w, h uint16) []byte {
	var buf bytes.Buffer
	jpeg.Encode(&buf, image.NewGray(image.Rect(0, 0, 8, 8)), nil)
	b := buf.Bytes()
	for i := 2; i+9 < len(b); {
		if b[i] == 0xFF && b[i+1] == 0xC0 {
			binary.BigEndian.PutUint16(b[i+5:], h)
			binary.BigEndian.PutUint16(b[i+7:], w)
			return b
		}
		i += 2 + int(binary.BigEndian.Uint16(b[i+2:]))
	}
	t.Fatal("no SOF")
	return nil
}

// sec23ExifBomb: a small JPEG whose EXIF thumbnail claims w×h pixels.
func sec23ExifBomb(t testing.TB, w, h uint16) []byte {
	thumb := sec23JPEG(t, w, h)
	tf := []byte("II*\x00\x08\x00\x00\x00")
	tf = append(tf, 0, 0)                         // IFD0: no entries
	tf = binary.LittleEndian.AppendUint32(tf, 14) // IFD1 at 14
	tf = append(tf, 2, 0)
	ent := func(tag uint16, v uint32) {
		tf = binary.LittleEndian.AppendUint16(tf, tag)
		tf = binary.LittleEndian.AppendUint16(tf, 4)
		tf = binary.LittleEndian.AppendUint32(tf, 1)
		tf = binary.LittleEndian.AppendUint32(tf, v)
	}
	ent(0x0201, 14+2+24+4)
	ent(0x0202, uint32(len(thumb)))
	tf = append(tf, 0, 0, 0, 0)
	tf = append(tf, thumb...)
	seg := append([]byte("Exif\x00\x00"), tf...)
	out := []byte{0xFF, 0xD8, 0xFF, 0xE1}
	out = binary.BigEndian.AppendUint16(out, uint16(len(seg)+2))
	out = append(out, seg...)
	return append(out, sec23JPEG(t, 8, 8)[2:]...)
}

// #1: the EXIF thumbnail goes through the same size checks as the image.
func TestSec23ExifThumbBomb(t *testing.T) {
	for _, side := range []uint16{30000, 65535} {
		data := sec23ExifBomb(t, side, side)
		var err error
		if n := allocated(func() { _, err = MakeThumb(data, LFThumbSize) }); n > 32<<20 {
			t.Fatalf("%d²: MakeThumb of a %d-byte file allocated %d MiB", side, len(data), n>>20)
		}
		t.Logf("%d²: %v", side, err)
		big := sec23JPEG(t, side, side)
		if n := allocated(func() { _, err = DecodeImage(big) }); n > 32<<20 || err == nil {
			t.Fatalf("%d² main image: err=%v, %d MiB", side, err, n>>20)
		}
	}
}

func sec23PNGChunk(b *bytes.Buffer, typ string, data []byte) {
	binary.Write(b, binary.BigEndian, uint32(len(data)))
	b.WriteString(typ)
	b.Write(data)
	c := crc32.NewIEEE()
	c.Write([]byte(typ))
	c.Write(data)
	binary.Write(b, binary.BigEndian, c.Sum32())
}

func sec23PNG(w, h uint32, depth, ctype, interlace byte) []byte {
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	ih := make([]byte, 13)
	binary.BigEndian.PutUint32(ih, w)
	binary.BigEndian.PutUint32(ih[4:], h)
	ih[8], ih[9], ih[12] = depth, ctype, interlace
	sec23PNGChunk(&b, "IHDR", ih)
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(make([]byte, 100))
	zw.Close()
	sec23PNGChunk(&b, "IDAT", z.Bytes())
	sec23PNGChunk(&b, "IEND", nil)
	return b.Bytes()
}

// #5: the decoder's allocation is capped by colour model and bit depth, not pixels.
func TestSec23DecodeCostByDepth(t *testing.T) {
	data := sec23PNG(8000, 7500, 16, 6, 0) // 60 MP 16-bit RGBA: 457 MiB decoded
	var err error
	if n := allocated(func() { _, err = DecodeImage(data) }); err == nil || n > 16<<20 {
		t.Fatalf("16-bit PNG: err=%v, %d MiB", err, n>>20)
	}
	if _, err := MakeThumb(data, LFThumbSize); err == nil {
		t.Fatal("16-bit PNG thumbnail accepted")
	}
	in, _ := ImageHeader(sec23PNG(1000, 1000, 8, 6, 0))
	in16, _ := ImageHeader(sec23PNG(1000, 1000, 16, 6, 0))
	inI, _ := ImageHeader(sec23PNG(1000, 1000, 8, 6, 1))
	if in.Cost != 4e6 || in16.Cost != 8e6 || inI.Cost != 8e6 {
		t.Fatalf("PNG cost 8-bit %d, 16-bit %d, interlaced %d", in.Cost, in16.Cost, inI.Cost)
	}
	// 16-bit TIFF: 8 bytes per pixel too
	var tb bytes.Buffer
	tiff.Encode(&tb, image.NewNRGBA64(image.Rect(0, 0, 100, 50)), nil)
	if in, err := ImageHeader(tb.Bytes()); err != nil || in.Cost != 8*100*50 {
		t.Fatalf("16-bit TIFF: %+v %v", in, err)
	}
	// GIF: only the first frame, 1 byte per pixel of the logical screen
	var gb bytes.Buffer
	pal := color.Palette{color.Black, color.White}
	g := &gif.GIF{Config: image.Config{Width: 40, Height: 30, ColorModel: pal}}
	for range 50 {
		g.Image = append(g.Image, image.NewPaletted(image.Rect(0, 0, 40, 30), pal))
		g.Delay = append(g.Delay, 0)
	}
	gif.EncodeAll(&gb, g)
	if in, err := ImageHeader(gb.Bytes()); err != nil || in.Cost != 40*30 {
		t.Fatalf("GIF: %+v %v", in, err)
	}
}

// #5: JPEG cost follows sampling and progressive coefficients; endless scans refused.
func TestSec23JPEGCost(t *testing.T) {
	var b bytes.Buffer
	jpeg.Encode(&b, image.NewRGBA(image.Rect(0, 0, 1600, 1200)), &jpeg.Options{Quality: 50}) // 4:2:0
	base := b.Bytes()
	in, err := ImageHeader(base)
	if err != nil || in.Cost < 1600*1200 || in.Cost > 3*1600*1200+1<<16 {
		t.Fatalf("baseline cost %+v %v", in, err)
	}
	prog := append([]byte{}, base...)
	i := bytes.Index(prog, []byte{0xFF, 0xC0})
	prog[i+1] = 0xC2 // the same frame, declared progressive
	inP, err := ImageHeader(prog)
	if err != nil || inP.Cost < in.Cost+4*1600*1200 {
		t.Fatalf("progressive cost %d (baseline %d) %v", inP.Cost, in.Cost, err)
	}
	// a progressive 7000×7000 4:4:4 claims 7000²×(3+12) bytes: over the cap
	big := sec23JPEG(t, 7000, 7000)
	j := bytes.Index(big, []byte{0xFF, 0xC0})
	big[j+1] = 0xC2
	if _, err := DecodeImage(big); err == nil {
		t.Fatal("costly progressive JPEG accepted")
	}
	// more scans than maxJPEGScans
	many := append([]byte{0xFF, 0xD8, 0xFF, 0xFE, 0x01, 0x00}, bytes.Repeat([]byte{0xFF, 0xDA}, 127)...)
	many = append(many, base[2:]...)
	if _, err := ImageHeader(many); err == nil {
		t.Fatal("too many scans accepted")
	}
}

// #5: a decoder still reading after the deadline stops.
func TestSec23DecodeDeadline(t *testing.T) {
	r := &deadlineReader{r: bytes.NewReader(make([]byte, 10)), until: time.Now().Add(-time.Second)}
	if _, err := r.Read(make([]byte, 4)); !errors.Is(err, errTooSlow) {
		t.Fatalf("got %v", err)
	}
}

// #8: a file named vault.json does not hide a folder; a real vault is skipped and listed.
func TestSec23LFVaultJSONHides(t *testing.T) {
	root := t.TempDir()
	lfTree(t, root, map[string][]byte{
		"a.jpg":                         lfRand(1000),
		"project/vault.json":            []byte(`{"format":"zzip-cloud-vault"}`),
		"project/private.jpg":           lfRand(1000),
		"sub/.zzipvault/vault/x.jpg":    lfRand(1000), // a fake box deeper down
		"sub/.zzipvault/vault/vault.js": lfRand(10),
		"photo.jpg.~zzr":                lfRand(10), // looks like Zzip's temp: listed, not hidden
		"old.zzip":                      lfRand(10),
	})
	real := filepath.Join(root, "Κρυπτογραφημένα.zzipvault")
	v, err := CreateCVault(real, cvPw(t), cvFast)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.WriteFile(context.Background(), "μέσα.txt", []byte("x")); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	vaultFiles := cvFiles(t, real)
	f, err := CreateLockedFolder(root, cvPw(t), cvFast)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := f.Lock(context.Background(), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(lfPaths(f), ",")
	for _, want := range []string{"project/private.jpg", "project/vault.json", "sub/.zzipvault/vault/x.jpg", "a.jpg"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%s not locked; vault has %s", want, got)
		}
	}
	reasons := map[string]string{}
	for _, s := range rep.Skipped {
		reasons[filepath.Base(s.Path)] = s.Reason
	}
	if reasons["Κρυπτογραφημένα.zzipvault"] != LFReasonVault || reasons["photo.jpg.~zzr"] != LFReasonZzipTemp || reasons["old.zzip"] != LFReasonZzip {
		t.Fatalf("skipped: %v", reasons)
	}
	if len(cvFiles(t, real)) != len(vaultFiles) {
		t.Fatal("a real vault was touched")
	}
}

// #2: Relock of an exported file never follows a swapped parent or a replaced file.
func TestSec23ExportsLinkSwap(t *testing.T) {
	f, root, _ := newTestLF(t, map[string][]byte{"a.jpg": lfRand(5000), "b.jpg": lfRand(5000)})
	if _, err := f.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	out := filepath.Join(base, "export")
	var files, entries []string
	for _, e := range f.Entries() {
		files, entries = append(files, e.File), append(entries, e.Path)
	}
	written, err := f.Export(context.Background(), files, "", out, nil)
	if err != nil || len(written) != 2 {
		t.Fatal(err)
	}
	ex, _ := OpenLFExports(filepath.Join(t.TempDir(), "exports.journal"), DPAPIJournal)
	if err := ex.Add(root, written, entries); err != nil {
		t.Fatal(err)
	}
	// the export folder becomes a link to a victim folder holding the same names and
	// even the same contents
	victim := filepath.Join(base, "victim")
	os.MkdirAll(victim, 0o700)
	for _, p := range written {
		b, _ := os.ReadFile(p)
		os.WriteFile(filepath.Join(victim, filepath.Base(p)), b, 0o600)
	}
	moved := filepath.Join(base, "moved-away")
	if err := os.Rename(out, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, out); err != nil {
		t.Skip("no symlinks here:", err)
	}
	done, kept := ex.Relock(context.Background(), func(string) *LockedFolder { return f })
	if done != 0 || len(kept) != 2 || kept[0].Reason != LFReasonMoved {
		t.Fatalf("done=%d kept=%v", done, kept)
	}
	for _, p := range written {
		if _, err := os.Stat(filepath.Join(victim, filepath.Base(p))); err != nil {
			t.Fatal("a victim file was shredded through the link")
		}
	}
	// a file replaced at the same path (new inode) is not touched either
	os.Remove(out)
	os.Rename(moved, out)
	repl := written[0]
	b, _ := os.ReadFile(repl)
	os.WriteFile(repl+".new", b, 0o600) // a new file (new inode), renamed over the export
	if err := os.Rename(repl+".new", repl); err != nil {
		t.Fatal(err)
	}
	done, kept = ex.Relock(context.Background(), func(string) *LockedFolder { return f })
	if done != 1 || len(kept) != 1 || kept[0].Path != repl || kept[0].Reason != LFReasonMoved {
		t.Fatalf("replaced: done=%d kept=%v", done, kept)
	}
	if _, err := os.Stat(repl); err != nil {
		t.Fatal("a replaced file was shredded")
	}
}

func sec23ImgSeeds(f *testing.F) {
	m := image.NewRGBA(image.Rect(0, 0, 16, 12))
	m.Set(1, 1, color.RGBA{255, 0, 0, 255})
	var b bytes.Buffer
	jpeg.Encode(&b, m, nil)
	f.Add(b.Bytes())
	b.Reset()
	png.Encode(&b, m)
	f.Add(b.Bytes())
	b.Reset()
	gif.Encode(&b, m, nil)
	f.Add(b.Bytes())
	b.Reset()
	tiff.Encode(&b, m, &tiff.Options{Compression: tiff.Deflate})
	f.Add(b.Bytes())
	f.Add([]byte("II*\x00\x08\x00\x00\x00\x01\x00\x12\x01\x03\x00\x01\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("RIFF\x00\x00\x00\x00WEBPVP8X"))
	f.Add([]byte("BM"))
	f.Add(sec23ExifBomb(f, 64, 64))
	f.Add(sec23PNG(64, 64, 16, 6, 1))
}

func FuzzSec23DecodeImage(f *testing.F) {
	sec23ImgSeeds(f)
	f.Fuzz(func(t *testing.T, d []byte) {
		if img, err := DecodeImage(d); err == nil {
			if b := img.Bounds(); int64(b.Dx())*int64(b.Dy()) > MaxImagePixels {
				t.Fatalf("%v", b)
			}
		}
	})
}

func FuzzSec23MakeThumb(f *testing.F) {
	sec23ImgSeeds(f)
	f.Fuzz(func(t *testing.T, d []byte) {
		if th, err := MakeThumb(d, LFThumbSize); err == nil {
			if c, err := jpeg.DecodeConfig(bytes.NewReader(th)); err != nil || max(c.Width, c.Height) > LFThumbSize {
				t.Fatalf("%+v %v", c, err)
			}
		}
	})
}

func FuzzSec23ExifOrientation(f *testing.F) {
	sec23ImgSeeds(f)
	f.Fuzz(func(t *testing.T, d []byte) {
		if o := ExifOrientation(d); o < 1 || o > 8 {
			t.Fatal(o)
		}
		exifThumbnail(d)
	})
}

// TestSec23TimeCorpus replays a fuzz corpus (SEC23_CORPUS=dir): every input must
// decode within 2 s and 300 MiB.
func TestSec23TimeCorpus(t *testing.T) {
	dir := os.Getenv("SEC23_CORPUS")
	if dir == "" {
		t.Skip("SEC23_CORPUS not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, p := range files {
		b, _ := os.ReadFile(p)
		s := string(b)
		i := len("go test fuzz v1\n[]byte(")
		if len(s) < i+2 {
			continue
		}
		q, err := strconv.Unquote(s[i : len(s)-2])
		if err != nil {
			continue
		}
		st := time.Now()
		n := allocated(func() { MakeThumb([]byte(q), LFThumbSize); DecodeImage([]byte(q)) })
		if d := time.Since(st); d > 2*time.Second || n > 300<<20 {
			t.Errorf("%s: %v, %d MiB, format %q", filepath.Base(p), d, n>>20, imageFormat([]byte(q)))
		}
	}
}

// A locked folder whose vault.json has cheap Argon2 settings never gets the session
// password tried silently (the UI asks instead) and its key is never cached.
func TestSec23LFWeakKDF(t *testing.T) {
	_, root, _ := newTestLF(t, map[string][]byte{"a.jpg": lfRand(10)}) // cvFast: below the floor
	if err := LockedFolderKDFOK(root); !errors.Is(err, ErrWeakKDF) {
		t.Fatalf("weak vault: %v", err)
	}
	strong := filepath.Join(t.TempDir(), "Λήψεις")
	os.MkdirAll(strong, 0o755)
	f, err := CreateLockedFolder(strong, cvPw(t), SessionKDFFloor)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := LockedFolderKDFOK(strong); err != nil {
		t.Fatalf("strong vault: %v", err)
	}
}
