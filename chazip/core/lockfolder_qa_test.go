package core

// Regression tests for the QA round of 2.3.0 on «Κλειδωμένοι φάκελοι» (ported from the
// QA suite, plus targeted tests for each fix).

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io/fs"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const lfqaPw = "Xq7#vR2!mT9@pL4$wZ8^kN3"

func lfqaHash(b []byte) string { s := sha256.Sum256(b); return fmt.Sprintf("%x", s[:8]) }

// lfqaVault: content hash -> paths, for every file in the vault.
func lfqaVault(t *testing.T, f *LockedFolder) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, e := range f.Entries() {
		b, _, err := f.ReadAll(context.Background(), e.File, 1<<30)
		if err != nil {
			t.Fatalf("read %s: %v", e.Path, err)
		}
		out[lfqaHash(b)] = append(out[lfqaHash(b)], e.Path)
	}
	return out
}

func lfqaPlain(t *testing.T, root string) map[string][]string {
	out := map[string][]string{}
	for _, rel := range lfPlainFiles(t, root) {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		out[lfqaHash(b)] = append(out[lfqaHash(b)], rel)
	}
	return out
}

// ---- kill the process at random points, then resume (QA, ported) ----

func TestQALFKillChild(t *testing.T) {
	root := os.Getenv("QA_LF_CHILD")
	if root == "" {
		t.Skip("child only")
	}
	f, err := OpenLockedFolder(context.Background(), root, lfqaPw)
	if err != nil {
		fmt.Println("CHILD open:", err)
		os.Exit(3)
	}
	if os.Getenv("QA_LF_RESTORE") != "" {
		f.Restore(context.Background(), nil)
	} else {
		f.Lock(context.Background(), LockOptions{Force: true})
	}
	fmt.Println("CHILD finished")
	os.Exit(0)
}

// QA #2 (dummies left by killed scrubs) and #3 (half-shredded originals relocked).
func TestQALFKillResume(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Εικόνες")
	files := map[string][]byte{}
	seed := int64(7) // QA_LF_SEED=n: other kill points
	if v := os.Getenv("QA_LF_SEED"); v != "" {
		fmt.Sscan(v, &seed)
	}
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewSource(seed))
	for i := 0; i < 200; i++ {
		files[fmt.Sprintf("α%d/φ%03d.jpg", i%5, i)] = lfRand(20_000 + r.Intn(100_000))
	}
	files["μεγάλο.mov"] = lfRand(40 << 20)
	lfTree(t, root, files)
	want := map[string]bool{}
	for _, b := range files {
		want[lfqaHash(b)] = true
	}
	f, err := CreateLockedFolder(root, lfqaPw, cvFast)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	check := func(stage string, final bool) {
		if !IsLockedFolder(root) { // a restore finished
			p := lfqaPlain(t, root)
			for h := range want {
				if len(p[h]) != 1 {
					t.Errorf("%s: after restore %d copies", stage, len(p[h]))
				}
			}
			os.RemoveAll(LFBox(root))
			f, err := CreateLockedFolder(root, lfqaPw, cvFast)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			return
		}
		g, err := OpenLockedFolder(context.Background(), root, lfqaPw)
		if err != nil {
			t.Fatalf("%s: open: %v", stage, err)
		}
		defer g.Close()
		v, p := lfqaVault(t, g), lfqaPlain(t, root)
		for h := range want {
			if len(v[h]) == 0 && len(p[h]) == 0 {
				t.Errorf("%s: LOST a file", stage)
			}
			if final && len(v[h]) != 1 {
				t.Errorf("%s: %d copies in the vault (plaintext %v)", stage, len(v[h]), p[h])
			}
		}
		for h, ps := range v {
			if !want[h] {
				desc := ""
				for _, e := range g.Entries() {
					if e.Path == ps[0] {
						b, _, _ := g.ReadAll(context.Background(), e.File, 1<<30)
						z, ff := bytes.Count(b, []byte{0}), bytes.Count(b, []byte{0xFF})
						orig := files[ps[0]]
						same := 0
						for i := range min(len(b), len(orig)) {
							if b[i] == orig[i] {
								same++
							}
						}
						desc = fmt.Sprintf("%d bytes (original %d), %d zero, %d 0xFF, %d equal to the original", len(b), len(orig), z, ff, same)
					}
				}
				t.Errorf("%s: the vault holds content that is no original: %v: %s", stage, ps, desc)
			}
		}
	}
	for round := 0; round < 12; round++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestQALFKillChild$")
		cmd.Env = append(os.Environ(), "QA_LF_CHILD="+root)
		if round%4 == 3 {
			cmd.Env = append(cmd.Env, "QA_LF_RESTORE=1")
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(100+r.Intn(1500)) * time.Millisecond)
		cmd.Process.Signal(syscall.SIGKILL)
		cmd.Wait()
		check(fmt.Sprintf("after kill %d", round), false)
	}
	g, err := OpenLockedFolder(context.Background(), root, lfqaPw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Lock(context.Background(), LockOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	g.Close()
	check("final", true)
	if left := lfPlainFiles(t, root); len(left) != 0 {
		t.Errorf("leftovers in the user's folders: %v", left)
	}
	filepath.WalkDir(LFBox(root), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), cvTmpPrefix) {
			t.Errorf("temporary file left in the box: %s", p)
		}
		return nil
	})
}

// QA #3: a crash in the middle of an overwrite pass: the next run finishes the shred
// of that very file (recorded by identity) and never locks the half-overwritten bytes.
func TestQALFHalfShreddedResume(t *testing.T) {
	files := map[string][]byte{"a.jpg": lfRand(70_000), "b.jpg": lfRand(80_000), "c.jpg": lfRand(90_000)}
	f, root, pw := newTestLF(t, files)
	done := make(chan struct{})
	go func() {
		defer close(done)
		afterPassHook = func(pass int, _ *os.File) {
			if pass == 1 {
				runtime.Goexit() // killed between two passes of the first original
			}
		}
		f.Lock(context.Background(), LockOptions{})
	}()
	<-done
	afterPassHook = nil
	f.Close()
	if !LFUnfinished(root) {
		t.Fatal("no journal after the crash")
	}
	g, err := OpenLockedFolder(context.Background(), root, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	rep, err := g.Lock(context.Background(), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v := lfqaVault(t, g)
	for rel, b := range files {
		if ps := v[lfqaHash(b)]; len(ps) != 1 || ps[0] != rel {
			t.Fatalf("%s: in the vault as %v (report %+v)", rel, ps, rep)
		}
	}
	if len(g.Entries()) != 3 || len(lfPlainFiles(t, root)) != 0 || LFUnfinished(root) {
		t.Fatalf("entries %v, plaintext %v", lfPaths(g), lfPlainFiles(t, root))
	}
}

// QA #3: an original renamed to the shred's random name before the crash is found by
// its identity and shredded.
func TestQALFShredRenamedResume(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "φωτό.jpg")
	os.WriteFile(src, lfRand(5000), 0o600)
	vol, id := lfIdentityOf(src)
	if id == 0 {
		t.Skip("no file identity here")
	}
	renamed := filepath.Join(dir, randomNameLen(15))
	if err := os.Rename(src, renamed); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, randomNameLen(30)) // same kind of name, another file
	os.WriteFile(other, []byte("keep"), 0o600)
	(&LockedFolder{}).shredRenamed(src, lfJEnt{Vol: vol, FID: id, Verified: true})
	if _, err := os.Stat(renamed); !os.IsNotExist(err) {
		t.Fatal("the renamed original is still there")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("another file was shredded")
	}
	if !lfShredName(randomNameLen(255)) || lfShredName("IMG_0001.jpg") || lfShredName(strings.Repeat("g", 15)) {
		t.Fatal("lfShredName")
	}
}

// QA #6 (ported): a folder moved while a job was unfinished: journal paths are
// relative, so each file ends up in the vault once.
func TestQALFRenamedWhileUnfinished(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 5; i++ {
		files[fmt.Sprintf("d/φ%d.jpg", i)] = lfRand(3000 + i)
	}
	f, root, pw := newTestLF(t, files)
	lfCrash(t, f, func(crash func()) { lfAfterVerify = crash })
	f.Close()
	moved := root + "-μετακινήθηκε"
	if err := os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	g, err := OpenLockedFolder(context.Background(), moved, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	rep, err := g.Lock(context.Background(), LockOptions{})
	if err != nil || rep.Resumed != 5 {
		t.Fatalf("resumed %d: %v", rep.Resumed, err)
	}
	if n := len(g.Entries()); n != 5 {
		t.Fatalf("vault has %d entries for 5 files: %v", n, lfPaths(g))
	}
	if left := lfPlainFiles(t, moved); len(left) != 0 {
		t.Fatalf("plaintext left %v", left)
	}
}

// QA (ported): two locked folders, one inside the other.
func TestQALFNested(t *testing.T) {
	outer, root, pw := newTestLF(t, map[string][]byte{"a.jpg": lfRand(1000), "Παιδί/b.jpg": lfRand(2000)})
	inner, err := CreateLockedFolder(filepath.Join(root, "Παιδί"), pw, cvFast)
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	if _, err := outer.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := inner.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(lfPaths(outer), ","); got != "a.jpg" {
		t.Errorf("outer vault took the inner folder: %s", got)
	}
	if got := strings.Join(lfPaths(inner), ","); got != "b.jpg" {
		t.Errorf("inner: %s", got)
	}
	rep, err := outer.Restore(context.Background(), nil)
	if err != nil || !rep.Done || !IsLockedFolder(filepath.Join(root, "Παιδί")) {
		t.Errorf("outer restore: %+v %v", rep, err)
	}
}

// QA (ported): files added or changed while the job runs are never lost.
func TestQALFFileAddedDuringLock(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 40; i++ {
		files[fmt.Sprintf("φ%02d.jpg", i)] = lfRand(2000)
	}
	f, root, _ := newTestLF(t, files)
	added := lfRand(5000)
	once := false
	lfAfterWrite = func(string, string) {
		if !once {
			once = true
			os.WriteFile(filepath.Join(root, "νέο.jpg"), added, 0o644)
			os.WriteFile(filepath.Join(root, "φ39.jpg"), lfRand(2001), 0o644)
		}
	}
	defer func() { lfAfterWrite = nil }()
	f.Lock(context.Background(), LockOptions{})
	lfAfterWrite = nil
	if b, err := os.ReadFile(filepath.Join(root, "νέο.jpg")); err != nil || lfqaHash(b) != lfqaHash(added) {
		t.Fatal("file added during the job was lost")
	}
	f.Lock(context.Background(), LockOptions{})
	if len(lfPlainFiles(t, root)) != 0 || len(f.Entries()) != 41 {
		t.Fatalf("second run: %d entries, plain %v", len(f.Entries()), lfPlainFiles(t, root))
	}
}

// QA #5: one file too big for the free space is postponed; the rest is locked.
func TestQALFOversizedPostponed(t *testing.T) {
	f, root, _ := newTestLF(t, map[string][]byte{"a.bin": lfRand(10 << 10), "m.bin": lfRand(200 << 10), "z.bin": lfRand(10 << 10)})
	lfDiskFree = func(string) (uint64, error) { return lfReserve + 100<<10, nil } // m.bin does not fit
	defer func() { lfDiskFree = diskFree }()
	rep, err := f.Lock(context.Background(), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(lfPaths(f), ","); got != "a.bin,z.bin" {
		t.Fatalf("locked %s", got)
	}
	if len(rep.Postponed) != 1 || filepath.Base(rep.Postponed[0].Path) != "m.bin" || rep.Postponed[0].Reason != LFReasonNoSpace {
		t.Fatalf("postponed %+v", rep.Postponed)
	}
	if LFUnfinished(root) {
		t.Fatal("journal left")
	}
	// restore with too little space: refused, nothing lost
	lfDiskFree = func(string) (uint64, error) { return 1 << 10, nil }
	if _, err := f.Restore(context.Background(), nil); !errors.Is(err, ErrLFNoSpace) {
		t.Fatalf("restore: %v", err)
	}
	if len(f.Entries()) != 2 {
		t.Fatal("restore lost files")
	}
}

// QA #2: scrub dummies carry a recognisable name; only empty ones are removed, never
// in the vault; the lock job never counts them as the user's files.
func TestQALFScrubDummies(t *testing.T) {
	for i := 0; i < 200; i++ {
		for _, n := range []string{scrubName(i), scrubNameLen(i, 8+i%60), scrubNameLen(i, 30)} {
			if !IsScrubDummy(n) {
				t.Fatalf("dummy %q not recognised", n)
			}
		}
	}
	for _, n := range []string{"IMG_0001.jpg", "~$Έγγραφο.docx", "!important.tmp", "notes.tmp", "a~z.tmpx", "~z.tmp", "!G1~z.tmp"} {
		if IsScrubDummy(n) {
			t.Fatalf("%q taken for a dummy", n)
		}
	}
	f, root, _ := newTestLF(t, map[string][]byte{"a.jpg": lfRand(1000)})
	d1, d2 := scrubName(0), scrubNameLen(2, 40)
	lfTree(t, root, map[string][]byte{
		d1:                       nil,
		"sub/" + d2:              nil,
		"sub/" + scrubName(3):    []byte("not empty: not ours"),
		LFBoxName + "/" + d1:     nil, // inside the vault: never touched by this
		"keep/" + "!readme.tmp":  nil,
		"keep/" + "~$lock.docx":  nil,
		"keep/" + "κανονικό.txt": []byte("x"),
	})
	rep, err := f.Lock(context.Background(), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(rep.Locked, pathsOf(rep.Postponed)...) {
		if IsScrubDummy(filepath.Base(p)) && filepath.Base(p) != scrubName(3) {
			t.Fatalf("a dummy was treated as a user file: %s", p)
		}
	}
	for _, rel := range lfPlainFiles(t, root) {
		if b := filepath.Base(rel); b == d1 || b == d2 {
			t.Fatalf("dummy %s left", rel)
		}
	}
	if _, err := os.Stat(filepath.Join(LFBox(root), d1)); err != nil {
		t.Fatal("a file inside the vault was removed")
	}
	// startup cleanup without keys
	lfTree(t, root, map[string][]byte{"x/" + scrubNameLen(1, 20): nil})
	if n := LFCleanDummies(root); n != 1 {
		t.Fatalf("cleaned %d", n)
	}
}

func pathsOf(l []LFSkip) []string {
	var out []string
	for _, s := range l {
		out = append(out, s.Path)
	}
	return out
}

// QA #9: Restore no longer reads every file twice nor rewrites the fingerprint index
// per file: restoring is not slower than locking.
func TestQALFRestoreNotSlower(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 300; i++ {
		files[fmt.Sprintf("%d/IMG_%04d.jpg", i/50, i)] = lfRand(8<<10 + i)
	}
	f, _, _ := newTestLF(t, files)
	t0 := time.Now()
	if _, err := f.Lock(context.Background(), LockOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	lock := time.Since(t0)
	t0 = time.Now()
	rep, err := f.Restore(context.Background(), nil)
	restore := time.Since(t0)
	if err != nil || !rep.Done || len(rep.Restored) != 300 {
		t.Fatalf("%+v %v", rep, err)
	}
	t.Logf("lock %v, restore %v", lock, restore)
	if restore > lock+2*time.Second {
		t.Fatalf("restore %v vs lock %v", restore, lock)
	}
}

// ---- images (QA, ported) ----

func lfqaPNG(w, h uint32, depth, ct byte, bpp, rows int) []byte {
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr, w)
	binary.BigEndian.PutUint32(ihdr[4:], h)
	ihdr[8], ihdr[9] = depth, ct
	sec23PNGChunk(&b, "IHDR", ihdr)
	var z bytes.Buffer
	zw, _ := zlibWriter(&z)
	row := make([]byte, 1+int(w)*bpp)
	for i := 0; i < rows; i++ {
		zw.Write(row)
	}
	zw.Close()
	sec23PNGChunk(&b, "IDAT", z.Bytes())
	sec23PNGChunk(&b, "IEND", nil)
	return b.Bytes()
}

// lfqaProgJPEG: only the headers of a progressive w×h JPEG, 3 components 1×1.
func lfqaProgJPEG(w, h uint16) []byte {
	var b bytes.Buffer
	b.Write([]byte{0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00})
	b.Write(bytes.Repeat([]byte{1}, 64))
	b.Write([]byte{0xFF, 0xC2, 0x00, 0x11, 0x08, byte(h >> 8), byte(h), byte(w >> 8), byte(w), 0x03, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0})
	dht := append(append([]byte{0x00}, append([]byte{1}, make([]byte, 15)...)...), 0)
	b.Write([]byte{0xFF, 0xC4, 0, byte(2 + len(dht))})
	b.Write(dht)
	b.Write([]byte{0xFF, 0xDA, 0x00, 0x0C, 0x03, 1, 0x00, 2, 0x00, 3, 0x00, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9})
	return b.Bytes()
}

func TestQAImageBombs(t *testing.T) {
	for _, c := range []struct {
		name  string
		b     []byte
		limit uint64
	}{
		{"65535² PNG header", lfqaPNG(65535, 65535, 8, 6, 4, 0), 16 << 20},
		{"progressive JPEG 4000² headers only", lfqaProgJPEG(4000, 4000), 8 * 16e6},
		{"progressive JPEG 8000²", lfqaProgJPEG(8000, 8000), 64 << 20},
		{"16-bit PNG 7000² header", lfqaPNG(7000, 7000, 16, 6, 8, 0), 64 << 20},
		{"16-bit PNG 5600² zeros", lfqaPNG(5600, 5600, 16, 6, 8, 5600), 600 << 20},
	} {
		n := allocated(func() {
			if img, err := DecodeImage(c.b); err == nil {
				ZeroImage(img)
			}
			MakeThumb(c.b, LFThumbSize)
		})
		t.Logf("%s (%d B): %d MB", c.name, len(c.b), n>>20)
		if n > c.limit {
			t.Errorf("%s: %d-byte input allocated %d MB", c.name, len(c.b), n>>20)
		}
	}
}

// fix25 #2: the thumbnail path has a TIGHTER amplification budget than the viewer
// (maxThumbAmplify, a quarter of maxAmplify). DecodeImage and MakeThumb are two decodes
// of the same bytes, each one was allowed 64 MiB + 64 × the file size, and a 59-byte
// "progressive JPEG" made them allocate 97 MB in all — for a thumbnail of 192 px.
// Tightening the thumbnail's fixed term was chosen over widening the test's limit: it
// costs nothing for a real photo (a JPEG holds about 0,3 bytes per pixel and costs
// about 3, so the 64 × file size term is ~20 × its cost and is what decides), and it
// halves what the pair can be made to allocate.
func TestFix25ThumbBudgetTighterThanViewer(t *testing.T) {
	bomb := lfqaProgJPEG(2048, 1664) // headers only: claims 3,4 MP, costs 48 MB
	in, err := ImageHeader(bomb)
	if err != nil || in.Cost < maxThumbAmplify {
		t.Fatalf("header %+v %v", in, err)
	}
	const tooBig = "πολύ μεγάλη" // the budget's own refusal, before anything is allocated
	if _, err := MakeThumb(bomb, LFThumbSize); err == nil || !strings.Contains(err.Error(), tooBig) {
		t.Fatalf("the thumbnail path did not refuse the budget: %v", err)
	}
	// the viewer's own budget is unchanged: the user asked for this one picture, so it
	// gets past the budget and fails only on the broken data that follows the headers
	if _, _, err := decodeImage(bomb, maxDecodeBytes, 0, maxAmplify); err == nil || strings.Contains(err.Error(), tooBig) {
		t.Fatalf("the viewer's budget changed: %v", err)
	}
	// the pair together stays well under what the fuzz target allows
	n := allocated(func() {
		if img, e := DecodeImage(bomb); e == nil {
			ZeroImage(img)
		}
		MakeThumb(bomb, LFThumbSize)
	})
	if limit := uint64(80<<20) + uint64(len(bomb))*64; n > limit {
		t.Fatalf("allocated %d MB, limit %d MB", n>>20, limit>>20)
	}
	// a real photo still gets its thumbnail: 64 × its size covers it many times over
	img := image.NewYCbCr(image.Rect(0, 0, 3000, 2000), image.YCbCrSubsampleRatio444)
	for i := range img.Y {
		img.Y[i] = byte(i * 31)
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 20}); err != nil {
		t.Fatal(err)
	}
	ph, err := ImageHeader(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if ph.Cost < maxThumbAmplify {
		t.Fatalf("a photo cheaper than the fixed term proves nothing: %+v (%d bytes)", ph, buf.Len())
	}
	if _, err := MakeThumb(buf.Bytes(), LFThumbSize); err != nil {
		t.Fatalf("a real %d-byte photo got no thumbnail: %v", buf.Len(), err)
	}
}

// ---- fuzz (QA, ported) ----

var lfqaShared struct {
	once sync.Once
	f    *LockedFolder
}

func lfqaFolder(tb testing.TB) *LockedFolder {
	lfqaShared.once.Do(func() {
		root, _ := os.MkdirTemp("", "qalf")
		f, err := CreateLockedFolder(root, lfqaPw, cvFast)
		if err != nil {
			panic(err)
		}
		lfqaShared.f = f
	})
	return lfqaShared.f
}

// The journal is authenticated: raw bytes must fail cleanly, and an authenticated
// journal naming paths outside the folder must never act on them.
func FuzzQALFJournal(f *testing.F) {
	f.Add([]byte(`{"version":1,"started":1,"ents":[{"s":"../../x","i":"AAAA","v":true,"fi":1}]}`), false)
	f.Add([]byte("ZZLJ\x00\x00"), true)
	outside := filepath.Join(f.TempDir(), "outside.jpg")
	f.Fuzz(func(t *testing.T, b []byte, raw bool) {
		lf := lfqaFolder(t)
		os.WriteFile(outside, []byte("keep"), 0o600)
		if raw {
			os.WriteFile(lf.journalPath(), b, 0o600)
		} else {
			sealed, _ := cvSeal32(lf.jAEAD, lfJournalMag, lf.V.vid, b)
			os.WriteFile(lf.journalPath(), sealed, 0o600)
		}
		lf.loadJournal()
		lf.dropJournal()
		if _, err := os.Stat(outside); err != nil {
			t.Fatal("a file outside the folder was touched")
		}
	})
}

func FuzzQALFThumbsCache(f *testing.F) {
	f.Add([]byte{0, 0, 0, 5, 1, 2, 3, 4, 5}, []byte("file\x00jpeg"), uint8(0))
	f.Fuzz(func(t *testing.T, raw, pt []byte, mode uint8) {
		lf := lfqaFolder(t)
		var file []byte
		rec, _ := cvSeal32(lf.tAEAD, lfThumbMagic, lf.V.vid, pt)
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(rec)))
		switch mode % 3 {
		case 0:
			file = raw
		case 1:
			file = append(append(append([]byte{}, raw...), n[:]...), rec...)
		case 2:
			file = append(append(n[:], rec...), raw...)
		}
		os.WriteFile(lf.thumbs.path(), file, 0o600)
		lf.thumbs.forget()
		lf.thumbs.get("x")
		lf.thumbs.compact(map[string]bool{"file": true})
	})
}

func lfqaSeeds(f *testing.F) {
	img := image.NewNRGBA(image.Rect(0, 0, 40, 30))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	f.Add(b.Bytes())
	b.Reset()
	jpeg.Encode(&b, img, nil)
	f.Add(b.Bytes())
	f.Add(lfqaProgJPEG(300, 200))
	f.Add(lfqaPNG(64, 64, 16, 6, 8, 64))
	f.Add([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"))
}

// No input makes the decoders allocate more than 64 MiB + 64 × its size.
func FuzzQALFDecodeAlloc(f *testing.F) {
	lfqaSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		limit := uint64(80<<20) + uint64(len(b))*64
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		if img, err := DecodeImage(b); err == nil {
			ZeroImage(img)
		}
		MakeThumb(b, LFThumbSize)
		runtime.ReadMemStats(&m1)
		if d := m1.TotalAlloc - m0.TotalAlloc; d > limit {
			t.Fatalf("%d-byte input allocated %d MB", len(b), d>>20)
		}
	})
}

func zlibWriter(w *bytes.Buffer) (*zlib.Writer, error) {
	return zlib.NewWriterLevel(w, zlib.BestCompression)
}

// A restore killed after a file was back but before its copy was removed: the next
// lock shreds the plaintext and keeps the one copy (no duplicate).
func TestQALFRestoredNotDuplicated(t *testing.T) {
	files := map[string][]byte{"α/φ.jpg": lfRand(9000), "β.jpg": lfRand(7000)}
	f, root, _ := newTestLF(t, files)
	if _, err := f.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	lfTree(t, root, map[string][]byte{"α/φ.jpg": files["α/φ.jpg"], "β.jpg": lfRand(7000)}) // β: same name, other content
	rep, err := f.Lock(context.Background(), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(lfPaths(f), ","); got != "α/φ.jpg,β (2).jpg,β.jpg" || len(lfPlainFiles(t, root)) != 0 {
		t.Fatalf("vault %s, plaintext %v, report %+v", got, lfPlainFiles(t, root), rep)
	}
}

// lfqaInvariant installs a check run just before every overwrite of an original: the
// journal ON THE DISK records it as verified with its identity, and its copy is on the
// disk, in the vault, and holds exactly the original's content.
func lfqaInvariant(t *testing.T) *int {
	n := new(int)
	lfBeforeShred = func(f *LockedFolder, src string) {
		*n++
		j, err := f.loadJournal()
		if err != nil || j == nil {
			t.Errorf("%s: overwrite with no journal on the disk (%v)", src, err)
			return
		}
		vol, id := lfIdentityOf(src)
		for _, e := range j.Ents {
			if f.abs(e.Src) != src {
				continue
			}
			if !e.Verified || e.FID == 0 || e.Vol != vol || e.FID != id {
				t.Errorf("%s: journal record %+v does not cover the overwrite (identity %d/%d)", src, e, vol, id)
			}
			raw, _ := cvB32.DecodeString(e.ID)
			r, err := f.V.rec(cvRel(raw))
			if err != nil {
				t.Errorf("%s: copy not in the vault", src)
				return
			}
			if _, err := os.Stat(filepath.Join(f.V.Dir, filepath.FromSlash(r.File))); err != nil {
				t.Errorf("%s: copy not on the disk", src)
			}
			if same, err := f.sameAsDisk(r, src); !same && !e.Prior {
				// a half-overwritten original being finished has no matching copy by design
				if !lfSameID(src, e) {
					t.Errorf("%s: copy differs from the original (%v)", src, err)
				}
			}
			return
		}
		t.Errorf("%s: overwrite not recorded in the journal on the disk", src)
	}
	t.Cleanup(func() { lfBeforeShred = nil })
	return n
}

// The found bug: a crash after the copies were written (journal: not verified yet),
// then a crash in the middle of the overwrite done by the resume of the next run. The
// third run must keep the real copy and never import the half-overwritten bytes.
func TestQALFResumeShredCrash(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 6; i++ {
		files[fmt.Sprintf("δ/φ%d.jpg", i)] = lfRand(30_000 + i*1000)
	}
	f, root, pw := newTestLF(t, files)
	n := lfqaInvariant(t)
	lfCrash(t, f, func(crash func()) { lfAfterWrite = func(string, string) { crash() } }) // 1st copy written, killed
	f.Close()
	g, err := OpenLockedFolder(context.Background(), root, pw)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { // 2nd run: its resume is killed between two overwrite passes
		defer close(done)
		afterPassHook = func(pass int, _ *os.File) {
			if pass == 1 {
				runtime.Goexit()
			}
		}
		g.Lock(context.Background(), LockOptions{})
	}()
	<-done
	afterPassHook = nil
	g.Close()
	h, err := OpenLockedFolder(context.Background(), root, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := h.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	v := lfqaVault(t, h)
	for rel, b := range files {
		if ps := v[lfqaHash(b)]; len(ps) != 1 || ps[0] != rel {
			t.Fatalf("%s: in the vault as %v; vault %v", rel, ps, lfPaths(h))
		}
	}
	if len(h.Entries()) != len(files) || len(lfPlainFiles(t, root)) != 0 {
		t.Fatalf("vault %v, plaintext %v", lfPaths(h), lfPlainFiles(t, root))
	}
	if *n == 0 {
		t.Fatal("the invariant check never ran")
	}
}

// The invariant over a normal multi-batch job and a resumed one.
func TestQALFOverwriteInvariant(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 70; i++ {
		files[fmt.Sprintf("%d/φ%02d.jpg", i%4, i)] = lfRand(2000 + i)
	}
	f, root, pw := newTestLF(t, files)
	n := lfqaInvariant(t)
	lfCrash(t, f, func(crash func()) { lfAfterVerify = crash }) // a resume does the first batch
	f.Close()
	g, err := OpenLockedFolder(context.Background(), root, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := g.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	if *n != len(files) || len(g.Entries()) != len(files) || len(lfPlainFiles(t, root)) != 0 {
		t.Fatalf("checked %d overwrites; vault %d; plaintext %v", *n, len(g.Entries()), lfPlainFiles(t, root))
	}
}

// Audit: the vault folder is private (Windows: owner + SYSTEM + Administrators, not
// inherited; here: 0700) on lock and again on open, and a folder other users can read
// is reported.
func TestQALFBoxPrivate(t *testing.T) {
	f, root, pw := newTestLF(t, map[string][]byte{"a.jpg": lfRand(100)})
	f.Close()
	if st, err := os.Stat(LFBox(root)); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("box mode %v %v", st.Mode(), err)
	}
	os.Chmod(LFBox(root), 0o755) // loosened since (or an older build)
	g, err := OpenLockedFolder(context.Background(), root, pw)
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
	if st, _ := os.Stat(LFBox(root)); st.Mode().Perm() != 0o700 {
		t.Fatalf("not private again on open: %v", st.Mode())
	}
	os.Chmod(root, 0o755)
	if w := LFAccessWarning(root); !strings.Contains(w, "Άλλοι χρήστες") {
		t.Fatalf("no warning for a readable folder: %q", w)
	}
	os.Chmod(root, 0o700)
	if w := LFAccessWarning(root); w != "" {
		t.Fatalf("warning for a private folder: %q", w)
	}
}
