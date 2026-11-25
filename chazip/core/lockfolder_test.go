package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// lfTree writes files (relative path -> content) under root.
func lfTree(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for rel, b := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func lfRand(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// lfPlain lists the files under root outside the box (relative, "/").
func lfPlainFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && d.Name() == LFBoxName {
			return fs.SkipDir
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func lfPaths(f *LockedFolder) []string {
	var out []string
	for _, e := range f.Entries() {
		out = append(out, e.Path)
	}
	sort.Strings(out)
	return out
}

func newTestLF(t *testing.T, files map[string][]byte) (*LockedFolder, string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "Εικόνες")
	os.MkdirAll(root, 0o755)
	lfTree(t, root, files)
	pw := cvPw(t)
	f, err := CreateLockedFolder(root, pw, cvFast)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f, root, pw
}

func TestLockFolderRoundTrip(t *testing.T) {
	files := map[string][]byte{
		"Διακοπές 2024/Νάξος/παραλία.jpg": lfRand(70_000),
		"Διακοπές 2024/κενό.txt":          {},
		"μεγάλο.mov":                      lfRand(9<<20 + 123), // several chunks
		"a/b/c/d.png":                     lfRand(5000),
		"desktop.ini":                     []byte("[.ShellClassInfo]"),
		"κατεβαίνει.zip.crdownload":       lfRand(100),
	}
	f, root, pw := newTestLF(t, files)
	rep, err := f.Lock(context.Background(), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Locked) != 4 || len(rep.Failed) != 0 {
		t.Fatalf("report %+v", rep)
	}
	if got := lfPlainFiles(t, root); strings.Join(got, ",") != "desktop.ini,κατεβαίνει.zip.crdownload" {
		t.Fatalf("plaintext left: %v", got)
	}
	if len(rep.Postponed) != 1 || rep.Postponed[0].Reason != LFReasonDownloading {
		t.Fatalf("postponed %+v", rep.Postponed)
	}
	if _, err := os.Stat(filepath.Join(root, "Διακοπές 2024")); !os.IsNotExist(err) {
		t.Fatal("emptied folder (its name tells what was there) not removed")
	}
	want := []string{"a/b/c/d.png", "μεγάλο.mov", "Διακοπές 2024/κενό.txt", "Διακοπές 2024/Νάξος/παραλία.jpg"}
	sort.Strings(want)
	if got := lfPaths(f); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("entries %v", got)
	}
	// no plaintext name inside the box
	filepath.WalkDir(LFBox(root), func(p string, d fs.DirEntry, err error) error {
		if strings.Contains(p, "Νάξος") || strings.Contains(p, "μεγάλο") {
			t.Errorf("name leaked: %s", p)
		}
		return nil
	})
	f.Close()
	if LFUnfinished(root) {
		t.Fatal("journal left behind")
	}

	// unlock again and restore
	f2, err := OpenLockedFolder(context.Background(), root, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	need, total, _ := f2.RestoreSpace()
	if total != int64(9<<20+123+70_000+5000) || need < 9<<20 {
		t.Fatalf("space need=%d total=%d", need, total)
	}
	os.WriteFile(filepath.Join(root, "a.txt"), []byte("new"), 0o644) // unrelated plaintext stays
	rr, err := f2.Restore(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rr.Done || len(rr.Restored) != 4 || len(rr.Renamed) != 0 {
		t.Fatalf("restore %+v", rr)
	}
	for rel, b := range files {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("%s not restored (%v)", rel, err)
		}
	}
	if _, err := os.Stat(LFBox(root)); !os.IsNotExist(err) {
		t.Fatal("box not removed after a full restore")
	}
	if IsLockedFolder(root) {
		t.Fatal("still a locked folder")
	}
}

func TestLockFolderWrongPassword(t *testing.T) {
	f, root, _ := newTestLF(t, map[string][]byte{"x.jpg": lfRand(10)})
	f.Close()
	if _, err := OpenLockedFolder(context.Background(), root, "λάθος κωδικός αλλά μακρύς"); !errors.Is(err, ErrCVWrongPassword) {
		t.Fatalf("got %v", err)
	}
	if _, err := CreateLockedFolder(root, cvPw(t), cvFast); !errors.Is(err, ErrLFExists) {
		t.Fatalf("second create: %v", err)
	}
}

func TestLockFolderVerifyBeforeShred(t *testing.T) {
	good, bad := lfRand(20_000), lfRand(30_000)
	f, root, _ := newTestLF(t, map[string][]byte{"good.jpg": good, "bad.jpg": bad})
	lfAfterWrite = func(src, zzc string) {
		if filepath.Base(src) != "bad.jpg" {
			return
		}
		b, _ := os.ReadFile(zzc)
		b[len(b)/2] ^= 0x40 // a corrupt vault write
		os.WriteFile(zzc, b, 0o600)
	}
	defer func() { lfAfterWrite = nil }()
	rep, err := f.Lock(context.Background(), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Locked) != 1 || len(rep.Failed) != 1 || filepath.Base(rep.Failed[0].Path) != "bad.jpg" {
		t.Fatalf("%+v", rep)
	}
	if b, err := os.ReadFile(filepath.Join(root, "bad.jpg")); err != nil || !bytes.Equal(b, bad) {
		t.Fatal("the original of a copy that did not verify was touched")
	}
	if got := lfPaths(f); strings.Join(got, ",") != "good.jpg" {
		t.Fatalf("the corrupt copy stayed in the vault: %v", got)
	}
	lfAfterWrite = nil
	if rep, err := f.Lock(context.Background(), LockOptions{}); err != nil || len(rep.Locked) != 1 {
		t.Fatalf("retry: %+v %v", rep, err)
	}
	if len(lfPlainFiles(t, root)) != 0 {
		t.Fatal("not locked on retry")
	}
}

// lfCrash runs Lock and kills the job (runtime.Goexit: deferred unlocks run, nothing
// else of the job does) when hook says so.
func lfCrash(t *testing.T, f *LockedFolder, setHook func(crash func())) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		setHook(runtime.Goexit)
		f.Lock(context.Background(), LockOptions{})
	}()
	<-done
	lfAfterWrite, lfAfterVerify = nil, nil
}

func TestLockFolderJournalResume(t *testing.T) {
	for _, stage := range []string{"after-write", "after-verify"} {
		t.Run(stage, func(t *testing.T) {
			files := map[string][]byte{}
			for i := range 5 {
				files[string(rune('a'+i))+"/φωτό.jpg"] = lfRand(1000 * (i + 1))
			}
			f, root, pw := newTestLF(t, files)
			n := 0
			lfCrash(t, f, func(crash func()) {
				if stage == "after-write" {
					lfAfterWrite = func(string, string) {
						if n++; n == 3 {
							crash()
						}
					}
				} else {
					lfAfterVerify = crash
				}
			})
			if !LFUnfinished(root) {
				t.Fatal("no journal after the crash")
			}
			if len(lfPlainFiles(t, root)) != 5 {
				t.Fatal("an original was destroyed before the crash")
			}
			f.Close()
			f2, err := OpenLockedFolder(context.Background(), root, pw)
			if err != nil {
				t.Fatal(err)
			}
			defer f2.Close()
			rep, err := f2.Lock(context.Background(), LockOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Locked) != 5 || len(lfPlainFiles(t, root)) != 0 || LFUnfinished(root) {
				t.Fatalf("resume: %+v plain=%v", rep, lfPlainFiles(t, root))
			}
			if got := lfPaths(f2); len(got) != 5 {
				t.Fatalf("duplicates or losses: %v", got)
			}
			for rel, b := range files {
				for _, e := range f2.Entries() {
					if e.Path == rel {
						got, _, err := f2.ReadAll(context.Background(), e.File, 1<<20)
						if err != nil || !bytes.Equal(got, b) {
							t.Fatalf("%s: %v", rel, err)
						}
					}
				}
			}
		})
	}
}

func TestLockFolderPostponesBusyAndGrowing(t *testing.T) {
	f, root, _ := newTestLF(t, map[string][]byte{"open.docx": lfRand(100), "growing.mp4": lfRand(100), "old.jpg": lfRand(100)})
	inUse := func(p string) bool { return filepath.Base(p) == "open.docx" }
	stab := NewLFStability()
	now := time.Now()
	clock := func() time.Time { return now }
	opt := LockOptions{Quiet: time.Minute, Stability: stab, InUse: inUse, Now: clock}
	rep, err := f.Lock(context.Background(), opt)
	if err != nil || len(rep.Locked) != 0 || len(rep.Postponed) != 3 {
		t.Fatalf("first sight: %+v %v", rep, err)
	}
	// growing.mp4 grows; a minute passes
	fh, _ := os.OpenFile(filepath.Join(root, "growing.mp4"), os.O_APPEND|os.O_WRONLY, 0)
	fh.Write(lfRand(50))
	fh.Close()
	now = now.Add(61 * time.Second)
	rep, err = f.Lock(context.Background(), opt)
	if err != nil || strings.Join(lfPaths(f), ",") != "old.jpg" {
		t.Fatalf("after a minute: %+v %v %v", rep, err, lfPaths(f))
	}
	reasons := map[string]string{}
	for _, p := range rep.Postponed {
		reasons[filepath.Base(p.Path)] = p.Reason
	}
	if reasons["growing.mp4"] != LFReasonChanging || reasons["open.docx"] != LFReasonInUse {
		t.Fatalf("reasons %v", reasons)
	}
	now = now.Add(61 * time.Second)
	if _, err := f.Lock(context.Background(), opt); err != nil || strings.Join(lfPaths(f), ",") != "growing.mp4,old.jpg" {
		t.Fatalf("stable now: %v %v", err, lfPaths(f))
	}
	if _, err := os.Stat(filepath.Join(root, "open.docx")); err != nil {
		t.Fatal("a file in use was touched")
	}
	// mtime-based quiet (no tracker): a fresh file waits
	lfTree(t, root, map[string][]byte{"fresh.pdf": lfRand(10)})
	if rep, _ := f.Lock(context.Background(), LockOptions{Quiet: time.Hour}); len(rep.Locked) != 0 {
		t.Fatal("fresh file locked before the quiet period")
	}
}

func TestLockFolderCancelConsistent(t *testing.T) {
	files := map[string][]byte{}
	for i := range 40 { // more than one batch
		files[fmt.Sprintf("dir%d/φ%02d.jpg", i%3, i)] = lfRand(3000 + i)
	}
	f, root, _ := newTestLF(t, files)
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	lfAfterWrite = func(string, string) {
		if n++; n == 40-3 { // inside the second batch
			cancel()
		}
	}
	defer func() { lfAfterWrite = nil }()
	_, err := f.Lock(ctx, LockOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	lfAfterWrite = nil
	if LFUnfinished(root) {
		t.Fatal("journal left after a cancel")
	}
	plain := map[string]bool{}
	for _, p := range lfPlainFiles(t, root) {
		plain[p] = true
	}
	inVault := map[string]bool{}
	for _, e := range f.Entries() {
		inVault[e.Path] = true
		got, _, err := f.ReadAll(context.Background(), e.File, 1<<20)
		if err != nil || !bytes.Equal(got, files[e.Path]) {
			t.Fatalf("%s: %v", e.Path, err)
		}
	}
	for rel, b := range files {
		if plain[rel] == inVault[rel] {
			t.Fatalf("%s: plaintext=%v vault=%v (must be exactly one)", rel, plain[rel], inVault[rel])
		}
		if plain[rel] {
			if got, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))); !bytes.Equal(got, b) {
				t.Fatalf("%s damaged", rel)
			}
		}
	}
	if len(inVault) != 32 {
		t.Fatalf("first batch should be complete, got %d", len(inVault))
	}
	if _, err := f.Lock(context.Background(), LockOptions{}); err != nil || len(lfPlainFiles(t, root)) != 0 || len(f.Entries()) != 40 {
		t.Fatalf("finish after cancel: %v", err)
	}
}

func TestLockFolderSurvey(t *testing.T) {
	root := t.TempDir()
	lfTree(t, root, map[string][]byte{"a.jpg": lfRand(10), "b/c.png": lfRand(30), "x.part": nil, "Thumbs.db": nil, "old.zzip": nil})
	os.Symlink(filepath.Join(root, "a.jpg"), filepath.Join(root, "link.jpg"))
	s, err := SurveyFolder(context.Background(), root)
	if err != nil || s.Files != 2 || s.Bytes != 40 || s.Largest != 30 || len(s.Skipped) != 3 {
		t.Fatalf("%+v %v", s, err)
	}
}

func lfTestImage(w, h int) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.NRGBA{uint8(x), uint8(y), 0x80, 0xFF})
		}
	}
	img.Set(0, 0, color.NRGBA{0xFF, 0, 0, 0xFF}) // a red corner, top left
	return img
}

func TestThumbnailsInMemory(t *testing.T) {
	var jb, pb bytes.Buffer
	jpeg.Encode(&jb, lfTestImage(400, 300), &jpeg.Options{Quality: 90})
	png.Encode(&pb, lfTestImage(120, 500))
	for name, data := range map[string][]byte{"jpeg": jb.Bytes(), "png": pb.Bytes()} {
		th, err := MakeThumb(data, LFThumbSize)
		if err != nil {
			t.Fatal(name, err)
		}
		c, err := jpeg.DecodeConfig(bytes.NewReader(th))
		if err != nil || max(c.Width, c.Height) != LFThumbSize {
			t.Fatalf("%s: %+v %v", name, c, err)
		}
	}
	if _, err := MakeThumb([]byte("not an image"), 100); err == nil {
		t.Fatal("garbage accepted")
	}

	f, root, pw := newTestLF(t, map[string][]byte{"p.jpg": jb.Bytes(), "q.png": pb.Bytes(), "v.mp4": lfRand(100)})
	if _, err := f.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.Entries() {
		_, err := f.Thumb(context.Background(), e)
		if (err == nil) == strings.HasSuffix(e.Path, ".mp4") {
			t.Fatalf("%s: %v", e.Path, err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(LFBox(root), lfThumbsName))
	if len(raw) == 0 || bytes.Contains(raw, []byte("\xFF\xD8\xFF")) || bytes.Contains(raw, []byte("p.jpg")) {
		t.Fatal("thumbnail cache missing or not encrypted")
	}
	f.Close()
	f2, err := OpenLockedFolder(context.Background(), root, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	for _, e := range f2.Entries() {
		if !strings.HasSuffix(e.Path, ".mp4") {
			if _, ok := f2.thumbs.get(e.File); !ok {
				t.Fatalf("%s not cached across unlocks", e.Path)
			}
		}
	}
	if err := f2.CompactThumbs(); err != nil {
		t.Fatal(err)
	}
}

// lfExifJPEG inserts an APP1 Exif segment with an orientation into a JPEG.
func lfExifJPEG(t *testing.T, img image.Image, orient uint16, bo binary.ByteOrder) []byte {
	var jb bytes.Buffer
	if err := jpeg.Encode(&jb, img, nil); err != nil {
		t.Fatal(err)
	}
	var tf bytes.Buffer
	if bo == binary.LittleEndian {
		tf.WriteString("II")
	} else {
		tf.WriteString("MM")
	}
	binary.Write(&tf, bo, uint16(42))
	binary.Write(&tf, bo, uint32(8))
	binary.Write(&tf, bo, uint16(1))      // one entry
	binary.Write(&tf, bo, uint16(0x0112)) // Orientation
	binary.Write(&tf, bo, uint16(3))      // SHORT
	binary.Write(&tf, bo, uint32(1))
	binary.Write(&tf, bo, orient)
	binary.Write(&tf, bo, uint16(0))
	binary.Write(&tf, bo, uint32(0)) // no IFD1
	seg := append([]byte("Exif\x00\x00"), tf.Bytes()...)
	out := []byte{0xFF, 0xD8, 0xFF, 0xE1, byte((len(seg) + 2) >> 8), byte(len(seg) + 2)}
	out = append(out, seg...)
	return append(out, jb.Bytes()[2:]...)
}

func TestExifOrientation(t *testing.T) {
	img := lfTestImage(64, 32)
	for _, bo := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for o := uint16(1); o <= 8; o++ {
			data := lfExifJPEG(t, img, o, bo)
			if got := ExifOrientation(data); got != int(o) {
				t.Fatalf("%v orientation %d read as %d", bo, o, got)
			}
			m, err := DecodeImage(data)
			if err != nil {
				t.Fatal(err)
			}
			w, h := m.Bounds().Dx(), m.Bounds().Dy()
			if (o >= 5) != (w == 32 && h == 64) {
				t.Fatalf("orientation %d: %dx%d", o, w, h)
			}
		}
	}
	// 6 = turn 90° clockwise: the red top-left corner ends top-right
	m := Orient(img, 6)
	r, g, _, _ := m.At(m.Bounds().Dx()-1, 0).RGBA()
	if r>>8 < 0xC0 || g>>8 > 0x40 {
		t.Fatalf("rotation wrong: %v", m.At(m.Bounds().Dx()-1, 0))
	}
	if ExifOrientation([]byte("\xFF\xD8\xFF\xE1\x00")) != 1 || ExifOrientation(nil) != 1 {
		t.Fatal("garbage")
	}
}

func TestLFExportsRelock(t *testing.T) {
	f, root, _ := newTestLF(t, map[string][]byte{"άλμπουμ/a.jpg": lfRand(5000), "b.jpg": lfRand(6000)})
	if _, err := f.Lock(context.Background(), LockOptions{}); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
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
	edited := filepath.Join(out, "άλμπουμ", "a.jpg")
	os.WriteFile(edited, []byte("επεξεργασμένη"), 0o644)
	done, kept := ex.Relock(context.Background(), func(string) *LockedFolder { return f })
	if done != 2 || len(kept) != 0 || len(ex.Pending()) != 0 {
		t.Fatalf("done=%d kept=%v", done, kept)
	}
	for _, p := range written {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still on the disk", p)
		}
	}
	if got := strings.Join(lfPaths(f), ","); got != "b.jpg,άλμπουμ/a (2).jpg,άλμπουμ/a.jpg" {
		t.Fatalf("entries %s", got)
	}
}
