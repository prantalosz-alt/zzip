package main

import (
	"bytes"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"chazip/core"
)

func TestScan(t *testing.T) {
	home := t.TempDir()
	docs := filepath.Join(home, "Documents")
	for _, f := range []string{
		"Documents/a.docx", "Documents/sub/b.XLSX", "Documents/c.pdf", "Documents/c.pdf.zzip",
		"Documents/~$a.docx", "Documents/photo.jpg", "Documents/node_modules/x.pdf",
		"Desktop/d.doc", "AppData/e.pdf",
	} {
		p := filepath.Join(home, filepath.FromSlash(f))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	env := map[string]string{"USERPROFILE": home, "APPDATA": filepath.Join(home, "AppData")}
	roots := defaultScanRoots(func(k string) string { return env[k] }, []cloudTarget{{"OneDrive", docs}})
	if len(roots) != 2 {
		t.Fatalf("roots %v", roots)
	}
	ign := ignorePath(func(k string) string { return env[k] })
	addIgnore(ign, []string{filepath.Join(docs, "c.pdf")})
	got := scanRootsOpt(roots, loadIgnore(ign), nil, scanOptions{Docs: true, Photos: true})
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
}

func TestScanFolderAll(t *testing.T) {
	d := t.TempDir()
	for _, f := range []string{"a.jpg", "b/c.pdf", "b/c.pdf.zzip", "~$x.docx", "Zzip.exe", "System Volume Information/z"} {
		p := filepath.Join(d, filepath.FromSlash(f))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	if got := scanFolderAll(d, nil); len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

func scanTestJPEG(t *testing.T, w, h int, pad int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil); err != nil {
		t.Fatal(err)
	}
	// pad inside a COM segment so the file passes the 20 KB minimum
	out := append([]byte{}, b.Bytes()[:2]...)
	for pad > 0 {
		n := min(pad, 60000)
		out = append(out, 0xFF, 0xFE, byte((n+2)>>8), byte(n+2))
		out = append(out, make([]byte, n)...)
		pad -= n
	}
	return append(out, b.Bytes()[2:]...)
}

func TestScanPhotos(t *testing.T) {
	home := t.TempDir()
	big := scanTestJPEG(t, 640, 480, 30<<10)
	icon := scanTestJPEG(t, 64, 64, 30<<10)
	files := map[string][]byte{
		"Pictures/Διακοπές/a.jpg":             big,
		"Pictures/b.HEIC":                     make([]byte, 40<<10),
		"Pictures/raw/c.CR3":                  make([]byte, 40<<10),
		"Pictures/tiny.png":                   make([]byte, 500),     // under 20 KB
		"Pictures/icon.jpg":                   icon,                  // 64×64
		"Pictures/SteamLibrary/shot.jpg":      big,                   // a game install root
		"Documents/proj/site-packages/bg.png": make([]byte, 40<<10),  // app assets
		"Documents/proj/site-packages/r.docx": []byte("x"),           // documents there still count
		"Videos/v.mp4":                        make([]byte, 100<<10), // videos: off by default
		"Downloads/Cache2/x.webp":             make([]byte, 40<<10),
		"Downloads/partial.jpg":               make([]byte, 40<<10), // header unreadable: kept
	}
	for f, b := range files {
		p := filepath.Join(home, filepath.FromSlash(f))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, b, 0o644)
	}
	env := map[string]string{"USERPROFILE": home}
	roots := defaultScanRoots(func(k string) string { return env[k] }, nil)
	if len(roots) != 4 {
		t.Fatalf("roots %v", roots)
	}
	names := func(fs []finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, filepath.Base(f.Path)+":"+f.Kind)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	got := names(scanRootsOpt(roots, nil, nil, scanOptions{Docs: true, Photos: true}))
	if want := "a.jpg:Φωτογραφία,b.HEIC:Φωτογραφία,c.CR3:Φωτογραφία,partial.jpg:Φωτογραφία,r.docx:Word"; got != want {
		t.Fatalf("default:\n got %s\nwant %s", got, want)
	}
	got = names(scanRootsOpt(roots, nil, nil, scanOptions{Videos: true}))
	if got != "v.mp4:Βίντεο" {
		t.Fatalf("videos only: %s", got)
	}
	got = names(scanRootsOpt(roots, nil, nil, scanOptions{Docs: true}))
	if got != "r.docx:Word" {
		t.Fatalf("docs only: %s", got)
	}
}

// Sec23 #9: «lock everything in this folder» never takes a locked folder's vault, and
// never follows or takes links.
func TestSec23ScanFolderAllSkipsVaultAndLinks(t *testing.T) {
	d := t.TempDir()
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "elsewhere.pdf"), []byte("x"), 0o644)
	for _, f := range []string{"a.jpg", ".zzipvault/vault/d/ab/X.zzc", ".zzipvault/vault/vault.json", "sub/.ZZIPVAULT/journal.zzj"} {
		p := filepath.Join(d, filepath.FromSlash(f))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	if err := os.Symlink(other, filepath.Join(d, "link-dir")); err != nil {
		t.Skip("no symlinks:", err)
	}
	os.Symlink(filepath.Join(other, "elsewhere.pdf"), filepath.Join(d, "link.pdf"))
	got := scanFolderAll(d, nil)
	if len(got) != 1 || filepath.Base(got[0].Path) != "a.jpg" {
		t.Fatalf("%+v", got)
	}
}

func qaScanPNG(w, h, size int) []byte {
	var b bytes.Buffer
	png.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)))
	out := b.Bytes()
	if len(out) < size {
		out = append(out, make([]byte, size-len(out))...)
	}
	return out
}

func qaScanJPEG(w, h, size int) []byte {
	var b bytes.Buffer
	jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), &jpeg.Options{Quality: 50})
	out := b.Bytes()
	if len(out) < size {
		out = append(out, make([]byte, size-len(out))...)
	}
	return out
}

// QA 2.3 #10 (ported): RAW and other formats, the icon rule by both sides or area, and
// generic folder names (Games, Temp, Icons) no longer hide real photos.
func TestQAScanThresholds(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Pictures")
	files := map[string][]byte{
		"size_20479.jpg":                qaScanJPEG(1000, 800, 20479),
		"size_20480.jpg":                qaScanJPEG(1000, 800, 20480),
		"px_199x199.png":                qaScanPNG(199, 199, 30000),
		"px_200x200.png":                qaScanPNG(200, 200, 30000),
		"px_199x5000.png":               qaScanPNG(199, 5000, 30000),
		"px_5000x150_banner.jpg":        qaScanJPEG(5000, 150, 30000),
		"raw.CR2":                       make([]byte, 30000),
		"raw.nef":                       make([]byte, 30000),
		"raw.pef":                       make([]byte, 30000),
		"raw.srw":                       make([]byte, 30000),
		"raw.nrw":                       make([]byte, 30000),
		"raw.rwl":                       make([]byte, 30000),
		"raw.3fr":                       make([]byte, 30000),
		"raw.x3f":                       make([]byte, 30000),
		"photo.jfif":                    qaScanJPEG(1000, 800, 30000),
		"photo.avif":                    make([]byte, 30000),
		"photo.HEIC":                    make([]byte, 30000),
		"damaged.png":                   make([]byte, 30000),
		"Games/screenshot.png":          qaScanPNG(1920, 1080, 30000),
		"Temp/holiday.jpg":              qaScanJPEG(1000, 800, 30000),
		"Icons/logo.png":                qaScanPNG(512, 512, 30000),
		".hidden/x.jpg":                 qaScanJPEG(1000, 800, 30000),
		"AppData/x.jpg":                 qaScanJPEG(1000, 800, 30000),
		"node_modules/x.jpg":            qaScanJPEG(1000, 800, 30000),
		"SteamLibrary/common/x.jpg":     qaScanJPEG(1000, 800, 30000),
		"doc_in_cache/Cache/report.pdf": []byte("%PDF tiny"),
		"~$lock.jpg":                    qaScanJPEG(1000, 800, 30000),
		"Τα Ελληνικά μου/Διακοπές.JPG": qaScanJPEG(1000, 800, 30000),
	}
	for rel, b := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, b, 0o644)
	}
	got := map[string]bool{}
	for _, f := range scanRootsOpt([]string{root}, nil, nil, scanOptions{Docs: true, Photos: true}) {
		rel, _ := filepath.Rel(root, f.Path)
		got[filepath.ToSlash(rel)] = true
	}
	for _, must := range []string{"size_20480.jpg", "px_200x200.png", "px_199x5000.png", "px_5000x150_banner.jpg",
		"raw.CR2", "raw.nef", "raw.pef", "raw.srw", "raw.nrw", "raw.rwl", "raw.3fr", "raw.x3f", "photo.jfif", "photo.avif",
		"photo.HEIC", "damaged.png", "Games/screenshot.png", "Temp/holiday.jpg", "Icons/logo.png",
		"Τα Ελληνικά μου/Διακοπές.JPG", "doc_in_cache/Cache/report.pdf"} {
		if !got[must] {
			t.Errorf("missing %s", must)
		}
	}
	for _, not := range []string{"size_20479.jpg", "px_199x199.png", ".hidden/x.jpg", "AppData/x.jpg", "node_modules/x.jpg",
		"SteamLibrary/common/x.jpg", "~$lock.jpg"} {
		if got[not] {
			t.Errorf("should be skipped: %s", not)
		}
	}
}

// QA 2.3 #10: the header read stops as soon as the header is complete.
func TestQAScanHeaderBytes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.jpg")
	os.WriteFile(p, qaScanJPEG(4000, 3000, 2<<20), 0o644)
	f, _ := os.Open(p)
	defer f.Close()
	cr := &countReader{r: f}
	in, err := core.ReadImageHeader(cr, 256<<10)
	if err != nil || in.Width != 4000 || cr.n > 64<<10 {
		t.Fatalf("%+v %v, read %d bytes", in, err, cr.n)
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// QA 2.3 (ported fuzz): reading a header never allocates much, whatever the bytes.
func FuzzQAImageTooSmall(f *testing.F) {
	f.Add([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00"), 0)
	f.Add([]byte("\xff\xd8\xff\xc0\x00\x11\x08\x00\x10\x00\x10\x03\x01\x11\x00\x02\x11\x00\x03\x11\x00"), 1)
	f.Add([]byte("GIF89a\x10\x00\x10\x00\x00\x00\x00"), 2)
	f.Add([]byte("RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\xff\xff\x00"), 3)
	f.Add([]byte("BM\x00\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00\x10\x00\x00\x00\x10\x00\x00\x00\x01\x00\x18\x00"), 4)
	dir := f.TempDir()
	exts := []string{".png", ".jpg", ".gif", ".webp", ".bmp"}
	f.Fuzz(func(t *testing.T, b []byte, e int) {
		if e < 0 {
			e = -e
		}
		p := filepath.Join(dir, "x"+exts[e%len(exts)])
		os.WriteFile(p, b, 0o600)
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		imageTooSmall(p)
		runtime.ReadMemStats(&m1)
		if d := m1.TotalAlloc - m0.TotalAlloc; d > 32<<20 {
			t.Fatalf("header read of %d bytes allocated %d MB", len(b), d>>20)
		}
	})
}
