package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// encodeRecycleInfo writes a $I file the way Windows does.
func encodeRecycleInfo(ver int, size uint64, ft uint64, path string) []byte {
	u := append(utf16.Encode([]rune(path)), 0)
	var b bytes.Buffer
	le := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	le(uint64(ver))
	le(size)
	le(ft)
	if ver == 1 {
		f := make([]uint16, 260)
		copy(f, u)
		le(f)
	} else {
		le(uint32(len(u)))
		le(u)
	}
	return b.Bytes()
}

// toFiletime is the inverse of filetimeUTC.
func toFiletime(t time.Time) uint64 {
	return uint64(t.Unix()+11644473600)*1e7 + uint64(t.Nanosecond()/100)
}

func TestParseRecycleInfoVersions(t *testing.T) {
	when := time.Date(2026, 11, 20, 17, 55, 1, 1234500, time.UTC)
	for _, ver := range []int{1, 2} {
		path := `C:\Users\Μαρία\Έγγραφα\σημειώσεις 😀.txt`
		info, err := ParseRecycleInfo(encodeRecycleInfo(ver, 12345, toFiletime(when), path))
		if err != nil {
			t.Fatalf("v%d: %v", ver, err)
		}
		if info.Version != ver || info.Size != 12345 || info.Path != path || !info.Deleted.Equal(when) {
			t.Fatalf("v%d: %+v", ver, info)
		}
	}
	if b := encodeRecycleInfo(1, 1, 1, `C:\a`); len(b) != 544 {
		t.Fatalf("v1 is %d bytes, want 544", len(b))
	}
	// a v1 file with trailing bytes and a v2 file with trailing bytes are still read
	b := append(encodeRecycleInfo(2, 7, 0, `D:\x`), 1, 2, 3)
	if info, err := ParseRecycleInfo(b); err != nil || info.Path != `D:\x` || !info.Deleted.IsZero() {
		t.Fatalf("trailing: %+v %v", info, err)
	}
	// a v2 path cut at its first NUL
	b = encodeRecycleInfo(2, 7, 0, "C:\\a\x00b")
	if info, err := ParseRecycleInfo(b); err != nil || info.Path != `C:\a` {
		t.Fatalf("inner NUL: %+v %v", info, err)
	}
}

func TestParseRecycleInfoHostile(t *testing.T) {
	good2 := encodeRecycleInfo(2, 1, 1, `C:\a.txt`)
	setU32 := func(b []byte, at int, v uint32) []byte {
		c := append([]byte(nil), b...)
		binary.LittleEndian.PutUint32(c[at:], v)
		return c
	}
	setU64 := func(b []byte, at int, v uint64) []byte {
		c := append([]byte(nil), b...)
		binary.LittleEndian.PutUint64(c[at:], v)
		return c
	}
	noNul1 := encodeRecycleInfo(1, 1, 1, "")
	for i := 24; i < 544; i += 2 {
		noNul1[i] = 'A'
	}
	cases := map[string][]byte{
		"empty":         nil,
		"short":         good2[:23],
		"header only":   good2[:24],
		"v2 no length":  good2[:27],
		"version 0":     setU64(good2, 0, 0),
		"version 3":     setU64(good2, 0, 3),
		"version huge":  setU64(good2, 0, math.MaxUint64),
		"size > int64":  setU64(good2, 8, math.MaxUint64),
		"v2 n=0":        setU32(good2, 24, 0),
		"v2 n past end": setU32(good2, 24, 100),
		"v2 n huge":     setU32(good2, 24, math.MaxUint32),
		"v2 n > max":    setU32(append(good2, make([]byte, 2*recycleMaxPath+2)...), 24, recycleMaxPath+1),
		"v2 no NUL":     setU32(good2, 24, uint32((len(good2)-28)/2-1)),
		"v2 empty path": encodeRecycleInfo(2, 1, 1, ""),
		"v1 truncated":  encodeRecycleInfo(1, 1, 1, `C:\a`)[:300],
		"v1 no NUL":     noNul1,
		"v1 empty":      encodeRecycleInfo(1, 1, 1, ""),
		"oversized":     append(good2, make([]byte, recycleInfoLimit)...),
	}
	for name, b := range cases {
		if info, err := ParseRecycleInfo(b); !errors.Is(err, ErrRecycleInfo) {
			t.Errorf("%s: accepted %+v", name, info)
		}
	}
	// an odd byte count and unpaired surrogates never panic; surrogates become U+FFFD
	b := encodeRecycleInfo(2, 1, 1, "C:\\x")
	binary.LittleEndian.PutUint16(b[28+6:], 0xD800)
	if info, err := ParseRecycleInfo(b); err != nil || !strings.ContainsRune(info.Path, 0xFFFD) || ValidRestorePath(info.Path) {
		t.Fatalf("surrogate: %+v %v", info, err)
	}
	// FILETIME limits
	if !filetimeUTC(math.MaxUint64).IsZero() || !filetimeUTC(0).IsZero() || filetimeUTC(1).Year() != 1601 {
		t.Fatal("filetime limits")
	}
}

func FuzzParseRecycleInfo(f *testing.F) {
	f.Add(encodeRecycleInfo(1, 10, 133000000000000000, `C:\Users\a\b.txt`))
	f.Add(encodeRecycleInfo(2, 10, 133000000000000000, `C:\Users\a\b.txt`))
	f.Add(encodeRecycleInfo(2, 0, 0, `\\?\C:\x`))
	f.Add([]byte{2, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		info, err := ParseRecycleInfo(b)
		if err != nil {
			return
		}
		if info.Version != 1 && info.Version != 2 || info.Size < 0 || info.Path == "" || strings.ContainsRune(info.Path, 0) {
			t.Fatalf("bad result %+v", info)
		}
		// what was read is written back the same way and reads the same
		again, err := ParseRecycleInfo(encodeRecycleInfo(2, uint64(info.Size), toFiletimeOrZero(info.Deleted), info.Path))
		if err != nil || again.Path != info.Path || again.Size != info.Size || !again.Deleted.Equal(info.Deleted) {
			t.Fatalf("round trip %+v -> %+v %v", info, again, err)
		}
		ValidRestorePath(info.Path) // never panics
	})
}

func toFiletimeOrZero(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return toFiletime(t)
}

func TestValidRestorePath(t *testing.T) {
	ok := []string{`C:\a`, `C:\Users\Μαρία\doc.txt`, `d:\x y\z.tar.gz`, `C:\a\console.txt\b`, `C:\a\COM10`}
	bad := []string{"", `C:`, `C:\`, `\\server\share\a`, `\\?\C:\a`, `\\.\C:\a`, `C:a\b`, `C:/a/b`,
		`C:\a\..\b`, `C:\a\.\b`, `C:\a\\b`, `C:\a\b:stream`, `C:\a\b?`, `C:\a\b*`, `C:\a\<b>`, `C:\a\b"`,
		`C:\a\b|c`, `C:\a\b.`, `C:\a\b `, `C:\a\CON`, `C:\a\nul.txt`, `C:\a\COM1`, `C:\a\lpt9.log`,
		"C:\\a\nb", "C:\\a\x7fb", `1:\a`, `C:\a` + string(rune(0xFFFD))}
	for _, p := range ok {
		if !ValidRestorePath(p) {
			t.Errorf("refused %q", p)
		}
	}
	for _, p := range bad {
		if ValidRestorePath(p) {
			t.Errorf("accepted %q", p)
		}
	}
}

// fakeBin is a bin folder in a temporary folder.
type fakeBin struct {
	t    *testing.T
	dir  string
	orig string // where Windows paths "C:\…" are mapped by recycleLocalPath
}

func newFakeBin(t *testing.T) *fakeBin {
	t.Helper()
	root := t.TempDir()
	b := &fakeBin{t: t, dir: filepath.Join(root, "$Recycle.Bin", "S-1-5-21-1-2-3-1001"), orig: filepath.Join(root, "C")}
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(b.dir, "desktop.ini"), []byte("[.ShellClassInfo]"), 0o600)
	oldDirs, oldLocal := recycleDirsFn, recycleLocalPath
	recycleDirsFn = func() []string { return []string{b.dir} }
	recycleLocalPath = func(p string) string {
		return filepath.Join(append([]string{b.orig}, strings.Split(p[3:], `\`)...)...)
	}
	t.Cleanup(func() { recycleDirsFn, recycleLocalPath = oldDirs, oldLocal })
	return b
}

func (b *fakeBin) write(name string, data []byte) string {
	b.t.Helper()
	p := filepath.Join(b.dir, name)
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		b.t.Fatal(err)
	}
	return p
}

func (b *fakeBin) info(id string, ver int, size int64, when time.Time, path string) {
	b.write("$I"+id, encodeRecycleInfo(ver, uint64(size), toFiletime(when), path))
}

func (b *fakeBin) items() map[string]RecycleItem {
	b.t.Helper()
	list, err := ScanRecycleBin(context.Background())
	if err != nil {
		b.t.Fatal(err)
	}
	m := map[string]RecycleItem{}
	for _, it := range list {
		m[strings.ToUpper(it.ID)] = it
	}
	return m
}

// populate: a file, a folder tree, both orphans, a broken $I, a lower-case pair.
func (b *fakeBin) populate() {
	day := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	b.info("AAAAAA.txt", 2, 5, day, `C:\Users\u\Desktop\notes.txt`)
	b.write("$RAAAAAA.txt", []byte("hello"))
	b.info("BBBBBB.pdf", 2, 99, day.Add(time.Hour), `C:\Users\u\gone.pdf`) // orphan $I
	b.write("$RCCCCCC.jpg", []byte("orphan data"))                         // orphan $R
	b.info("DDDDDD", 1, 9, day.Add(-48*time.Hour), `C:\Users\u\Photos`)
	b.write(filepath.Join("$RDDDDDD", "a.jpg"), []byte("1234"))
	b.write(filepath.Join("$RDDDDDD", "sub", "b.jpg"), []byte("12345"))
	b.write("$IEEEEEE.doc", []byte("garbage"))
	b.write("$REEEEEE.doc", []byte("doc"))
	b.write("$iffffff.md", encodeRecycleInfo(2, 2, toFiletime(day), `C:\x\y.md`))
	b.write("$rFFFFFF.md", []byte("hi"))
}

func TestScanRecycleBinPairing(t *testing.T) {
	b := newFakeBin(t)
	b.populate()
	m := b.items()
	if len(m) != 6 {
		t.Fatalf("got %d items: %+v", len(m), m)
	}
	a := m["AAAAAA.TXT"]
	if a.Orphan() || a.IsDir || a.Name() != "notes.txt" || a.OrigDir() != `C:\Users\u\Desktop` || a.Size() != 5 || !a.Restorable() {
		t.Fatalf("A: %+v", a)
	}
	if bb := m["BBBBBB.PDF"]; !bb.Orphan() || bb.RPath != "" || bb.Size() != 99 || bb.Restorable() {
		t.Fatalf("B: %+v", bb)
	}
	if c := m["CCCCCC.JPG"]; !c.Orphan() || c.IPath != "" || c.Name() != "$RCCCCCC.jpg" || c.Restorable() || c.Size() != 11 {
		t.Fatalf("C: %+v", c)
	}
	d := m["DDDDDD"]
	if !d.IsDir || d.Files != 2 || d.Bytes != 9 || d.Info.Version != 1 || d.Partial {
		t.Fatalf("D: %+v", d)
	}
	if e := m["EEEEEE.DOC"]; !e.InfoErr || e.Restorable() || e.Size() != 3 {
		t.Fatalf("E: %+v", e)
	}
	if f := m["FFFFFF.MD"]; f.Orphan() || f.Name() != "y.md" {
		t.Fatalf("F: %+v", f)
	}
	list, _ := ScanRecycleBin(context.Background())
	for i := 1; i < len(list); i++ { // newest first
		if list[i].Info.Deleted.After(list[i-1].Info.Deleted) {
			t.Fatal("not sorted")
		}
	}
	st := RecycleBinStatus()
	if st.Items != 6 || st.Bytes != 5+99+11+9+3+2 || !st.Oldest.Equal(time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("status %+v", st)
	}
	old := RecycleOlderThan(list, 7*24*time.Hour, time.Date(2026, 11, 7, 9, 0, 0, 0, time.UTC))
	if len(old) != 1 || old[0].ID != "DDDDDD" {
		t.Fatalf("older than: %+v", old)
	}
}

func TestScanRecycleBinLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	b := newFakeBin(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("keep me"), 0o600)
	os.Symlink(outside, filepath.Join(b.dir, "$RLINK01"))
	b.info("LINK01", 2, 1, time.Now(), `C:\l`)
	it := b.items()["LINK01"]
	if it.IsDir || it.Files != 0 {
		t.Fatalf("link followed: %+v", it)
	}
	if _, err := ReadRecycleFile(it, 1<<20); err == nil {
		t.Fatal("read through a link")
	}
	// the bin folder itself a link: never read
	other := t.TempDir()
	link := filepath.Join(other, "bin")
	os.Symlink(b.dir, link)
	if got := scanRecycleDir(context.Background(), link, true); got != nil {
		t.Fatalf("bin link listed: %+v", got)
	}
}

func TestReadRecycleFile(t *testing.T) {
	b := newFakeBin(t)
	b.populate()
	m := b.items()
	data, err := ReadRecycleFile(m["AAAAAA.TXT"], 100)
	if err != nil || string(data) != "hello" {
		t.Fatalf("%q %v", data, err)
	}
	if _, err := ReadRecycleFile(m["AAAAAA.TXT"], 4); !errors.Is(err, ErrRecycleTooBig) {
		t.Fatalf("limit: %v", err)
	}
	if _, err := ReadRecycleFile(m["DDDDDD"], 100); err == nil {
		t.Fatal("folder read")
	}
	if _, err := ReadRecycleFile(m["BBBBBB.PDF"], 100); err == nil {
		t.Fatal("orphan $I read")
	}
	fake := m["AAAAAA.TXT"]
	fake.RPath = filepath.Join(t.TempDir(), "x")
	os.WriteFile(fake.RPath, []byte("x"), 0o600)
	if _, err := ReadRecycleFile(fake, 100); err == nil {
		t.Fatal("read outside the bin")
	}
}

func TestRestoreRecycleItem(t *testing.T) {
	b := newFakeBin(t)
	b.populate()
	m := b.items()
	a := m["AAAAAA.TXT"]
	dest := recycleLocalPath(a.Info.Path)
	os.MkdirAll(filepath.Dir(dest), 0o700)
	os.WriteFile(dest, []byte("already here"), 0o600)
	os.WriteFile(strings.TrimSuffix(dest, ".txt")+" (2).txt", []byte("also here"), 0o600)
	got, err := RestoreRecycleItem(a, "")
	if err != nil || filepath.Base(got) != "notes (3).txt" {
		t.Fatalf("%q %v", got, err)
	}
	if d, _ := os.ReadFile(got); string(d) != "hello" {
		t.Fatalf("content %q", d)
	}
	if d, _ := os.ReadFile(dest); string(d) != "already here" {
		t.Fatal("an existing file was replaced")
	}
	if _, err := os.Lstat(a.RPath); !os.IsNotExist(err) {
		t.Fatal("$R left")
	}
	if _, err := os.Lstat(a.IPath); !os.IsNotExist(err) {
		t.Fatal("$I left")
	}
	// a folder, into a missing folder, with a dotted name taken
	d := m["DDDDDD"]
	ddest := recycleLocalPath(d.Info.Path)
	os.MkdirAll(ddest, 0o700)
	got, err = RestoreRecycleItem(d, "")
	if err != nil || filepath.Base(got) != "Photos (2)" {
		t.Fatalf("folder %q %v", got, err)
	}
	if x, _ := os.ReadFile(filepath.Join(got, "sub", "b.jpg")); string(x) != "12345" {
		t.Fatal("folder content")
	}
	// to a chosen place
	f := m["FFFFFF.MD"]
	got, err = RestoreRecycleItem(f, `C:\elsewhere\new name.md`)
	if err != nil || got != recycleLocalPath(`C:\elsewhere\new name.md`) {
		t.Fatalf("chosen %q %v", got, err)
	}
	// refusals: orphan $I, unknown original, invalid target
	if _, err := RestoreRecycleItem(m["BBBBBB.PDF"], ""); err == nil {
		t.Fatal("orphan $I restored")
	}
	if _, err := RestoreRecycleItem(m["CCCCCC.JPG"], ""); err == nil {
		t.Fatal("unknown original restored")
	}
	if _, err := RestoreRecycleItem(m["EEEEEE.DOC"], `C:\a\..\..\b`); err == nil {
		t.Fatal("bad target accepted")
	}
	// the orphan $R can go to a chosen place
	if _, err := RestoreRecycleItem(m["CCCCCC.JPG"], `C:\found\photo.jpg`); err != nil {
		t.Fatal(err)
	}
}

// passCounter counts the passes of every shredded file (afterPassHook).
type passCounter struct {
	sync.Mutex
	max map[string]int
}

func countPasses(t *testing.T) *passCounter {
	c := &passCounter{max: map[string]int{}}
	afterPassHook = func(pass int, f *os.File) {
		c.Lock()
		c.max[f.Name()] = max(c.max[f.Name()], pass+1)
		c.Unlock()
	}
	t.Cleanup(func() { afterPassHook = nil })
	return c
}

func (c *passCounter) all(t *testing.T, want int) int {
	t.Helper()
	c.Lock()
	defer c.Unlock()
	for name, n := range c.max {
		if n != want {
			t.Errorf("%s: %d passes, want %d", name, n, want)
		}
	}
	return len(c.max)
}

func TestShredRecycleItemsGutmann(t *testing.T) {
	if len(WipeGutmann35.Passes()) != 35 || certMethod(WipeGutmann35).Passes != 35 {
		t.Fatal("Gutmann is not 35 passes")
	}
	defer func(m WipeMethod) { Method = m }(Method)
	Method = WipeDoD7
	b := newFakeBin(t)
	b.populate()
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	os.WriteFile(keep, []byte("keep"), 0o600)
	if runtime.GOOS != "windows" {
		os.Symlink(outside, filepath.Join(b.dir, "$RDDDDDD", "link"))
		os.Symlink(keep, filepath.Join(b.dir, "$RDDDDDD", "filelink"))
	}
	pc := countPasses(t)
	var during WipeMethod
	cert := NewWipeCertificate(CertRecycleBin, WipeGutmann35, false, "test")
	list, _ := ScanRecycleBin(context.Background())
	var lastDone, lastTotal int64
	res, err := ShredRecycleItems(context.Background(), list, WipeGutmann35, func(d, tot int64) {
		during = Method
		if d < lastDone {
			t.Errorf("progress went back %d -> %d", lastDone, d)
		}
		lastDone, lastTotal = d, tot
	}, cert)
	if err != nil {
		t.Fatal(err)
	}
	if during != WipeGutmann35 || Method != WipeDoD7 {
		t.Fatalf("method during %v, after %v", during, Method)
	}
	if lastDone != lastTotal || lastTotal == 0 {
		t.Fatalf("progress %d/%d", lastDone, lastTotal)
	}
	// 6 $R files (A, C, D/a, D/sub/b, E, F) and 5 $I files (A, B, D, E, F)
	if n := pc.all(t, 35); n != 11 {
		t.Fatalf("%d files shredded, want 11", n)
	}
	if res.Method != WipeGutmann35 || res.Items != 6 || res.Files != 6 || len(res.Failed) != 0 {
		t.Fatalf("result %+v", res)
	}
	ents, _ := os.ReadDir(b.dir)
	if len(ents) != 1 || ents[0].Name() != "desktop.ini" {
		t.Fatalf("left in the bin: %v", ents)
	}
	if d, err := os.ReadFile(keep); err != nil || string(d) != "keep" {
		t.Fatal("a link was followed")
	}
	cert.Finish(false)
	if cert.Method.Passes != 35 || cert.Totals.Overwritten != 6 || CertTargetName(cert.Target) != "Κάδος" {
		t.Fatalf("cert %+v", cert.Totals)
	}
	var names []string
	for _, it := range cert.Items {
		names = append(names, it.Name)
	}
	j := strings.Join(names, "|")
	for _, want := range []string{`C:\Users\u\Desktop\notes.txt`, `C:\Users\u\Photos\sub\b.jpg`, "$RCCCCCC.jpg"} {
		if !strings.Contains(j, want) {
			t.Errorf("certificate misses %s: %s", want, j)
		}
	}
	if st := RecycleBinStatus(); st.Items != 0 || st.Bytes != 0 {
		t.Fatalf("status after %+v", st)
	}
}

func TestShredRecycleItemsDoD7AndSelection(t *testing.T) {
	defer func(m WipeMethod) { Method = m }(Method)
	Method = WipeDoD7
	b := newFakeBin(t)
	b.populate()
	pc := countPasses(t)
	m := b.items()
	res, err := ShredRecycleItems(context.Background(), []RecycleItem{m["AAAAAA.TXT"], m["DDDDDD"]}, WipeDoD7, nil, nil)
	if err != nil || res.Items != 2 || res.Files != 3 || res.Method != WipeDoD7 {
		t.Fatalf("%+v %v", res, err)
	}
	if n := pc.all(t, 7); n != 5 {
		t.Fatalf("%d files, want 5", n)
	}
	if left := b.items(); len(left) != 4 || left["AAAAAA.TXT"].ID != "" || left["DDDDDD"].ID != "" {
		t.Fatalf("left %v", left)
	}
	// the app's method is Gutmann: the bin never gets fewer passes
	Method = WipeGutmann35
	pc = countPasses(t)
	res, err = ShredRecycleItems(context.Background(), []RecycleItem{b.items()["FFFFFF.MD"]}, WipeDoD7, nil, nil)
	if err != nil || res.Method != WipeGutmann35 || Method != WipeGutmann35 {
		t.Fatalf("%+v %v %v", res, err, Method)
	}
	pc.all(t, 35)
}

func TestShredRecycleItemsCancelAndOutside(t *testing.T) {
	defer func(m WipeMethod) { Method = m }(Method)
	Method = WipeDoD7
	b := newFakeBin(t)
	b.populate()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	list, _ := ScanRecycleBin(context.Background())
	if _, err := ShredRecycleItems(ctx, list, WipeDoD7, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	if len(b.items()) != 6 {
		t.Fatal("touched after cancel")
	}
	// an item whose $R points outside the bin is refused, and its $I kept
	out := filepath.Join(t.TempDir(), "victim.txt")
	os.WriteFile(out, []byte("victim"), 0o600)
	it := b.items()["AAAAAA.TXT"]
	it.RPath = out
	cert := NewWipeCertificate(CertRecycleBin, WipeDoD7, false, "test")
	res, err := ShredRecycleItems(context.Background(), []RecycleItem{it}, WipeDoD7, nil, cert)
	if err != nil || len(res.Failed) != 1 || res.Items != 0 || cert.Totals.Skipped != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if d, _ := os.ReadFile(out); string(d) != "victim" {
		t.Fatal("file outside the bin destroyed")
	}
	if _, err := os.Lstat(it.IPath); err != nil {
		t.Fatal("$I removed although its item was not")
	}
}

func TestBoostMethod(t *testing.T) {
	defer func(m WipeMethod) { Method = m }(Method)
	Method = WipeDoD7
	r1 := boostMethod(WipeGutmann35)
	r2 := boostMethod(WipeGutmann35)
	r3 := boostMethod(WipeDoD7) // never lowers
	if Method != WipeGutmann35 {
		t.Fatal("not raised")
	}
	r3()
	r1()
	if Method != WipeGutmann35 {
		t.Fatal("restored while a job still runs")
	}
	r2()
	if Method != WipeDoD7 {
		t.Fatal("not restored")
	}
	if RecycleMethod(WipeDoD7) != WipeDoD7 || RecycleMethod(WipeGutmann35) != WipeGutmann35 {
		t.Fatal("RecycleMethod")
	}
}
