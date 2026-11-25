package core

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unsafe"
)

// memDisk is an in-memory stand-in for a disk/file that records writes.
type memDisk struct {
	data    []byte
	syncs   int
	writes  [][2]int64
	corrupt int64 // >= 0: this byte is silently not written (bad sector); -1 none
}

func newMemDisk(n int) *memDisk {
	return &memDisk{data: bytes.Repeat([]byte("SECRET!"), n/7+1)[:n], corrupt: -1}
}

func (m *memDisk) WriteAt(b []byte, off int64) (int, error) {
	if off+int64(len(b)) > int64(len(m.data)) {
		return 0, errors.New("past end")
	}
	m.writes = append(m.writes, [2]int64{off, int64(len(b))})
	copy(m.data[off:], b)
	if m.corrupt >= off && m.corrupt < off+int64(len(b)) {
		m.data[m.corrupt] = b[m.corrupt-off] ^ 0xFF // always differs from what was written
	}
	return len(b), nil
}

func (m *memDisk) ReadAt(b []byte, off int64) (int, error) { return copy(b, m.data[off:]), nil }
func (m *memDisk) Sync() error                             { m.syncs++; return nil }

func TestWipeMethods(t *testing.T) {
	d := WipeDoD7.Passes()
	want := []int{0x00, 0xFF, -1, -1, 0x00, 0xFF, -1}
	if len(d) != 7 {
		t.Fatal(len(d))
	}
	for i, p := range d {
		if (want[i] < 0) != (p.Pattern == nil) || (p.Pattern != nil && (len(p.Pattern) != 1 || int(p.Pattern[0]) != want[i])) {
			t.Fatalf("pass %d: %v", i, p.Pattern)
		}
	}
	g1, g2 := WipeGutmann35.Passes(), WipeGutmann35.Passes()
	if len(g1) != 35 {
		t.Fatal(len(g1))
	}
	for _, i := range []int{0, 1, 2, 3, 31, 32, 33, 34} {
		if g1[i].Pattern != nil {
			t.Fatalf("pass %d must be random", i+1)
		}
	}
	key := func(ps []WipePass) []string {
		var s []string
		for _, p := range ps {
			s = append(s, string(p.Pattern))
		}
		return s
	}
	got, ref := key(g1[4:31]), []string(nil)
	for _, p := range gutmannPatterns {
		ref = append(ref, string(p))
	}
	order1 := append([]string(nil), got...)
	sort.Strings(got)
	sort.Strings(ref)
	if len(got) != 27 || !equalStrings(got, ref) {
		t.Fatal("middle passes are not the 27 Gutmann patterns")
	}
	if equalStrings(order1, key(g2[4:31])) && equalStrings(order1, key(WipeGutmann35.Passes()[4:31])) {
		t.Fatal("Gutmann patterns are not shuffled")
	}
	g1[4].Pattern[0] ^= 1 // callers cannot change the table
	if WipeGutmann35.Passes(); gutmannPatterns[0][0] != 0x55 || gutmannPatterns[1][0] != 0xAA {
		t.Fatal("pattern table modified")
	}
	if ParseWipeMethod("gutmann") != WipeGutmann35 || ParseWipeMethod(" Gutmann ") != WipeGutmann35 ||
		ParseWipeMethod("") != WipeDoD7 || ParseWipeMethod("3") != WipeDoD7 || ParseWipeMethod(WipeGutmann35.Key()) != WipeGutmann35 ||
		ParseWipeMethod(WipeDoD7.Key()) != WipeDoD7 {
		t.Fatal("ParseWipeMethod")
	}
	if WipeDoD7.Name() != "7 περάσματα · DoD 5220.22-M ECE" || WipeGutmann35.Name() != "35 περάσματα · Gutmann" {
		t.Fatal("names")
	}
	if Method != WipeDoD7 {
		t.Fatal("default must be 7 passes")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestPassGenReproducible(t *testing.T) {
	g := newPassGen(WipePass{})
	whole := make([]byte, 3*wipeChunk+777)
	g.fill(whole, 5)
	// produced again in odd pieces at odd offsets: same bytes
	for _, piece := range []int{1, 63, 64, 65, 4095, 100000, wipeChunk - 1, wipeChunk + 3} {
		for off := 0; off < len(whole); off += piece {
			n := min(piece, len(whole)-off)
			b := make([]byte, n)
			g.fill(b, int64(5+off))
			if !bytes.Equal(b, whole[off:off+n]) {
				t.Fatalf("piece %d off %d differs", piece, off)
			}
		}
	}
	// beyond 256 GiB (the 32-bit block counter of one ChaCha20 stream) it still works
	far1, far2 := make([]byte, 100), make([]byte, 100)
	g.fill(far1, 300<<30+3)
	g.fill(far2, 300<<30+3)
	if !bytes.Equal(far1, far2) || bytes.Equal(far1, whole[:100]) {
		t.Fatal("far offsets")
	}
	if h := newPassGen(WipePass{}); func() bool { b := make([]byte, 64); h.fill(b, 5); return bytes.Equal(b, whole[:64]) }() {
		t.Fatal("two random passes are the same")
	}
	// 3-byte patterns follow the absolute offset
	p := newPassGen(WipePass{[]byte{0x92, 0x49, 0x24}})
	b := make([]byte, 10)
	p.fill(b, 4)
	if !bytes.Equal(b, []byte{0x49, 0x24, 0x92, 0x49, 0x24, 0x92, 0x49, 0x24, 0x92, 0x49}) {
		t.Fatalf("%x", b)
	}
}

func TestOverwriteEngine(t *testing.T) {
	for _, m := range []WipeMethod{WipeDoD7, WipeGutmann35} {
		const size = 2*wipeChunk + 12345
		d := newMemDisk(size)
		passes := m.Passes()
		var seen []string
		var written int64
		tg := wipeTarget{w: d, r: d, sync: d.Sync, size: size, afterPass: func(i int) {
			p := passes[i]
			if p.Pattern == nil {
				if bytes.Contains(d.data, []byte("SECRET")) || bytes.Count(d.data, d.data[:1]) == size {
					t.Fatalf("%v pass %d not random", m, i)
				}
				seen = append(seen, "rnd")
				return
			}
			want := bytes.Repeat(p.Pattern, size/len(p.Pattern)+1)[:size]
			if !bytes.Equal(d.data, want) {
				t.Fatalf("%v pass %d: wrong pattern", m, i)
			}
			seen = append(seen, "pat")
		}}
		if err := runPasses(context.Background(), tg, passes, func(n int64) { written += n }); err != nil {
			t.Fatal(err)
		}
		if len(seen) != len(passes) || d.syncs != len(passes) || written != size*int64(len(passes)) {
			t.Fatal(m, len(seen), d.syncs, written)
		}
		for _, w := range d.writes {
			if w[1] > wipeChunk || w[0]/wipeChunk != (w[0]+w[1]-1)/wipeChunk {
				t.Fatal("write crosses a 1 MiB boundary", w)
			}
		}
	}
}

func TestOverwriteVerifyCatchesBadWrites(t *testing.T) {
	d := newMemDisk(3 * wipeChunk)
	d.corrupt = 3*wipeChunk - 10 // in the last sample
	if err := overwrite(context.Background(), d, d, int64(len(d.data)), WipeDoD7.Passes(), 0, nil); !errors.Is(err, ErrWipeVerify) {
		t.Fatalf("got %v", err)
	}
	d = newMemDisk(3 * wipeChunk)
	if err := overwrite(context.Background(), d, d, int64(len(d.data)), WipeDoD7.Passes(), 0, nil); err != nil {
		t.Fatal(err)
	}
	// cancel stops it
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := overwrite(ctx, d, d, int64(len(d.data)), WipeDoD7.Passes(), 0, nil); err == nil {
		t.Fatal("cancel ignored")
	}
}

// A temporary file standing in for a raw disk: sector-aligned writes, whole disk covered.
func TestOverwriteDiskStandIn(t *testing.T) {
	p := filepath.Join(t.TempDir(), "disk.img")
	const sector = 512
	size := int64(5*wipeChunk + 7*sector + 100) // the 100 trailing bytes are not a sector
	os.WriteFile(p, bytes.Repeat([]byte{0xA5}, int(size)), 0o600)
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d := &alignCheck{f: f, t: t, align: sector}
	tg := wipeTarget{w: d, r: f, sync: f.Sync, size: size, align: sector}
	passes := WipeGutmann35.Passes()
	if err := runPasses(context.Background(), tg, passes, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	whole := size - size%sector
	if bytes.Contains(b[:whole], []byte{0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5}) {
		t.Fatal("old data left")
	}
	if !bytes.Equal(b[whole:], bytes.Repeat([]byte{0xA5}, 100)) {
		t.Fatal("wrote past the last whole sector")
	}
	if err := runPasses(context.Background(), wipeTarget{w: d, size: size, align: 3}, passes, nil); err == nil {
		t.Fatal("odd sector size accepted")
	}
}

type alignCheck struct {
	f     *os.File
	t     *testing.T
	align int64
}

func (a *alignCheck) WriteAt(b []byte, off int64) (int, error) {
	if off%a.align != 0 || int64(len(b))%a.align != 0 {
		a.t.Fatalf("unaligned write %d+%d", off, len(b))
	}
	if addr := uintptrOf(b); addr%4096 != 0 {
		a.t.Fatalf("buffer not 4096-aligned")
	}
	return a.f.WriteAt(b, off)
}

func TestShredGutmann(t *testing.T) {
	defer func(m WipeMethod) { Method = m; afterPassHook = nil }(Method)
	Method = WipeGutmann35
	p := filepath.Join(t.TempDir(), "f")
	data := bytes.Repeat([]byte("SECRET"), 30000) // > 64 KiB: read back after the last pass
	os.WriteFile(p, data, 0o644)
	n := 0
	afterPassHook = func(i int, f *os.File) { n++ }
	if err := Shred(p); err != nil {
		t.Fatal(err)
	}
	if n != 35 {
		t.Fatal("passes", n)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("still there")
	}
	defer func(l int64) { freeSpaceLimit = l }(freeSpaceLimit)
	freeSpaceLimit = 2<<20 + 5
	var last, total int64
	dir := t.TempDir()
	if n, err := WipeFreeSpace(context.Background(), dir, func(d, tt int64) { last, total = d, tt }); err != nil || n != freeSpaceLimit {
		t.Fatal(n, err)
	}
	if last != total || total != freeSpaceLimit*35 {
		t.Fatal("progress", last, total)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("filler left behind")
	}
}

func uintptrOf(b []byte) uintptr { return uintptr(unsafe.Pointer(&b[0])) }

func TestWipeFreeSpaceReserveAndPlace(t *testing.T) {
	if wipeWorkParent("/u/AppData/Local/Zzip") != "/u/AppData/Local" ||
		wipeWorkParent("/u/AppData/Local/Zzip/inbox") != "/u/AppData/Local" ||
		wipeWorkParent("/data/stuff") != "/data/stuff" {
		t.Fatal("wipeWorkParent")
	}
	base := t.TempDir()
	zz := filepath.Join(base, "Zzip")
	os.Mkdir(zz, 0o700)
	defer func(l int64, f bool) { freeSpaceLimit, freeSpaceLimitFull = l, f }(freeSpaceLimit, freeSpaceLimitFull)
	freeSpaceLimit, freeSpaceLimitFull = freeReserve+3<<20+7, true // the "disk" fills up
	var calls []int64
	var total int64
	seenWork := ""
	n, err := WipeFreeSpace(context.Background(), zz, func(d, tt int64) {
		calls = append(calls, d)
		total = tt
		if seenWork == "" {
			ents, _ := os.ReadDir(base)
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), "ZzipFreeSpaceWipe-") {
					seenWork = e.Name()
				}
			}
		}
	})
	if err != nil || n != freeSpaceLimit {
		t.Fatal(n, err)
	}
	if seenWork == "" {
		t.Fatal("filler folder not next to the Zzip folder")
	}
	if ents, _ := os.ReadDir(zz); len(ents) != 0 {
		t.Fatal("filler inside the Zzip folder")
	}
	// passes 2-7 cover everything but the reserve
	p := int64(len(Method.Passes()))
	if want := freeSpaceLimit + (freeSpaceLimit-freeReserve)*(p-1); calls[len(calls)-2] != want || calls[len(calls)-1] != total {
		t.Fatal(calls[len(calls)-2], want)
	}
	if ents, _ := os.ReadDir(base); len(ents) != 1 {
		t.Fatal("filler left behind", ents)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := WipeFreeSpace(ctx, base, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestShredFileResult(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "small")
	os.WriteFile(p, []byte("tiny secret"), 0o644)
	if over, err := ShredFile(p); err != nil || !over {
		t.Fatal(over, err)
	}
	q := filepath.Join(dir, "linked")
	os.WriteFile(q, []byte("shared"), 0o644)
	if os.Link(q, filepath.Join(dir, "other")) == nil {
		if over, err := ShredFile(q); err != nil || over {
			t.Fatal("hard link reported as overwritten", over, err)
		}
	}
	os.Symlink(filepath.Join(dir, "other"), filepath.Join(dir, "sym"))
	if over, err := ShredFile(filepath.Join(dir, "sym")); err != nil || over {
		t.Fatal(over, err)
	}
	if _, err := ShredFile(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestSmallFileSyncsOnce(t *testing.T) {
	d := newMemDisk(4096)
	tg := wipeTarget{w: d, r: d, sync: d.Sync, size: 4096, syncOnce: true}
	if err := runPasses(context.Background(), tg, WipeDoD7.Passes(), nil); err != nil || d.syncs != 1 {
		t.Fatal(d.syncs, err)
	}
	// each pass still rewrites the whole file from offset 0
	if len(d.writes) != 7 || d.writes[6] != [2]int64{0, 4096} {
		t.Fatal(d.writes)
	}
}
