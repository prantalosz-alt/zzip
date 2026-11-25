package core

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

// mkCFB builds a version-3 Compound File (512-byte sectors) holding the streams, in
// order: those under 4096 bytes in the mini stream, the others in regular sectors.
func mkCFB(names []string, datas [][]byte) []byte {
	const ss, endChain, freeSect, fatSect = 512, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD
	var sectors [][]byte
	var fat []uint32
	alloc := func(data []byte) uint32 { // a chain of regular sectors
		if len(data) == 0 {
			return endChain
		}
		first := uint32(len(sectors))
		for off := 0; off < len(data); off += ss {
			sec := make([]byte, ss)
			copy(sec, data[off:])
			sectors = append(sectors, sec)
			fat = append(fat, uint32(len(sectors)))
		}
		fat[len(fat)-1] = endChain
		return first
	}
	sectors = append(sectors, make([]byte, ss)) // sector 0: the FAT
	fat = append(fat, fatSect)
	var mini []byte
	var miniFat []uint32
	starts := make([]uint32, len(datas))
	for i, d := range datas {
		if len(d) >= 4096 {
			continue
		}
		if len(d) == 0 {
			starts[i] = endChain
			continue
		}
		starts[i] = uint32(len(mini) / 64)
		for off := 0; off < len(d); off += 64 {
			blk := make([]byte, 64)
			copy(blk, d[off:])
			mini = append(mini, blk...)
			miniFat = append(miniFat, uint32(len(mini)/64))
		}
		miniFat[len(miniFat)-1] = endChain
	}
	for i, d := range datas {
		if len(d) >= 4096 {
			starts[i] = alloc(d)
		}
	}
	miniStart := alloc(mini)
	mf := make([]byte, 4*len(miniFat))
	for i, v := range miniFat {
		binary.LittleEndian.PutUint32(mf[4*i:], v)
	}
	miniFatStart := uint32(endChain)
	if len(mf) > 0 {
		miniFatStart = alloc(mf)
	}
	entry := func(name string, typ byte, right, child, start uint32, size int) []byte {
		e := make([]byte, 128)
		u := utf16.Encode([]rune(name))
		for i, c := range u {
			binary.LittleEndian.PutUint16(e[2*i:], c)
		}
		binary.LittleEndian.PutUint16(e[0x40:], uint16(2*len(u)+2))
		e[0x42], e[0x43] = typ, 1
		binary.LittleEndian.PutUint32(e[0x44:], freeSect)
		binary.LittleEndian.PutUint32(e[0x48:], right)
		binary.LittleEndian.PutUint32(e[0x4C:], child)
		binary.LittleEndian.PutUint32(e[0x74:], start)
		binary.LittleEndian.PutUint64(e[0x78:], uint64(size))
		return e
	}
	child := uint32(freeSect)
	if len(names) > 0 {
		child = 1
	}
	dir := entry("Root Entry", 5, freeSect, child, miniStart, len(mini))
	for i, n := range names {
		right := uint32(freeSect)
		if i+2 <= len(names) {
			right = uint32(i + 2)
		}
		dir = append(dir, entry(n, 2, right, freeSect, starts[i], len(datas[i]))...)
	}
	dirStart := alloc(dir)
	fs := make([]byte, ss)
	for i := range fs {
		fs[i] = 0xFF
	}
	for i, v := range fat {
		binary.LittleEndian.PutUint32(fs[4*i:], v)
	}
	sectors[0] = fs
	h := make([]byte, ss)
	copy(h, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(h[0x18:], 0x3E)
	binary.LittleEndian.PutUint16(h[0x1A:], 3)
	binary.LittleEndian.PutUint16(h[0x1C:], 0xFFFE)
	binary.LittleEndian.PutUint16(h[0x1E:], 9)
	binary.LittleEndian.PutUint16(h[0x20:], 6)
	binary.LittleEndian.PutUint32(h[0x2C:], 1)
	binary.LittleEndian.PutUint32(h[0x30:], dirStart)
	binary.LittleEndian.PutUint32(h[0x38:], 4096)
	binary.LittleEndian.PutUint32(h[0x3C:], miniFatStart)
	binary.LittleEndian.PutUint32(h[0x40:], uint32((len(mf)+ss-1)/ss))
	binary.LittleEndian.PutUint32(h[0x44:], endChain)
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(h[0x4C+4*i:], freeSect)
	}
	binary.LittleEndian.PutUint32(h[0x4C:], 0)
	out := h
	for _, s := range sectors {
		out = append(out, s...)
	}
	return out
}

// mkJumpList is an automatic jump list: DestList plus one .lnk stream per target.
func mkJumpList(targets ...string) []byte {
	names := []string{"DestList"}
	var dl []byte
	for _, t := range targets {
		dl = append(dl, utf16le(t)...)
	}
	datas := [][]byte{dl}
	for i, t := range targets {
		names = append(names, string(rune('1'+i)))
		datas = append(datas, mkLnk(t))
	}
	return mkCFB(names, datas)
}

func TestCFBStreams(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789abcdef"), 600) // 9600 bytes: regular sectors
	b := mkCFB([]string{"DestList", "1", "big", "empty"}, [][]byte{[]byte("dl"), []byte("small stream"), big, nil})
	st, err := cfbStreams(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(st["DestList"]) != "dl" || string(st["1"]) != "small stream" || !bytes.Equal(st["big"], big) || len(st["empty"]) != 0 || len(st) != 4 {
		t.Fatalf("%q", st)
	}
	// damaged files are refused, never half read
	for _, bad := range [][]byte{nil, b[:300], append([]byte("XXXXXXXX"), b[8:]...), b[:len(b)-512]} {
		if _, err := cfbStreams(bad); err == nil {
			t.Fatal("damaged file read")
		}
	}
	loop := append([]byte(nil), b...)
	binary.LittleEndian.PutUint32(loop[512+4*1:], 1) // a FAT entry pointing at itself
	if _, err := cfbStreams(loop); err == nil {
		t.Fatal("loop accepted")
	}
}

func TestJumpListAllInside(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".zzip-open")
	in1, in2 := filepath.Join(root, "a", "x.docx"), filepath.Join(root, "b", "y.xlsx")
	out := filepath.Join(filepath.Dir(root), "Documents", "z.docx")
	if !jumpListAllInside(mkJumpList(in1, in2), root) {
		t.Fatal("list of only our files kept")
	}
	if jumpListAllInside(mkJumpList(in1, out), root) {
		t.Fatal("mixed list destroyed")
	}
	if jumpListAllInside(mkCFB([]string{"DestList"}, [][]byte{nil}), root) {
		t.Fatal("empty list destroyed")
	}
	if jumpListAllInside(append([]byte("hdr"), utf16le(in1)...), root) {
		t.Fatal("unparsed file destroyed")
	}
}

func mkTab(path string, saved byte) []byte {
	b := []byte{'N', 'P', 0x85, 0x01, saved} // sequence number 133 (two-byte LEB128)
	if saved == 1 {
		u := utf16.Encode([]rune(path))
		b = append(b, byte(len(u)))
		for _, c := range u {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
	}
	return append(b, utf16le("the text of the tab")...)
}

func TestNotepadTabPath(t *testing.T) {
	if p, ok := notepadTabPath(mkTab(`C:\Users\me\a.txt`, 1)); !ok || p != `C:\Users\me\a.txt` {
		t.Fatal(p, ok)
	}
	for _, b := range [][]byte{mkTab("", 0), utf16le(`C:\Users\me\.zzip-open\a.txt`), []byte("NP"), {'N', 'P', 1, 1, 50, 'C', 0}} {
		if p, ok := notepadTabPath(b); ok {
			t.Fatal("parsed", p)
		}
	}
}

func TestRecentDocsName(t *testing.T) {
	val := func(name string) []byte { return append(utf16le(name+"\x00"), 0x14, 0, 0x1F, 0x50) } // name, then a PIDL
	if !recentDocsNameIs(val("report.docx"), "report.docx") || !recentDocsNameIs(val("REPORT.docx"), "report.docx") {
		t.Fatal("own name not matched")
	}
	if recentDocsNameIs(val("Final report.docx"), "report.docx") {
		t.Fatal(`"report.docx" matched "Final report.docx"`)
	}
	if recentDocsNameIs(val("report.docx.bak"), "report.docx") || recentDocsNameIs(utf16le("report.docx"), "report.docx") {
		t.Fatal("prefix of a longer name matched")
	}
	if recentDocsNameIs(append(utf16le("x"), val("report.docx")...), "report.docx") {
		t.Fatal("name not at offset 0 matched")
	}
}

func TestUnsparseFits(t *testing.T) {
	const mb = 1 << 20
	for _, c := range []struct {
		size, alloc int64
		free        uint64
		want        bool
	}{
		{10 * mb, 10 * mb, 0, true},          // not sparse at all
		{20 * mb, 1 * mb, 0, true},           // small growth
		{100 << 30, 1 * mb, 10 << 30, false}, // 100 GB logical, 1 MB on disk, 10 GB free
		{100 << 30, 1 * mb, 200 << 30, true}, // fits
		{300 * mb, 200 * mb, 0, true},        // not much larger than it holds
	} {
		if got := unsparseFits(c.size, c.alloc, c.free); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestShredDirStreams(t *testing.T) {
	d := t.TempDir()
	sub := filepath.Join(d, "sub")
	os.Mkdir(sub, 0o700)
	ShredDirStreams(sub) // nothing to do: must not fail or remove the folder
	ShredDirStreams(filepath.Join(d, "missing"))
	if _, err := os.Stat(sub); err != nil {
		t.Fatal(err)
	}
	if !removeEmptyDir(sub) {
		t.Fatal("empty folder kept")
	}
}
