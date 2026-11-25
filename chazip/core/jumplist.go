package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// Parsers for the traces of opened files that must be matched precisely: a jump list
// (Compound File with one .lnk stream per entry plus DestList), a Notepad tab file
// (its stored file path), and a RecentDocs value (the name at its start). They only
// read; anything they cannot read safely is reported as "no match".

// quickAccessJumpList is Explorer's own jump list (Quick Access, pinned folders): never
// destroyed, whatever it holds.
const quickAccessJumpList = "f01b4d95cf55d32a.automaticdestinations-ms"

var errCFB = errors.New("not a compound file")

// cfbStreams reads every stream of a Compound File Binary (MS-CFB, version 3 or 4) by
// name. It follows only the sector chains (no tree walk), with loop and bounds checks.
func cfbStreams(b []byte) (map[string][]byte, error) {
	if len(b) < 512 || !bytes.Equal(b[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
		return nil, errCFB
	}
	le16 := func(at int) uint32 { return uint32(binary.LittleEndian.Uint16(b[at:])) }
	le32 := func(at int) uint32 { return binary.LittleEndian.Uint32(b[at:]) }
	shift := le16(0x1E)
	if (shift != 9 && shift != 12) || le16(0x20) != 6 || le16(0x1C) != 0xFFFE {
		return nil, errCFB
	}
	ssz := 1 << shift
	nsect := (len(b) - ssz) / ssz
	if nsect <= 0 {
		return nil, errCFB
	}
	sector := func(n uint32) []byte {
		if int64(n) >= int64(nsect) {
			return nil
		}
		off := (int(n) + 1) * ssz
		return b[off : off+ssz]
	}
	const endChain, maxReg = 0xFFFFFFFE, 0xFFFFFFFA
	// the FAT sectors: 109 in the header, the rest in the DIFAT chain
	var fatSects []uint32
	for i := 0; i < 109; i++ {
		if s := le32(0x4C + 4*i); s <= maxReg {
			fatSects = append(fatSects, s)
		}
	}
	for d, n := le32(0x44), 0; d <= maxReg; n++ {
		sec := sector(d)
		if sec == nil || n > nsect {
			return nil, errCFB
		}
		for i := 0; i+4 < ssz; i += 4 {
			if s := binary.LittleEndian.Uint32(sec[i:]); s <= maxReg {
				fatSects = append(fatSects, s)
			}
		}
		d = binary.LittleEndian.Uint32(sec[ssz-4:])
	}
	var fat []uint32
	for _, s := range fatSects {
		sec := sector(s)
		if sec == nil {
			return nil, errCFB
		}
		for i := 0; i < ssz; i += 4 {
			fat = append(fat, binary.LittleEndian.Uint32(sec[i:]))
		}
	}
	chain := func(start uint32, table []uint32, get func(uint32) []byte, limit int) ([]byte, error) {
		var out []byte
		for s, n := start, 0; s != endChain; n++ {
			if s > maxReg || int(s) >= len(table) || n > len(table) {
				return nil, errCFB
			}
			sec := get(s)
			if sec == nil {
				return nil, errCFB
			}
			out = append(out, sec...)
			if len(out) > limit {
				return nil, errCFB
			}
			s = table[s]
		}
		return out, nil
	}
	dir, err := chain(le32(0x30), fat, sector, len(b))
	if err != nil || len(dir) < 128 {
		return nil, errCFB
	}
	// the mini stream (the root entry's data) and the mini FAT
	rootStart := binary.LittleEndian.Uint32(dir[0x74:])
	rootSize := binary.LittleEndian.Uint64(dir[0x78:])
	if dir[0x42] != 5 || rootSize > uint64(len(b)) {
		return nil, errCFB
	}
	var mini []byte
	if rootSize > 0 {
		if mini, err = chain(rootStart, fat, sector, len(b)); err != nil || uint64(len(mini)) < rootSize {
			return nil, errCFB
		}
		mini = mini[:rootSize]
	}
	var miniFat []uint32
	if le32(0x3C) <= maxReg {
		mf, err := chain(le32(0x3C), fat, sector, len(b))
		if err != nil {
			return nil, errCFB
		}
		for i := 0; i+4 <= len(mf); i += 4 {
			miniFat = append(miniFat, binary.LittleEndian.Uint32(mf[i:]))
		}
	}
	miniSector := func(n uint32) []byte {
		off := int(n) * 64
		if off+64 > len(mini) {
			return nil
		}
		return mini[off : off+64]
	}
	cutoff := uint64(le32(0x38))
	out := map[string][]byte{}
	for i := 128; i+128 <= len(dir); i += 128 {
		e := dir[i : i+128]
		if e[0x42] != 2 { // streams only
			continue
		}
		nl := int(binary.LittleEndian.Uint16(e[0x40:]))
		if nl < 2 || nl > 64 || nl%2 != 0 {
			return nil, errCFB
		}
		u := make([]uint16, nl/2-1)
		for j := range u {
			u[j] = binary.LittleEndian.Uint16(e[2*j:])
		}
		name := string(utf16.Decode(u))
		size := binary.LittleEndian.Uint64(e[0x78:])
		if shift == 9 {
			size &= 0xFFFFFFFF
		}
		if size > uint64(len(b)) {
			return nil, errCFB
		}
		start := binary.LittleEndian.Uint32(e[0x74:])
		var data []byte
		switch {
		case size == 0:
		case size < cutoff:
			data, err = chain(start, miniFat, miniSector, len(b))
		default:
			data, err = chain(start, fat, sector, len(b))
		}
		if err != nil || uint64(len(data)) < size {
			return nil, errCFB
		}
		if _, dup := out[name]; dup {
			return nil, errCFB
		}
		out[name] = data[:size]
	}
	return out, nil
}

// jumpListAllInside: the automatic jump list b can be read, has at least one entry,
// and EVERY entry is a shortcut to a file inside root, so destroying the whole file
// loses nothing else. A list with other entries too, or one that cannot be read, is
// left alone (false).
func jumpListAllInside(b []byte, root string) bool {
	streams, err := cfbStreams(b)
	if err != nil {
		return false
	}
	if _, ok := streams["DestList"]; !ok {
		return false
	}
	n := 0
	for name, data := range streams {
		if name == "DestList" {
			continue
		}
		t, ok := lnkTarget(data)
		if !ok || !(samePath(filepath.Clean(t), root) || under(root, t)) {
			return false
		}
		n++
	}
	return n > 0
}

// uleb128 reads an unsigned LEB128 number at b[at:]; next is the offset after it.
func uleb128(b []byte, at int) (v uint64, next int, ok bool) {
	for shift := 0; at < len(b) && shift < 64; shift += 7 {
		c := b[at]
		at++
		v |= uint64(c&0x7F) << shift
		if c&0x80 == 0 {
			return v, at, true
		}
	}
	return 0, at, false
}

// notepadTabPath reads the file path stored in a Windows 11 Notepad TabState file
// ("NP", sequence number, saved-file flag, path length in UTF-16 units, the path). ok is
// false for an unsaved tab and for anything that does not parse: such files are never
// matched by their text.
func notepadTabPath(b []byte) (string, bool) {
	if len(b) < 4 || b[0] != 'N' || b[1] != 'P' {
		return "", false
	}
	_, at, ok := uleb128(b, 2)             // sequence number
	if !ok || at >= len(b) || b[at] != 1 { // 1: the tab is a file on disk
		return "", false
	}
	n, at, ok := uleb128(b, at+1)
	if !ok || n == 0 || n > 32767 || at+2*int(n) > len(b) {
		return "", false
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[at+2*i:])
		if u[i] == 0 {
			return "", false
		}
	}
	p := string(utf16.Decode(u))
	if !filepath.IsAbs(p) && !(len(p) > 2 && p[1] == ':') && !strings.HasPrefix(p, `\\`) {
		return "", false
	}
	return p, true
}

// recentDocsNameIs: a RecentDocs value starts with exactly this file name (UTF-16,
// then NUL). Case-insensitive for ASCII letters, like the file system.
func recentDocsNameIs(data []byte, name string) bool {
	nd := utf16le(name + "\x00")
	return len(name) > 0 && len(data) >= len(nd) && bytes.Equal(lowerASCII(data[:len(nd)]), lowerASCII(nd))
}
