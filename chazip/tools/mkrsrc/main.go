// Command mkrsrc writes rsrc_windows_amd64.syso: the Windows resources linked into
// Zzip.exe (the manifest and its icons), as a COFF object with one .rsrc section.
//
//	go run ./tools/mkrsrc -manifest chazip.manifest -o rsrc_windows_amd64.syso chazip.ico zzipfile.ico
//
// The layout is the one of github.com/akavel/rsrc, which made the first .syso: the
// manifest is resource 1, then for each .ico an icon group followed by its icons, with
// consecutive IDs (the first group is 2: main_windows.go loads it by that ID). Icon
// groups are numbered in order, so in the registry "Zzip.exe,0" is the first .ico (the
// app) and "Zzip.exe,1" the second (the .zzip file icon, assoc.go).
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtManifest  = 24
	langEnUS    = 1033
)

type res struct {
	typ, id uint32
	data    []byte
}

func main() {
	manifest := flag.String("manifest", "", "application manifest")
	out := flag.String("o", "rsrc_windows_amd64.syso", "output .syso")
	flag.Parse()
	if *manifest == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mkrsrc -manifest file.manifest [-o out.syso] app.ico [more.ico…]")
		os.Exit(2)
	}
	m, err := os.ReadFile(*manifest)
	if err != nil {
		fail(err)
	}
	var icos [][]byte
	for _, p := range flag.Args() {
		b, err := os.ReadFile(p)
		if err != nil {
			fail(err)
		}
		icos = append(icos, b)
	}
	b, err := build(m, icos)
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "mkrsrc:", err)
	os.Exit(1)
}

// build lays out the resources and wraps them in a COFF object.
func build(manifest []byte, icos [][]byte) ([]byte, error) {
	rs := []res{{rtManifest, 1, manifest}}
	id := uint32(2)
	for _, ico := range icos {
		imgs, entries, err := splitICO(ico)
		if err != nil {
			return nil, err
		}
		group := id
		id++
		var g bytes.Buffer
		binary.Write(&g, binary.LittleEndian, [3]uint16{0, 1, uint16(len(imgs))})
		for i, img := range imgs {
			e := entries[i]
			g.Write(e[:8]) // width, height, colours, reserved, planes, bit count
			binary.Write(&g, binary.LittleEndian, uint32(len(img)))
			binary.Write(&g, binary.LittleEndian, uint16(id))
			rs = append(rs, res{rtIcon, id, img})
			id++
		}
		rs = append(rs, res{rtGroupIcon, group, g.Bytes()})
	}
	return coff(section(rs)), nil
}

// splitICO returns the images of an .ico and the first 8 bytes of each directory entry.
func splitICO(b []byte) (imgs [][]byte, entries [][]byte, err error) {
	if len(b) < 6 || binary.LittleEndian.Uint16(b[2:]) != 1 {
		return nil, nil, errors.New("not an .ico file")
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if n == 0 || len(b) < 6+16*n {
		return nil, nil, errors.New("damaged .ico file")
	}
	for i := 0; i < n; i++ {
		e := b[6+16*i : 6+16*(i+1)]
		size, off := binary.LittleEndian.Uint32(e[8:]), binary.LittleEndian.Uint32(e[12:])
		if uint64(off)+uint64(size) > uint64(len(b)) {
			return nil, nil, errors.New("damaged .ico file")
		}
		imgs = append(imgs, b[off:off+size])
		entries = append(entries, e[:8])
	}
	return imgs, entries, nil
}

type sectionData struct {
	raw    []byte
	relocs []uint32 // offsets of the data entries' RVA fields (relative to the section)
}

// section writes the resource tree (type → ID → language): the directories, the data
// entries, then the data, each item 8-byte aligned.
func section(rs []res) sectionData {
	byType := map[uint32][]res{}
	var types []uint32
	for _, r := range rs {
		if byType[r.typ] == nil {
			types = append(types, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], r)
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	for _, t := range types {
		l := byType[t]
		sort.Slice(l, func(i, j int) bool { return l[i].id < l[j].id })
	}
	dirLen := func(n int) uint32 { return 16 + 8*uint32(n) }
	// offsets: each type's directory followed by the language directories of its IDs
	off := dirLen(len(types))
	typeDir := map[uint32]uint32{}
	var ordered []res
	var langDir []uint32
	for _, t := range types {
		typeDir[t] = off
		off += dirLen(len(byType[t]))
		for _, r := range byType[t] {
			ordered = append(ordered, r)
			langDir = append(langDir, off)
			off += dirLen(1)
		}
	}
	entry := make([]uint32, len(ordered))
	for i := range ordered {
		entry[i] = off
		off += 16
	}
	data := make([]uint32, len(ordered))
	for i, r := range ordered {
		data[i] = off
		off = align8(off + uint32(len(r.data)))
	}
	raw := make([]byte, off)
	le := binary.LittleEndian
	writeDir := func(at uint32, ids []uint32, targets []uint32, subdir bool) {
		le.PutUint16(raw[at+14:], uint16(len(ids))) // all IDs, no names
		for i, id := range ids {
			e := at + 16 + 8*uint32(i)
			le.PutUint32(raw[e:], id)
			t := targets[i]
			if subdir {
				t |= 0x80000000
			}
			le.PutUint32(raw[e+4:], t)
		}
	}
	var tids, tdirs []uint32
	for _, t := range types {
		tids, tdirs = append(tids, t), append(tdirs, typeDir[t])
	}
	writeDir(0, tids, tdirs, true)
	k := 0
	for _, t := range types {
		var ids, dirs []uint32
		for _, r := range byType[t] {
			ids, dirs = append(ids, r.id), append(dirs, langDir[k])
			k++
		}
		writeDir(typeDir[t], ids, dirs, true)
	}
	var relocs []uint32
	for i, r := range ordered {
		writeDir(langDir[i], []uint32{langEnUS}, []uint32{entry[i]}, false)
		le.PutUint32(raw[entry[i]:], data[i]) // RVA: relocated against the section
		le.PutUint32(raw[entry[i]+4:], uint32(len(r.data)))
		relocs = append(relocs, entry[i])
		copy(raw[data[i]:], r.data)
	}
	return sectionData{raw: raw, relocs: relocs}
}

func align8(n uint32) uint32 { return (n + 7) &^ 7 }

// coff wraps the section: file header, section header, data, relocations, one symbol.
func coff(s sectionData) []byte {
	const fileHdr, secHdr = 20, 40
	dataOff := uint32(fileHdr + secHdr)
	relOff := dataOff + uint32(len(s.raw))
	symOff := relOff + 10*uint32(len(s.relocs))
	var b bytes.Buffer
	le := binary.LittleEndian
	binary.Write(&b, le, uint16(0x8664)) // AMD64
	binary.Write(&b, le, uint16(1))      // sections
	binary.Write(&b, le, uint32(0))      // time stamp
	binary.Write(&b, le, symOff)
	binary.Write(&b, le, uint32(1))     // symbols
	binary.Write(&b, le, uint16(0))     // optional header
	binary.Write(&b, le, uint16(0x104)) // LINE_NUMS_STRIPPED | 32BIT_MACHINE
	b.WriteString(".rsrc\x00\x00\x00")
	binary.Write(&b, le, [4]uint32{0, 0, uint32(len(s.raw)), dataOff})
	binary.Write(&b, le, relOff)
	binary.Write(&b, le, uint32(0))
	binary.Write(&b, le, uint16(len(s.relocs)))
	binary.Write(&b, le, uint16(0))
	binary.Write(&b, le, uint32(0x40000040)) // initialized data, readable
	b.Write(s.raw)
	for _, r := range s.relocs {
		binary.Write(&b, le, r)
		binary.Write(&b, le, uint32(0)) // symbol 0: .rsrc
		binary.Write(&b, le, uint16(3)) // IMAGE_REL_AMD64_ADDR32NB
	}
	b.WriteString(".rsrc\x00\x00\x00")
	binary.Write(&b, le, uint32(0)) // value
	binary.Write(&b, le, uint16(1)) // section 1
	binary.Write(&b, le, uint16(0)) // type
	b.WriteByte(3)                  // static
	b.WriteByte(0)                  // no aux records
	binary.Write(&b, le, uint32(4)) // empty string table
	return b.Bytes()
}
