package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"unsafe"

	"golang.org/x/crypto/chacha20"
)

// WipeMethod is how data is overwritten before it is deleted (files, free space, disks).
type WipeMethod int

const (
	// WipeDoD7 is the default: DoD 5220.22-M ECE, 7 passes (0x00, 0xFF, random,
	// random, 0x00, 0xFF, random). Never fewer passes than this.
	WipeDoD7 WipeMethod = iota
	// WipeGutmann35: 4 random passes, the 27 fixed Gutmann patterns in a random
	// order (new order each time), 4 random passes.
	WipeGutmann35
)

// Method is the method used by Shred, WipeFreeSpace and CleanTraces; set by the app.
var Method = WipeDoD7

// WipePass is one full overwrite. A nil Pattern means random data; otherwise the
// pattern is repeated over the whole area (aligned to offset 0).
type WipePass struct{ Pattern []byte }

// gutmannPatterns are the 27 fixed patterns of passes 5-31 of the Gutmann method.
var gutmannPatterns = [27][]byte{
	{0x55}, {0xAA},
	{0x92, 0x49, 0x24}, {0x49, 0x24, 0x92}, {0x24, 0x92, 0x49},
	{0x00}, {0x11}, {0x22}, {0x33}, {0x44}, {0x55}, {0x66}, {0x77},
	{0x88}, {0x99}, {0xAA}, {0xBB}, {0xCC}, {0xDD}, {0xEE}, {0xFF},
	{0x92, 0x49, 0x24}, {0x49, 0x24, 0x92}, {0x24, 0x92, 0x49},
	{0x6D, 0xB6, 0xDB}, {0xB6, 0xDB, 0x6D}, {0xDB, 0x6D, 0xB6},
}

// Passes returns the passes of the method, in order. For Gutmann the 27 fixed
// patterns are shuffled with crypto/rand on every call.
func (m WipeMethod) Passes() []WipePass {
	if m != WipeGutmann35 {
		return []WipePass{{[]byte{0x00}}, {[]byte{0xFF}}, {}, {}, {[]byte{0x00}}, {[]byte{0xFF}}, {}}
	}
	mid := make([]WipePass, len(gutmannPatterns))
	for i, p := range gutmannPatterns {
		mid[i] = WipePass{append([]byte(nil), p...)}
	}
	for i := len(mid) - 1; i > 0; i-- { // Fisher-Yates
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			panic(err) // crypto/rand never fails on supported systems
		}
		mid[i], mid[j.Int64()] = mid[j.Int64()], mid[i]
	}
	out := make([]WipePass, 0, 35)
	out = append(out, make([]WipePass, 4)...)
	out = append(out, mid...)
	return append(out, make([]WipePass, 4)...)
}

// Name is the method's name as shown on screen.
func (m WipeMethod) Name() string {
	if m == WipeGutmann35 {
		return msg("35 περάσματα · Gutmann")
	}
	return msg("7 περάσματα · DoD 5220.22-M ECE")
}

// Key is the method's name in settings and on the command line ("dod7", "gutmann").
func (m WipeMethod) Key() string {
	if m == WipeGutmann35 {
		return "gutmann"
	}
	return "dod7"
}

// ParseWipeMethod reads a setting / command-line value; anything unknown is DoD 7
// (never fewer passes).
func ParseWipeMethod(s string) WipeMethod {
	if strings.EqualFold(strings.TrimSpace(s), "gutmann") {
		return WipeGutmann35
	}
	return WipeDoD7
}

const (
	wipeChunk     = 1 << 20 // bytes per write
	verifyMin     = 64 << 10
	verifyEvery   = 1 << 30
	bufAlignBytes = 4096
)

// VerifyFull makes every overwrite read back the WHOLE area after the last pass and
// compare it with what was written (default: samples only, see verifyTail). Raw disks
// are read from the device; on Windows, free-space fillers are read through a separate
// unbuffered handle, so the data comes from the disk and not from the cache (files
// being shredded are open exclusively, so they are read back through their own handle).
// Progress then includes the read-back (see verifyWork). Set by the app ("WipeVerify").
var VerifyFull bool

// verifyWork is the number of full passes over the area, including the read-back.
func verifyWork(passes int) int64 {
	if VerifyFull {
		return int64(passes) + 1
	}
	return int64(passes)
}

// ErrWipeVerify means the data read back after the last pass is not what was written.
var ErrWipeVerify = errors.New("η επαλήθευση της αντικατάστασης απέτυχε: τα δεδομένα στον δίσκο δεν είναι αυτά που γράφτηκαν")

// wipeTarget is one area to overwrite: [0,size) of w.
type wipeTarget struct {
	w         io.WriterAt
	r         io.ReaderAt // for the read-back check; nil = no check
	sync      func() error
	size      int64
	split     int64 // writes never cross this offset (Shred: the file size, before the slack)
	align     int   // raw disks: sector size; offsets, lengths and buffers aligned
	syncOnce  bool  // small files: sync once after the last pass (see ShredFile)
	afterPass func(i int)
	vr        io.ReaderAt // full verify: an unbuffered reader of the same data (nil = r)
}

// overwrite writes every pass over [0,size) of w in 1 MiB chunks, syncing after each
// pass, then reads samples back and compares them with the last pass (when w is also
// an io.ReaderAt and the area is larger than 64 KiB). align > 0 is for raw disks: the
// size is rounded down to a whole number of sectors and buffers are 4096-aligned.
func overwrite(ctx context.Context, w io.WriterAt, syncer interface{ Sync() error }, size int64, passes []WipePass, align int, prog func(n int64)) error {
	t := wipeTarget{w: w, sync: syncer.Sync, size: size, align: align}
	if r, ok := w.(io.ReaderAt); ok {
		t.r = r
	}
	return runPasses(ctx, t, passes, prog)
}

// passGen produces the bytes of one pass at any offset, so they can be produced again
// for the check: random passes come from a ChaCha20 keystream keyed per pass.
type passGen struct {
	pat []byte   // nil = random
	rep []byte   // pattern repeated over wipeChunk+len(pat) bytes
	key [32]byte // random passes
}

func newPassGen(p WipePass) *passGen {
	g := &passGen{pat: p.Pattern}
	if len(g.pat) == 0 {
		g.pat = nil
		rand.Read(g.key[:])
		return g
	}
	g.rep = make([]byte, wipeChunk+len(g.pat))
	for i := range g.rep {
		g.rep[i] = g.pat[i%len(g.pat)]
	}
	return g
}

// fill puts into buf the bytes of this pass at offset off of the area.
func (g *passGen) fill(buf []byte, off int64) {
	if g.pat != nil {
		ph := int(off % int64(len(g.pat)))
		for len(buf) > 0 {
			n := copy(buf, g.rep[ph:])
			buf = buf[n:]
			ph = (ph + n) % len(g.pat)
		}
		return
	}
	// One ChaCha20 stream per 1 MiB block (nonce = block number), so any offset of
	// any size of disk can be produced directly.
	for len(buf) > 0 {
		blk, in := uint64(off)/wipeChunk, int(uint64(off)%wipeChunk)
		n := min(len(buf), wipeChunk-in)
		var nonce [12]byte
		binary.LittleEndian.PutUint64(nonce[:], blk)
		c, _ := chacha20.NewUnauthenticatedCipher(g.key[:], nonce[:])
		c.SetCounter(uint32(in / 64))
		if skip := in % 64; skip > 0 {
			var tmp [64]byte
			c.XORKeyStream(tmp[:skip], tmp[:skip])
		}
		clear(buf[:n])
		c.XORKeyStream(buf[:n], buf[:n])
		buf, off = buf[n:], off+int64(n)
	}
}

// alignedBuf returns n bytes whose address is a multiple of 4096 (raw disk I/O).
func alignedBuf(n int) []byte {
	b := make([]byte, n+bufAlignBytes)
	o := int(uintptr(unsafe.Pointer(&b[0])) % bufAlignBytes)
	if o != 0 {
		o = bufAlignBytes - o
	}
	return b[o : o+n : o+n]
}

// runPasses is the engine behind overwrite, Shred and WipeFreeSpace.
func runPasses(ctx context.Context, t wipeTarget, passes []WipePass, prog func(n int64)) error {
	if len(passes) == 0 {
		return errors.New("καμία μέθοδος αντικατάστασης")
	}
	size := t.size
	if t.align > 0 {
		if t.align > bufAlignBytes || bufAlignBytes%t.align != 0 {
			return errors.New(msgf("μη υποστηριζόμενο μέγεθος τομέα %d", t.align))
		}
		size -= size % int64(t.align) // a raw disk is a whole number of sectors
	}
	buf := alignedBuf(wipeChunk)
	var last *passGen
	for i, p := range passes {
		g := newPassGen(p)
		for off := int64(0); off < size; {
			if err := ctx.Err(); err != nil {
				return err
			}
			end := min(off-off%wipeChunk+wipeChunk, size)
			if t.split > off && t.split < end {
				end = t.split
			}
			b := buf[:end-off]
			g.fill(b, off)
			if _, err := t.w.WriteAt(b, off); err != nil {
				return fmt.Errorf("%s: %w", msg("η αντικατάσταση απέτυχε"), err)
			}
			if prog != nil {
				prog(int64(len(b)))
			}
			off = end
		}
		if t.sync != nil && (!t.syncOnce || i == len(passes)-1) {
			if err := t.sync(); err != nil { // each pass reaches the disk before the next one
				return fmt.Errorf("%s: %w", msg("η αντικατάσταση απέτυχε"), err)
			}
		}
		if t.afterPass != nil {
			t.afterPass(i)
		}
		last = g
	}
	switch {
	case VerifyFull && t.r != nil:
		r := t.r
		if t.vr != nil {
			r = t.vr
		}
		return verifyAll(ctx, r, size, last, buf, prog)
	case t.r != nil && size > verifyMin:
		return verifyTail(ctx, t.r, size, last, buf)
	}
	return nil
}

// verifyAll reads back the whole area in aligned 1 MiB reads (unbuffered handles need
// sector-sized reads; the last one may be cut short by the end of the file) and compares
// it with the last pass.
func verifyAll(ctx context.Context, r io.ReaderAt, size int64, g *passGen, buf []byte, prog func(n int64)) error {
	want := make([]byte, len(buf))
	for off := int64(0); off < size; off += int64(len(buf)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(len(buf)), size-off)
		rl := min((n+bufAlignBytes-1)/bufAlignBytes*bufAlignBytes, int64(len(buf)))
		k, err := r.ReadAt(buf[:rl], off)
		if int64(k) < n {
			return fmt.Errorf("%w (%v)", ErrWipeVerify, err)
		}
		g.fill(want[:n], off)
		if !bytes.Equal(buf[:n], want[:n]) {
			return fmt.Errorf("%w %s", ErrWipeVerify, msgf("(στη θέση %d)", off))
		}
		if prog != nil {
			prog(n)
		}
	}
	return nil
}

// verifyTail reads back 1 MiB at the start, every 1 GiB and at the end of the area and
// compares it with the last pass.
func verifyTail(ctx context.Context, r io.ReaderAt, size int64, g *passGen, buf []byte) error {
	want := make([]byte, len(buf))
	offs := []int64{0}
	for o := int64(verifyEvery); o < size; o += verifyEvery {
		offs = append(offs, o)
	}
	if tail := size - wipeChunk; tail > 0 {
		offs = append(offs, tail-tail%bufAlignBytes) // stays sector-aligned on disks
	}
	for _, o := range offs {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(len(buf)), size-o)
		got := buf[:n]
		if k, err := r.ReadAt(got, o); int64(k) != n {
			return fmt.Errorf("%w (%v)", ErrWipeVerify, err)
		}
		g.fill(want[:n], o)
		if !bytes.Equal(got, want[:n]) {
			return ErrWipeVerify
		}
	}
	return nil
}
