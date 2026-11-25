package core

// Deniable archives (decoy + optional hidden part), see docs/hidden-design.md.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	VersionDeniable = 5
	denPrefixLen    = 4 + 1 + 1 + 4 + 4 + 1 + 4 // magic, version, kdf, mem, time, threads, chunk
	descLen         = 32 + prefixLen + 8 + 8    // file key, nonce prefix, length, where
	slotLen         = saltLen + chacha20poly1305.NonceSizeX + descLen + chacha20poly1305.Overhead
	denHeaderLen    = denPrefixLen + 2*slotLen
	denMinTail      = 256 << 10 // the smallest tail region
	denTailStep     = 64 << 10  // the tail grows in steps of this
)

var (
	// ErrHiddenTooBig: the hidden files do not fit in the space the decoy files leave.
	ErrHiddenTooBig = errors.New("Τα κρυφά αρχεία δεν χωρούν: πρέπει να πιάνουν λιγότερο χώρο από τα ορατά (ή έως 256 KB). Πρόσθεσε περισσότερα ορατά αρχεία ή λιγότερα κρυφά.")
	// ErrSamePasswords: the two passwords of a deniable archive must differ.
	ErrSamePasswords = errors.New("Ο κωδικός του κρυφού μέρους πρέπει να είναι διαφορετικός από τον κωδικό των ορατών αρχείων")
	// ErrDeniableStream: deniable archives are read from files (they need seeking).
	ErrDeniableStream = errors.New("Αρχείο Zzip με κρυφό μέρος: ανοίγει μόνο ως αρχείο")
)

// denTail is the size of the tail region: a fixed function of the decoy ciphertext length
// alone (the decoy size rounded up to 64 KiB, at least 256 KiB), so it is the same
// whether or not a hidden part exists and says nothing about one. (Archives made by
// 2.2 test builds used max(2 MiB, rounded to 1 MiB); readers do not depend on it.)
func denTail(outer int64) int64 {
	return max(denMinTail, (outer+denTailStep-1)/denTailStep*denTailStep)
}

type denDesc struct {
	key    []byte // 32
	prefix []byte // 16
	length int64  // ciphertext bytes
	where  int64  // 0: right after the header; else the tail length (part at the end)
}

func (d denDesc) bytes() []byte {
	b := append(append([]byte{}, d.key...), d.prefix...)
	b = binary.BigEndian.AppendUint64(b, uint64(d.length))
	return binary.BigEndian.AppendUint64(b, uint64(d.where))
}

func newDenDesc() denDesc {
	d := denDesc{key: make([]byte, 32), prefix: make([]byte, prefixLen)}
	rand.Read(d.key)
	rand.Read(d.prefix)
	return d
}

func denPrefix(p Params) []byte {
	b := append([]byte(Magic), VersionDeniable, kdfArgon2id)
	b = binary.BigEndian.AppendUint32(b, p.MemKiB)
	b = binary.BigEndian.AppendUint32(b, p.Time)
	b = append(b, p.Threads)
	return binary.BigEndian.AppendUint32(b, ChunkSize)
}

func readHeaderDeniable(r io.Reader, first []byte) (*header, error) {
	rest := make([]byte, denHeaderLen-len(first))
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, ErrNotArchive
	}
	b := append(append([]byte{}, first...), rest...)
	h := &header{raw: b, version: VersionDeniable, chunk: binary.BigEndian.Uint32(b[15:])}
	h.params = Params{MemKiB: binary.BigEndian.Uint32(b[6:]), Time: binary.BigEndian.Uint32(b[10:]), Threads: b[14]}
	if h.chunk != ChunkSize {
		return nil, ErrCorrupt
	}
	if err := checkParams(h.params); err != nil {
		return nil, err
	}
	return h, nil
}

// slotAD authenticates a slot's descriptor and its payload: the fixed prefix and the
// slot's own salt and nonce, never the other slot.
func denSlotAD(pre, slot []byte) []byte {
	return append(append([]byte{}, pre[:denPrefixLen]...), slot[:saltLen+chacha20poly1305.NonceSizeX]...)
}

// newSlotHead: a fresh salt and nonce (the descriptor is sealed later, sealSlot).
func denNewSlotHead() []byte {
	s := make([]byte, saltLen+chacha20poly1305.NonceSizeX)
	rand.Read(s)
	return s
}

var (
	denArgonHook func()            // tests: counts the Argon2id runs
	denPartHook  func(path string) // tests: sees the temporary parts CreateDeniable makes
)

func denSlotKey(password string, salt []byte, p Params) []byte {
	if denArgonHook != nil {
		denArgonHook()
	}
	pw := normalize(password)
	defer clear(pw)
	return argonKey(pw, salt, p.Time, p.MemKiB, p.Threads)
}

func denSealSlot(pre, head []byte, password string, p Params, d denDesc) []byte {
	k := denSlotKey(password, head[:saltLen], p)
	defer clear(k)
	a, _ := chacha20poly1305.NewX(k)
	db := d.bytes()
	defer clear(db)
	return a.Seal(append([]byte{}, head...), head[saltLen:], db, denSlotAD(pre, head))
}

// openSlots tries the password on both slots. Argon2id runs for BOTH every time, so the
// time taken does not tell which slot (if any) matched.
func denOpenSlots(raw []byte, password string, p Params) (idx int, d denDesc, ok bool) {
	idx = -1
	for i := 0; i < 2; i++ {
		slot := raw[denPrefixLen+i*slotLen : denPrefixLen+(i+1)*slotLen]
		k := denSlotKey(password, slot[:saltLen], p)
		a, _ := chacha20poly1305.NewX(k)
		clear(k)
		pt, err := a.Open(nil, slot[saltLen:saltLen+chacha20poly1305.NonceSizeX], slot[saltLen+chacha20poly1305.NonceSizeX:], denSlotAD(raw, slot))
		if err == nil && idx < 0 {
			idx = i
			d = denDesc{key: pt[:32], prefix: pt[32 : 32+prefixLen],
				length: int64(binary.BigEndian.Uint64(pt[48:])), where: int64(binary.BigEndian.Uint64(pt[56:]))}
		}
	}
	return idx, d, idx >= 0
}

// payloadHeader: the chunk stream of one part (AD = its slot's AD).
func denPayloadHeader(raw, slotHead []byte, d denDesc) *header {
	return &header{raw: denSlotAD(raw, slotHead), version: VersionDeniable, chunk: ChunkSize, prefix: d.prefix}
}

func denPayloadWriter(w io.Writer, raw, slotHead []byte, d denDesc) (io.WriteCloser, error) {
	a, err := chacha20poly1305.NewX(d.key)
	if err != nil {
		return nil, err
	}
	h := denPayloadHeader(raw, slotHead, d)
	return &encWriter{w: w, h: h, aead: a, buf: make([]byte, 0, h.chunk)}, nil
}

// isDeniableFile: the file starts like a deniable archive (no other effect on f).
func isDeniableFile(f *os.File) bool {
	b := make([]byte, 6)
	n, _ := f.ReadAt(b, 0)
	return n == 6 && string(b[:4]) == Magic && b[4] == VersionDeniable && b[5] == kdfArgon2id
}

// denPart locates the part a password opens in a file of the given size.
func denPart(d denDesc, size int64) (off int64, err error) {
	body := size - denHeaderLen
	switch {
	case d.length <= 0 || d.length > body:
		return 0, ErrCorrupt
	case d.where == 0:
		return denHeaderLen, nil
	case d.where > body || d.length > d.where:
		return 0, ErrCorrupt
	}
	return size - d.where, nil
}

// openDeniable returns the plaintext stream of the part of f that password opens.
func openDeniable(f *os.File, password string, count func(n int64)) (io.Reader, error) {
	if !passwordOnly(password) {
		return nil, ErrNeedsPassword
	}
	h, idx, d, size, err := denOpen(f, password)
	if err != nil {
		return nil, err
	}
	off, err := denPart(d, size)
	if err != nil {
		return nil, err
	}
	var r io.Reader = io.NewSectionReader(f, off, d.length)
	if count != nil {
		r = &countReader{r: r, f: count}
	}
	slot := h.raw[denPrefixLen+idx*slotLen:]
	a, _ := chacha20poly1305.NewX(d.key)
	dr := &decReader{r: bufio.NewReaderSize(r, 1<<16), h: denPayloadHeader(h.raw, slot, d), aead: a, owned: true,
		in: make([]byte, ChunkSize+chacha20poly1305.Overhead)}
	if err := dr.next(); err != nil {
		return nil, ErrCorrupt // the password is right, the data is not
	}
	return dr, nil
}

func denOpen(f *os.File, password string) (h *header, idx int, d denDesc, size int64, err error) {
	raw := make([]byte, denHeaderLen)
	if _, err := f.ReadAt(raw, 0); err != nil {
		return nil, 0, d, 0, ErrNotArchive
	}
	h, err = readHeaderDeniable(bytes.NewReader(raw[6:]), raw[:6])
	if err != nil {
		return nil, 0, d, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, 0, d, 0, err
	}
	idx, d, ok := denOpenSlots(h.raw, password, h.params)
	if !ok {
		return nil, 0, d, 0, ErrWrongPassword
	}
	return h, idx, d, st.Size(), nil
}

// copyRandom writes n random bytes.
func denCopyRandom(w io.Writer, n int64) error {
	g := newPassGen(WipePass{})
	buf := make([]byte, wipeChunk)
	for off := int64(0); off < n; {
		k := min(int64(len(buf)), n-off)
		g.fill(buf[:k], off)
		if _, err := w.Write(buf[:k]); err != nil {
			return err
		}
		off += k
	}
	return nil
}

// CreateDeniable makes a deniable archive: outerFiles (the decoy) open with outerPassword,
// hiddenFiles with hiddenPassword. With hiddenPassword "" (and no hiddenFiles) there is no
// hidden part, and the file looks exactly the same (same layout, same size for the same
// decoy files) and is made the same way: nobody holding only the decoy password can tell
// whether a hidden part exists. The hidden part must take less space than the decoy (or
// up to 256 KB), else ErrHiddenTooBig. Open it with List / Extract / ExtractEntry /
// ReadEntry using either password. Size: the decoy + 291 bytes + max(256 KiB, the decoy
// rounded up to 64 KiB), i.e. about twice the decoy.
func CreateDeniable(ctx context.Context, out string, outerFiles []string, outerPassword string, hiddenFiles []string, hiddenPassword string, p Params, prog Progress) (res Result, err error) {
	if PasswordLen(outerPassword) < MinPasswordLen {
		return res, ErrShortPassword
	}
	hidden := hiddenPassword != ""
	if hidden {
		if PasswordLen(hiddenPassword) < MinPasswordLen {
			return res, ErrShortPassword
		}
		if bytes.Equal(normalize(hiddenPassword), normalize(outerPassword)) {
			return res, ErrSamePasswords
		}
		if len(hiddenFiles) == 0 {
			return res, errors.New("Δεν διαλέχτηκαν κρυφά αρχεία")
		}
	} else if len(hiddenFiles) > 0 {
		return res, errors.New("Τα κρυφά αρχεία χρειάζονται δικό τους κωδικό")
	}
	p.Deniable = false
	if err := ValidateParams(p); err != nil {
		return res, err
	}
	pre := denPrefix(p)
	dir := filepath.Dir(out)
	var temps []string
	defer func() {
		for _, t := range temps {
			os.Remove(t)
		}
	}()
	// one part into a temporary file (ciphertext only)
	part := func(files []string, prog Progress) (head []byte, d denDesc, path string, r Result, err error) {
		f, err := os.CreateTemp(dir, "."+filepath.Base(out)+".*.part")
		if err != nil {
			return nil, d, "", r, err
		}
		temps = append(temps, f.Name())
		if denPartHook != nil {
			denPartHook(f.Name())
		}
		defer f.Close()
		head, d = denNewSlotHead(), newDenDesc()
		bw := bufio.NewWriterSize(f, 1<<20)
		self, _ := f.Stat()
		if len(files) == 0 { // the empty second part: an empty archive, written the same way
			err = emptyPart(bw, pre, head, d)
		} else {
			r, err = archiveTo(ctx, bw, self, files, func(w io.Writer) (io.WriteCloser, error) {
				return denPayloadWriter(w, pre, head, d)
			}, prog, Options{})
		}
		if err == nil {
			err = bw.Flush()
		}
		if err == nil {
			var st os.FileInfo
			if st, err = f.Stat(); err == nil {
				d.length = st.Size()
			}
		}
		return head, d, f.Name(), r, err
	}
	// The second part is ALWAYS made, the same way: without a hidden part it is an empty
	// archive under a random key that nobody keeps, so creating a deniable archive leaves
	// the same traces (temporary files, sizes on disk, steps) with or without one.
	hHead, hDesc, hPath, hr, err := part(hiddenFiles, nil)
	if err != nil {
		return res, err
	}
	if hidden {
		res.Skipped = append(res.Skipped, hr.Skipped...)
		res.Files += hr.Files
	}
	oHead, oDesc, oPath, or, err := part(outerFiles, prog)
	if err != nil {
		return res, err
	}
	res.Files += or.Files
	res.Skipped = append(res.Skipped, or.Skipped...)
	tail := denTail(oDesc.length)
	if hDesc.length > tail {
		return res, ErrHiddenTooBig
	}
	slots := [2][]byte{denSealSlot(pre, oHead, outerPassword, p, oDesc)}
	if hidden {
		hDesc.where = tail
		slots[1] = denSealSlot(pre, hHead, hiddenPassword, p, hDesc)
	} else {
		slots[1] = make([]byte, slotLen)
		rand.Read(slots[1]) // looks like a used slot without its password
	}
	var coin [1]byte
	rand.Read(coin[:])
	if coin[0]&1 == 1 {
		slots[0], slots[1] = slots[1], slots[0]
	}
	header := append(append(append([]byte{}, pre...), slots[0]...), slots[1]...)
	err = denWrite(out, header, func(w io.Writer) error {
		if err := denCopyFile(w, oPath); err != nil {
			return err
		}
		// the second part (hidden, or the empty one under a lost key), then random bytes
		if err := denCopyFile(w, hPath); err != nil {
			return err
		}
		return denCopyRandom(w, tail-hDesc.length)
	})
	return res, err
}

// emptyPart writes an archive with no entries (tar -> zstd -> encrypted, as any part).
func emptyPart(w io.Writer, pre, head []byte, d denDesc) error {
	enc, err := denPayloadWriter(w, pre, head, d)
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(enc, zstd.WithEncoderLevel(zstd.SpeedBestCompression), zstd.WithWindowSize(8<<20))
	if err != nil {
		return err
	}
	for _, c := range []io.Closer{tar.NewWriter(zw), zw, enc} {
		if err := c.Close(); err != nil {
			return err
		}
	}
	return nil
}

func denCopyFile(w io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// writeDeniable writes header + body to a temporary file next to out, then renames it.
func denWrite(out string, header []byte, body func(w io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	bw := bufio.NewWriterSize(f, 1<<20)
	_, err = bw.Write(header)
	if err == nil {
		err = body(bw)
	}
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		unlock := lockArchive(out) // never in the middle of a save of the archive it replaces
		err = os.Rename(tmp, out)
		unlock()
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// tarTransform rewrites the entries of a part (see rewriteDeniable).
type tarTransform func(tr *tar.Reader, tw *tar.Writer) error

// denReplaceEntry: copy every entry, but take `name` from open().
func denReplaceEntry(ctx context.Context, name string, open func() (io.ReadCloser, int64, time.Time, error)) tarTransform {
	return denReplaceEntries(ctx, map[string]entrySource{name: open})
}

// denReplaceEntries: copy every entry, but take those in srcs from their source.
func denReplaceEntries(ctx context.Context, srcs map[string]entrySource) tarTransform {
	return func(tr *tar.Reader, tw *tar.Writer) error {
		found := map[string]bool{}
		for {
			if ctx.Err() != nil {
				return errors.New("Ακυρώθηκε")
			}
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return wrapErr(err)
			}
			h.Format = tar.FormatPAX
			if name := strings.TrimSuffix(h.Name, "/"); h.Typeflag == tar.TypeReg && srcs[name] != nil {
				found[name] = true
				if err := writeEntryFrom(tw, h.Name, name, srcs[name]); err != nil {
					return err
				}
				continue
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if _, err := copyWipe(tw, tr); err != nil {
				return wrapErr(err)
			}
		}
		return allFound(srcs, found)
	}
}

// rewriteDeniable rewrites ONLY the part the password opens, into a new file that
// replaces archive: the other slot keeps its bytes and place, the other region keeps
// every byte (editing the decoy copies the whole tail region verbatim, hidden part or
// random; editing the hidden part copies the decoy verbatim and must still fit in the
// tail). The key settings stay those of the file (the other slot depends on them).
// It takes ownership of af (closed before the file is replaced). Returns the new HeaderID.
func rewriteDeniable(ctx context.Context, af *os.File, archive, password string, transform tarTransform) (newID []byte, err error) {
	defer func() {
		if af != nil {
			af.Close()
		}
	}()
	if !passwordOnly(password) {
		return nil, ErrNeedsPassword
	}
	h, idx, d, size, err := denOpen(af, password)
	if err != nil {
		return nil, err
	}
	off, err := denPart(d, size)
	if err != nil {
		return nil, err
	}
	oldSlot := h.raw[denPrefixLen+idx*slotLen : denPrefixLen+(idx+1)*slotLen]
	a, _ := chacha20poly1305.NewX(d.key)
	dr := &decReader{r: bufio.NewReaderSize(io.NewSectionReader(af, off, d.length), 1<<16), h: denPayloadHeader(h.raw, oldSlot, d),
		aead: a, owned: true, in: make([]byte, ChunkSize+chacha20poly1305.Overhead)}
	if err := dr.next(); err != nil {
		return nil, ErrCorrupt
	}
	zr, err := zstd.NewReader(dr, zstd.WithDecoderMaxWindow(16<<20), zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	// the new part, into a temporary file
	pf, err := os.CreateTemp(filepath.Dir(archive), "."+filepath.Base(archive)+".*.part")
	if err != nil {
		return nil, err
	}
	defer os.Remove(pf.Name())
	defer pf.Close()
	head, nd := denNewSlotHead(), newDenDesc()
	bw := bufio.NewWriterSize(pf, 1<<20)
	enc, err := denPayloadWriter(bw, h.raw, head, nd)
	if err != nil {
		return nil, err
	}
	zw, err := zstd.NewWriter(enc, zstd.WithEncoderLevel(zstd.SpeedBestCompression), zstd.WithWindowSize(8<<20))
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	if err := transform(tar.NewReader(zr), tw); err != nil {
		return nil, err
	}
	// the old part must be authentic to its last byte before anything is replaced
	if _, err := copyWipe(io.Discard, zr); err != nil {
		return nil, wrapErr(err)
	}
	if _, err := copyWipe(io.Discard, dr); err != nil {
		return nil, wrapErr(err)
	}
	for _, c := range []io.Closer{tw, zw, enc} {
		if err := c.Close(); err != nil {
			return nil, err
		}
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	st, err := pf.Stat()
	if err != nil {
		return nil, err
	}
	nd.length = st.Size()
	tailStart := size - d.where // editing the hidden part: the tail
	if d.where == 0 {
		tailStart = denHeaderLen + d.length // editing the decoy: the tail follows it
	} else if nd.length > d.where {
		return nil, ErrHiddenTooBig
	}
	nd.where = d.where
	header := append([]byte{}, h.raw...)
	copy(header[denPrefixLen+idx*slotLen:], denSealSlot(h.raw, head, password, h.params, nd))
	sum := sha256.Sum256(header)
	section := func(w io.Writer, from, to int64) error {
		_, err := io.Copy(w, io.NewSectionReader(af, from, to-from))
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(archive), "."+filepath.Base(archive)+".*.tmp")
	if err != nil {
		return nil, err
	}
	tmp := out.Name()
	ow := bufio.NewWriterSize(out, 1<<20)
	_, err = ow.Write(header)
	if err == nil && d.where == 0 { // new decoy, then the old tail verbatim
		if err = denCopyFile(ow, pf.Name()); err == nil {
			err = section(ow, tailStart, size)
		}
	} else if err == nil { // the old decoy verbatim, then the new hidden part in the tail
		if err = section(ow, denHeaderLen, tailStart); err == nil {
			if err = denCopyFile(ow, pf.Name()); err == nil {
				err = denCopyRandom(ow, d.where-nd.length)
			}
		}
	}
	if err == nil {
		err = ow.Flush()
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	af.Close() // release the old archive before replacing it (Windows locks open files)
	af = nil
	if err := os.Rename(tmp, archive); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	return sum[:], nil
}
