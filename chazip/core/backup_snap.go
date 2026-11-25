package core

// Snapshots of a backup repository: snapshots/<26 base32>.zzs. A small encrypted head
// (time, counts, sources: enough to list the snapshots by reading ~4 KiB of each) and an
// encrypted body (every file and folder with its chunk ids), both zstd-compressed and
// padded. The decoders are strict and bounded (fuzzed: FuzzBackupIndex).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/text/unicode/norm"
)

const (
	bkSnapMagic   = "ZZS1"
	bkSnapVer     = 1
	bkSnapExt     = ".zzs"
	bkMaxHead     = 1 << 20  // decoded head
	bkMaxBody     = 1 << 30  // decoded body
	bkMaxEntries  = 20 << 20 // files and folders in one snapshot
	bkMaxRoots    = 256      // sources
	bkMaxStr      = 32 << 10 // one path or label
	bkMaxChunks   = 1 << 22  // chunks of one file (16 TiB at the maximum chunk size)
	bkHeadMagic   = "SNH1"
	bkBodyMagic   = "SNB1"
	bkPlanMagic   = "ZZP1"
	bkSnapHeadPad = 4096
)

// Entry flags.
const (
	BackupEntryDir   = 1 << 0
	BackupEntryStale = 1 << 1 // locked by another program: the previous version was kept
)

var errBKIndex = errors.New("ευρετήριο αντιγράφου αλλοιωμένο")

// BackupRoot is one source of a snapshot.
type BackupRoot struct {
	Label string // «Έγγραφα», or the folder name
	Path  string // the absolute path it was read from (restore to the original place)
}

// BackupStats are the counts of a run (in the head: shown without the body).
type BackupStats struct {
	Files, Dirs        int
	Bytes              int64 // size of all files in the snapshot
	NewBytes           int64 // bytes written to the disk by this run (after compression and padding)
	NewChunks          int
	Unchanged          int // files not read again (same size, time and attributes)
	Locked             int // locked by another program
	Placeholders       int // cloud files not on this PC
	Links              int // junctions and links (not followed)
	Excluded           int
	Unreadable         int
	ChangedWhileRead   int
	DurationSec        int64
	BytesRead          int64
	Truncated, Partial bool
}

// BackupSnapInfo is what the head says.
type BackupSnapInfo struct {
	ID      string
	Time    time.Time
	Seq     uint64
	Partial bool
	Parent  string
	Host    string
	Roots   []BackupRoot
	Stats   BackupStats
}

// BackupEntry is one file or folder.
type BackupEntry struct {
	Root   int
	Path   string // "/"-separated, relative to the root
	Flags  uint8
	Size   int64
	MTime  int64 // Unix nanoseconds
	CTime  int64 // creation time (Windows; 0 elsewhere)
	Attrs  uint32
	Hash   [32]byte // HMAC of the content (files)
	Chunks []bkID
}

// IsDir reports whether e is a folder.
func (e *BackupEntry) IsDir() bool { return e.Flags&BackupEntryDir != 0 }

// Name is the last element of the path.
func (e *BackupEntry) Name() string { return e.Path[strings.LastIndexByte(e.Path, '/')+1:] }

// BackupSnapshot is a whole snapshot.
type BackupSnapshot struct {
	BackupSnapInfo
	Entries []BackupEntry // sorted by root, then path
}

// ---- binary writer / reader ----

type bkW struct{ b []byte }

func (w *bkW) u(v uint64)   { w.b = binary.AppendUvarint(w.b, v) }
func (w *bkW) i(v int64)    { w.b = binary.AppendVarint(w.b, v) }
func (w *bkW) s(v string)   { w.u(uint64(len(v))); w.b = append(w.b, v...) }
func (w *bkW) raw(v []byte) { w.b = append(w.b, v...) }
func (w *bkW) bool(v bool) {
	if v {
		w.b = append(w.b, 1)
	} else {
		w.b = append(w.b, 0)
	}
}

type bkR struct {
	b   []byte
	err error
}

func (r *bkR) fail() { r.err = errBKIndex; r.b = nil }

func (r *bkR) u() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.fail()
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *bkR) i() int64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Varint(r.b)
	if n <= 0 {
		r.fail()
		return 0
	}
	r.b = r.b[n:]
	return v
}

// n reads a count no greater than max.
func (r *bkR) n(max uint64) int {
	v := r.u()
	if v > max {
		r.fail()
		return 0
	}
	return int(v)
}

func (r *bkR) raw(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b) {
		r.fail()
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *bkR) s() string {
	b := r.raw(r.n(bkMaxStr))
	if r.err == nil && !utf8.Valid(b) {
		r.fail()
	}
	return string(b)
}

func (r *bkR) bool() bool {
	b := r.raw(1)
	if r.err != nil {
		return false
	}
	if b[0] > 1 {
		r.fail()
	}
	return b[0] == 1
}

func (r *bkR) count(v int64) int64 {
	if v < 0 {
		r.fail()
		return 0
	}
	return v
}

// ---- head ----

func encodeSnapHead(s *BackupSnapInfo) []byte {
	w := &bkW{}
	w.raw([]byte(bkHeadMagic))
	w.i(s.Time.UnixNano())
	w.u(s.Seq)
	w.bool(s.Partial)
	w.s(s.Parent)
	w.s(s.Host)
	w.u(uint64(len(s.Roots)))
	for _, rt := range s.Roots {
		w.s(rt.Label)
		w.s(rt.Path)
	}
	st := s.Stats
	for _, v := range []int64{int64(st.Files), int64(st.Dirs), st.Bytes, st.NewBytes, int64(st.NewChunks), int64(st.Unchanged),
		int64(st.Locked), int64(st.Placeholders), int64(st.Links), int64(st.Excluded), int64(st.Unreadable),
		int64(st.ChangedWhileRead), st.DurationSec, st.BytesRead} {
		w.i(v)
	}
	w.bool(st.Truncated)
	return w.b
}

func decodeSnapHead(b []byte) (*BackupSnapInfo, error) {
	r := &bkR{b: b}
	if string(r.raw(4)) != bkHeadMagic {
		return nil, errBKIndex
	}
	s := &BackupSnapInfo{}
	s.Time = time.Unix(0, r.i())
	s.Seq = r.u()
	s.Partial = r.bool()
	s.Parent = r.s()
	s.Host = r.s()
	nr := r.n(bkMaxRoots)
	for i := 0; i < nr && r.err == nil; i++ {
		s.Roots = append(s.Roots, BackupRoot{Label: r.s(), Path: r.s()})
	}
	var v [14]int64
	for i := range v {
		v[i] = r.count(r.i())
	}
	st := &s.Stats
	st.Files, st.Dirs, st.Bytes, st.NewBytes, st.NewChunks, st.Unchanged = int(v[0]), int(v[1]), v[2], v[3], int(v[4]), int(v[5])
	st.Locked, st.Placeholders, st.Links, st.Excluded, st.Unreadable = int(v[6]), int(v[7]), int(v[8]), int(v[9]), int(v[10])
	st.ChangedWhileRead, st.DurationSec, st.BytesRead = int(v[11]), v[12], v[13]
	st.Truncated = r.bool()
	st.Partial = s.Partial
	if r.err != nil || len(r.b) != 0 || (s.Parent != "" && !bkSnapName(s.Parent)) {
		return nil, errBKIndex
	}
	return s, nil
}

// ---- body ----

func encodeSnapBody(entries []BackupEntry) []byte {
	w := &bkW{b: make([]byte, 0, 64+len(entries)*96)}
	w.raw([]byte(bkBodyMagic))
	w.u(uint64(len(entries)))
	prev := ""
	for _, e := range entries {
		w.u(uint64(e.Root))
		// the path shares a prefix with the previous one (sorted): store only the rest
		common := 0
		for common < len(prev) && common < len(e.Path) && prev[common] == e.Path[common] {
			common++
		}
		for common > 0 && common < len(e.Path) && !utf8.RuneStart(e.Path[common]) {
			common--
		}
		w.u(uint64(common))
		w.s(e.Path[common:])
		prev = e.Path
		w.u(uint64(e.Flags))
		w.i(e.Size)
		w.i(e.MTime)
		w.i(e.CTime)
		w.u(uint64(e.Attrs))
		if e.Flags&BackupEntryDir == 0 {
			w.raw(e.Hash[:])
			w.u(uint64(len(e.Chunks)))
			for _, c := range e.Chunks {
				w.raw(c[:])
			}
		}
	}
	return w.b
}

func decodeSnapBody(b []byte, roots int) ([]BackupEntry, error) {
	r := &bkR{b: b}
	if string(r.raw(4)) != bkBodyMagic {
		return nil, errBKIndex
	}
	n := r.n(bkMaxEntries)
	if r.err != nil || n > len(r.b)/8+1 { // every entry takes at least 8 bytes
		return nil, errBKIndex
	}
	out := make([]BackupEntry, 0, n)
	prev := ""
	for i := 0; i < n && r.err == nil; i++ {
		var e BackupEntry
		e.Root = r.n(uint64(max(roots-1, 0)))
		common := r.n(uint64(len(prev)))
		rest := r.s()
		if r.err != nil {
			break
		}
		e.Path = prev[:common] + rest
		if len(e.Path) > bkMaxStr || !utf8.ValidString(e.Path) || !bkValidRel(e.Path) {
			r.fail()
			break
		}
		prev = e.Path
		e.Flags = uint8(r.n(BackupEntryDir | BackupEntryStale))
		e.Size = r.count(r.i())
		e.MTime = r.i()
		e.CTime = r.i()
		e.Attrs = uint32(r.n(1<<32 - 1))
		if e.Flags&BackupEntryDir == 0 {
			copy(e.Hash[:], r.raw(32))
			nc := r.n(bkMaxChunks)
			if r.err != nil || nc > len(r.b)/32 {
				r.fail()
				break
			}
			if nc > 0 {
				e.Chunks = make([]bkID, nc)
				for j := range e.Chunks {
					copy(e.Chunks[j][:], r.raw(32))
				}
			}
		} else if e.Size != 0 {
			r.fail()
		}
		if len(out) > 0 { // strictly sorted: no duplicates, binary search works
			p := &out[len(out)-1]
			if p.Root > e.Root || (p.Root == e.Root && p.Path >= e.Path) {
				r.fail()
			}
		}
		out = append(out, e)
	}
	if r.err != nil || len(r.b) != 0 {
		return nil, errBKIndex
	}
	return out, nil
}

// bkValidRel: a relative "/" path whose elements are all real names.
func bkValidRel(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\\\x00") {
			return false
		}
	}
	return true
}

// ---- the envelope ----

func bkSnapName(s string) bool {
	if len(s) != cvIDChars {
		return false
	}
	_, err := cvB32.DecodeString(s)
	return err == nil
}

func (r *BackupRepo) snapAD(id, part string, extra []byte) []byte {
	ad := append([]byte(bkSnapMagic), bkSnapVer)
	ad = append(ad, r.id...)
	ad = append(ad, id...)
	ad = append(ad, part...)
	return append(ad, extra...)
}

// sealPart: nonce 24 ‖ AEAD(u32 len ‖ zstd(plain) ‖ zero padding to the bucket).
func (r *BackupRepo) sealPart(plain []byte, ad []byte, pad func(int64) int64) ([]byte, error) {
	_, _, snap, _, err := r.keys()
	if err != nil {
		return nil, err
	}
	z := bkEncoder().EncodeAll(plain, nil)
	inner := int64(4 + len(z))
	total := pad(24 + inner + chacha20poly1305.Overhead)
	pt := make([]byte, total-24-chacha20poly1305.Overhead)
	binary.BigEndian.PutUint32(pt, uint32(len(z)))
	copy(pt[4:], z)
	out := make([]byte, 24, total)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return snap.Seal(out, out[:24], pt, ad), nil
}

func (r *BackupRepo) openPart(blob, ad []byte, maxPlain int64) ([]byte, error) {
	_, _, snap, _, err := r.keys()
	if err != nil {
		return nil, err
	}
	if len(blob) < 24+chacha20poly1305.Overhead+4 {
		return nil, errBKIndex
	}
	pt, err := snap.Open(nil, blob[:24], blob[24:], ad)
	if err != nil {
		return nil, errBKIndex
	}
	n := int64(binary.BigEndian.Uint32(pt))
	if n > int64(len(pt)-4) {
		return nil, errBKIndex
	}
	return bkUnzstd(pt[4:4+n], maxPlain)
}

// bkUnzstd decompresses at most max bytes (a decompression bomb stops there).
func bkUnzstd(z []byte, max int64) ([]byte, error) {
	d, err := zstd.NewReader(bytes.NewReader(z), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(uint64(max)+1<<20), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return nil, errBKIndex
	}
	defer d.Close()
	out, err := io.ReadAll(io.LimitReader(d, max+1))
	if err != nil || int64(len(out)) > max {
		return nil, errBKIndex
	}
	return out, nil
}

// padHead: the head with the 9 bytes before it fills whole 4 KiB blocks.
func padHead(n int64) int64 { return (n+9+bkSnapHeadPad-1)/bkSnapHeadPad*bkSnapHeadPad - 9 }

// encodeSnapshot is the .zzs file of s (s.ID must be set).
func (r *BackupRepo) encodeSnapshot(s *BackupSnapshot) ([]byte, error) {
	head, err := r.sealPart(encodeSnapHead(&s.BackupSnapInfo), r.snapAD(s.ID, "head", nil), padHead)
	if err != nil {
		return nil, err
	}
	hs := sha256.Sum256(head)
	body, err := r.sealPart(encodeSnapBody(s.Entries), r.snapAD(s.ID, "body", hs[:]), bkPad)
	if err != nil {
		return nil, err
	}
	out := append([]byte(bkSnapMagic), bkSnapVer)
	out = binary.BigEndian.AppendUint32(out, uint32(len(head)))
	out = append(out, head...)
	return append(out, body...), nil
}

// readSnapHead reads only the head of a snapshot file.
func (r *BackupRepo) readSnapHead(id string) (*BackupSnapInfo, []byte, *os.File, error) {
	f, err := os.Open(filepath.Join(r.Dir, bkSnapDir, id+bkSnapExt))
	if err != nil {
		return nil, nil, nil, err
	}
	var h [9]byte
	if _, err := io.ReadFull(f, h[:]); err != nil || string(h[:4]) != bkSnapMagic || h[4] != bkSnapVer {
		f.Close()
		return nil, nil, nil, errBKIndex
	}
	n := binary.BigEndian.Uint32(h[5:])
	if n > bkMaxHead+64<<10 {
		f.Close()
		return nil, nil, nil, errBKIndex
	}
	head := make([]byte, n)
	if _, err := io.ReadFull(f, head); err != nil {
		f.Close()
		return nil, nil, nil, errBKIndex
	}
	plain, err := r.openPart(head, r.snapAD(id, "head", nil), bkMaxHead)
	if err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	info, err := decodeSnapHead(plain)
	if err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	info.ID = id
	return info, head, f, nil
}

// LoadSnapshot reads and verifies a whole snapshot.
func (r *BackupRepo) LoadSnapshot(id string) (*BackupSnapshot, error) {
	if !bkSnapName(id) {
		return nil, errBKIndex
	}
	info, head, f, err := r.readSnapHead(id)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	blob, err := io.ReadAll(io.LimitReader(f, bkMaxBody+1))
	if err != nil {
		return nil, err
	}
	hs := sha256.Sum256(head)
	plain, err := r.openPart(blob, r.snapAD(id, "body", hs[:]), bkMaxBody)
	if err != nil {
		return nil, err
	}
	entries, err := decodeSnapBody(plain, len(info.Roots))
	if err != nil {
		return nil, err
	}
	return &BackupSnapshot{BackupSnapInfo: *info, Entries: entries}, nil
}

// BackupProblem is a file of the repository that could not be read.
type BackupProblem struct {
	Name string // file name inside the repository (no source names)
	Err  error
}

// Snapshots lists the snapshots (newest first), reading only their heads.
func (r *BackupRepo) Snapshots() ([]BackupSnapInfo, []BackupProblem, error) {
	list, err := os.ReadDir(filepath.Join(r.Dir, bkSnapDir))
	if err != nil {
		return nil, nil, err
	}
	var out []BackupSnapInfo
	var bad []BackupProblem
	for _, e := range list {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, bkTmpPrefix) || !strings.HasSuffix(name, bkSnapExt) {
			continue
		}
		id := strings.TrimSuffix(name, bkSnapExt)
		if !bkSnapName(id) {
			continue // not a name Zzip writes (a stray file): neither a snapshot nor damage
		}
		info, _, f, err := r.readSnapHead(id)
		if err != nil {
			bad = append(bad, BackupProblem{Name: name, Err: err})
			continue
		}
		f.Close()
		out = append(out, *info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Seq != out[j].Seq {
			return out[i].Seq > out[j].Seq
		}
		return out[i].Time.After(out[j].Time)
	})
	return out, bad, nil
}

// writeSnapshot stores s under a new id (temp, fsync, rename, directory sync).
func (r *BackupRepo) writeSnapshot(s *BackupSnapshot) error {
	raw := make([]byte, cvIDLen)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	s.ID = cvB32.EncodeToString(raw)
	kept := s.Entries[:0] // the reader refuses a path over bkMaxStr: such an entry is never written
	for _, e := range s.Entries {
		if len(e.Path) <= bkMaxStr {
			kept = append(kept, e)
		}
	}
	s.Entries = kept
	sortEntries(s.Entries)
	blob, err := r.encodeSnapshot(s)
	if err != nil {
		return err
	}
	return cvWriteAtomic(filepath.Join(r.Dir, bkSnapDir, s.ID+bkSnapExt), blob)
}

func (r *BackupRepo) removeSnapshot(id string) error {
	if !bkSnapName(id) {
		return errBKIndex
	}
	return os.Remove(filepath.Join(r.Dir, bkSnapDir, id+bkSnapExt))
}

func sortEntries(es []BackupEntry) {
	sort.Slice(es, func(i, j int) bool {
		if es[i].Root != es[j].Root {
			return es[i].Root < es[j].Root
		}
		return es[i].Path < es[j].Path
	})
}

// ---- browsing ----

// Children: the entries directly inside dir ("" = the root) of source root, folders first.
func (s *BackupSnapshot) Children(root int, dir string) []*BackupEntry {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	lo := sort.Search(len(s.Entries), func(i int) bool {
		e := &s.Entries[i]
		return e.Root > root || (e.Root == root && e.Path >= prefix)
	})
	var out []*BackupEntry
	for i := lo; i < len(s.Entries); i++ {
		e := &s.Entries[i]
		if e.Root != root || !strings.HasPrefix(e.Path, prefix) {
			break
		}
		if !strings.Contains(e.Path[len(prefix):], "/") {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsDir() != out[j].IsDir() {
			return out[i].IsDir()
		}
		return strings.ToLower(out[i].Path) < strings.ToLower(out[j].Path)
	})
	return out
}

// Search: files and folders whose name contains q (case-insensitive), at most limit.
func (s *BackupSnapshot) Search(q string, limit int) []*BackupEntry {
	q = SearchFold(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	var out []*BackupEntry
	for i := range s.Entries {
		if strings.Contains(SearchFold(s.Entries[i].Name()), q) {
			out = append(out, &s.Entries[i])
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

// SearchFold: lower case without accents (ά → α, ς → σ), so «ναξος» finds «Νάξος».
func SearchFold(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(s) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		r = unicode.ToLower(r)
		if r == 'ς' {
			r = 'σ'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Find returns the entry at root/path, or nil.
func (s *BackupSnapshot) Find(root int, p string) *BackupEntry {
	i := sort.Search(len(s.Entries), func(i int) bool {
		e := &s.Entries[i]
		return e.Root > root || (e.Root == root && e.Path >= p)
	})
	if i < len(s.Entries) && s.Entries[i].Root == root && s.Entries[i].Path == p {
		return &s.Entries[i]
	}
	return nil
}
