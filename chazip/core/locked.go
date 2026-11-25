package core

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Fingerprints of destroyed originals. When a verified lock destroys an original
// (ShredVerified: Shredded or DeletedOnly), the content HMAC of exactly that file is
// recorded, so ScanLeftovers can recognise copies of it left elsewhere. Nothing is
// recorded for archives whose originals are kept (backups, shared archives, the
// browser vault, edits). When a file comes out of an archive again (Extract,
// ExtractEntry), its fingerprint is withdrawn (a tombstone record), so restored files
// are never treated as leftovers. Files under 4 KiB are never fingerprinted.
//
// Records are fixed-size and stand alone: bucket (HMAC of the size, 8 bytes), content
// HMAC (32), type (1: add, 2: tombstone), 7 zero bytes, tag (HMAC of the first 48
// bytes, 8). No names, paths or sizes are stored; the key is protected with DPAPI
// (current user) on Windows.

const (
	lockedRecSize  = 56
	fingerprintMin = 4 << 10 // smaller files are never matched by content
	recAdd         = 1
	recTombstone   = 2
)

// lockedMax live records are kept (the oldest are dropped); tests lower it.
var lockedMax = 1_000_000

// lockedDir is where locked.idx and locked.key live (tests replace it).
var lockedDir = func() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip")
}

// errKeyUndecryptable: the key file exists but this user can never open it (DPAPI
// says the data is bad, or it decrypts to garbage). Other errors are temporary.
var errKeyUndecryptable = errors.New("undecryptable key")

var (
	fpMu    sync.Mutex
	fpKeys  *lockedKeys // cached
	fpReset bool        // the key/index were regenerated (LockedIndexReset)
	fpCache *lockedIndex
	fpStamp [2]int64 // size, mtime of the cached index file
)

type lockedKeys struct{ size, content, tag []byte }

func deriveKeys(k []byte) *lockedKeys {
	d := func(label string) []byte {
		m := hmac.New(sha256.New, k)
		m.Write([]byte(label))
		return m.Sum(nil)
	}
	return &lockedKeys{d("zzip-locked-size"), d("zzip-locked-content"), d("zzip-locked-tag")}
}

func lockedIdxPath() string { return filepath.Join(lockedDir(), "locked.idx") }
func lockedKeyPath() string { return filepath.Join(lockedDir(), "locked.key") }

// shredQuiet destroys a file if it exists.
func shredQuiet(p string) {
	if _, err := ShredFile(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		os.Remove(p)
	}
}

// keysLocked loads (or with create, makes) the keys. fpMu must be held. A new key is
// made only when there is none, or when the existing one can certainly never be
// opened again (then the old key and index are destroyed and LockedIndexReset reports it).
func keysLocked(create bool) (*lockedKeys, error) {
	if fpKeys != nil {
		return fpKeys, nil
	}
	b, err := os.ReadFile(lockedKeyPath())
	if err == nil {
		k, uerr := unprotectKey(b)
		if uerr == nil && len(k) == 32 {
			fpKeys = deriveKeys(k)
			return fpKeys, nil
		}
		if uerr == nil || errors.Is(uerr, errKeyUndecryptable) {
			err = errKeyUndecryptable
		} else {
			return nil, uerr // temporary: keep everything as it is
		}
	}
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errKeyUndecryptable) {
		return nil, err
	}
	if !create {
		return nil, err
	}
	if err := os.MkdirAll(lockedDir(), 0o700); err != nil {
		return nil, err
	}
	if errors.Is(err, errKeyUndecryptable) {
		fpReset = true
	} else if _, e := os.Lstat(lockedIdxPath()); e == nil {
		fpReset = true // an index without its key
	}
	shredQuiet(lockedIdxPath())
	shredQuiet(lockedKeyPath())
	fpCache = nil
	k := make([]byte, 32)
	rand.Read(k)
	blob, err := protectKey(k)
	if err != nil {
		return nil, err
	}
	f, err := createPrivateFile(lockedKeyPath(), os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(blob)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(lockedKeyPath())
		return nil, err
	}
	fpKeys = deriveKeys(k)
	return fpKeys, nil
}

// LockedIndexReset reports (once) that the fingerprint key had to be replaced since
// the last call, so copies of files locked before cannot be recognised any more.
func LockedIndexReset() bool {
	fpMu.Lock()
	defer fpMu.Unlock()
	r := fpReset
	fpReset = false
	return r
}

func (k *lockedKeys) bucket(size int64) [8]byte {
	m := hmac.New(sha256.New, k.size)
	binary.Write(m, binary.LittleEndian, size)
	var b [8]byte
	copy(b[:], m.Sum(nil))
	return b
}

func (k *lockedKeys) contentMAC() hash.Hash { return hmac.New(sha256.New, k.content) }

func (k *lockedKeys) record(size int64, mac []byte, typ byte) []byte {
	r := make([]byte, lockedRecSize)
	b := k.bucket(size)
	copy(r, b[:])
	copy(r[8:40], mac)
	r[40] = typ
	t := hmac.New(sha256.New, k.tag)
	t.Write(r[:48])
	copy(r[48:], t.Sum(nil))
	return r
}

func (k *lockedKeys) valid(r []byte) bool {
	t := hmac.New(sha256.New, k.tag)
	t.Write(r[:48])
	return hmac.Equal(r[48:56], t.Sum(nil)[:8]) && (r[40] == recAdd || r[40] == recTombstone) &&
		bytes.Equal(r[41:48], make([]byte, 7))
}

// appendLocked appends records; a torn tail left by an earlier crash is cut first.
// fpMu must be held.
func appendLocked(recs [][]byte) error {
	if len(recs) == 0 {
		return nil
	}
	p := lockedIdxPath()
	var before int64
	if st, err := os.Lstat(p); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("index is not a file")
		}
		before = st.Size() - st.Size()%lockedRecSize
		if before != st.Size() {
			if err := os.Truncate(p, before); err != nil {
				return err
			}
		}
	}
	f, err := createPrivateFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	if err != nil {
		return err
	}
	b := bytes.Join(recs, nil)
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	fpCache = nil
	if err != nil {
		os.Truncate(p, before) // never leave half a record
		return err
	}
	if before+int64(len(b)) > int64(lockedMax+lockedMax/10)*lockedRecSize {
		compactLocked()
	}
	return nil
}

type liveRec struct {
	bucket [8]byte
	mac    [32]byte
}

// readLiveLocked reads the index: the live fingerprints, oldest first. fpMu held.
func readLiveLocked(k *lockedKeys) []liveRec {
	b, err := os.ReadFile(lockedIdxPath())
	if err != nil {
		return nil
	}
	var live []liveRec
	for ; len(b) >= lockedRecSize; b = b[lockedRecSize:] {
		r := b[:lockedRecSize]
		if !k.valid(r) {
			continue // damaged record: ignored, the others still count
		}
		var lr liveRec
		copy(lr.bucket[:], r[:8])
		copy(lr.mac[:], r[8:40])
		if r[40] == recAdd {
			live = append(live, lr)
			continue
		}
		kept := live[:0]
		for _, x := range live {
			if x != lr {
				kept = append(kept, x)
			}
		}
		live = kept
	}
	return live
}

// compactLocked rewrites the index with the newest lockedMax live records. fpMu held.
func compactLocked() {
	k := fpKeys
	if k == nil {
		return
	}
	live := readLiveLocked(k)
	if len(live) > lockedMax {
		live = live[len(live)-lockedMax:]
	}
	out := make([]byte, 0, len(live)*lockedRecSize)
	for _, x := range live {
		r := make([]byte, lockedRecSize)
		copy(r, x.bucket[:])
		copy(r[8:40], x.mac[:])
		r[40] = recAdd
		t := hmac.New(sha256.New, k.tag)
		t.Write(r[:48])
		copy(r[48:], t.Sum(nil))
		out = append(out, r...)
	}
	tmp := lockedIdxPath() + ".tmp"
	os.Remove(tmp)
	f, err := createPrivateFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return
	}
	_, err = f.Write(out)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || os.Rename(tmp, lockedIdxPath()) != nil {
		os.Remove(tmp)
	}
	fpCache = nil
}

// lockedIndex is the loaded index.
type lockedIndex struct {
	keys *lockedKeys // nil: no index
	live map[[8]byte][][32]byte
}

func loadLockedIndex() lockedIndex {
	fpMu.Lock()
	defer fpMu.Unlock()
	return loadLocked()
}

// loadLocked: fpMu held; cached while the file is unchanged.
func loadLocked() lockedIndex {
	k, err := keysLocked(false)
	if err != nil {
		return lockedIndex{live: map[[8]byte][][32]byte{}}
	}
	var stamp [2]int64
	if st, err := os.Stat(lockedIdxPath()); err == nil {
		stamp = [2]int64{st.Size(), st.ModTime().UnixNano()}
	}
	if fpCache != nil && fpStamp == stamp {
		return *fpCache
	}
	idx := lockedIndex{keys: k, live: map[[8]byte][][32]byte{}}
	for _, x := range readLiveLocked(k) {
		idx.live[x.bucket] = append(idx.live[x.bucket], x.mac)
	}
	fpCache, fpStamp = &idx, stamp
	return idx
}

// candidates are the fingerprints of locked files of exactly this size.
func (x lockedIndex) candidates(size int64) [][32]byte {
	if x.keys == nil || size < fingerprintMin {
		return nil
	}
	return x.live[x.keys.bucket(size)]
}

func (x lockedIndex) contains(size int64, mac []byte) bool {
	for _, c := range x.candidates(size) {
		if hmac.Equal(c[:], mac) {
			return true
		}
	}
	return false
}

// has reports whether r (exactly size bytes) has the content of a destroyed original.
func (x lockedIndex) has(r io.Reader, size int64, stop func() bool) bool {
	if len(x.candidates(size)) == 0 {
		return false
	}
	h := x.keys.contentMAC()
	buf := make([]byte, 256<<10)
	var n int64
	for {
		if stop() {
			return false
		}
		k, err := r.Read(buf)
		h.Write(buf[:k])
		n += int64(k)
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
	}
	return n == size && x.contains(size, h.Sum(nil))
}

// lockMACKey makes sure a key exists and returns the content-HMAC key (nil: unavailable).
func lockMACKey() []byte {
	fpMu.Lock()
	defer fpMu.Unlock()
	k, err := keysLocked(true)
	if err != nil {
		return nil
	}
	return k.content
}

// RecordLocked records the fingerprint (content HMAC with the content key) of one
// destroyed original. Files under 4 KiB are ignored.
func RecordLocked(size int64, mac [32]byte) {
	fpMu.Lock()
	defer fpMu.Unlock()
	if k, err := keysLocked(false); err == nil && size >= fingerprintMin {
		appendLocked([][]byte{k.record(size, mac[:], recAdd)})
	}
}

// fingerprinter computes a content HMAC while a file is read (nil-safe: a nil
// fingerprinter does nothing).
type fingerprinter struct {
	keys *lockedKeys
	size int64
	h    hash.Hash
}

// newFingerprinter: for an original of this size about to be read and destroyed.
func newFingerprinter(size int64, create bool) *fingerprinter {
	if size < fingerprintMin {
		return nil
	}
	fpMu.Lock()
	k, err := keysLocked(create)
	fpMu.Unlock()
	if err != nil {
		return nil
	}
	return &fingerprinter{keys: k, size: size, h: k.contentMAC()}
}

// writer to tee the content into (io.Discard when nil).
func (f *fingerprinter) writer() io.Writer {
	if f == nil {
		return io.Discard
	}
	return f.h
}

// commitAdd records the fingerprint: call only after the original was destroyed.
func (f *fingerprinter) commitAdd() error {
	if f == nil {
		return nil
	}
	fpMu.Lock()
	defer fpMu.Unlock()
	if fpKeys != f.keys {
		return errors.New("key changed")
	}
	return appendLocked([][]byte{f.keys.record(f.size, f.h.Sum(nil), recAdd)})
}

// commitForget withdraws the fingerprint (the content was restored from an archive).
// Nothing is written unless it is in the index.
func (f *fingerprinter) commitForget() error {
	if f == nil {
		return nil
	}
	fpMu.Lock()
	defer fpMu.Unlock()
	if fpKeys != f.keys {
		return nil
	}
	sum := f.h.Sum(nil)
	if !loadLocked().contains(f.size, sum) {
		return nil
	}
	return appendLocked([][]byte{f.keys.record(f.size, sum, recTombstone)})
}

// ForgetLockedIndex destroys the fingerprint index and its key (ScanLeftovers then finds
// copies only of originals destroyed after this).
func ForgetLockedIndex() error {
	fpMu.Lock()
	defer fpMu.Unlock()
	fpKeys, fpCache = nil, nil
	var first error
	for _, p := range []string{lockedIdxPath(), lockedIdxPath() + ".tmp", lockedKeyPath()} {
		if _, err := ShredFile(p); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}
