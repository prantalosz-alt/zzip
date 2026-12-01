package core

// Κρυπτογραφημένος φάκελος cloud (docs/cvault-design.md): a folder inside OneDrive,
// Google Drive or Dropbox where every file is encrypted on its own and names / folder
// structure exist only inside the encrypted metadata, so the cloud syncs only ciphertext.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// CVaultExt is the extension of a cloud vault folder.
	CVaultExt = ".zzipvault"

	cvConfigName = "vault.json"
	cvDataDir    = "d"
	cvExt        = ".zzc"
	cvMagic      = "ZZCV"
	cvVersion    = 1
	cvFormat     = "zzip-cloud-vault"
	cvHeadLen    = 4 + 1 + 1 + 24 + 4 + 16 // magic, version, flags, meta nonce, meta length, stream prefix
	cvIDLen      = 16                      // raw id bytes; 26 characters in base32
	cvIDChars    = 26
	cvMaxMeta    = 64 << 10
	cvMetaPad    = 256  // metadata is padded to a multiple of this (hides name length)
	cvSizePad    = 4096 // content is padded to a multiple of this (hides exact small sizes)
	cvMaxConfig  = 64 << 10
	cvTmpPrefix  = ".~zz"
)

var cvB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Errors of the cloud vault.
var (
	ErrCVWrongPassword = errors.New("Λάθος κωδικός ή αλλοιωμένο vault.json")
	ErrCVNotVault      = errors.New("Δεν είναι κρυπτογραφημένος φάκελος cloud του Zzip (λείπει το vault.json)")
	ErrCVLocked        = errors.New("Ο κρυπτογραφημένος φάκελος κλείδωσε")
	ErrCVChanged       = errors.New("Το αρχείο άλλαξε στο μεταξύ (ίσως από άλλον υπολογιστή μέσω cloud)· οι αλλαγές ΔΕΝ γράφτηκαν")
	ErrCVExists        = errors.New("Υπάρχει ήδη αρχείο ή φάκελος με αυτό το όνομα")
	ErrCVNotFound      = errors.New("Δεν βρέθηκε μέσα στον κρυπτογραφημένο φάκελο (ίσως σβήστηκε από άλλον υπολογιστή)")
	ErrCVWeak          = errors.New("Ο κωδικός είναι μακρύς αλλά εύκολος να μαντευτεί")
	ErrCVNotEmpty      = errors.New("Ο φάκελος υπάρχει ήδη και δεν είναι άδειος")
	errCVShort         = errors.New("το αρχείο άλλαξε όσο διαβαζόταν· ξαναδοκίμασε")
)

// cvConfig is vault.json. Every field except Key is authenticated as associated data of
// the master key wrap, so any change makes unlocking fail.
type cvConfig struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	VaultID []byte `json:"vault_id"`
	KDF     string `json:"kdf"`
	MemKiB  uint32 `json:"mem_kib"`
	Time    uint32 `json:"time"`
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Key     []byte `json:"key"`
	// KCV (key check value, new vaults) = HKDF(master key, vault id, "zzip-cvault-kcv")[:16],
	// authenticated with the other fields: a master key from a recovery slot can be checked
	// against it even when the folder holds no file yet. Absent in older vaults.
	KCV []byte `json:"kcv,omitempty"`

	// extra: fields this version does not know (added by a newer Zzip). They are kept
	// when vault.json is rewritten and authenticated by ad() under a generic rule, so a
	// newer version can add an OPTIONAL field without locking older versions out. A
	// field older versions must understand needs a new "version" instead; an optional
	// field must depend only on the master key / vault id (it survives a re-wrap).
	extra map[string]json.RawMessage
}

// cvKnownFields are the JSON names of cvConfig's fields.
var cvKnownFields = map[string]bool{"format": true, "version": true, "vault_id": true, "kdf": true, "mem_kib": true,
	"time": true, "threads": true, "salt": true, "nonce": true, "key": true, "kcv": true}

const cvKCVLen = 16

// cvKCV is the key check value of master key mk for vault vid.
func cvKCV(mk, vid []byte) []byte {
	out := make([]byte, cvKCVLen)
	if _, err := io.ReadFull(hkdf.New(sha256.New, mk, vid, []byte("zzip-cvault-kcv")), out); err != nil {
		return nil
	}
	return out
}

func (c *cvConfig) params() Params { return Params{MemKiB: c.MemKiB, Time: c.Time, Threads: c.Threads} }

// ad is the associated data a NEW wrap of the master key uses: the legacy encoding
// (adLegacy, readable by every Zzip) whenever it is unambiguous, which is always the
// case for the fields Zzip writes today; the length-prefixed adV2 otherwise.
func (c *cvConfig) ad() []byte {
	if c.legacyADOK() {
		return c.adLegacy()
	}
	return c.adV2()
}

// adCandidates are the encodings unwrap accepts: adV2, and adLegacy only when it is
// unambiguous (so two different configs can never share the legacy bytes).
func (c *cvConfig) adCandidates() [][]byte {
	if c.legacyADOK() {
		return [][]byte{c.adLegacy(), c.adV2()}
	}
	return [][]byte{c.adV2()}
}

// cvExtraName: the names an optional (newer) field may have for the legacy encoding.
// The legacy encoding separates fields with NUL bytes; JSON values never hold a raw
// NUL, but a JSON name can ("a\u0000b"), which could make two different sets of extra
// fields encode alike. Such names force adV2.
func cvExtraName(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// legacyADOK: the fixed-size fields have their fixed sizes and every extra field name is
// a cvExtraName, so adLegacy is an unambiguous encoding of the config.
func (c *cvConfig) legacyADOK() bool {
	if c.Format != cvFormat || c.KDF != "argon2id" || len(c.VaultID) != cvIDLen || len(c.Salt) != saltLen ||
		len(c.Nonce) != chacha20poly1305.NonceSizeX || (len(c.KCV) != 0 && len(c.KCV) != cvKCVLen) {
		return false
	}
	for k := range c.extra {
		if !cvExtraName(k) {
			return false
		}
	}
	return true
}

// adV2 length-prefixes every field (4-byte big-endian length, then the bytes), after a
// label; unknown fields follow sorted by name, as name and compact JSON value.
func (c *cvConfig) adV2() []byte {
	b := []byte("zzip-cvault-ad-v2")
	put := func(f []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	var num [9]byte
	binary.BigEndian.PutUint32(num[0:], c.MemKiB)
	binary.BigEndian.PutUint32(num[4:], c.Time)
	num[8] = c.Threads
	ver := binary.BigEndian.AppendUint32(nil, uint32(c.Version))
	for _, f := range [][]byte{[]byte(c.Format), []byte(c.KDF), ver, c.VaultID, num[:], c.Salt, c.Nonce, c.KCV} {
		put(f)
	}
	for _, k := range c.extraNames() {
		put([]byte(k))
		put(c.extraValue(k))
	}
	return b
}

func (c *cvConfig) extraNames() []string {
	names := make([]string, 0, len(c.extra))
	for k := range c.extra {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func (c *cvConfig) extraValue(k string) []byte {
	var cb bytes.Buffer
	if json.Compact(&cb, c.extra[k]) != nil {
		cb.Reset()
		cb.Write(c.extra[k])
	}
	return cb.Bytes()
}

// adLegacy is the encoding of 1.x–2.3 (kept byte for byte: existing vaults and older
// versions use it).
func (c *cvConfig) adLegacy() []byte {
	b := []byte(c.Format + "\x00" + c.KDF + "\x00")
	b = binary.BigEndian.AppendUint32(b, uint32(c.Version))
	b = append(b, c.VaultID...)
	b = binary.BigEndian.AppendUint32(b, c.MemKiB)
	b = binary.BigEndian.AppendUint32(b, c.Time)
	b = append(b, c.Threads)
	b = append(b, c.Salt...)
	b = append(b, c.Nonce...)
	if len(c.KCV) > 0 { // older vaults: the associated data stays exactly as it was
		b = append(append(b, "\x00kcv"...), c.KCV...)
	}
	// unknown (newer, optional) fields, sorted by name: "\x00x:" name "\x00" compact JSON
	for _, k := range c.extraNames() {
		b = append(append(append(b, "\x00x:"...), k...), 0)
		b = append(b, c.extraValue(k)...)
	}
	return b
}

func (c *cvConfig) kek(password string) (cipher.AEAD, error) {
	pw := normalize(password)
	defer clear(pw)
	k := argonKey(pw, c.Salt, c.Time, c.MemKiB, c.Threads)
	defer clear(k)
	return chacha20poly1305.NewX(k)
}

func (c *cvConfig) unwrap(password string) ([]byte, error) {
	aead, err := c.kek(password)
	if err != nil {
		return nil, err
	}
	defer wipeAEAD(aead)
	for _, ad := range c.adCandidates() {
		if mk, err := aead.Open(nil, c.Nonce, c.Key, ad); err == nil {
			return mk, nil
		}
	}
	return nil, ErrCVWrongPassword
}

// cvSeal wraps mk with a new password. old is the current vault.json (nil for a new
// vault): its unknown fields are kept, and a key check value is written only for new
// vaults or if old already had one (never added to an existing vault: older versions
// that predate it could no longer open the folder).
func cvSeal(password string, mk, vid []byte, p Params, old *cvConfig) (*cvConfig, error) {
	if err := ValidateParams(p); err != nil {
		return nil, err
	}
	c := &cvConfig{Format: cvFormat, Version: cvVersion, VaultID: vid, KDF: "argon2id",
		MemKiB: p.MemKiB, Time: p.Time, Threads: p.Threads, Salt: make([]byte, saltLen), Nonce: make([]byte, chacha20poly1305.NonceSizeX)}
	if old == nil || len(old.KCV) > 0 {
		c.KCV = cvKCV(mk, vid)
	}
	if old != nil {
		c.extra = old.extra
	}
	if _, err := rand.Read(c.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(c.Nonce); err != nil {
		return nil, err
	}
	aead, err := c.kek(password)
	if err != nil {
		return nil, err
	}
	defer wipeAEAD(aead)
	c.Key = aead.Seal(nil, c.Nonce, mk, c.ad())
	return c, nil
}

func readCVConfig(dir string) (*cvConfig, error) {
	f, err := os.Open(filepath.Join(dir, cvConfigName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrCVNotVault
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, cvMaxConfig+1))
	if err != nil {
		return nil, err
	}
	bad := errors.New("Το vault.json είναι αλλοιωμένο ή άγνωστης μορφής· ο φάκελος δεν ανοίγει")
	if len(b) > cvMaxConfig {
		return nil, bad
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var c cvConfig
	if err := dec.Decode(&c); err != nil || dec.More() {
		return nil, bad
	}
	var all map[string]json.RawMessage // unknown fields: tolerated, kept, authenticated
	if json.Unmarshal(b, &all) != nil {
		return nil, bad
	}
	for k, raw := range all {
		if !cvKnownFields[k] {
			if c.extra == nil {
				c.extra = map[string]json.RawMessage{}
			}
			c.extra[k] = raw
		}
	}
	if c.Format != cvFormat || c.KDF != "argon2id" {
		return nil, bad
	}
	if c.Version != cvVersion {
		return nil, errors.New(msgf("Μη υποστηριζόμενη έκδοση κρυπτογραφημένου φακέλου (%d)· χρειάζεται νεότερο Zzip", c.Version))
	}
	if len(c.VaultID) != cvIDLen || len(c.Salt) != saltLen || len(c.Nonce) != chacha20poly1305.NonceSizeX ||
		len(c.Key) != chacha20poly1305.KeySize+chacha20poly1305.Overhead || !c.params().valid() ||
		(len(c.KCV) != 0 && len(c.KCV) != cvKCVLen) {
		return nil, bad
	}
	if !kdfAtFloor(c.params()) { // also the locked folders' vault.json
		return nil, ErrKDFBelowFloor
	}
	return &c, nil
}

// IsCVault reports whether dir looks like a cloud vault (has a vault.json).
func IsCVault(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, cvConfigName))
	return err == nil && st.Mode().IsRegular()
}

// CVEntry is one file or (explicit, usually empty) folder of the vault.
type CVEntry struct {
	Path     string    // plaintext path inside the vault, "/"-separated
	Size     int64     // real size (without padding)
	ModTime  time.Time // as stored in the encrypted metadata
	IsDir    bool
	Conflict bool   // a conflict copy made by the cloud, or a second file with the same path
	SameName string // for a second file with the same path: the first one's path ("" for a cloud conflict copy)
	File     string // the .zzc on disk, relative to the vault folder ("d/ab/<id>.zzc")
	Ver      string // version token for Replace (changes on every write)
}

// CVProblem is a file in the vault folder that is not (or no longer) a readable entry.
type CVProblem struct {
	File   string // relative to the vault folder
	Reason string
}

type cvMeta struct {
	Path string `json:"p"`
	Size int64  `json:"s"`
	Mod  int64  `json:"m"`
	Dir  bool   `json:"d,omitempty"`
	Key  []byte `json:"k"`
	Ver  uint64 `json:"v,omitempty"` // bumped on every rewrite of this id (0: before 2.1 manifests)
}

type cvRec struct {
	CVEntry
	raw      []byte // id
	conflict bool   // the file NAME is a conflict copy
	mver     uint64 // version counter from the metadata
	head     []byte // cvHeadLen bytes
	metaLen  int64
	fsize    int64
	fmod     time.Time
}

// CVault is an unlocked cloud vault. All methods are safe for concurrent use.
type CVault struct {
	Dir string

	op      sync.RWMutex // read-held by every operation; write-held to wipe the keys
	locking atomic.Bool
	mu      sync.Mutex // guards the fields below
	mk      []byte
	metaKey []byte
	meta    cipher.AEAD
	vid     []byte
	cfg     *cvConfig
	recs    map[string]*cvRec // by File
	probs   []CVProblem
	manKey  cipher.AEAD // manifests (cvault_manifest.go)
	hwmKey  cipher.AEAD // this PC's high-water mark
	man     *cvMan
	manMu   sync.Mutex   // one manifest write at a time
	store   CVStateStore // CVState when the vault was unlocked
}

// CreateCVault makes a new, empty vault in dir (created if missing; must be empty).
func CreateCVault(dir, password string, p Params) (*CVault, error) {
	if PasswordLen(password) < MinPasswordLen {
		return nil, ErrShortPassword
	}
	if StrengthBits(password) < MinStrengthBits {
		return nil, ErrCVWeak
	}
	if !p.valid() {
		return nil, errors.New("μη έγκυρες ρυθμίσεις κλειδιού")
	}
	if list, err := os.ReadDir(dir); err == nil && len(list) > 0 {
		return nil, ErrCVNotEmpty
	}
	if err := os.MkdirAll(filepath.Join(dir, cvDataDir), 0o700); err != nil {
		return nil, err
	}
	mk := make([]byte, chacha20poly1305.KeySize)
	vid := make([]byte, cvIDLen)
	if _, err := rand.Read(mk); err != nil {
		return nil, err
	}
	if _, err := rand.Read(vid); err != nil {
		return nil, err
	}
	c, err := cvSeal(password, mk, vid, p, nil)
	if err != nil {
		clear(mk)
		return nil, err
	}
	if err := writeCVConfig(dir, c); err != nil {
		clear(mk)
		return nil, err
	}
	v, err := newCVault(dir, c, mk)
	if err != nil {
		return nil, err
	}
	if err := v.Refresh(context.Background()); err != nil { // writes the first manifest
		v.Lock()
		return nil, err
	}
	return v, nil
}

// OpenCVault unlocks the vault in dir with the password and lists it.
func OpenCVault(ctx context.Context, dir, password string) (*CVault, error) {
	c, err := readCVConfig(dir)
	if err != nil {
		return nil, err
	}
	mk, err := c.unwrap(password)
	if err != nil {
		return nil, err
	}
	v, err := newCVault(dir, c, mk)
	if err != nil {
		return nil, err
	}
	if err := v.Refresh(ctx); err != nil {
		v.Lock()
		return nil, err
	}
	return v, nil
}

func newCVault(dir string, c *cvConfig, mk []byte) (*CVault, error) {
	mkey := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, mk, c.VaultID, []byte("zzip cvault meta v1")), mkey); err != nil {
		clear(mk)
		return nil, err
	}
	meta, err := chacha20poly1305.NewX(mkey)
	if err != nil {
		clear(mk)
		clear(mkey)
		return nil, err
	}
	manKey, err1 := cvSubAEAD(mk, c.VaultID, "zzip cvault manifest v1")
	hwmKey, err2 := cvSubAEAD(mk, c.VaultID, "zzip cvault hwm v1")
	if err := errors.Join(err1, err2); err != nil {
		clear(mk)
		clear(mkey)
		wipeAEAD(meta)
		return nil, err
	}
	return &CVault{Dir: dir, mk: mk, metaKey: mkey, meta: meta, vid: c.VaultID, cfg: c, recs: map[string]*cvRec{}, manKey: manKey, hwmKey: hwmKey}, nil
}

func writeCVConfig(dir string, c *cvConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if len(c.extra) > 0 {
		var all map[string]json.RawMessage
		if err := json.Unmarshal(b, &all); err != nil {
			return err
		}
		for k, raw := range c.extra {
			all[k] = raw
		}
		if b, err = json.Marshal(all); err != nil {
			return err
		}
	}
	var ib bytes.Buffer
	if err := json.Indent(&ib, b, "", "  "); err != nil {
		return err
	}
	b = ib.Bytes()
	return cvWriteAtomic(filepath.Join(dir, cvConfigName), b)
}

func cvWriteAtomic(dst string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(dst), cvTmpPrefix+"*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(dst))
	return nil
}

// ---- locking ----

func (v *CVault) begin() error {
	v.op.RLock()
	if v.locking.Load() || v.mk == nil {
		v.op.RUnlock()
		return ErrCVLocked
	}
	return nil
}

func (v *CVault) end() { v.op.RUnlock() }

// alive: an operation goes on only while the vault is unlocked and ctx is not done.
func (v *CVault) alive(ctx context.Context) error {
	if v.locking.Load() {
		return ErrCVLocked
	}
	return ctx.Err()
}

// Lock forgets the master key and the metadata key (zeroed) and the index. Content keys
// are never kept: they are read from each file's metadata when needed and zeroed after. It never blocks: operations still running stop at their next check and the
// keys are wiped as soon as the last one has returned (at once if none is running).
func (v *CVault) Lock() {
	if v == nil {
		return
	}
	v.locking.Store(true)
	if v.op.TryLock() {
		v.wipe()
		v.op.Unlock()
		return
	}
	go func() {
		v.op.Lock()
		v.wipe()
		v.op.Unlock()
	}()
}

func (v *CVault) wipe() {
	clear(v.mk)
	clear(v.metaKey)
	wipeAEAD(v.meta)
	wipeAEAD(v.manKey)
	wipeAEAD(v.hwmKey)
	v.mu.Lock()
	v.recs, v.probs, v.man = nil, nil, nil
	v.mk, v.metaKey, v.meta, v.manKey, v.hwmKey = nil, nil, nil, nil, nil
	v.mu.Unlock()
}

// Locked reports whether Lock was called.
func (v *CVault) Locked() bool { return v == nil || v.locking.Load() }

// ---- names, paths, layout ----

func cvPad(n int64) int64 {
	if n <= 0 {
		return cvSizePad
	}
	return (n + cvSizePad - 1) / cvSizePad * cvSizePad
}

func cvStreamLen(n int64) int64 {
	return n + chacha20poly1305.Overhead*((n+ChunkSize-1)/ChunkSize)
}

func cvRel(raw []byte) string {
	return cvDataDir + "/" + hex.EncodeToString(raw[:1]) + "/" + cvB32.EncodeToString(raw) + cvExt
}

// cvParseName reads a file name in d/xx/: "<id>.zzc", or a conflict copy made by a cloud
// app ("<id> (1).zzc", "<id>-PC.zzc", "<id> (conflicted copy …).zzc").
func cvParseName(name string) (raw []byte, conflict, ok bool) {
	if len(name) <= cvIDChars || !strings.Contains(strings.ToLower(name[cvIDChars:]), cvExt) {
		return nil, false, false
	}
	id := name[:cvIDChars]
	raw, err := cvB32.DecodeString(id)
	if err != nil || len(raw) != cvIDLen || cvB32.EncodeToString(raw) != id {
		return nil, false, false
	}
	return raw, name[cvIDChars:] != cvExt, true
}

// CVCleanPath checks and normalises a path inside the vault ("" is the top folder).
// It applies the same rules as names inside a .zzip (no "..", no reserved Windows names…).
func CVCleanPath(p string) (string, error) {
	p = strings.Trim(strings.ReplaceAll(p, "\\", "/"), "/")
	if p == "" {
		return "", nil
	}
	if _, err := safeJoin(string(filepath.Separator)+"v", p); err != nil {
		return "", errors.New(msgf("Μη έγκυρο όνομα: %q", p))
	}
	return path.Clean(p), nil
}

func cvJoin(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// utf16Len is the length of s in UTF-16 code units: what Windows counts for the
// 255-character limit of a file name (safeJoin), not bytes.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func cvEq(a, b string) bool { return strings.EqualFold(a, b) }

func cvUnder(p, dir string) bool {
	return len(p) > len(dir) && p[len(dir)] == '/' && strings.EqualFold(p[:len(dir)], dir)
}

// ---- reading .zzc ----

func (v *CVault) metaAD(head, raw []byte) []byte {
	b := append(append([]byte{}, head...), raw...)
	return append(b, v.vid...)
}

func (v *CVault) contentAD(head, raw []byte) []byte {
	b := append([]byte(cvMagic), head[4])
	b = append(b, raw...)
	b = append(b, v.vid...)
	return append(b, head[34:cvHeadLen]...)
}

// readMeta reads and authenticates the header and metadata of a .zzc whose name gives raw.
func (v *CVault) readMeta(r io.Reader, raw []byte) (head []byte, m cvMeta, metaLen int64, sum [32]byte, err error) {
	head = make([]byte, cvHeadLen)
	if _, err = io.ReadFull(r, head); err != nil {
		return nil, m, 0, sum, ErrTruncated
	}
	if string(head[:4]) != cvMagic {
		return nil, m, 0, sum, ErrNotArchive
	}
	if head[4] != cvVersion || head[5] != 0 {
		return nil, m, 0, sum, errors.New(msgf("Μη υποστηριζόμενη έκδοση αρχείου (%d)", head[4]))
	}
	n := binary.BigEndian.Uint32(head[30:34])
	if n < chacha20poly1305.Overhead || n > cvMaxMeta {
		return nil, m, 0, sum, ErrCorrupt
	}
	ct := make([]byte, n)
	if _, err = io.ReadFull(r, ct); err != nil {
		return nil, m, 0, sum, ErrTruncated
	}
	pt, oerr := v.meta.Open(nil, head[6:30], ct, v.metaAD(head, raw))
	if oerr != nil {
		return nil, m, 0, sum, ErrCorrupt
	}
	defer clear(pt)
	if err = json.Unmarshal(pt, &m); err != nil {
		return nil, m, 0, sum, ErrCorrupt
	}
	p, perr := CVCleanPath(m.Path)
	if perr != nil || p == "" || p != m.Path || m.Size < 0 || len(m.Key) != chacha20poly1305.KeySize || (m.Dir && m.Size != 0) {
		clear(m.Key)
		return nil, cvMeta{}, 0, sum, ErrCorrupt
	}
	h := sha256.New()
	h.Write(head)
	h.Write(ct)
	copy(sum[:], h.Sum(nil))
	return head, m, int64(n), sum, nil
}

func (v *CVault) loadRec(rel string, raw []byte, conflict bool) (*cvRec, error) {
	f, err := os.Open(filepath.Join(v.Dir, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	head, m, metaLen, sum, err := v.readMeta(f, raw)
	if err != nil {
		return nil, err
	}
	clear(m.Key) // content keys are read again from the file when needed, never kept
	if st.Size() != cvHeadLen+metaLen+cvStreamLen(cvPad(m.Size)) {
		return nil, ErrTruncated
	}
	return &cvRec{
		CVEntry: CVEntry{Path: m.Path, Size: m.Size, ModTime: time.Unix(0, m.Mod), IsDir: m.Dir, File: rel, Ver: hex.EncodeToString(sum[:])},
		raw:     raw, conflict: conflict, mver: m.Ver, head: head, metaLen: metaLen, fsize: st.Size(), fmod: st.ModTime(),
	}, nil
}

// cvReader returns exactly Size plaintext bytes; at the end it reads and authenticates
// the padding up to the final chunk, so a truncated or extended file is an error.
type cvReader struct {
	d    *decReader
	aead cipher.AEAD
	left int64
	pad  int64
}

func (v *CVault) contentReader(f io.Reader, r *cvRec, key []byte) (*cvReader, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	h := &header{raw: v.contentAD(r.head, r.raw), prefix: append([]byte{}, r.head[34:cvHeadLen]...), chunk: ChunkSize}
	d := &decReader{r: bufio.NewReaderSize(f, 1<<16), h: h, aead: aead, in: make([]byte, ChunkSize+chacha20poly1305.Overhead)}
	return &cvReader{d: d, aead: aead, left: r.Size, pad: cvPad(r.Size) - r.Size}, nil
}

func (c *cvReader) Read(p []byte) (int, error) {
	if c.left == 0 {
		if err := c.finish(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.d.Read(p)
	c.left -= int64(n)
	if err == io.EOF {
		return n, ErrTruncated
	}
	if err != nil {
		return n, err
	}
	if c.left == 0 {
		if err := c.finish(); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (c *cvReader) finish() error {
	if c.pad < 0 {
		return nil // already done
	}
	n, err := io.Copy(io.Discard, c.d)
	if err != nil {
		return err
	}
	if n != c.pad {
		return ErrCorrupt
	}
	c.pad = -1
	return nil
}

func (c *cvReader) close() {
	if c.d.out != nil {
		clear(c.d.out[:cap(c.d.out)])
	}
	wipeAEAD(c.aead)
}

// openRec opens the .zzc of r for reading its content.
func (v *CVault) openRec(r *cvRec) (*os.File, *cvReader, error) {
	f, err := os.Open(filepath.Join(v.Dir, filepath.FromSlash(r.File)))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, ErrCVNotFound
		}
		return nil, nil, err
	}
	head, m, _, _, err := v.readMeta(f, r.raw)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	defer clear(m.Key)
	cur := *r // the file may have been renamed meanwhile (same id, same content)
	cur.head, cur.Size = head, m.Size
	cr, err := v.contentReader(f, &cur, m.Key)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, cr, nil
}

// ---- writing .zzc ----

// writeRec writes a new .zzc with id raw and metadata m (m.Key set), its content being
// exactly m.Size bytes from src, through a temporary file renamed into place.
func (v *CVault) writeRec(ctx context.Context, raw []byte, m cvMeta, src io.Reader, prog func(int64)) (*cvRec, error) {
	rel := cvRel(raw)
	final := filepath.Join(v.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(final), cvTmpPrefix+"*.tmp")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	head, ct, err := v.sealMeta(raw, m, nil)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(f, 1<<16)
	bw.Write(head)
	bw.Write(ct)
	aead, err := chacha20poly1305.NewX(m.Key)
	if err != nil {
		return nil, err
	}
	defer wipeAEAD(aead)
	h := &header{raw: v.contentAD(head, raw), prefix: append([]byte{}, head[34:cvHeadLen]...), chunk: ChunkSize}
	ew := &encWriter{w: bw, h: h, aead: aead, buf: make([]byte, 0, ChunkSize)}
	defer clear(ew.buf[:cap(ew.buf)])
	if err := v.copyN(ctx, ew, src, m.Size, prog); err != nil {
		return nil, err
	}
	if src != nil && m.Size >= 0 { // the source must end exactly here
		var one [1]byte
		if n, _ := src.Read(one[:]); n > 0 {
			return nil, errCVShort
		}
	}
	if _, err := ew.Write(make([]byte, cvPad(m.Size)-m.Size)); err != nil {
		return nil, err
	}
	if err := ew.Close(); err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := v.alive(ctx); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return nil, err
	}
	ok = true
	syncDir(filepath.Dir(final))
	return v.recAfterWrite(rel, raw, head, ct, m)
}

func (v *CVault) recAfterWrite(rel string, raw, head, ct []byte, m cvMeta) (*cvRec, error) {
	st, err := os.Stat(filepath.Join(v.Dir, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(head)
	h.Write(ct)
	return &cvRec{
		CVEntry: CVEntry{Path: m.Path, Size: m.Size, ModTime: time.Unix(0, m.Mod), IsDir: m.Dir, File: rel, Ver: hex.EncodeToString(h.Sum(nil))},
		raw:     raw, mver: m.Ver, head: head, metaLen: int64(len(ct)), fsize: st.Size(), fmod: st.ModTime(),
	}, nil
}

// sealMeta encrypts m. prefix is the stream prefix to keep (nil: a new random one).
func (v *CVault) sealMeta(raw []byte, m cvMeta, prefix []byte) (head, ct []byte, err error) {
	pt, err := json.Marshal(m)
	if err != nil {
		return nil, nil, err
	}
	defer clear(pt)
	if pad := cvMetaPad - len(pt)%cvMetaPad; pad != cvMetaPad {
		pt = append(pt, bytes.Repeat([]byte{' '}, pad)...) // JSON allows trailing spaces
	}
	if len(pt)+chacha20poly1305.Overhead > cvMaxMeta {
		return nil, nil, errors.New("πολύ μεγάλο όνομα")
	}
	head = make([]byte, cvHeadLen)
	copy(head, cvMagic)
	head[4] = cvVersion
	if _, err := rand.Read(head[6:30]); err != nil {
		return nil, nil, err
	}
	binary.BigEndian.PutUint32(head[30:34], uint32(len(pt)+chacha20poly1305.Overhead))
	if prefix != nil {
		copy(head[34:], prefix)
	} else if _, err := rand.Read(head[34:]); err != nil {
		return nil, nil, err
	}
	return head, v.meta.Seal(nil, head[6:30], pt, v.metaAD(head, raw)), nil
}

func (v *CVault) copyN(ctx context.Context, dst io.Writer, src io.Reader, n int64, prog func(int64)) error {
	if n == 0 {
		return nil
	}
	buf := make([]byte, 256<<10)
	defer clear(buf)
	for n > 0 {
		if err := v.alive(ctx); err != nil {
			return err
		}
		k := int64(len(buf))
		if k > n {
			k = n
		}
		got, err := io.ReadFull(src, buf[:k])
		if got > 0 {
			if _, werr := dst.Write(buf[:got]); werr != nil {
				return werr
			}
			n -= int64(got)
			if prog != nil {
				prog(int64(got))
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			if n > 0 {
				return errCVShort
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func newCVID() ([]byte, error) {
	raw := make([]byte, cvIDLen)
	_, err := rand.Read(raw)
	return raw, err
}

func newCVKey() ([]byte, error) {
	k := make([]byte, chacha20poly1305.KeySize)
	_, err := rand.Read(k)
	return k, err
}

// ---- listing ----

var cvIgnored = map[string]bool{CVaultRecoveryName: true, "desktop.ini": true, ".ds_store": true, "thumbs.db": true, ".dropbox": true, ".dropbox.attr": true, "icon\r": true}

func cvIgnore(name string) bool {
	l := strings.ToLower(name)
	return cvIgnored[l] || (strings.HasPrefix(name, cvTmpPrefix) && strings.HasSuffix(l, ".tmp"))
}

// Refresh re-reads the vault folder: new and changed .zzc files are decrypted (header
// and metadata only), files that are gone are dropped. Unknown or unreadable files are
// left alone and listed by Problems.
func (v *CVault) Refresh(ctx context.Context) error {
	if err := v.begin(); err != nil {
		return err
	}
	defer v.end()
	v.mu.Lock()
	old := v.recs
	v.mu.Unlock()
	recs := map[string]*cvRec{}
	seen := map[string]bool{} // ids with some file on disk (even unreadable / still syncing)
	var probs []CVProblem
	top, err := os.ReadDir(v.Dir)
	if err != nil {
		return err
	}
	for _, e := range top {
		if n := e.Name(); n != cvConfigName && n != cvDataDir && n != cvManDir && !cvIgnore(n) {
			probs = append(probs, CVProblem{n, msg("άγνωστο αρχείο ή φάκελος (αγνοήθηκε)")})
		}
	}
	buckets, err := os.ReadDir(filepath.Join(v.Dir, cvDataDir))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, b := range buckets {
		bn := b.Name()
		if cvIgnore(bn) {
			continue
		}
		if _, herr := hex.DecodeString(bn); !b.IsDir() || len(bn) != 2 || herr != nil || strings.ToLower(bn) != bn {
			probs = append(probs, CVProblem{cvDataDir + "/" + bn, msg("άγνωστο αρχείο ή φάκελος (αγνοήθηκε)")})
			continue
		}
		files, err := os.ReadDir(filepath.Join(v.Dir, cvDataDir, bn))
		if err != nil {
			probs = append(probs, CVProblem{cvDataDir + "/" + bn, err.Error()})
			continue
		}
		for _, fe := range files {
			if err := v.alive(ctx); err != nil {
				return err
			}
			name := fe.Name()
			rel := cvDataDir + "/" + bn + "/" + name
			if cvIgnore(name) {
				continue
			}
			raw, conflict, ok := cvParseName(name)
			if !ok || fe.IsDir() {
				probs = append(probs, CVProblem{rel, msg("άγνωστο αρχείο (αγνοήθηκε)")})
				continue
			}
			seen[cvB32.EncodeToString(raw)] = true
			if hex.EncodeToString(raw[:1]) != bn {
				probs = append(probs, CVProblem{rel, msg("σε λάθος υποφάκελο: μετακινήθηκε ή αντικαταστάθηκε (αγνοήθηκε)")})
				continue
			}
			if o := old[rel]; o != nil {
				if fi, err := fe.Info(); err == nil && fi.Size() == o.fsize && fi.ModTime().Equal(o.fmod) {
					recs[rel] = o
					continue
				}
			}
			r, err := v.loadRec(rel, raw, conflict)
			if err != nil {
				reason := msg("δεν αποκρυπτογραφείται: αλλοιωμένο ή από άλλον φάκελο (αγνοήθηκε)")
				if errors.Is(err, ErrTruncated) {
					reason = msg("ελλιπές: ίσως συγχρονίζεται ακόμα ή κόπηκε (αγνοήθηκε)")
				}
				probs = append(probs, CVProblem{rel, reason})
				continue
			}
			recs[rel] = r
		}
	}
	v.mu.Lock()
	v.recs, v.probs = recs, probs
	v.mu.Unlock()
	if err := v.checkManifest(recs, seen); err != nil {
		return err
	}
	v.mu.Lock()
	dirty := v.man.dirty
	v.mu.Unlock()
	if dirty {
		v.commit() // first unlock of an older vault, or newer state than the manifests hold
	} else {
		v.learnHWM()
	}
	return nil
}

// Problems lists files of the vault folder that were ignored by the last Refresh.
func (v *CVault) Problems() []CVProblem {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]CVProblem(nil), v.probs...)
}

// Entries lists the vault, sorted by path. Conflict copies (and a second file with the
// same path) have Conflict set; duplicate folder entries are listed once.
func (v *CVault) Entries() []CVEntry {
	v.mu.Lock()
	defer v.mu.Unlock()
	list := make([]*cvRec, 0, len(v.recs))
	for _, r := range v.recs {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if la, lb := strings.ToLower(a.Path), strings.ToLower(b.Path); la != lb {
			return la < lb
		}
		if a.conflict != b.conflict {
			return !a.conflict
		}
		if !a.ModTime.Equal(b.ModTime) {
			return a.ModTime.Before(b.ModTime)
		}
		return a.File < b.File
	})
	out := make([]CVEntry, 0, len(list))
	seen := map[string]bool{}
	first := map[string]string{} // lower-case path -> path of the first file with it
	for _, r := range list {
		k := strings.ToLower(r.Path)
		e := r.CVEntry
		if r.IsDir {
			if seen["d:"+k] {
				continue
			}
			seen["d:"+k] = true
			out = append(out, e)
			continue
		}
		e.Conflict = r.conflict || seen["f:"+k]
		if seen["f:"+k] && !r.conflict {
			e.SameName = first[k] // Windows names ignore case: "Case.txt" and "case.txt" clash
		} else if !seen["f:"+k] {
			first[k] = r.Path
		}
		seen["f:"+k] = true
		out = append(out, e)
	}
	return out
}

func (v *CVault) rec(file string) (*cvRec, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if r := v.recs[file]; r != nil {
		return r, nil
	}
	return nil, ErrCVNotFound
}

// existsLocked: a file or folder (explicit or implied by a file in it) has this path.
func (v *CVault) existsLocked(p string) bool {
	for _, r := range v.recs {
		if cvEq(r.Path, p) || cvUnder(r.Path, p) {
			return true
		}
	}
	return false
}

// Exists reports whether a file or folder has the path p.
func (v *CVault) Exists(p string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.existsLocked(p)
}

func (v *CVault) put(r *cvRec) {
	v.mu.Lock()
	v.recs[r.File] = r
	v.mu.Unlock()
}

func (v *CVault) drop(file string) {
	v.mu.Lock()
	delete(v.recs, file)
	v.mu.Unlock()
}

// uniquePath returns p, or "name (2).ext", "name (3).ext"… if p is taken.
func (v *CVault) uniquePath(p string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	dir, base := path.Split(p)
	ext := path.Ext(base)
	cand := p
	for i := 2; v.existsLocked(cand); i++ {
		cand = dir + fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(base, ext), i, ext)
	}
	return cand
}

// ---- operations ----

// CVAdded is a file added from disk (for ShredOriginals).
type CVAdded struct {
	Src  string // the original on disk
	File string // its .zzc
}

// AddPaths encrypts files and folders from disk into the vault folder destDir ("" =
// top). A name that already exists gets " (2)" etc. Empty folders are kept. Links and
// devices are skipped. On error or cancel, what was added so far stays and is returned.
func (v *CVault) AddPaths(ctx context.Context, inputs []string, destDir string, prog Progress) (added []CVAdded, skipped []string, err error) {
	destDir, err = CVCleanPath(destDir)
	if err != nil {
		return nil, nil, err
	}
	if err := v.begin(); err != nil {
		return nil, nil, err
	}
	defer v.end()
	defer v.commit() // the manifest (runs before end: keys are still there)
	items, total, skipped, err := collect(inputs, nil, nil)
	if err != nil {
		return nil, skipped, err
	}
	// a top-level name that exists in the vault already gets " (2)"…
	tops := map[string]string{}
	hasChild := map[string]bool{}
	for _, it := range items {
		top, _, _ := strings.Cut(it.name, "/")
		if _, ok := tops[top]; !ok {
			tops[top] = path.Base(v.uniquePath(cvJoin(destDir, top)))
		}
		if i := strings.LastIndexByte(it.name, '/'); i > 0 {
			hasChild[it.name[:i]] = true
		}
	}
	var done int64
	step := func(n int64) {
		done += n
		if prog != nil {
			prog(done, total)
		}
	}
	for _, it := range items {
		top, rest, _ := strings.Cut(it.name, "/")
		p := cvJoin(destDir, tops[top])
		if rest != "" {
			p += "/" + rest
		}
		if p, err = CVCleanPath(p); err != nil {
			skipped = append(skipped, it.src)
			continue
		}
		if it.info.IsDir() {
			if hasChild[it.name] {
				continue // implied by its contents
			}
			if _, err := v.writeNew(ctx, p, true, 0, it.info.ModTime(), nil, nil); err != nil {
				return added, skipped, err
			}
			continue
		}
		f, err := os.Open(it.src)
		if err != nil {
			return added, skipped, err
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() && st.Mode()&fs.ModeIrregular == 0 {
			f.Close()
			skipped = append(skipped, it.src)
			continue
		}
		r, err := v.writeNew(ctx, p, false, st.Size(), st.ModTime(), f, step)
		f.Close()
		if err != nil {
			return added, skipped, err
		}
		added = append(added, CVAdded{Src: it.src, File: r.File})
	}
	return added, skipped, nil
}

func (v *CVault) writeNew(ctx context.Context, p string, dir bool, size int64, mod time.Time, src io.Reader, prog func(int64)) (*cvRec, error) {
	raw, err := newCVID()
	if err != nil {
		return nil, err
	}
	key, err := newCVKey()
	if err != nil {
		return nil, err
	}
	defer clear(key)
	r, err := v.writeRec(ctx, raw, cvMeta{Path: p, Size: size, Mod: mod.UnixNano(), Dir: dir, Key: key, Ver: 1}, src, prog)
	if err != nil {
		return nil, err
	}
	v.put(r)
	v.noteLive(r)
	return r, nil
}

// WriteFile stores data as a new file at path p (which must not exist yet).
func (v *CVault) WriteFile(ctx context.Context, p string, data []byte) (CVEntry, error) {
	p, err := CVCleanPath(p)
	if err != nil || p == "" {
		return CVEntry{}, errors.New(msgf("Μη έγκυρο όνομα: %q", p))
	}
	if err := v.begin(); err != nil {
		return CVEntry{}, err
	}
	defer v.end()
	defer v.commit() // the manifest (runs before end: keys are still there)
	if v.Exists(p) {
		return CVEntry{}, ErrCVExists
	}
	r, err := v.writeNew(ctx, p, false, int64(len(data)), time.Now(), bytes.NewReader(data), nil)
	if err != nil {
		return CVEntry{}, err
	}
	return r.CVEntry, nil
}

// MkDir makes an (empty) folder.
func (v *CVault) MkDir(p string) error {
	p, err := CVCleanPath(p)
	if err != nil || p == "" {
		return errors.New(msgf("Μη έγκυρο όνομα: %q", p))
	}
	if err := v.begin(); err != nil {
		return err
	}
	defer v.end()
	defer v.commit() // the manifest (runs before end: keys are still there)
	if v.Exists(p) {
		return ErrCVExists
	}
	_, err = v.writeNew(context.Background(), p, true, 0, time.Now(), nil, nil)
	return err
}

// ReadAll decrypts one file into memory (at most max bytes) and authenticates all of
// it. The entry returned carries the version token for Replace.
func (v *CVault) ReadAll(ctx context.Context, file string, max int64) ([]byte, CVEntry, error) {
	if err := v.begin(); err != nil {
		return nil, CVEntry{}, err
	}
	defer v.end()
	r, err := v.rec(file)
	if err != nil {
		return nil, CVEntry{}, err
	}
	if r.IsDir {
		return nil, CVEntry{}, errors.New("είναι φάκελος")
	}
	fresh, err := v.loadRec(r.File, r.raw, r.conflict)
	if err != nil {
		if os.IsNotExist(err) {
			err = ErrCVNotFound
		}
		return nil, CVEntry{}, err
	}
	if fresh.Size > max {
		return nil, CVEntry{}, fmt.Errorf("%w %s", ErrEntryTooBig, msgf("(πάνω από %d MB)", max>>20))
	}
	f, cr, err := v.openRec(fresh)
	if err != nil {
		return nil, CVEntry{}, err
	}
	defer f.Close()
	defer cr.close()
	data := make([]byte, fresh.Size)
	if err := v.copyN(ctx, &sliceWriter{b: data}, cr, fresh.Size, nil); err != nil {
		Zero(data)
		return nil, CVEntry{}, err
	}
	if err := cr.finish(); err != nil {
		Zero(data)
		return nil, CVEntry{}, err
	}
	e := fresh.CVEntry
	e.Conflict = r.conflict
	return data, e, nil
}

type sliceWriter struct {
	b []byte
	n int
}

func (s *sliceWriter) Write(p []byte) (int, error) {
	if s.n+len(p) > len(s.b) {
		return 0, errCVShort
	}
	copy(s.b[s.n:], p)
	s.n += len(p)
	return len(p), nil
}

// Replace saves new contents for a file read with ReadAll: if the .zzc still is the
// version ver, a new .zzc (new id, new key) is written and only then the old one removed.
// Otherwise ErrCVChanged and nothing is written.
func (v *CVault) Replace(ctx context.Context, file, ver string, data []byte) (CVEntry, error) {
	if err := v.begin(); err != nil {
		return CVEntry{}, err
	}
	defer v.end()
	defer v.commit() // the manifest (runs before end: keys are still there)
	// one editor save per vault from the version check to the removal of the old .zzc:
	// two windows of one file can never both pass the check (archlock.go)
	unlock := lockArchive(v.Dir)
	defer unlock()
	r, err := v.rec(file)
	if err != nil {
		return CVEntry{}, ErrCVChanged
	}
	cur, err := v.loadRec(r.File, r.raw, r.conflict)
	if err != nil {
		return CVEntry{}, ErrCVChanged
	}
	if cur.Ver != ver || cur.IsDir {
		return CVEntry{}, ErrCVChanged
	}
	nr, err := v.writeNew(ctx, cur.Path, false, int64(len(data)), time.Now(), bytes.NewReader(data), nil)
	if err != nil {
		return CVEntry{}, err
	}
	if err := os.Remove(filepath.Join(v.Dir, filepath.FromSlash(r.File))); err == nil || os.IsNotExist(err) {
		v.drop(r.File)
		v.noteGone(r)
	} // else: both stay and the old one shows as a conflict copy
	return nr.CVEntry, nil
}

// targets: the entries with path p or inside folder p.
func (v *CVault) targets(p string) []*cvRec {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []*cvRec
	for _, r := range v.recs {
		if cvEq(r.Path, p) || cvUnder(r.Path, p) {
			out = append(out, r)
		}
	}
	return out
}

// Move renames or moves a file or a whole folder (every entry under it) to newPath.
// Only metadata is rewritten (same id, same content), except for conflict copies which
// are re-encrypted under a new id. With file set, only that one .zzc is moved (use it
// for a conflict copy whose path is shared with the original).
func (v *CVault) Move(ctx context.Context, oldPath, file, newPath string) (int, error) {
	oldPath, err := CVCleanPath(oldPath)
	if err != nil {
		return 0, err
	}
	if newPath, err = CVCleanPath(newPath); err != nil || newPath == "" || (oldPath == "" && file == "") {
		return 0, errors.New(msgf("Μη έγκυρο όνομα: %q", newPath))
	}
	if err := v.begin(); err != nil {
		return 0, err
	}
	defer v.end()
	defer v.commit() // the manifest (runs before end: keys are still there)
	var list []*cvRec
	if file != "" {
		r, err := v.rec(file)
		if err != nil {
			return 0, err
		}
		list = []*cvRec{r}
		oldPath = r.Path
	} else {
		list = v.targets(oldPath)
	}
	if cvUnder(newPath, oldPath) {
		return 0, errors.New("Ένας φάκελος δεν μπαίνει μέσα στον εαυτό του")
	}
	if len(list) == 0 {
		return 0, ErrCVNotFound
	}
	if !cvEq(oldPath, newPath) && v.Exists(newPath) {
		return 0, ErrCVExists
	}
	n := 0
	for _, r := range list {
		if err := v.alive(ctx); err != nil {
			return n, err
		}
		np := newPath + r.Path[len(oldPath):]
		if r.conflict {
			err = v.recopy(ctx, r, np)
		} else {
			err = v.rewriteMeta(ctx, r, np)
		}
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// rewriteMeta writes the .zzc again with a new path in its metadata; the content
// ciphertext is copied unchanged (it is bound to the id, which stays).
func (v *CVault) rewriteMeta(ctx context.Context, r *cvRec, np string) error {
	full := filepath.Join(v.Dir, filepath.FromSlash(r.File))
	in, err := os.Open(full)
	if err != nil {
		return ErrCVChanged
	}
	head, m, _, sum, err := v.readMeta(in, r.raw)
	if err != nil || hex.EncodeToString(sum[:]) != r.Ver {
		in.Close()
		clear(m.Key)
		return ErrCVChanged
	}
	m.Path = np
	m.Ver = max(m.Ver, v.knownVer(r.raw)) + 1
	nh, ct, err := v.sealMeta(r.raw, m, head[34:cvHeadLen])
	if err != nil {
		in.Close()
		clear(m.Key)
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(full), cvTmpPrefix+"*.tmp")
	if err != nil {
		in.Close()
		clear(m.Key)
		return err
	}
	tmp := f.Name()
	_, err = f.Write(append(append([]byte{}, nh...), ct...))
	if err == nil {
		_, err = io.Copy(f, &ctxReader{ctx: ctx, v: v, r: in})
	}
	in.Close()
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, full)
	}
	if err != nil {
		os.Remove(tmp)
		clear(m.Key)
		return err
	}
	syncDir(filepath.Dir(full))
	nr, err := v.recAfterWrite(r.File, r.raw, nh, ct, m)
	clear(m.Key)
	if err != nil {
		return err
	}
	nr.conflict = r.conflict
	v.put(nr)
	v.noteLive(nr)
	return nil
}

type ctxReader struct {
	ctx context.Context
	v   *CVault
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.v.alive(c.ctx); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// recopy re-encrypts r under a new id at path np, then removes r's .zzc.
func (v *CVault) recopy(ctx context.Context, r *cvRec, np string) error {
	f, cr, err := v.openRec(r)
	if err != nil {
		return err
	}
	nr, err := v.writeNew(ctx, np, r.IsDir, r.Size, r.ModTime, cr, nil)
	if err == nil {
		err = cr.finish()
	}
	cr.close()
	f.Close()
	if err != nil {
		if nr != nil {
			os.Remove(filepath.Join(v.Dir, filepath.FromSlash(nr.File)))
			v.drop(nr.File)
		}
		return err
	}
	if err := os.Remove(filepath.Join(v.Dir, filepath.FromSlash(r.File))); err != nil && !os.IsNotExist(err) {
		return err
	}
	v.drop(r.File)
	v.noteGone(r)
	return nil
}

// Delete removes a file or a whole folder (every .zzc under it). With file set, only
// that .zzc. The cloud usually keeps deleted files in its recycle bin and old versions.
func (v *CVault) Delete(p, file string) (int, error) {
	if err := v.begin(); err != nil {
		return 0, err
	}
	defer v.end()
	defer v.commit() // the manifest (runs before end: keys are still there)
	var list []*cvRec
	if file != "" {
		r, err := v.rec(file)
		if err != nil {
			return 0, err
		}
		list = []*cvRec{r}
	} else {
		var err error
		if p, err = CVCleanPath(p); err != nil || p == "" {
			return 0, errors.New(msgf("Μη έγκυρο όνομα: %q", p))
		}
		list = v.targets(p)
	}
	n := 0
	for _, r := range list {
		if err := os.Remove(filepath.Join(v.Dir, filepath.FromSlash(r.File))); err != nil && !os.IsNotExist(err) {
			return n, err
		}
		v.drop(r.File)
		v.noteGone(r)
		n++
	}
	return n, nil
}

// Export decrypts files into dest. Each file keeps its path relative to base (a vault
// folder, "" = top); conflict copies get " (διένεξη)" in the name. Existing files on
// disk are never overwritten (" (2)" etc). A file that fails to authenticate is removed
// again. It returns the paths written.
func (v *CVault) Export(ctx context.Context, files []string, base, dest string, prog Progress) ([]string, error) {
	base, err := CVCleanPath(base)
	if err != nil {
		return nil, err
	}
	if err := v.begin(); err != nil {
		return nil, err
	}
	defer v.end()
	var recs []*cvRec
	var total int64
	for _, fl := range files {
		r, err := v.rec(fl)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r)
		total += r.Size
	}
	var done int64
	step := func(n int64) {
		done += n
		if prog != nil {
			prog(done, total)
		}
	}
	var out []string
	for _, r := range recs {
		rel := r.Path
		if base != "" {
			if !cvUnder(rel, base) {
				return out, errors.New(msgf("το %q δεν είναι μέσα στο %q", rel, base))
			}
			rel = rel[len(base)+1:]
		}
		if r.conflict {
			ext := path.Ext(rel)
			rel = strings.TrimSuffix(rel, ext) + msg(" (διένεξη)") + ext
		}
		target, err := safeJoin(dest, rel)
		if err != nil {
			return out, err
		}
		if r.IsDir {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return out, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return out, err
		}
		written, err := v.exportOne(ctx, r, target, step)
		if err != nil {
			return out, err
		}
		out = append(out, written)
	}
	return out, nil
}

func (v *CVault) exportOne(ctx context.Context, r *cvRec, target string, step func(int64)) (string, error) {
	var w *os.File
	var err error
	ext := filepath.Ext(target)
	for i := 1; ; i++ {
		name := target
		if i > 1 {
			name = strings.TrimSuffix(target, ext) + fmt.Sprintf(" (%d)", i) + ext
		}
		w, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil || !os.IsExist(err) || i > 999 {
			break
		}
	}
	if err != nil {
		return "", err
	}
	name := w.Name()
	f, cr, err := v.openRec(r)
	if err == nil {
		err = v.copyN(ctx, w, cr, r.Size, step)
		if err == nil {
			err = cr.finish()
		}
		cr.close()
		f.Close()
	}
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name) // never leave a partial or unauthenticated file
		return "", err
	}
	os.Chtimes(name, time.Now(), r.ModTime)
	return name, nil
}

// ChangePassword wraps the master key again with a new password (new salt): fast, the
// files are not touched. oldPassword must be the current one. Old versions of vault.json
// kept by the cloud still open with the old password.
func (v *CVault) ChangePassword(oldPassword, newPassword string, p Params) error {
	if PasswordLen(newPassword) < MinPasswordLen {
		return ErrShortPassword
	}
	if StrengthBits(newPassword) < MinStrengthBits {
		return ErrCVWeak
	}
	if !p.valid() {
		return errors.New("μη έγκυρες ρυθμίσεις κλειδιού")
	}
	if err := v.begin(); err != nil {
		return err
	}
	defer v.end()
	cur, err := readCVConfig(v.Dir)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur.VaultID, v.vid) {
		return ErrCVChanged
	}
	mk, err := cur.unwrap(oldPassword)
	if err != nil {
		return err
	}
	same := subtle.ConstantTimeCompare(mk, v.mk) == 1
	clear(mk)
	if !same {
		return ErrCVWrongPassword
	}
	c, err := cvSeal(newPassword, v.mk, v.vid, p, cur)
	if err != nil {
		return err
	}
	if err := v.alive(context.Background()); err != nil {
		return err
	}
	if err := writeCVConfig(v.Dir, c); err != nil {
		return err
	}
	v.mu.Lock()
	v.cfg = c
	v.mu.Unlock()
	return nil
}

// ShredOriginals destroys files that AddPaths stored, like ShredVerified: first every
// .zzc is decrypted in full and compared byte by byte with its original (nothing is
// destroyed unless all match), then each original is opened exclusively, checked to be
// the very same file with the same SHA-256, overwritten with Method and deleted. Folders
// among inputs are removed only if they end up empty.
func (v *CVault) ShredOriginals(ctx context.Context, inputs []string, added []CVAdded, prog Progress) (res ShredResult, err error) {
	want, order, total, err := v.verifyAdded(ctx, added)
	if err != nil {
		return res, fmt.Errorf("%w (%v)", ErrNotVerified, err)
	}
	var done int64
	for _, src := range order {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		w := want[src]
		os.Chmod(src, 0o666)
		f, err := openExclusive(src)
		if err != nil {
			res.Failed = append(res.Failed, src)
			continue
		}
		st, err := f.Stat()
		if err != nil || !os.SameFile(st, w.fi) || st.Size() != w.fi.Size() {
			f.Close()
			res.Changed = append(res.Changed, src)
			continue
		}
		fp := newFingerprinter(st.Size(), true)
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(h, fp.writer()), f); err != nil || [32]byte(h.Sum(nil)) != w.sum {
			f.Close()
			res.Changed = append(res.Changed, src)
			continue
		}
		over, err := shredOpen(f, src)
		switch {
		case err != nil:
			res.Failed = append(res.Failed, src)
		case over:
			res.Shredded = append(res.Shredded, src)
			fp.commitAdd()
		default:
			res.DeletedOnly = append(res.DeletedOnly, src)
			fp.commitAdd()
		}
		done += st.Size()
		if prog != nil {
			prog(done, total)
		}
	}
	var dirs []string
	for _, in := range inputs {
		if st, err := os.Lstat(in); err == nil && st.IsDir() {
			filepath.WalkDir(in, func(p string, d fs.DirEntry, err error) error {
				if err == nil && d.IsDir() {
					dirs = append(dirs, p)
				}
				return nil
			})
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		removeEmptyDir(d)
	}
	scrub := append([]string(nil), dirs...)
	for _, p := range append(append([]string(nil), res.Shredded...), res.DeletedOnly...) {
		scrub = append(scrub, filepath.Dir(p))
	}
	for _, d := range dirs {
		scrub = append(scrub, filepath.Dir(d))
	}
	ScrubDirNames(scrub)
	return res, nil
}

func (v *CVault) verifyAdded(ctx context.Context, added []CVAdded) (map[string]verified, []string, int64, error) {
	if err := v.begin(); err != nil {
		return nil, nil, 0, err
	}
	defer v.end()
	want := map[string]verified{}
	var order []string
	var total int64
	for _, a := range added {
		if err := v.alive(ctx); err != nil {
			return nil, nil, 0, err
		}
		if _, dup := want[a.Src]; dup {
			continue
		}
		r, err := v.rec(a.File)
		if err != nil {
			return nil, nil, 0, err
		}
		src, err := os.Open(a.Src)
		if err != nil {
			return nil, nil, 0, err
		}
		fi, err := src.Stat()
		if err != nil {
			src.Close()
			return nil, nil, 0, err
		}
		f, cr, err := v.openRec(r)
		if err != nil {
			src.Close()
			return nil, nil, 0, err
		}
		sum := sha256.New()
		same, err := sameContent(src, io.TeeReader(cr, sum))
		if err == nil && same {
			err = cr.finish()
		}
		cr.close()
		f.Close()
		src.Close()
		if err != nil {
			return nil, nil, 0, err
		}
		if !same {
			return nil, nil, 0, errors.New("τα περιεχόμενα διαφέρουν")
		}
		want[a.Src] = verified{[32]byte(sum.Sum(nil)), fi}
		order = append(order, a.Src)
		total += fi.Size()
	}
	return want, order, total, nil
}

// ---- recovery kit (docs/recovery-design.md) ----

// CVaultRecoveryName is the recovery slot inside a cloud vault folder (ignored by Refresh).
const CVaultRecoveryName = "recovery.zzrk"

// RecoverySecret returns copies of the master key and the vault id, for sealing the
// vault's recovery slot (zero mk after use).
func (v *CVault) RecoverySecret() (mk, vid []byte, err error) {
	if err := v.begin(); err != nil {
		return nil, nil, err
	}
	defer v.end()
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]byte{}, v.mk...), append([]byte{}, v.vid...), nil
}

// CVaultID is the vault id of the cloud vault in dir (for the recovery bind).
func CVaultID(dir string) ([]byte, error) {
	c, err := readCVConfig(dir)
	if err != nil {
		return nil, err
	}
	return c.VaultID, nil
}

// errCVForeignKey: the master key from a recovery slot is not this vault's.
var errCVForeignKey = errors.New("Το κλειδί από το κιτ δεν ανοίγει αυτόν τον φάκελο")

// errCVUnprovable: an older vault (no key check value) that holds nothing to test a key on.
var errCVUnprovable = errors.New("Αυτός ο φάκελος cloud είναι άδειος και παλιάς μορφής, οπότε δεν μπορεί να ελεγχθεί αν το κλειδί από το κιτ είναι δικό του. " +
	"Ο κωδικός ΔΕΝ άλλαξε. Αφού είναι άδειος, φτιάξε απλώς νέο φάκελο cloud.")

// proveKey: the vault's key opens at least one manifest or file that is in the folder.
// errCVForeignKey if things are there but none opens, errCVUnprovable if nothing is.
func (v *CVault) proveKey() error {
	if err := v.begin(); err != nil {
		return err
	}
	defer v.end()
	something := false
	if list, err := os.ReadDir(filepath.Join(v.Dir, cvManDir)); err == nil && len(list) > 0 {
		something = true
		if mans, _, err := v.readManifests(); err == nil && len(mans) > 0 {
			return nil
		}
	}
	buckets, _ := os.ReadDir(filepath.Join(v.Dir, cvDataDir))
	for _, b := range buckets {
		files, _ := os.ReadDir(filepath.Join(v.Dir, cvDataDir, b.Name()))
		for _, fe := range files {
			raw, conflict, ok := cvParseName(fe.Name())
			if !ok || fe.IsDir() {
				continue
			}
			something = true
			if _, err := v.loadRec(cvDataDir+"/"+b.Name()+"/"+fe.Name(), raw, conflict); err == nil {
				return nil
			}
		}
	}
	if something {
		return errCVForeignKey
	}
	return errCVUnprovable
}

// ResetCVaultPassword sets a new password with the master key from the recovery kit.
// A master key that is not the vault's is refused: checked against the key check value
// (new vaults) and, in any case, it must open the files that are there.
func ResetCVaultPassword(ctx context.Context, dir string, mk []byte, newPassword string, p Params) (*CVault, error) {
	if PasswordLen(newPassword) < MinPasswordLen {
		return nil, ErrShortPassword
	}
	if StrengthBits(newPassword) < MinStrengthBits {
		return nil, ErrCVWeak
	}
	c, err := readCVConfig(dir)
	if err != nil {
		return nil, err
	}
	if len(c.KCV) > 0 && subtle.ConstantTimeCompare(cvKCV(mk, c.VaultID), c.KCV) != 1 {
		return nil, errCVForeignKey
	}
	v, err := newCVault(dir, c, append([]byte{}, mk...))
	if err != nil {
		return nil, err
	}
	if len(c.KCV) == 0 { // older vault: the key must open something that is there
		if err := v.proveKey(); err != nil { // before Refresh, which would write a manifest
			v.Lock()
			return nil, err
		}
	}
	if err := v.Refresh(ctx); err != nil {
		v.Lock()
		return nil, err
	}
	if len(v.Entries()) == 0 && len(v.Problems()) > 0 {
		v.Lock()
		return nil, errCVForeignKey
	}
	nc, err := cvSeal(newPassword, v.mk, v.vid, p, c)
	if err != nil {
		v.Lock()
		return nil, err
	}
	if err := writeCVConfig(dir, nc); err != nil {
		v.Lock()
		return nil, err
	}
	v.mu.Lock()
	v.cfg = nc
	v.mu.Unlock()
	return v, nil
}
