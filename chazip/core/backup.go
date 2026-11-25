package core

// «Αντίγραφα ασφαλείας» (docs/backup-design.md): an encrypted, deduplicating backup
// repository on an external disk. This file: the repository (repo.json, keys, the master
// key wrap, recovery) and the chunk store (data/<2 hex>/<64 hex>.zzb).

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// BackupDirName is the folder on the external disk that holds the repositories.
	BackupDirName = "ZzipBackup"
	// PurposeBackup is the recovery-kit purpose of a backup repository's slot.
	PurposeBackup = "backup"
	// BackupRecoveryName is the recovery slot inside a repository.
	BackupRecoveryName = "recovery.zzrk"

	bkFormat       = "zzip-backup"
	bkVersion      = 1
	bkConfigName   = "repo.json"
	bkSnapDir      = "snapshots"
	bkDataDir      = "data"
	bkPlanName     = "prune.zzp"
	bkLockName     = "lock"
	bkReadLockName = "readers"
	bkIDLen        = 16
	bkKCVLen       = 16
	bkMaxConfig    = 16 << 10
	bkTmpPrefix    = ".~zz"

	bkChunkMin = 512 << 10
	bkChunkAvg = 1 << 20
	bkChunkMax = 4 << 20

	bkChunkMagic = "ZZB1"
	bkChunkVer   = 1
	bkChunkHead  = 4 + 1 + 24
	bkFlagRaw    = 0
	bkFlagZstd   = 1
)

// Errors of the backup repository.
var (
	ErrBKWrongPassword = errors.New("Λάθος κωδικός ή αλλοιωμένο repo.json του αντιγράφου")
	ErrBKNotRepo       = errors.New("Δεν είναι αντίγραφο ασφαλείας του Zzip (λείπει το repo.json)")
	ErrBKLocked        = errors.New("Το αντίγραφο ασφαλείας κλείδωσε")
	ErrBKBusy          = errors.New("Το αντίγραφο ασφαλείας χρησιμοποιείται ήδη (άλλο αντίγραφο, έλεγχος ή καθαρισμός τρέχει)")
	ErrBKReading       = errors.New("Το αντίγραφο ασφαλείας διαβάζεται τώρα (επαναφορά ή προβολή αρχείου)· ο καθαρισμός παλιών έγινε αναβολή για την επόμενη φορά")
	ErrBKForeignKey    = errors.New("Το κλειδί δεν ανοίγει αυτό το αντίγραφο ασφαλείας")
	ErrBKMissing       = errors.New("λείπει κομμάτι δεδομένων από τον δίσκο")
	ErrBKCorrupt       = errors.New("κομμάτι δεδομένων αλλοιωμένο")
	errBKConfig        = errors.New("Το repo.json είναι αλλοιωμένο ή άγνωστης μορφής· το αντίγραφο δεν ανοίγει")
)

// bkConfig is repo.json. Every field except Key is authenticated as associated data
// of the master-key wrap (bkConfig.ad), so any change makes unlocking fail.
type bkConfig struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	RepoID  []byte `json:"repo_id"`
	KDF     string `json:"kdf"`
	MemKiB  uint32 `json:"mem_kib"`
	Time    uint32 `json:"time"`
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Key     []byte `json:"key"`
	KCV     []byte `json:"kcv"`
}

func (c *bkConfig) params() Params { return Params{MemKiB: c.MemKiB, Time: c.Time, Threads: c.Threads} }

// ad: every field but Key, each with a 4-byte length (unambiguous).
func (c *bkConfig) ad() []byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	put([]byte("zzip-backup-config-v1"))
	put([]byte(c.Format))
	put([]byte(strconv.Itoa(c.Version)))
	put(c.RepoID)
	put([]byte(c.KDF))
	put([]byte(strconv.FormatUint(uint64(c.MemKiB), 10)))
	put([]byte(strconv.FormatUint(uint64(c.Time), 10)))
	put([]byte(strconv.FormatUint(uint64(c.Threads), 10)))
	put(c.Salt)
	put(c.Nonce)
	put(c.KCV)
	return b
}

func (c *bkConfig) kek(password string) (cipher.AEAD, error) {
	pw := normalize(password)
	defer clear(pw)
	k := argonKey(pw, c.Salt, c.Time, c.MemKiB, c.Threads)
	defer clear(k)
	return chacha20poly1305.NewX(k)
}

// parseBKConfig is the strict reader of repo.json (fuzzed): one JSON object, known fields
// only, exact lengths, KDF settings within the limits and not below the floor.
func parseBKConfig(b []byte) (*bkConfig, error) {
	if len(b) > bkMaxConfig {
		return nil, errBKConfig
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c bkConfig
	if err := dec.Decode(&c); err != nil || dec.More() {
		return nil, errBKConfig
	}
	if c.Format != bkFormat || c.KDF != "argon2id" {
		return nil, errBKConfig
	}
	if c.Version != bkVersion {
		return nil, fmt.Errorf("Μη υποστηριζόμενη έκδοση αντιγράφου ασφαλείας (%d)· χρειάζεται νεότερο Zzip", c.Version)
	}
	if len(c.RepoID) != bkIDLen || len(c.Salt) != saltLen || len(c.Nonce) != chacha20poly1305.NonceSizeX ||
		len(c.Key) != chacha20poly1305.KeySize+chacha20poly1305.Overhead || len(c.KCV) != bkKCVLen {
		return nil, errBKConfig
	}
	if err := checkParams(c.params()); err != nil {
		if errors.Is(err, ErrKDFBelowFloor) {
			return nil, err
		}
		return nil, errBKConfig
	}
	return &c, nil
}

func readBKConfig(dir string) (*bkConfig, error) {
	f, err := os.Open(filepath.Join(dir, bkConfigName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrBKNotRepo
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, bkMaxConfig+1))
	if err != nil {
		return nil, err
	}
	c, err := parseBKConfig(b)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(filepath.Base(filepath.Clean(dir)), hex.EncodeToString(c.RepoID)) {
		return nil, errBKConfig // the folder is named by the repo id: a moved repo.json is refused
	}
	return c, nil
}

func writeBKConfig(dir string, c *bkConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return cvWriteAtomic(filepath.Join(dir, bkConfigName), b)
}

// bkSeal wraps mk with password into a new config for repo id.
func bkSeal(password string, mk, id []byte, p Params) (*bkConfig, error) {
	if err := ValidateParams(p); err != nil {
		return nil, err
	}
	c := &bkConfig{Format: bkFormat, Version: bkVersion, RepoID: id, KDF: "argon2id", MemKiB: p.MemKiB, Time: p.Time, Threads: p.Threads,
		Salt: make([]byte, saltLen), Nonce: make([]byte, chacha20poly1305.NonceSizeX), KCV: bkDerive(mk, id, "kcv", bkKCVLen)}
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

func bkDerive(mk, id []byte, purpose string, n int) []byte {
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha256.New, mk, id, []byte("zzip-backup-v1/"+purpose)), out); err != nil {
		panic(err) // HKDF-SHA256 cannot fail for these lengths
	}
	return out
}

// checkRepoPassword applies the usual rules for a new password.
func checkRepoPassword(pw string) error {
	if PasswordLen(pw) < MinPasswordLen {
		return ErrShortPassword
	}
	if StrengthBits(pw) < MinStrengthBits {
		return ErrCVWeak
	}
	return nil
}

// BackupRepo is an unlocked repository.
type BackupRepo struct {
	Dir string

	mu    sync.Mutex
	id    []byte
	cfg   *bkConfig
	mk    []byte
	idKey []byte
	data  cipher.AEAD
	snap  cipher.AEAD
	gear  *[256]uint64
}

// CreateBackupRepo makes a new repository in <root>\ZzipBackup\<repo id>.
func CreateBackupRepo(root, password string, p Params) (*BackupRepo, error) {
	if err := checkRepoPassword(password); err != nil {
		return nil, err
	}
	id := make([]byte, bkIDLen)
	mk := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	if _, err := rand.Read(mk); err != nil {
		return nil, err
	}
	dir := filepath.Join(root, BackupDirName, hex.EncodeToString(id))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for _, d := range []string{bkSnapDir, bkDataDir} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	c, err := bkSeal(password, mk, id, p)
	if err != nil {
		return nil, err
	}
	if err := writeBKConfig(dir, c); err != nil {
		return nil, err
	}
	return newBackupRepo(dir, c, mk)
}

// OpenBackupRepo unlocks the repository in dir with its password.
func OpenBackupRepo(dir, password string) (*BackupRepo, error) {
	c, err := readBKConfig(dir)
	if err != nil {
		return nil, err
	}
	aead, err := c.kek(password)
	if err != nil {
		return nil, err
	}
	defer wipeAEAD(aead)
	mk, err := aead.Open(nil, c.Nonce, c.Key, c.ad())
	if err != nil {
		return nil, ErrBKWrongPassword
	}
	return newBackupRepo(dir, c, mk)
}

// OpenBackupRepoKey unlocks with the master key itself (remembered by this PC with
// DPAPI, or from the recovery kit). The key is checked against the repo's kcv.
func OpenBackupRepoKey(dir string, mk []byte) (*BackupRepo, error) {
	c, err := readBKConfig(dir)
	if err != nil {
		return nil, err
	}
	if len(mk) != 32 || subtle.ConstantTimeCompare(bkDerive(mk, c.RepoID, "kcv", bkKCVLen), c.KCV) != 1 {
		return nil, ErrBKForeignKey
	}
	return newBackupRepo(dir, c, append([]byte{}, mk...))
}

// ResetBackupPassword sets a new password with the master key from the recovery kit.
func ResetBackupPassword(dir string, mk []byte, newPassword string, p Params) (*BackupRepo, error) {
	if err := checkRepoPassword(newPassword); err != nil {
		return nil, err
	}
	r, err := OpenBackupRepoKey(dir, mk)
	if err != nil {
		return nil, err
	}
	nc, err := bkSeal(newPassword, r.mk, r.id, p)
	if err == nil {
		err = writeBKConfig(dir, nc)
	}
	if err != nil {
		r.Lock()
		return nil, err
	}
	r.cfg = nc
	return r, nil
}

func newBackupRepo(dir string, c *bkConfig, mk []byte) (*BackupRepo, error) {
	r := &BackupRepo{Dir: dir, id: c.RepoID, cfg: c, mk: mk, idKey: bkDerive(mk, c.RepoID, "id", 32)}
	dk := bkDerive(mk, c.RepoID, "data", 32)
	sk := bkDerive(mk, c.RepoID, "snap", 32)
	defer clear(dk)
	defer clear(sk)
	var err error
	if r.data, err = chacha20poly1305.NewX(dk); err != nil {
		return nil, err
	}
	if r.snap, err = chacha20poly1305.NewX(sk); err != nil {
		return nil, err
	}
	g := new([256]uint64)
	gb := bkDerive(mk, c.RepoID, "gear", 256*8)
	for i := range g {
		g[i] = binary.LittleEndian.Uint64(gb[i*8:])
	}
	clear(gb)
	r.gear = g
	return r, nil
}

// FindBackupRepos lists the repositories under root (a drive: "E:\").
func FindBackupRepos(root string) []string {
	list, err := os.ReadDir(filepath.Join(root, BackupDirName))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range list {
		if !e.IsDir() || len(e.Name()) != 2*bkIDLen {
			continue
		}
		dir := filepath.Join(root, BackupDirName, e.Name())
		if _, err := readBKConfig(dir); err == nil {
			out = append(out, dir)
		}
	}
	return out
}

// BackupRepoDir is where repo id lives on root.
func BackupRepoDir(root, id string) string { return filepath.Join(root, BackupDirName, id) }

// ID is the repository id (hex).
func (r *BackupRepo) ID() string { return hex.EncodeToString(r.id) }

// IDBytes is the repository id (for the recovery bind).
func (r *BackupRepo) IDBytes() []byte { return append([]byte{}, r.id...) }

// MasterKey returns a copy of the master key (to remember it with DPAPI or seal the
// recovery slot); zero it after use.
func (r *BackupRepo) MasterKey() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mk == nil {
		return nil, ErrBKLocked
	}
	return append([]byte{}, r.mk...), nil
}

// ChangePassword re-wraps the master key (fast: no data is rewritten).
func (r *BackupRepo) ChangePassword(oldPassword, newPassword string, p Params) error {
	if err := checkRepoPassword(newPassword); err != nil {
		return err
	}
	c, err := readBKConfig(r.Dir)
	if err != nil {
		return err
	}
	aead, err := c.kek(oldPassword)
	if err != nil {
		return err
	}
	mk, err := aead.Open(nil, c.Nonce, c.Key, c.ad())
	wipeAEAD(aead)
	if err != nil {
		return ErrBKWrongPassword
	}
	defer clear(mk)
	r.mu.Lock()
	same := r.mk != nil && subtle.ConstantTimeCompare(mk, r.mk) == 1
	r.mu.Unlock()
	if !same {
		return ErrBKForeignKey
	}
	nc, err := bkSeal(newPassword, mk, c.RepoID, p)
	if err != nil {
		return err
	}
	if err := writeBKConfig(r.Dir, nc); err != nil {
		return err
	}
	r.mu.Lock()
	r.cfg = nc
	r.mu.Unlock()
	return nil
}

// SealBackupRecovery writes the repository's recovery slot for the kit pub.
func (r *BackupRepo) SealBackupRecovery(pub RecoveryPublic) error {
	mk, err := r.MasterKey()
	if err != nil {
		return err
	}
	defer clear(mk)
	return SealStoreRecovery(filepath.Join(r.Dir, BackupRecoveryName), pub, PurposeBackup, mk, r.id)
}

// RecoverBackupRepo opens the slot of the repo in dir with the recovery key and sets
// newPassword (the caller locks the result).
func RecoverBackupRepo(dir string, rk RecoveryKey, newPassword string, p Params) (*BackupRepo, error) {
	c, err := readBKConfig(dir)
	if err != nil {
		return nil, err
	}
	mk, err := OpenStoreRecovery(filepath.Join(dir, BackupRecoveryName), rk, PurposeBackup, c.RepoID)
	if err != nil {
		return nil, err
	}
	defer clear(mk)
	return ResetBackupPassword(dir, mk, newPassword, p)
}

// Lock forgets every key.
func (r *BackupRepo) Lock() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.mk)
	clear(r.idKey)
	r.mk, r.idKey = nil, nil
	if r.data != nil {
		wipeAEAD(r.data)
		wipeAEAD(r.snap)
	}
	r.data, r.snap = nil, nil
	if r.gear != nil {
		clear(r.gear[:])
	}
	r.gear = nil
}

// Locked reports whether the keys are gone.
func (r *BackupRepo) Locked() bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mk == nil
}

// keys returns the live keys, or ErrBKLocked.
func (r *BackupRepo) keys() (idKey []byte, data, snap cipher.AEAD, gear *[256]uint64, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mk == nil {
		return nil, nil, nil, nil, ErrBKLocked
	}
	return r.idKey, r.data, r.snap, r.gear, nil
}

// ---- chunks ----

// bkID is a chunk id: HMAC-SHA256(id key, plaintext).
type bkID [32]byte

func (id bkID) String() string { return hex.EncodeToString(id[:]) }

func (r *BackupRepo) newMAC() (hash.Hash, error) {
	k, _, _, _, err := r.keys()
	if err != nil {
		return nil, err
	}
	return hmac.New(sha256.New, k), nil
}

func (r *BackupRepo) chunkPath(id bkID) string {
	h := id.String()
	return filepath.Join(r.Dir, bkDataDir, h[:2], h+".zzb")
}

func parseChunkName(name string) (bkID, bool) {
	var id bkID
	if len(name) != 64+4 || !strings.HasSuffix(name, ".zzb") {
		return id, false
	}
	b, err := hex.DecodeString(name[:64])
	if err != nil || strings.ToLower(name[:64]) != name[:64] {
		return id, false
	}
	copy(id[:], b)
	return id, true
}

// bkPad: the padded size of n bytes. Below 64 KiB: a multiple of 4 KiB; above: Padmé
// (the last floor(log2 n) - bitlen(floor(log2 n)) bits rounded up, ≤ 12 % overhead).
func bkPad(n int64) int64 {
	if n <= 64<<10 {
		return max(4096, (n+4095)&^4095)
	}
	e := bits.Len64(uint64(n)) - 1
	s := bits.Len64(uint64(e))
	mask := int64(1)<<(e-s) - 1
	return (n + mask) &^ mask
}

var (
	bkEncOnce sync.Once
	bkEnc     *zstd.Encoder
	bkDecOnce sync.Once
	bkDec     *zstd.Decoder
)

func bkEncoder() *zstd.Encoder {
	bkEncOnce.Do(func() {
		bkEnc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1), zstd.WithLowerEncoderMem(true))
	})
	return bkEnc
}

func bkDecoder() *zstd.Decoder {
	bkDecOnce.Do(func() {
		bkDec, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecodeAllCapLimit(true), zstd.WithDecoderMaxMemory(64<<20))
	})
	return bkDec
}

func (r *BackupRepo) chunkAD(id bkID) []byte {
	ad := append([]byte(bkChunkMagic), bkChunkVer)
	ad = append(ad, r.id...)
	return append(ad, id[:]...)
}

// sealChunk is the chunk file for plain (compressed if that pays).
func (r *BackupRepo) sealChunk(id bkID, plain []byte) ([]byte, error) {
	_, data, _, _, err := r.keys()
	if err != nil {
		return nil, err
	}
	flag, body := byte(bkFlagRaw), plain
	if len(plain) >= 512 {
		if z := bkEncoder().EncodeAll(plain, make([]byte, 0, len(plain)/2)); len(z) <= len(plain)*97/100 {
			flag, body = bkFlagZstd, z
		}
	}
	inner := 1 + 4 + int64(len(body))
	total := bkPad(int64(bkChunkHead) + inner + chacha20poly1305.Overhead)
	pt := make([]byte, total-bkChunkHead-chacha20poly1305.Overhead)
	pt[0] = flag
	binary.BigEndian.PutUint32(pt[1:], uint32(len(body)))
	copy(pt[5:], body)
	out := make([]byte, bkChunkHead, total)
	copy(out, bkChunkMagic)
	out[4] = bkChunkVer
	if _, err := rand.Read(out[5:bkChunkHead]); err != nil {
		return nil, err
	}
	out = data.Seal(out, out[5:bkChunkHead], pt, r.chunkAD(id))
	clear(pt)
	return out, nil
}

// openChunk decrypts a chunk file and checks that its content has id.
func (r *BackupRepo) openChunk(id bkID, blob []byte) ([]byte, error) {
	_, data, _, _, err := r.keys()
	if err != nil {
		return nil, err
	}
	if len(blob) < bkChunkHead+chacha20poly1305.Overhead+5 || string(blob[:4]) != bkChunkMagic || blob[4] != bkChunkVer {
		return nil, ErrBKCorrupt
	}
	pt, err := data.Open(nil, blob[5:bkChunkHead], blob[bkChunkHead:], r.chunkAD(id))
	if err != nil {
		return nil, ErrBKCorrupt
	}
	n := int(binary.BigEndian.Uint32(pt[1:5]))
	if n > len(pt)-5 {
		return nil, ErrBKCorrupt
	}
	body := pt[5 : 5+n]
	var plain []byte
	switch pt[0] {
	case bkFlagRaw:
		plain = body
	case bkFlagZstd:
		plain, err = bkDecoder().DecodeAll(body, make([]byte, 0, bkChunkMax))
		if err != nil {
			return nil, ErrBKCorrupt
		}
	default:
		return nil, ErrBKCorrupt
	}
	if len(plain) > bkChunkMax {
		return nil, ErrBKCorrupt
	}
	mac, err := r.newMAC()
	if err != nil {
		return nil, err
	}
	mac.Write(plain)
	if !hmac.Equal(mac.Sum(nil), id[:]) {
		return nil, ErrBKCorrupt
	}
	return plain, nil
}

// readChunk reads and verifies chunk id from the disk.
func (r *BackupRepo) readChunk(id bkID) ([]byte, error) {
	blob, err := os.ReadFile(r.chunkPath(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrBKMissing
		}
		return nil, err
	}
	return r.openChunk(id, blob)
}

// writeChunk stores plain as chunk id (temp file, fsync, rename); returns its size on disk.
func (r *BackupRepo) writeChunk(id bkID, plain []byte) (int64, error) {
	if bkWriteChunkHook != nil {
		if err := bkWriteChunkHook(); err != nil {
			return 0, err
		}
	}
	blob, err := r.sealChunk(id, plain)
	if err != nil {
		return 0, err
	}
	p := r.chunkPath(id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return 0, err
	}
	if err := bkWriteAtomic(p, blob); err != nil {
		return 0, err
	}
	return int64(len(blob)), nil
}

// bkWriteChunkHook is a test hook: an error it returns is what writing the chunk gave
// (e.g. ENOSPC: the backup disk is full).
var bkWriteChunkHook func() error

// bkWriteAtomic is cvWriteAtomic without the directory sync for every chunk (the
// snapshot that refers to chunks is written, and its directory synced, at the end).
func bkWriteAtomic(dst string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(dst), bkTmpPrefix+"*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// listChunks lists the chunk files on the disk (id -> size) and leftover temp files.
func (r *BackupRepo) listChunks(ctx context.Context) (map[bkID]int64, []string, error) {
	out := map[bkID]int64{}
	var tmps []string
	base := filepath.Join(r.Dir, bkDataDir)
	buckets, err := os.ReadDir(base)
	if err != nil {
		return nil, nil, err
	}
	for _, b := range buckets {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if !b.IsDir() || len(b.Name()) != 2 {
			continue
		}
		files, err := os.ReadDir(filepath.Join(base, b.Name()))
		if err != nil {
			return nil, nil, err
		}
		for _, f := range files {
			if strings.HasPrefix(f.Name(), bkTmpPrefix) {
				tmps = append(tmps, filepath.Join(base, b.Name(), f.Name()))
				continue
			}
			id, ok := parseChunkName(f.Name())
			if !ok || id.String()[:2] != b.Name() {
				continue
			}
			var size int64
			if info, err := f.Info(); err == nil {
				size = info.Size()
			}
			out[id] = size
		}
	}
	return out, tmps, nil
}

// ---- the chunker: content-defined, gear hash with normalised chunking ----

const (
	bkMaskS = uint64(1<<22-1) << (64 - 22) // before the average size: harder to cut
	bkMaskL = uint64(1<<18-1) << (64 - 18) // after it: easier
)

type bkChunker struct {
	r          io.Reader
	gear       *[256]uint64
	buf        []byte
	start, end int
	eof        bool
	read       int64 // bytes read from r
}

func newChunker(r io.Reader, gear *[256]uint64) *bkChunker {
	return &bkChunker{r: r, gear: gear, buf: make([]byte, 2*bkChunkMax)}
}

// next returns the next chunk (valid until the next call), or io.EOF.
func (c *bkChunker) next() ([]byte, error) {
	if c.end-c.start < bkChunkMax && !c.eof {
		n := copy(c.buf, c.buf[c.start:c.end])
		c.start, c.end = 0, n
		for c.end < len(c.buf) && !c.eof {
			m, err := c.r.Read(c.buf[c.end:])
			c.end += m
			c.read += int64(m)
			if err == io.EOF {
				c.eof = true
			} else if err != nil {
				return nil, err
			}
		}
	}
	avail := c.buf[c.start:c.end]
	if len(avail) == 0 {
		return nil, io.EOF
	}
	n := cutPoint(avail, c.gear)
	c.start += n
	return avail[:n], nil
}

func cutPoint(b []byte, gear *[256]uint64) int {
	n := len(b)
	if n <= bkChunkMin {
		return n
	}
	if n > bkChunkMax {
		n = bkChunkMax
	}
	var h uint64
	i := bkChunkMin
	for ; i < n && i < bkChunkAvg; i++ {
		h = h<<1 + gear[b[i]]
		if h&bkMaskS == 0 {
			return i + 1
		}
	}
	for ; i < n; i++ {
		h = h<<1 + gear[b[i]]
		if h&bkMaskL == 0 {
			return i + 1
		}
	}
	return n
}
