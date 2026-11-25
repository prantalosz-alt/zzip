package core

// The «Συνεδρία εργασίας» keyring: the passwords typed once when Zzip opens, and the
// Argon2 keys derived from them, kept only in memory while Zzip runs.
//
// Everything secret lives in one small arena of locked memory (VirtualLock on Windows,
// so it is never written to the page file) and every slot is sealed in place
// (CryptProtectMemory, same process) except for the moment it is used: it is unsealed
// into a scratch slot of the same arena, used, and the scratch slot is zeroed.
// See docs/session-design.md.

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// MaxSessionPasswords is how many passwords one session keeps.
	MaxSessionPasswords = 8
	maxCachedKeys       = 128
	pwSlotLen           = 512 // 2-byte length + up to 510 bytes of NFC password, sealed whole
	keySlotLen          = 32  // one XChaCha20 key (a multiple of the 16-byte seal block)
	pwScratch           = 8   // passwords in use at the same time (each for one Argon2/unwrap/replace)
	keyScratch          = 4

	offMac      = 0
	offPw       = offMac + 32
	offKeys     = offPw + MaxSessionPasswords*pwSlotLen
	offPwScr    = offKeys + maxCachedKeys*keySlotLen
	offKeyScr   = offPwScr + pwScratch*pwSlotLen
	arenaNeeded = offKeyScr + keyScratch*keySlotLen
	arenaLen    = 16 << 10
)

var (
	ErrKeyringFull   = errors.New("η συνεδρία κρατά ήδη 8 κωδικούς")
	ErrKeyringClosed = errors.New("η συνεδρία έληξε")
	ErrPasswordLong  = errors.New("ο κωδικός είναι πολύ μεγάλος για τη συνεδρία")
)

type pwMeta struct {
	fp  [32]byte // HMAC(arena key, "pw" ‖ password): dedupe and membership, useless without the key
	tw  uint64   // seal tweak (fresh for every seal)
	use bool
}

type keyMeta struct {
	id   [32]byte
	tw   uint64
	last uint64
	use  bool
}

// Keyring holds the session's passwords and cached derived keys.
type Keyring struct {
	mu       sync.Mutex
	mem      []byte
	free     func()
	locked   bool
	macTw    uint64
	pws      [MaxSessionPasswords]pwMeta
	npw      int
	keys     [maxCachedKeys]keyMeta
	byID     map[[32]byte]int
	clock    uint64
	pwScr    chan int
	keyScr   chan int
	closed   bool
	wipeOnce sync.Once
}

var sealCounter atomic.Uint64

func nextTweak() uint64 { return sealCounter.Add(1) }

// NewKeyring makes an empty keyring with its own locked, sealed arena.
func NewKeyring() (*Keyring, error) {
	if arenaNeeded > arenaLen {
		panic("keyring arena too small")
	}
	mem, locked, free, err := secureAlloc(arenaLen)
	if err != nil {
		return nil, err
	}
	k := &Keyring{mem: mem, free: free, locked: locked, byID: map[[32]byte]int{},
		pwScr: make(chan int, pwScratch), keyScr: make(chan int, keyScratch)}
	for i := 0; i < pwScratch; i++ {
		k.pwScr <- offPwScr + i*pwSlotLen
	}
	for i := 0; i < keyScratch; i++ {
		k.keyScr <- offKeyScr + i*keySlotLen
	}
	mac := k.mem[offMac : offMac+32]
	if err := randRead(mac); err != nil {
		k.destroy()
		return nil, err
	}
	k.macTw = nextTweak()
	if err := memSeal(mac, k.macTw); err != nil {
		k.destroy()
		return nil, err
	}
	return k, nil
}

// MemoryLocked reports whether the arena is locked in RAM (kept out of the page file).
func (k *Keyring) MemoryLocked() bool { return k.locked }

// Len is the number of passwords kept.
func (k *Keyring) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.npw
}

// open unseals the slot at off (n bytes, tweak tw) into a scratch slot from pool, calls
// f with it and zeroes it. The keyring mutex is NOT held while f runs.
func (k *Keyring) open(pool chan int, off, n int, tw uint64, f func(b []byte) error) error {
	s, ok := <-pool
	if !ok {
		return ErrKeyringClosed
	}
	defer func() { pool <- s }()
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return ErrKeyringClosed
	}
	scr := k.mem[s : s+n]
	copy(scr, k.mem[off:off+n])
	k.mu.Unlock()
	defer clear(scr)
	if err := memUnseal(scr, tw); err != nil {
		return err
	}
	return f(scr)
}

// macs computes the password fingerprint and, when salt is given, the cache id.
func (k *Keyring) macs(pw, salt []byte, mem, time uint32, threads uint8) (fp, id [32]byte, err error) {
	err = k.open(k.keyScr, offMac, 32, k.macTw, func(key []byte) error {
		h := hmac.New(sha256.New, key)
		h.Write([]byte("zzip-session-pw\x00"))
		h.Write(pw)
		copy(fp[:], h.Sum(nil))
		if salt != nil {
			h.Reset()
			var p [9]byte
			binary.BigEndian.PutUint32(p[0:], mem)
			binary.BigEndian.PutUint32(p[4:], time)
			p[8] = threads
			h.Write([]byte("zzip-session-kdf\x00"))
			h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(salt))))
			h.Write(salt)
			h.Write(p[:])
			h.Write(pw)
			copy(id[:], h.Sum(nil))
		}
		return nil
	})
	return
}

// Add keeps password in the session. It returns its index and whether it is new
// (the same password twice is kept once).
func (k *Keyring) Add(password string) (int, bool, error) {
	pw := normalize(password)
	defer clear(pw)
	if len(pw) == 0 {
		return -1, false, ErrShortPassword
	}
	if len(pw) > pwSlotLen-2 {
		return -1, false, ErrPasswordLong
	}
	fp, _, err := k.macs(pw, nil, 0, 0, 0)
	if err != nil {
		return -1, false, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return -1, false, ErrKeyringClosed
	}
	for i := 0; i < k.npw; i++ {
		if hmac.Equal(k.pws[i].fp[:], fp[:]) {
			return i, false, nil
		}
	}
	if k.npw >= MaxSessionPasswords {
		return -1, false, ErrKeyringFull
	}
	i := k.npw
	slot := k.mem[offPw+i*pwSlotLen : offPw+(i+1)*pwSlotLen]
	if err := randRead(slot); err != nil { // the unused tail is random, not zeros
		return -1, false, err
	}
	binary.BigEndian.PutUint16(slot, uint16(len(pw)))
	copy(slot[2:], pw)
	tw := nextTweak()
	if err := memSeal(slot, tw); err != nil {
		clear(slot)
		return -1, false, err
	}
	k.pws[i] = pwMeta{fp: fp, tw: tw, use: true}
	k.npw++
	return i, true, nil
}

// Use unseals password i for the duration of f. The string points INTO the scratch
// slot, which is zeroed when f returns: f must not keep it (or anything sharing its
// bytes) after it returns. Use Copy for a password that has to be kept.
func (k *Keyring) Use(i int, f func(pw string) error) error {
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return ErrKeyringClosed
	}
	if i < 0 || i >= k.npw {
		k.mu.Unlock()
		return errors.New("δεν υπάρχει τέτοιος κωδικός στη συνεδρία")
	}
	off, tw := offPw+i*pwSlotLen, k.pws[i].tw
	k.mu.Unlock()
	return k.open(k.pwScr, off, pwSlotLen, tw, func(b []byte) error {
		n := int(binary.BigEndian.Uint16(b))
		if n == 0 || n > pwSlotLen-2 {
			return ErrCorrupt
		}
		return f(unsafe.String(&b[2], n))
	})
}

// Copy returns password i as an ordinary Go string, for code that keeps it (an open
// editing session). Go strings cannot be zeroed: use Use wherever possible.
func (k *Keyring) Copy(i int) (string, error) {
	var out string
	err := k.Use(i, func(pw string) error {
		out = string([]byte(pw))
		return nil
	})
	return out, err
}

// Contains reports whether password is in the session.
func (k *Keyring) Contains(password string) bool {
	pw := normalize(password)
	defer clear(pw)
	return k.containsNorm(pw)
}

func (k *Keyring) containsNorm(pw []byte) bool {
	fp, _, err := k.macs(pw, nil, 0, 0, 0)
	if err != nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := 0; i < k.npw; i++ {
		if hmac.Equal(k.pws[i].fp[:], fp[:]) {
			return true
		}
	}
	return false
}

// CachedKeys is the number of derived keys kept.
func (k *Keyring) CachedKeys() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.byID)
}

// cachedKey returns a fresh heap copy of the key derived from pw (normalised) for this
// salt and these parameters, if the session has it.
func (k *Keyring) cachedKey(pw, salt []byte, mem, time uint32, threads uint8) ([]byte, bool) {
	_, id, err := k.macs(pw, salt, mem, time, threads)
	if err != nil {
		return nil, false
	}
	k.mu.Lock()
	j, ok := k.byID[id]
	if !ok {
		k.mu.Unlock()
		return nil, false
	}
	k.clock++
	k.keys[j].last = k.clock
	tw := k.keys[j].tw
	k.mu.Unlock()
	out := make([]byte, keySlotLen)
	if k.open(k.keyScr, offKeys+j*keySlotLen, keySlotLen, tw, func(b []byte) error {
		copy(out, b)
		return nil
	}) != nil {
		clear(out)
		return nil, false
	}
	return out, true
}

// putKey caches key for pw/salt/params, but only if pw is one of the session's passwords.
func (k *Keyring) putKey(pw, salt []byte, mem, time uint32, threads uint8, key []byte) {
	if len(key) != keySlotLen {
		return
	}
	fp, id, err := k.macs(pw, salt, mem, time, threads)
	if err != nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return
	}
	member := false
	for i := 0; i < k.npw; i++ {
		if hmac.Equal(k.pws[i].fp[:], fp[:]) {
			member = true
		}
	}
	if !member {
		return
	}
	if _, ok := k.byID[id]; ok {
		return
	}
	j := -1
	var oldest uint64 = ^uint64(0)
	for i := range k.keys {
		if !k.keys[i].use {
			j = i
			break
		}
		if k.keys[i].last < oldest {
			oldest, j = k.keys[i].last, i
		}
	}
	if k.keys[j].use {
		delete(k.byID, k.keys[j].id)
	}
	slot := k.mem[offKeys+j*keySlotLen : offKeys+(j+1)*keySlotLen]
	copy(slot, key)
	tw := nextTweak()
	if memSeal(slot, tw) != nil {
		clear(slot)
		k.keys[j] = keyMeta{}
		return
	}
	k.clock++
	k.keys[j] = keyMeta{id: id, tw: tw, last: k.clock, use: true}
	k.byID[id] = j
}

// knows reports whether a key for salt/params is cached for any session password.
func (k *Keyring) knows(salt []byte, mem, time uint32, threads uint8) bool {
	for i, n := 0, k.Len(); i < n; i++ {
		hit := false
		k.Use(i, func(pw string) error {
			b := unsafe.Slice(unsafe.StringData(pw), len(pw)) // already NFC, still in the scratch slot
			_, id, err := k.macs(b, salt, mem, time, threads)
			if err == nil {
				k.mu.Lock()
				_, hit = k.byID[id]
				k.mu.Unlock()
			}
			return nil
		})
		if hit {
			return true
		}
	}
	return false
}

// Wipe ends the keyring: it waits for passwords in use to be given back, then zeroes,
// unlocks and frees the whole arena. Afterwards every call fails with ErrKeyringClosed.
func (k *Keyring) Wipe() {
	if k == nil {
		return
	}
	k.wipeOnce.Do(k.wipe) // two callers at once (panic + session end): one wipes, both wait
}

func (k *Keyring) wipe() {
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return
	}
	k.mu.Unlock()
	// take every scratch slot: nobody is using a password any more
	for i := 0; i < pwScratch; i++ {
		<-k.pwScr
	}
	for i := 0; i < keyScratch; i++ {
		<-k.keyScr
	}
	k.mu.Lock()
	k.closed = true
	k.destroy()
	k.pws = [MaxSessionPasswords]pwMeta{}
	k.keys = [maxCachedKeys]keyMeta{}
	k.byID = map[[32]byte]int{}
	k.npw = 0
	k.mu.Unlock()
	close(k.pwScr) // later Use/open calls see a closed pool
	close(k.keyScr)
}

func (k *Keyring) destroy() {
	if k.mem != nil {
		clear(k.mem)
		k.free()
		k.mem = nil
	}
}

// Closed reports whether Wipe was called.
func (k *Keyring) Closed() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.closed
}

// ---- the Argon2 cache used by every password derivation ----

var sessionRing atomic.Pointer[Keyring]

// argonHook (tests) is called for every real Argon2 derivation.
var argonHook func()

// SetSessionKeyring makes k the cache for Argon2 keys (nil: none).
func SetSessionKeyring(k *Keyring) { sessionRing.Store(k) }

// ClearSessionKeyring removes k as the cache if it still is the cache.
func ClearSessionKeyring(k *Keyring) { sessionRing.CompareAndSwap(k, nil) }

// SessionKDFFloor is the weakest Argon2 setting the session ever uses silently or
// caches. Zzip has only ever written MaxParams (1 GiB, 4 passes, 4 lanes) for archives,
// identities, password and cloud vaults, so its own files always pass. A crafted file with
// cheap settings would otherwise make Zzip compute (and keep) a cheap, brute-forceable
// verifier of the session password: for such files the password is asked instead.
var SessionKDFFloor = Params{MemKiB: 256 * 1024, Time: 2, Threads: 1}

// ErrWeakKDF: the file's key settings are below SessionKDFFloor.
var ErrWeakKDF = errors.New("το αρχείο έχει ασυνήθιστα φτηνές ρυθμίσεις κλειδιού· ο κωδικός της συνεδρίας δεν δοκιμάζεται σε αυτό, γράψε τον κωδικό του")

// SessionKDFOK reports whether a session password may be tried on, and a key cached for,
// a file with these Argon2 settings.
func SessionKDFOK(p Params) bool {
	return p.MemKiB >= SessionKDFFloor.MemKiB && p.Time >= SessionKDFFloor.Time && p.Threads >= SessionKDFFloor.Threads
}

// argonKey is argon2.IDKey with the session cache: pw is the NFC password. Keys for
// settings below SessionKDFFloor are never looked up or cached.
func argonKey(pw, salt []byte, time, mem uint32, threads uint8) []byte {
	k := sessionRing.Load()
	if !SessionKDFOK(Params{MemKiB: mem, Time: time, Threads: threads}) {
		k = nil
	}
	if k != nil {
		if key, ok := k.cachedKey(pw, salt, mem, time, threads); ok {
			return key
		}
	}
	if argonHook != nil {
		argonHook()
	}
	key := argon2.IDKey(pw, salt, time, mem, threads, chacha20poly1305.KeySize)
	if k != nil {
		k.putKey(pw, salt, mem, time, threads, key)
	}
	return key
}

// SessionKnowsArchive reports whether this session can open the archive at once (a key
// for its salt was derived from a session password). Plain password archives only.
func SessionKnowsArchive(archive string) bool {
	k := sessionRing.Load()
	if k == nil {
		return false
	}
	h, err := readHeaderFile(archive)
	if err != nil || h.shared() || h.version == VersionDeniable {
		return false
	}
	return k.knows(h.salt, h.params.MemKiB, h.params.Time, h.params.Threads)
}

func randRead(b []byte) error {
	_, err := rand.Read(b)
	return err
}

func readHeaderFile(path string) (*header, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readHeader(bufio.NewReader(f))
}

// ArchiveKDFOK checks, before any silent try of a session password, that the file
// (archive, password vault, identity) has Argon2 settings of at least SessionKDFFloor.
// Shared archives (no password) pass. Errors: ErrWeakKDF, or why it cannot be read.
func ArchiveKDFOK(path string) error {
	h, err := readHeaderFile(path)
	if err != nil {
		return err
	}
	if h.shared() || SessionKDFOK(h.params) {
		return nil
	}
	return ErrWeakKDF
}

// CVaultKDFOK is ArchiveKDFOK for a cloud vault folder (its vault.json).
func CVaultKDFOK(dir string) error {
	c, err := readCVConfig(dir)
	if err != nil {
		return err
	}
	if SessionKDFOK(c.params()) {
		return nil
	}
	return ErrWeakKDF
}

// CheckSessionPassword is CheckPassword for a password from the session: files with
// weak key settings are refused (ErrWeakKDF) without deriving anything.
func CheckSessionPassword(archive, password string) error {
	if err := ArchiveKDFOK(archive); err != nil {
		return err
	}
	return CheckPassword(archive, password)
}

// CheckPassword reports whether password opens the archive (only the first chunk is
// decrypted). Wrong password: ErrWrongPassword.
func CheckPassword(archive, password string) error {
	_, _, closeFn, err := openTar(archive, password, nil)
	if err != nil {
		return err
	}
	closeFn()
	return nil
}
