package core

// Recovery kit («Κιτ ανάκτησης»): a 256-bit random recovery key, printed on paper,
// that opens the user's protected stores when the master password is forgotten.
// Design notes: docs/recovery-design.md.
//
// The key is shown as 56 Crockford base32 characters in 14 groups of 4: 52 carry the
// 256 key bits, the last group is a checksum. Two of the four check symbols make a
// linear code over GF(32) that is guaranteed to catch every single wrong character and
// every swap of two neighbours; the other two are 10 bits of SHA-256 that catch most
// other mistakes.
//
// Every store keeps a «recovery slot»: its own secret sealed to the kit's PUBLIC key
// (X25519 derived from the recovery key). Sealing needs no secret, so a store can
// refresh its slot whenever its secret changes (new password, new contacts) without
// the paper kit; only opening a slot needs the recovery key.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// RecoveryKey is the secret printed on the paper kit. Never log or store it.
type RecoveryKey [32]byte

const (
	recoveryInfo   = "zzip-recovery-v1/"
	recoveryDomain = "zzip-rk-v1"
	recoveryPrefix = "ZZIPRK:" // QR content prefix (after separators are removed)
	rkSymbols      = 52        // 256 bits (+4 zero bits)
	checkSymbols   = 4
	crockford      = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

	// Store purposes: each store seals its secret under its own purpose.
	PurposePwVault    = "pwvault"
	PurposeIdentity   = "identity"
	PurposeCloudVault = "cvault"

	// RecoverySlotExt is appended to a store's file name for its slot file.
	RecoverySlotExt = ".zzrk"
)

var (
	ErrRecoveryFormat  = errors.New("Το κλειδί ανάκτησης δεν έχει τη σωστή μορφή (14 ομάδες των 4 χαρακτήρων)")
	ErrRecoveryWrong   = errors.New("Το κλειδί ανάκτησης δεν ταιριάζει με αυτή τη θέση ανάκτησης")
	ErrRecoveryNoSlot  = errors.New("Δεν υπάρχει θέση ανάκτησης για αυτό: φτιάχτηκε πριν από το κιτ ή ακυρώθηκε")
	ErrRecoveryCorrupt = errors.New("Η θέση ανάκτησης είναι κατεστραμμένη ή έχει αλλοιωθεί")
)

// RecoveryTypoError: the text is not a valid key; Group (1-based, 0 = unknown) tells
// which group of 4 most likely holds the mistake.
type RecoveryTypoError struct{ Group int }

func (e *RecoveryTypoError) Error() string {
	if e.Group > 0 {
		return fmt.Sprintf("Υπάρχει λάθος στο κλειδί ανάκτησης: έλεγξε την ομάδα %d", e.Group)
	}
	return "Υπάρχει λάθος στο κλειδί ανάκτησης (κάποιος χαρακτήρας γράφτηκε λάθος)"
}

// RecoveryOldKitError: a slot was made with another kit (fingerprint FP).
type RecoveryOldKitError struct{ Slot, Key string }

func (e *RecoveryOldKitError) Error() string {
	return fmt.Sprintf("Αυτό το κιτ (%s) δεν είναι το σωστό: η θέση ανάκτησης φτιάχτηκε με το κιτ %s", FormatFingerprint(e.Key), FormatFingerprint(e.Slot))
}

// NewRecoveryKey makes a fresh random key.
func NewRecoveryKey() (RecoveryKey, error) {
	var rk RecoveryKey
	if _, err := rand.Read(rk[:]); err != nil {
		return RecoveryKey{}, err
	}
	return rk, nil
}

// Wipe zeroes the key in place.
func (rk *RecoveryKey) Wipe() { clear(rk[:]) }

// Groups returns the 14 groups of 4 characters printed on the kit.
func (rk RecoveryKey) Groups() []string {
	return groups4(encodeChecked(recoveryDomain, rk[:], rkSymbols))
}

// Text is the key as printed: groups joined with dashes.
func (rk RecoveryKey) Text() string { return strings.Join(rk.Groups(), "-") }

// QRText is the content of the kit's QR code (QR alphanumeric mode: compact).
func (rk RecoveryKey) QRText() string {
	return "ZZIP-RK:" + strings.Join(rk.Groups(), "")
}

// ParseRecoveryKey reads a typed or scanned key: case-insensitive, spaces, dashes and
// line breaks ignored, O→0 and I/L→1 (Crockford), optional "ZZIP-RK:" prefix.
func ParseRecoveryKey(s string) (RecoveryKey, error) {
	syms, err := normalizeSymbols(s, recoveryPrefix)
	if err != nil {
		return RecoveryKey{}, err
	}
	if len(syms) != rkSymbols+checkSymbols {
		return RecoveryKey{}, ErrRecoveryFormat
	}
	payload, err := decodeChecked(recoveryDomain, syms, 32)
	if err != nil {
		return RecoveryKey{}, err
	}
	var rk RecoveryKey
	copy(rk[:], payload)
	clear(payload)
	return rk, nil
}

// ---------- symmetric wrap (when the key itself is at hand) ----------

func (rk RecoveryKey) derive(info string) []byte {
	k := make([]byte, 32)
	io.ReadFull(hkdf.New(sha256.New, rk[:], nil, []byte(recoveryInfo+info)), k)
	return k
}

const wrapMagic = "ZRW1"

// Wrap seals secret with a key derived from the recovery key for this purpose
// (HKDF-SHA256 → XChaCha20-Poly1305, associated data = purpose).
func (rk RecoveryKey) Wrap(purpose string, secret []byte) ([]byte, error) {
	k := rk.derive(purpose)
	defer clear(k)
	a, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	n := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	out := append([]byte(wrapMagic), n...)
	return a.Seal(out, n, secret, []byte(purpose)), nil
}

// UnwrapRecovery reverses Wrap; a wrong key or purpose fails.
func UnwrapRecovery(purpose string, rk RecoveryKey, blob []byte) ([]byte, error) {
	if len(blob) < len(wrapMagic)+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || string(blob[:4]) != wrapMagic {
		return nil, ErrRecoveryCorrupt
	}
	k := rk.derive(purpose)
	defer clear(k)
	a, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	n := blob[4 : 4+chacha20poly1305.NonceSizeX]
	out, err := a.Open(nil, n, blob[4+len(n):], []byte(purpose))
	if err != nil {
		return nil, ErrRecoveryWrong
	}
	return out, nil
}

// ---------- public key and fingerprint ----------

// RecoveryPublic is what the computer keeps about the current kit: enough to seal
// slots, nothing that opens them.
type RecoveryPublic struct {
	Pub [32]byte
}

func (rk RecoveryKey) private() []byte { return rk.derive("x25519") }

// Public returns the kit's public key.
func (rk RecoveryKey) Public() RecoveryPublic {
	priv := rk.private()
	defer clear(priv)
	pub, _ := curve25519.X25519(priv, curve25519.Basepoint)
	var p RecoveryPublic
	copy(p.Pub[:], pub)
	return p
}

func (p RecoveryPublic) fpRaw() []byte {
	h := sha256.Sum256(append([]byte(recoveryInfo+"fp"), p.Pub[:]...))
	return h[:4]
}

// Fingerprint: 8 hex digits printed on the kit, so the user can tell which kit is current.
func (p RecoveryPublic) Fingerprint() string { return strings.ToUpper(hex.EncodeToString(p.fpRaw())) }

// Fingerprint of the kit this key belongs to.
func (rk RecoveryKey) Fingerprint() string { return rk.Public().Fingerprint() }

// FormatFingerprint shows ABCD1234 as ABCD-1234.
func FormatFingerprint(fp string) string {
	if len(fp) == 8 {
		return fp[:4] + "-" + fp[4:]
	}
	return fp
}

// ---------- slots: sealed to the public key ----------

const (
	slotMagic  = "ZRS1"
	slotHeader = 4 + 4 + 8 + 32 + chacha20poly1305.NonceSizeX // magic, fp, bind, eph, nonce
	maxSlot    = 1 << 20
)

// SlotBind is an 8-byte tag (in the clear, authenticated) that ties a slot to the
// version of the store it was made for, e.g. the password vault's salt: a different
// tag means the store changed since and the slot is stale.
func SlotBind(parts ...[]byte) [8]byte {
	h := sha256.New()
	h.Write([]byte(recoveryInfo + "bind"))
	for _, p := range parts {
		h.Write(p)
	}
	var b [8]byte
	copy(b[:], h.Sum(nil))
	return b
}

func slotKey(shared, eph, pub []byte, purpose string) ([]byte, error) {
	k := make([]byte, 32)
	_, err := io.ReadFull(hkdf.New(sha256.New, shared, append(append([]byte{}, eph...), pub...), []byte(recoveryInfo+"slot/"+purpose)), k)
	return k, err
}

// SealRecoverySlot seals secret for whoever holds the recovery key of pub.
func SealRecoverySlot(pub RecoveryPublic, purpose string, bind [8]byte, secret []byte) ([]byte, error) {
	ephPriv := make([]byte, 32)
	if _, err := rand.Read(ephPriv); err != nil {
		return nil, err
	}
	defer clear(ephPriv)
	eph, _ := curve25519.X25519(ephPriv, curve25519.Basepoint)
	shared, err := curve25519.X25519(ephPriv, pub.Pub[:])
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	k, err := slotKey(shared, eph, pub.Pub[:], purpose)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	a, _ := chacha20poly1305.NewX(k)
	out := make([]byte, 0, slotHeader+len(secret)+chacha20poly1305.Overhead)
	out = append(out, slotMagic...)
	out = append(out, pub.fpRaw()...)
	out = append(out, bind[:]...)
	out = append(out, eph...)
	n := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	out = append(out, n...)
	return a.Seal(out, n, secret, append(append([]byte{}, out...), purpose...)), nil
}

// SlotInfo reads a slot's kit fingerprint and bind tag without any key.
func SlotInfo(blob []byte) (fp string, bind [8]byte, err error) {
	if len(blob) < slotHeader+chacha20poly1305.Overhead || len(blob) > maxSlot || string(blob[:4]) != slotMagic {
		return "", bind, ErrRecoveryCorrupt
	}
	copy(bind[:], blob[8:16])
	return strings.ToUpper(hex.EncodeToString(blob[4:8])), bind, nil
}

// OpenRecoverySlot opens a slot with the recovery key.
func OpenRecoverySlot(rk RecoveryKey, purpose string, blob []byte) ([]byte, error) {
	fp, _, err := SlotInfo(blob)
	if err != nil {
		return nil, err
	}
	pub := rk.Public()
	if fp != pub.Fingerprint() {
		return nil, &RecoveryOldKitError{Slot: fp, Key: pub.Fingerprint()}
	}
	priv := rk.private()
	defer clear(priv)
	eph := blob[16:48]
	shared, err := curve25519.X25519(priv, eph)
	if err != nil {
		return nil, ErrRecoveryCorrupt
	}
	defer clear(shared)
	k, err := slotKey(shared, eph, pub.Pub[:], purpose)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	a, _ := chacha20poly1305.NewX(k)
	out, err := a.Open(nil, blob[48:slotHeader], blob[slotHeader:], append(append([]byte{}, blob[:slotHeader]...), purpose...))
	if err != nil {
		return nil, ErrRecoveryCorrupt // right kit, but altered (or another purpose)
	}
	return out, nil
}

// ---------- slot files ----------

// RecoverySlotPath is the slot file kept next to a store file.
func RecoverySlotPath(storePath string) string { return storePath + RecoverySlotExt }

// WriteRecoverySlot writes a slot file atomically (only this user can read it).
func WriteRecoverySlot(path string, blob []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%x.tmp", path, randTag())
	f, err := createPrivateFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	_, err = f.Write(blob)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func randTag() []byte {
	b := make([]byte, 4)
	rand.Read(b)
	return b
}

// ReadRecoverySlot reads a slot file (ErrRecoveryNoSlot if there is none).
func ReadRecoverySlot(path string) ([]byte, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, ErrRecoveryNoSlot
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSlot+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSlot {
		return nil, ErrRecoveryCorrupt
	}
	return b, nil
}

// RemoveRecoverySlot destroys a slot file (no error if there is none).
func RemoveRecoverySlot(path string) error {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	if _, err := ShredFile(path); err != nil && !os.IsNotExist(err) {
		return os.Remove(path)
	}
	return nil
}

// SlotState is what the kit dialog shows for one store.
type SlotState int

const (
	SlotNone    SlotState = iota // no slot: the kit does not open this store
	SlotCurrent                  // made with the current kit for the store as it is now
	SlotStale                    // made with an older kit, or before the store changed
)

// RecoverySlotState checks a slot file against the current kit (and, when want is
// not nil, against the store's current bind tag) without opening it.
func RecoverySlotState(path string, cfg *RecoveryConfig, want *[8]byte) SlotState {
	b, err := ReadRecoverySlot(path)
	if err != nil {
		return SlotNone
	}
	fp, bind, err := SlotInfo(b)
	if err != nil {
		return SlotNone
	}
	if cfg == nil || fp != cfg.Public().Fingerprint() || (want != nil && bind != *want) {
		return SlotStale
	}
	return SlotCurrent
}

// ---------- the computer's record of the current kit ----------

// RecoveryConfig records the current kit (public data only).
type RecoveryConfig struct {
	Format    int       `json:"format"`
	Pub       []byte    `json:"pub"`
	FP        string    `json:"fp"`
	Created   time.Time `json:"created"`
	Confirmed bool      `json:"confirmed"` // the user retyped groups from the paper
	// IdentityBind is the bind tag of the identity the kit was activated for (SetIdentity):
	// RecoverIdentity accepts only a slot carrying this tag.
	IdentityBind []byte `json:"idbind,omitempty"`
}

// SetIdentity records which identity the kit protects (call when the kit is activated or
// the identity's slot is sealed for it, then SaveRecoveryConfig).
func (c *RecoveryConfig) SetIdentity(id *Identity) {
	b := identityBind(id)
	c.IdentityBind = b[:]
}

// NewRecoveryConfig describes the kit of rk.
func NewRecoveryConfig(rk RecoveryKey, now time.Time) *RecoveryConfig {
	p := rk.Public()
	return &RecoveryConfig{Format: 1, Pub: p.Pub[:], FP: p.Fingerprint(), Created: now.UTC()}
}

// Public returns the kit's public key.
func (c *RecoveryConfig) Public() RecoveryPublic {
	var p RecoveryPublic
	copy(p.Pub[:], c.Pub)
	return p
}

// LoadRecoveryConfig returns nil, nil when no kit was ever made.
func LoadRecoveryConfig(path string) (*RecoveryConfig, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// protected for this Windows user (DPAPI): a file written by anyone else, or a
	// plain JSON with another public key, is refused rather than sealing to it
	if !bytes.HasPrefix(b, []byte(recoveryCfgMagic)) {
		return nil, errors.New("Το αρχείο του κιτ ανάκτησης έχει αλλοιωθεί: φτιάξε νέο κιτ")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b[len(recoveryCfgMagic):])))
	if err != nil {
		return nil, errors.New("Το αρχείο του κιτ ανάκτησης έχει αλλοιωθεί: φτιάξε νέο κιτ")
	}
	if b, err = unprotectBlob(raw); err != nil {
		return nil, errors.New("Το αρχείο του κιτ ανάκτησης δεν ανοίγει σε αυτόν τον λογαριασμό των Windows (ή αλλοιώθηκε): φτιάξε νέο κιτ")
	}
	var c RecoveryConfig
	if err := json.Unmarshal(b, &c); err != nil || c.Format != 1 || len(c.Pub) != 32 {
		return nil, errors.New("Το αρχείο του κιτ ανάκτησης είναι κατεστραμμένο: φτιάξε νέο κιτ")
	}
	if c.Public().Fingerprint() != c.FP {
		return nil, errors.New("Το αρχείο του κιτ ανάκτησης έχει αλλοιωθεί: φτιάξε νέο κιτ")
	}
	return &c, nil
}

// SaveRecoveryConfig writes the record atomically.
func SaveRecoveryConfig(path string, c *RecoveryConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	p, err := protectBlob(b)
	if err != nil {
		return err
	}
	return WriteRecoverySlot(path, []byte(recoveryCfgMagic+base64.StdEncoding.EncodeToString(p)+"\n"))
}

// recoveryCfgMagic starts recovery.json: the record follows, protected with DPAPI for
// this Windows user (so it cannot be swapped for one with another public key by just
// writing the file; the fingerprint is shown too, to compare with the paper).
const recoveryCfgMagic = "ZZRC1\n"

// ---------- checked base32 encoding ----------

func groups4(syms []byte) []string {
	var out []string
	for i := 0; i < len(syms); i += 4 {
		var sb strings.Builder
		for _, s := range syms[i:min(i+4, len(syms))] {
			sb.WriteByte(crockford[s])
		}
		out = append(out, sb.String())
	}
	return out
}

// normalizeSymbols turns typed text into 5-bit symbols.
func normalizeSymbols(s, prefix string) ([]byte, error) {
	var sb strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == ' ' || r == '-' || r == '_' || r == '\t' || r == '\r' || r == '\n' || r == '.' || r == 0xA0:
		case r == '−' || r == '–' || r == '—': // dashes from word processors
		default:
			sb.WriteRune(r)
		}
	}
	t := strings.TrimPrefix(sb.String(), prefix)
	out := make([]byte, 0, len(t))
	for _, r := range t {
		switch r {
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		i := strings.IndexRune(crockford, r)
		if i < 0 {
			return nil, ErrRecoveryFormat
		}
		out = append(out, byte(i))
	}
	return out, nil
}

func toSymbols(b []byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		v := 0
		for j := 0; j < 5; j++ {
			bit := i*5 + j
			v <<= 1
			if bit < len(b)*8 && b[bit/8]&(0x80>>(bit%8)) != 0 {
				v |= 1
			}
		}
		out[i] = byte(v)
	}
	return out
}

func fromSymbols(s []byte, nbytes int) ([]byte, bool) {
	out := make([]byte, nbytes)
	for i, v := range s {
		for j := 0; j < 5; j++ {
			bit := i*5 + j
			if v&(0x10>>j) == 0 {
				continue
			}
			if bit >= nbytes*8 {
				return nil, false // padding bits must be zero
			}
			out[bit/8] |= 0x80 >> (bit % 8)
		}
	}
	return out, true
}

// GF(32) with x^5 + x^2 + 1.
func gf32Mul(a, b byte) byte {
	var p byte
	for i := 0; i < 5; i++ {
		if b&1 != 0 {
			p ^= a
		}
		b >>= 1
		a <<= 1
		if a&0x20 != 0 {
			a ^= 0x25
		}
	}
	return p
}

func gf32Pow(a byte, e int) byte {
	r := byte(1)
	for e %= 31; e > 0; e-- {
		r = gf32Mul(r, a)
	}
	return r
}

func gf32Inv(a byte) byte { return gf32Pow(a, 30) }

func hashSymbols(domain string, payload []byte) (byte, byte) {
	h := sha256.Sum256(append(append([]byte(domain), 0), payload...))
	return h[0] >> 3, (h[0]&7)<<2 | h[1]>>6
}

// syndromes: T0 = Σ s_i, T1 = Σ α^i s_i (α = 2).
func syndromes(s []byte) (t0, t1 byte) {
	ai := byte(1)
	for _, v := range s {
		t0 ^= v
		t1 ^= gf32Mul(ai, v)
		ai = gf32Mul(ai, 2)
	}
	return
}

// encodeChecked: payload symbols, 2 hash symbols, 2 linear check symbols chosen so
// both syndromes of the whole string are zero.
func encodeChecked(domain string, payload []byte, nsym int) []byte {
	s := toSymbols(payload, nsym)
	h1, h2 := hashSymbols(domain, payload)
	s = append(s, h1, h2)
	p := len(s)
	s0, s1 := syndromes(s)
	ap := gf32Pow(2, p)
	c2 := gf32Mul(s1^gf32Mul(ap, s0), gf32Inv(gf32Mul(ap, 3)))
	return append(s, s0^c2, c2)
}

func checkedOK(domain string, s []byte, nbytes int) ([]byte, bool) {
	if t0, t1 := syndromes(s); t0 != 0 || t1 != 0 {
		return nil, false
	}
	n := len(s) - checkSymbols
	payload, ok := fromSymbols(s[:n], nbytes)
	if !ok {
		return nil, false
	}
	h1, h2 := hashSymbols(domain, payload)
	if s[n] != h1 || s[n+1] != h2 {
		clear(payload)
		return nil, false
	}
	return payload, true
}

func decodeChecked(domain string, s []byte, nbytes int) ([]byte, error) {
	if p, ok := checkedOK(domain, s, nbytes); ok {
		return p, nil
	}
	return nil, &RecoveryTypoError{Group: typoGroup(domain, s, nbytes)}
}

// typoGroup finds the one group whose correction (one wrong character, or two
// neighbours swapped) makes the whole text valid; 0 if none or ambiguous.
func typoGroup(domain string, s []byte, nbytes int) int {
	found := -1
	try := func(c []byte, pos int) bool {
		if p, ok := checkedOK(domain, c, nbytes); ok {
			clear(p)
			g := pos / 4
			if found >= 0 && found != g {
				found = -2
				return true
			}
			found = g
		}
		return false
	}
	c := append([]byte{}, s...)
	defer clear(c)
	t0, t1 := syndromes(s)
	if t0 != 0 { // one wrong character: e = t0 at a position i with α^i = t1/t0
		want := gf32Mul(t1, gf32Inv(t0))
		for i := range c {
			if gf32Pow(2, i) == want {
				c[i] ^= t0
				stop := try(c, i)
				c[i] ^= t0
				if stop {
					break
				}
			}
		}
	} else {
		for i := 0; i+1 < len(c); i++ {
			c[i], c[i+1] = c[i+1], c[i]
			stop := try(c, i)
			c[i], c[i+1] = c[i+1], c[i]
			if stop {
				break
			}
		}
	}
	if found < 0 {
		return 0
	}
	return found + 1
}
