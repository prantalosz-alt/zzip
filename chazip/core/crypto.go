// Package core implements the Zzip archive format:
// tar -> zstd (max level) -> XChaCha20-Poly1305 in authenticated 1 MiB chunks,
// with the key derived from the password by Argon2id.
package core

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/text/unicode/norm"
)

const (
	Magic          = "ZZIP"
	Version        = 1
	kdfArgon2id    = 1
	ChunkSize      = 1 << 20 // plaintext bytes per encrypted chunk
	MinPasswordLen = 20

	saltLen   = 32
	prefixLen = 16 // 16-byte random prefix + 8-byte counter = 24-byte XChaCha nonce
	headerLen = 4 + 1 + 1 + 4 + 4 + 1 + 4 + saltLen + prefixLen

	// VersionCommitted (v6) is the opt-in key-committing format: the same as v1, with a
	// 32-byte commitment to the derived key appended to the header. XChaCha20-Poly1305 is
	// not key-committing, so without this a single ciphertext could, in theory, be crafted
	// to open under two different keys (a partitioning-oracle class). The commitment ties
	// the header+ciphertext to exactly one key. The whole header (commitment included) is
	// authenticated as associated data. Read is backward compatible: v1 files still open
	// everywhere; only v6 files need Zzip 2.8.0+. Opt-in via Params.Commit.
	VersionCommitted   = 6
	commitLen          = 32
	headerLenCommitted = headerLen + commitLen

	// Limits for KDF settings read from a file: never more than what Zzip itself writes,
	// so a crafted file cannot make the app allocate huge memory or spin for minutes.
	maxMemKiB  = 1024 * 1024
	maxTime    = 4 // = MaxParams: a crafted file can never cost more than Zzip's own files
	maxThreads = 4
	flagNormal = 0
	flagFinal  = 1
)

// Params are the Argon2id cost settings stored in each archive.
type Params struct {
	MemKiB  uint32
	Time    uint32
	Threads uint8
	// Deniable makes Create (and so every password lock) write the deniable format v5:
	// a decoy-only deniable archive, which looks exactly like one with a hidden part
	// (see CreateDeniable). Not stored in files; ignored by everything else.
	Deniable bool
	// Commit makes a new password archive the key-committing v6 format (opt-in "maximum
	// security"). Write-time only, like Deniable: not a stored numeric parameter. A v6
	// file needs Zzip 2.8.0+ to open; v1 files are unaffected.
	Commit bool
}

// MaxParams is the "highest level" setting: 1 GiB memory, 4 passes, 4 lanes.
var MaxParams = Params{MemKiB: 1024 * 1024, Time: 4, Threads: 4}

// kdfFloor is the cheapest Argon2id setting accepted when READING (and writing) any
// password-based format Zzip itself writes: v1 and v5 (deniable) archives, which also
// carry identities, password vaults and text messages, and vault.json of cloud vaults
// and locked folders. Every Zzip from 1.0.0 to 2.4.0 has written exactly MaxParams for
// all of them (the UI passes core.MaxParams or lockParams() = MaxParams; identities use
// identityParams = MaxParams; ΔΙΑΒΑΣΕ_ΜΕ: «Argon2id: 1 GB μνήμη και 4 περάσματα»), so
// the floor IS MaxParams: a file declaring less was not made by Zzip, and would only
// let a password typed into it be guessed cheaply (crypto audit x1 #3). Tests lower it
// (TestMain); production code never changes it.
var kdfFloor = MaxParams

// ErrKDFBelowFloor: the file declares cheaper key settings than Zzip ever wrote.
var ErrKDFBelowFloor = errors.New("Το αρχείο δηλώνει ρυθμίσεις κλειδιού φθηνότερες από όσες έγραψε ποτέ το Zzip· δεν το φτιάξε το Zzip και δεν ανοίγει (ο κωδικός σου θα μαντευόταν εύκολα)")

// kdfAtFloor: p is not cheaper than kdfFloor in memory, passes or lanes.
func kdfAtFloor(p Params) bool {
	return p.MemKiB >= kdfFloor.MemKiB && p.Time >= kdfFloor.Time && p.Threads >= kdfFloor.Threads
}

// checkParams is the rule for settings read from a file or used to write one: within
// the limits (valid) and not below kdfFloor.
func checkParams(p Params) error {
	if !p.valid() {
		return ErrCorrupt
	}
	if !kdfAtFloor(p) {
		return ErrKDFBelowFloor
	}
	return nil
}

// ValidateParams checks settings before something is written with them (the same rule
// as reading, so Zzip never writes a file it would refuse to open).
func ValidateParams(p Params) error {
	if err := checkParams(p); err != nil {
		return fmt.Errorf("%s: %w", msg("μη έγκυρες ρυθμίσεις κλειδιού"), err)
	}
	return nil
}

var (
	ErrNotArchive    = errors.New("Δεν είναι αρχείο Zzip")
	ErrWrongPassword = errors.New("Λάθος κωδικός ή κατεστραμμένο αρχείο")
	ErrCorrupt       = errors.New("Το αρχείο είναι κατεστραμμένο ή έχει αλλοιωθεί")
	ErrTruncated     = errors.New("Το αρχείο είναι ελλιπές ή αλλοιωμένο στο τέλος")
	ErrShortPassword = fmt.Errorf("Ο κωδικός πρέπει να έχει τουλάχιστον %d χαρακτήρες", MinPasswordLen)
)

type header struct {
	raw     []byte
	version byte
	params  Params
	chunk   uint32
	salt    []byte
	prefix  []byte
	// version 2 (shared with people): ephemeral key and one sealed file key per recipient
	eph    []byte
	recip  []stanza
	signer []byte // Ed25519 key of the sender (v3)
	commit []byte // v6 only: the key commitment, a slice into raw
}

func newHeader(p Params) (*header, error) {
	if err := ValidateParams(p); err != nil {
		return nil, err
	}
	h := &header{params: p, chunk: ChunkSize, salt: make([]byte, saltLen), prefix: make([]byte, prefixLen)}
	if _, err := rand.Read(h.salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(h.prefix); err != nil {
		return nil, err
	}
	ver := byte(Version)
	size := headerLen
	if p.Commit {
		ver, size = VersionCommitted, headerLenCommitted
	}
	b := make([]byte, 0, size)
	b = append(b, Magic...)
	b = append(b, ver, kdfArgon2id)
	b = binary.BigEndian.AppendUint32(b, p.MemKiB)
	b = binary.BigEndian.AppendUint32(b, p.Time)
	b = append(b, p.Threads)
	b = binary.BigEndian.AppendUint32(b, h.chunk)
	b = append(b, h.salt...)
	b = append(b, h.prefix...)
	if p.Commit {
		h.version = VersionCommitted
		b = append(b, make([]byte, commitLen)...) // filled by sealCommit before the header is written
		h.commit = b[len(b)-commitLen:]
	}
	h.raw = b
	return h, nil
}

func readHeader(r io.Reader) (*header, error) {
	b := make([]byte, 6)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, ErrNotArchive
	}
	if string(b[:4]) != Magic {
		return nil, ErrNotArchive
	}
	if b[4] == VersionShared && b[5] == kdfX25519 || b[4] == VersionPQ && b[5] == kdfHybrid {
		return readHeaderV2(r, b)
	}
	if b[4] == VersionDeniable && b[5] == kdfArgon2id {
		return readHeaderDeniable(r, b)
	}
	committed := b[4] == VersionCommitted && b[5] == kdfArgon2id
	if b[4] != Version && !committed || b[5] != kdfArgon2id {
		return nil, errors.New(msgf("Μη υποστηριζόμενη έκδοση αρχείου (%d)", b[4]))
	}
	size := headerLen
	if committed {
		size = headerLenCommitted
	}
	rest := make([]byte, size-6)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, ErrNotArchive
	}
	b = append(b, rest...)
	h := &header{raw: b, version: Version}
	o := 6
	h.params.MemKiB = binary.BigEndian.Uint32(b[o:])
	h.params.Time = binary.BigEndian.Uint32(b[o+4:])
	h.params.Threads = b[o+8]
	h.chunk = binary.BigEndian.Uint32(b[o+9:])
	o += 13
	h.salt = b[o : o+saltLen]
	h.prefix = b[o+saltLen : o+saltLen+prefixLen]
	if committed {
		h.version = VersionCommitted
		h.commit = b[o+saltLen+prefixLen : o+saltLen+prefixLen+commitLen]
	}
	if h.chunk != ChunkSize { // Zzip only writes 1 MiB chunks
		return nil, ErrCorrupt
	}
	if err := checkParams(h.params); err != nil {
		return nil, err
	}
	return h, nil
}

func (p Params) valid() bool {
	return p.Threads > 0 && p.Threads <= maxThreads && p.Time > 0 && p.Time <= maxTime &&
		p.MemKiB >= 8*uint32(p.Threads) && p.MemKiB <= maxMemKiB
}

// normalize makes the same typed password always give the same bytes
// (Greek accents can be typed as one or two Unicode code points).
func normalize(password string) []byte { return []byte(norm.NFC.String(password)) }

// PasswordLen counts characters as they are used for the key (after NFC normalisation,
// so "ά" typed as α + combining accent counts once).
func PasswordLen(password string) int { return len([]rune(norm.NFC.String(password))) }

func deriveKey(password string, h *header) []byte {
	pw := normalize(password)
	defer clear(pw)
	return argonKey(pw, h.salt, h.params.Time, h.params.MemKiB, h.params.Threads)
}

// derivedKeys turns the password into the file key, and for v6 also the key commitment.
// v1 (and every legacy format) keeps the Argon2id output AS the key, byte for byte, so old
// files are unchanged. v6 runs the Argon2id output through HKDF-SHA256 into two independent
// 32-byte values with distinct labels: the encryption key and the commitment. The caller
// clears both.
func derivedKeys(password string, h *header) (encKey, commit []byte) {
	master := deriveKey(password, h)
	if h.version != VersionCommitted {
		return master, nil
	}
	defer clear(master)
	return hkdfKey(master, "zzip file key v6"), hkdfKey(master, "zzip commit v6")
}

func hkdfKey(master []byte, label string) []byte {
	out := make([]byte, 32)
	r := hkdf.New(sha256.New, master, nil, []byte(label))
	if _, err := io.ReadFull(r, out); err != nil {
		panic("hkdf: " + err.Error()) // reading from HKDF never fails for 32 bytes
	}
	return out
}

func newAEAD(password string, h *header) (cipher.AEAD, error) {
	encKey, commit := derivedKeys(password, h)
	defer clear(encKey)
	if h.version == VersionCommitted { // verify the key commitment before trusting the AEAD
		ok := len(commit) == len(h.commit) && subtle.ConstantTimeCompare(commit, h.commit) == 1
		clear(commit)
		if !ok {
			return nil, ErrWrongPassword
		}
	}
	return chacha20poly1305.NewX(encKey)
}

// sealCommit is newAEAD for WRITING a v6 header: it fills h.commit (a slice into h.raw)
// before the header is written, and returns the AEAD built from the encryption key.
func sealCommit(password string, h *header) (cipher.AEAD, error) {
	encKey, commit := derivedKeys(password, h)
	defer clear(encKey)
	copy(h.commit, commit)
	clear(commit)
	return chacha20poly1305.NewX(encKey)
}

func nonce(h *header, counter uint64) []byte {
	n := make([]byte, 0, chacha20poly1305.NonceSizeX)
	n = append(n, h.prefix...)
	return binary.BigEndian.AppendUint64(n, counter)
}

func ad(h *header, flag byte) []byte {
	a := make([]byte, 0, len(h.raw)+1)
	a = append(a, h.raw...)
	return append(a, flag)
}

// encWriter encrypts everything written to it. Close writes the final chunk.
type encWriter struct {
	w    io.Writer
	h    *header
	aead interface {
		Seal(dst, nonce, plaintext, ad []byte) []byte
	}
	buf     []byte
	counter uint64
	closed  bool
	owned   bool // the cipher is this writer's own: its key is wiped at Close / Wipe
}

// newEncryptWriterSalt is NewEncryptWriter that keeps an existing salt (a rewrite with
// the same password and settings: the same key). The nonce prefix is always new.
func newEncryptWriterSalt(w io.Writer, password string, p Params, salt []byte) (io.WriteCloser, error) {
	if PasswordLen(password) < MinPasswordLen {
		return nil, ErrShortPassword
	}
	if len(salt) != saltLen {
		return nil, errors.New("μη έγκυρες ρυθμίσεις κλειδιού")
	}
	h, err := newHeader(p)
	if err != nil {
		return nil, err
	}
	copy(h.salt, salt)
	// the header written carries the old salt (offset is the same for v1 and v6)
	copy(h.raw[len(h.raw)-len(h.commit)-prefixLen-saltLen:len(h.raw)-len(h.commit)-prefixLen], salt)
	aead, err := writeAEAD(password, h)
	if err != nil {
		return nil, err
	}
	return startWriterOwned(w, h, aead)
}

// writeAEAD builds the AEAD for writing a header, filling the v6 commitment when present.
func writeAEAD(password string, h *header) (cipher.AEAD, error) {
	if h.version == VersionCommitted {
		return sealCommit(password, h)
	}
	return newAEAD(password, h)
}

// NewEncryptWriter writes the header to w and returns a writer that encrypts.
func NewEncryptWriter(w io.Writer, password string, p Params) (io.WriteCloser, error) {
	if PasswordLen(password) < MinPasswordLen {
		return nil, ErrShortPassword
	}
	h, err := newHeader(p) // checks p (ValidateParams)
	if err != nil {
		return nil, err
	}
	aead, err := writeAEAD(password, h)
	if err != nil {
		return nil, err
	}
	return startWriterOwned(w, h, aead)
}

// startWriter writes the header and returns the encrypting writer. aead stays the
// caller's (the password vault keeps one for the session): it is not wiped.
func startWriter(w io.Writer, h *header, aead cipher.AEAD) (io.WriteCloser, error) {
	if _, err := w.Write(h.raw); err != nil {
		return nil, err
	}
	return &encWriter{w: w, h: h, aead: aead, buf: make([]byte, 0, h.chunk)}, nil
}

// startWriterOwned is startWriter for a cipher made for this stream alone: its key is
// wiped at Close (or Wipe), and on failure here.
func startWriterOwned(w io.Writer, h *header, aead cipher.AEAD) (io.WriteCloser, error) {
	ew, err := startWriter(w, h, aead)
	if err != nil {
		wipeAEAD(aead)
		return nil, err
	}
	ew.(*encWriter).owned = true
	return ew, nil
}

func (e *encWriter) seal(flag byte) error {
	ct := e.aead.Seal(nil, nonce(e.h, e.counter), e.buf, ad(e.h, flag))
	e.counter++
	e.buf = e.buf[:0]
	_, err := e.w.Write(ct)
	return err
}

func (e *encWriter) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("write after close")
	}
	n := 0
	for len(p) > 0 {
		if len(e.buf) == int(e.h.chunk) { // full and more data is coming: not the final chunk
			if err := e.seal(flagNormal); err != nil {
				return n, err
			}
		}
		k := copy(e.buf[len(e.buf):cap(e.buf)], p)
		e.buf = e.buf[:len(e.buf)+k]
		p = p[k:]
		n += k
	}
	return n, nil
}

func (e *encWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	err := e.seal(flagFinal)
	e.Wipe() // no plaintext left in the buffer, no key in the cipher
	return err
}

// decReader decrypts and authenticates chunk by chunk.
type decReader struct {
	r    *bufio.Reader
	h    *header
	aead interface {
		Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	}
	in      []byte
	out     []byte // what Read has not returned yet: a tail of plain
	plain   []byte // the whole decrypted chunk buffer (reused; zeroed by Wipe)
	owned   bool   // the cipher is this reader's own: its key is wiped at the end / Wipe
	counter uint64
	done    bool
	err     error
	tail    *tailReader
}

// signerToken marks a "password" that is really "shared file, signed by this key".
const signerToken = "\x00zzip-signer:"

// passwordOnly: a real password (not empty, not a signer token).
func passwordOnly(pw string) bool { return pw != "" && !strings.HasPrefix(pw, signerToken) }

// SignerKey returns what to pass as the password to open a shared archive only if it is
// signed by signPub (the sender the user approved). The signature itself is checked by
// the decoder over the whole file, so a file swapped after approval cannot slip through.
func SignerKey(signPub []byte) string { return signerToken + hex.EncodeToString(signPub) }

// ErrOtherSigner: the shared file is not (or no longer) from the approved sender.
var ErrOtherSigner = errors.New("Το κοινόχρηστο αρχείο δεν είναι πια από τον αποστολέα που ενέκρινες (ίσως αντικαταστάθηκε). Δεν το άνοιξα.")

// Errors when a file is not of the kind the caller asked for.
var (
	ErrNeedsIdentity = errors.New("Αυτό είναι κοινόχρηστο αρχείο: ανοίγει με την ταυτότητά σου, όχι με κωδικό")
	ErrNeedsPassword = errors.New("Αυτό το αρχείο ανοίγει με κωδικό, όχι με ταυτότητα")
)

// NewDecryptReader reads the header, derives the key and returns a reader of the plaintext.
// The first chunk is checked immediately so a wrong password is reported at once.
//
// The CALLER decides the kind: a non-empty password accepts only password-locked files,
// "" accepts only shared files (opened with the unlocked identity). The file never gets to
// choose, so e.g. an identity file or a password message cannot be replaced by a shared
// file that someone made for your public key.
func NewDecryptReader(r io.Reader, password string) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	h, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	var wantSigner []byte
	if strings.HasPrefix(password, signerToken) {
		// a shared file that must be signed by exactly this key (see SignerKey)
		if wantSigner, err = hex.DecodeString(password[len(signerToken):]); err != nil {
			return nil, err
		}
		password = ""
		if h.shared() && !bytes.Equal(h.signer, wantSigner) {
			return nil, ErrOtherSigner
		}
	}
	switch {
	case password != "" && h.shared():
		return nil, ErrNeedsIdentity
	case password == "" && !h.shared():
		return nil, ErrNeedsPassword
	case h.version == VersionDeniable:
		return nil, ErrDeniableStream // opened by openTarFile, which can seek
	}
	var tail *tailReader
	if h.shared() {
		tail = newTailReader(br, h.raw)
		br = bufio.NewReaderSize(tail, 1<<16)
	}
	var aead cipher.AEAD
	if h.shared() {
		aead, err = openShared(h)
	} else {
		aead, err = newAEAD(password, h)
	}
	if err != nil {
		return nil, err
	}
	d := &decReader{r: br, h: h, aead: aead, owned: true, tail: tail, in: make([]byte, int(h.chunk)+chacha20poly1305.Overhead)}
	if err := d.next(); err != nil {
		d.Wipe()
		if errors.Is(err, ErrCorrupt) && d.counter == 0 {
			return nil, ErrWrongPassword
		}
		return nil, err
	}
	return d, nil
}

func (d *decReader) next() error {
	n, err := io.ReadFull(d.r, d.in)
	final := false
	switch {
	case err == io.ErrUnexpectedEOF || err == io.EOF:
		final = true
	case err != nil:
		return err
	default:
		if _, perr := d.r.Peek(1); perr == io.EOF {
			final = true
		}
	}
	if n < chacha20poly1305.Overhead {
		return ErrTruncated
	}
	flag := byte(flagNormal)
	if final {
		flag = flagFinal
	}
	pt, oerr := d.aead.Open(d.plain[:0], nonce(d.h, d.counter), d.in[:n], ad(d.h, flag))
	if oerr != nil {
		if d.counter == 0 {
			return ErrCorrupt
		}
		if final {
			return ErrTruncated
		}
		return ErrCorrupt
	}
	d.counter++
	if cap(pt) > cap(d.plain) {
		clear(d.plain[:cap(d.plain)]) // a bigger buffer replaces it (the first chunk only)
	}
	d.plain, d.out = pt, pt
	d.done = final
	if final && d.tail != nil {
		if err := d.tail.verify(d.h.signer); err != nil {
			d.out = nil
			return err
		}
	}
	return nil
}

func (d *decReader) Read(p []byte) (int, error) {
	for len(d.out) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done { // everything was read: nothing of the plaintext or the key stays
			d.Wipe()
			d.err = io.EOF
			return 0, io.EOF
		}
		if err := d.next(); err != nil {
			d.Wipe()
			d.err = err
			return 0, err
		}
	}
	n := copy(p, d.out)
	d.out = d.out[n:]
	return n, nil
}
