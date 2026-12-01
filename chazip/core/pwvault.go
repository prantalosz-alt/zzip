package core

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
)

// Password manager.
//
// The vault is an ordinary password .zzip (format v1: Argon2id 1 GiB → XChaCha20-Poly1305,
// zstd, tar) holding one file, "passwords.json". So it can also be opened (or backed up)
// like any other .zzip. The key is derived once when the vault is unlocked and kept only
// in memory while it is open; every save uses the same salt with a fresh random nonce
// prefix, so saving is instant and never weakens the encryption.

const vaultEntryName = "passwords.json"

// PwEntry is one saved login.
type PwEntry struct {
	ID       string      `json:"id"`
	Title    string      `json:"title"`
	URL      string      `json:"url,omitempty"`
	Username string      `json:"username,omitempty"`
	Password string      `json:"password,omitempty"`
	Notes    string      `json:"notes,omitempty"`
	TOTP     string      `json:"totp,omitempty"` // base32 secret or otpauth:// URI
	Folder   string      `json:"folder,omitempty"`
	Created  time.Time   `json:"created"`
	Updated  time.Time   `json:"updated"`
	History  []PwHistory `json:"history,omitempty"` // previous passwords, newest first
	// ExactHost: the browser fills it only on the very host of URL, never on its
	// subdomains. New entries have it on. Entries saved before it existed fill by
	// themselves only on their own host (and its "www."); on a subdomain they are
	// listed but each subdomain needs its own fresh approval (autofill.go approvedFor),
	// until ExactHost is switched on in the editor.
	ExactHost bool `json:"exactHost,omitempty"`
	// FillOK are the hosts where the user answered «Πάντα σε αυτό το site» to the
	// browser's first fill of this entry (autofill.go). Kept only inside the encrypted
	// vault; dropped when the address changes.
	FillOK []string `json:"fillOK,omitempty"`
}

type PwHistory struct {
	Password string    `json:"password"`
	Until    time.Time `json:"until"`
}

// PwVault is an unlocked password vault.
type PwVault struct {
	Path    string
	Entries []PwEntry
	Counter uint64 // grows on every save: lets the app notice an older copy put back
	key     []byte
	aead    cipher.AEAD // one cipher for the whole session, wiped by Lock
	params  Params
	salt    []byte
	mu      sync.Mutex // Save, Lock and ChangePassword never interleave
}

type pwFile struct {
	Format  int       `json:"format"`
	Counter uint64    `json:"counter"`
	Entries []PwEntry `json:"entries"`
}

// NewPwID returns a random entry id.
func NewPwID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// CreatePwVault makes a new empty vault at path (it must not exist yet).
func CreatePwVault(path, password string, p Params) (*PwVault, error) {
	if err := CheckNewPassword(password); err != nil {
		return nil, err
	}
	if err := ValidateParams(p); err != nil { // never a vault Zzip itself would refuse to open
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, errors.New("υπάρχει ήδη αρχείο κωδικών σε αυτή τη θέση")
	}
	h, err := newHeader(p)
	if err != nil {
		return nil, err
	}
	v := &PwVault{Path: path, key: deriveKey(password, h), params: p, salt: h.salt}
	if v.aead, err = chacha20poly1305.NewX(v.key); err != nil {
		return nil, err
	}
	return v, v.Save()
}

// OpenPwVault unlocks a vault (one Argon2id derivation).
func OpenPwVault(path, password string) (*PwVault, error) {
	return openPwVaultKey(path, func(h *header) ([]byte, error) {
		if h.shared() {
			return nil, ErrNeedsPassword
		}
		return deriveKey(password, h), nil
	}, ErrWrongPassword)
}

// openPwVaultKey opens the vault with the key keyFn gives for its header (derived from
// the password, or from the recovery kit); the vault takes ownership of the key, which
// is cleared on failure. wrong is the error when the key does not open it.
func openPwVaultKey(path string, keyFn func(h *header) ([]byte, error), wrong error) (*PwVault, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<16)
	h, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	key, err := keyFn(h)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			clear(key)
		}
	}()
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	d := &decReader{r: br, h: h, aead: aead, in: make([]byte, int(h.chunk)+chacha20poly1305.Overhead)}
	if err := d.next(); err != nil {
		if errors.Is(err, ErrCorrupt) && d.counter == 0 {
			return nil, wrong
		}
		return nil, err
	}
	zr, err := zstd.NewReader(d, zstd.WithDecoderMaxWindow(16<<20), zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	// Cap what decompression may produce: a crafted vault must not spin for minutes.
	lr := &io.LimitedReader{R: zr, N: maxVaultPlain}
	tr := tar.NewReader(lr)
	var data []byte
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, wrapErr(err)
		}
		if hd.Name == vaultEntryName && hd.Typeflag == tar.TypeReg {
			if hd.Size > 64<<20 {
				return nil, ErrCorrupt
			}
			clear(data)
			data = make([]byte, hd.Size) // exact size: no stray partial copies from growing
			if _, err = io.ReadFull(tr, data); err != nil {
				clear(data)
				return nil, wrapErr(err)
			}
		}
	}
	if extra, _ := io.Copy(io.Discard, lr); extra > 64<<10 || lr.N <= 0 {
		clear(data)
		return nil, ErrCorrupt // trailing data after the tar, or too much data
	}
	if _, err := io.Copy(io.Discard, d); err != nil { // authenticate to the last chunk
		return nil, err
	}
	if data == nil {
		return nil, errors.New("αυτό το .zzip δεν είναι αρχείο κωδικών του Zzip")
	}
	var pf pwFile
	err = json.Unmarshal(data, &pf)
	clear(data)
	if err != nil {
		return nil, ErrCorrupt
	}
	if pf.Format != 1 {
		return nil, errors.New("άγνωστη μορφή αρχείου κωδικών (φτιάχτηκε από νεότερη έκδοση του Zzip;)")
	}
	ok = true
	return &PwVault{Path: path, Entries: pf.Entries, Counter: pf.Counter, key: key, aead: aead, params: h.params, salt: h.salt}, nil
}

// Save writes the vault atomically: the new version goes to a fresh temporary file, the
// current one is copied to <name>.bak, and the new file then replaces the vault in one
// step. There is never a moment without a complete vault on disk.
func (v *PwVault) Save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.saveLocked()
}

func (v *PwVault) saveLocked() error {
	if v.key == nil {
		return errors.New("το αρχείο κωδικών είναι κλειδωμένο")
	}
	data, err := json.Marshal(pwFile{Format: 1, Counter: v.Counter + 1, Entries: v.Entries})
	if err != nil {
		return err
	}
	defer clear(data)
	h, err := newHeaderSalt(v.params, v.salt)
	if err != nil {
		return err
	}
	aead := v.aead
	dir := filepath.Dir(v.Path)
	f, err := os.CreateTemp(dir, ".passwords-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(tmp)
		}
	}()
	enc, err := startWriter(f, h, aead)
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(enc, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: vaultEntryName, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now(), Format: tar.FormatPAX}); err != nil {
		return err
	}
	if _, err := tw.Write(data); err != nil {
		return err
	}
	for _, c := range []io.Closer{tw, zw, enc} {
		if err := c.Close(); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := copyFileAtomic(v.Path, v.Path+".bak"); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("%s: %w", msg("δεν κρατήθηκε αντίγραφο ασφαλείας"), err)
	}
	if err := os.Rename(tmp, v.Path); err != nil { // replaces the old vault in one step
		return err
	}
	done = true
	v.Counter++
	return nil
}

// copyFileAtomic copies src over dst through a temporary file.
func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(dst), ".bak-*.tmp")
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(out.Name())
		return err
	}
	out.Sync()
	if err := out.Close(); err != nil {
		os.Remove(out.Name())
		return err
	}
	if err := os.Rename(out.Name(), dst); err != nil {
		os.Remove(out.Name())
		return err
	}
	return nil
}

// ChangePassword re-encrypts the vault with a new master password (new salt, new key).
// The slow key derivation runs without holding the vault, so the app stays usable; if
// the vault was locked in the meantime nothing is written. Only after the new file has
// been re-opened with the new password is the previous version (.bak, which still opens
// with the OLD password) destroyed.
func (v *PwVault) ChangePassword(newPassword string, p Params) error {
	if err := CheckNewPassword(newPassword); err != nil {
		return err
	}
	if err := ValidateParams(p); err != nil {
		return err
	}
	h, err := newHeader(p)
	if err != nil {
		return err
	}
	newKey := deriveKey(newPassword, h)
	v.mu.Lock()
	if v.key == nil {
		v.mu.Unlock()
		clear(newKey)
		return errors.New("το αρχείο κωδικών κλείδωσε στο μεταξύ: ο κωδικός ΔΕΝ άλλαξε")
	}
	newAEAD, err := chacha20poly1305.NewX(newKey)
	if err != nil {
		v.mu.Unlock()
		clear(newKey)
		return err
	}
	oldKey, oldAEAD, oldSalt, oldParams := v.key, v.aead, v.salt, v.params
	v.key, v.aead, v.salt, v.params = newKey, newAEAD, h.salt, p
	if err := v.saveLocked(); err != nil {
		v.key, v.aead, v.salt, v.params = oldKey, oldAEAD, oldSalt, oldParams
		v.mu.Unlock()
		clear(newKey)
		wipeAEAD(newAEAD)
		return err
	}
	clear(oldKey)
	wipeAEAD(oldAEAD)
	path := v.Path
	v.mu.Unlock()
	check, err := OpenPwVault(path, newPassword)
	if err != nil {
		return errors.New(msgf("ο κωδικός άλλαξε αλλά ο έλεγχος απέτυχε (%v): το παλιό αντίγραφο .bak κρατήθηκε", err))
	}
	check.Lock()
	if _, err := os.Stat(path + ".bak"); err == nil {
		Shred(path + ".bak")
	}
	return nil
}

// Lock forgets the key and the entries.
func (v *PwVault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.key)
	v.key = nil
	wipeAEAD(v.aead)
	v.aead = nil
	for i := range v.Entries {
		v.Entries[i] = PwEntry{}
	}
	v.Entries = nil
}

// Upsert adds or updates an entry (by ID), keeping the old password in History.
// The browser approvals (FillOK) are the vault's own: they are kept while the address
// stays the same and dropped when it changes (e's own FillOK is ignored).
func (v *PwVault) Upsert(e PwEntry) {
	v.mu.Lock() // the browser connection reads the entries from another goroutine
	defer v.mu.Unlock()
	now := time.Now().UTC()
	e.Updated = now
	e.FillOK = nil
	for i := range v.Entries {
		if v.Entries[i].ID == e.ID {
			old := v.Entries[i]
			e.Created = old.Created
			e.History = old.History
			if strings.TrimSpace(old.URL) == strings.TrimSpace(e.URL) {
				e.FillOK = old.FillOK
			}
			if old.Password != "" && old.Password != e.Password {
				e.History = append([]PwHistory{{Password: old.Password, Until: now}}, e.History...)
				if len(e.History) > 10 {
					e.History = e.History[:10]
				}
			}
			v.Entries[i] = e
			return
		}
	}
	if e.ID == "" {
		e.ID = NewPwID()
	}
	e.Created = now
	v.Entries = append(v.Entries, e)
}

// Delete removes an entry.
func (v *PwVault) Delete(id string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.Entries {
		if v.Entries[i].ID == id {
			last := len(v.Entries) - 1
			copy(v.Entries[i:], v.Entries[i+1:])
			v.Entries[last] = PwEntry{} // no stray copy left beyond the end
			v.Entries = v.Entries[:last]
			return
		}
	}
}

// Sorted returns indexes of the entries matching query (title, url, username, notes),
// sorted by title.
func (v *PwVault) Sorted(query string) []int {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []int
	for i, e := range v.Entries {
		if q == "" || strings.Contains(strings.ToLower(e.Title+" "+e.URL+" "+e.Username+" "+e.Notes+" "+e.Folder), q) {
			out = append(out, i)
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		return strings.ToLower(v.Entries[out[a]].Title) < strings.ToLower(v.Entries[out[b]].Title)
	})
	return out
}

// Health finds weak and reused passwords (by entry ID).
func (v *PwVault) Health() (weak, reused map[string]bool) {
	weak, reused = map[string]bool{}, map[string]bool{}
	seen := map[string][]string{}
	for _, e := range v.Entries {
		if e.Password == "" {
			continue
		}
		if StrengthBits(e.Password) < 60 {
			weak[e.ID] = true
		}
		seen[e.Password] = append(seen[e.Password], e.ID)
	}
	for _, ids := range seen {
		if len(ids) > 1 {
			for _, id := range ids {
				reused[id] = true
			}
		}
	}
	return weak, reused
}

func newHeaderSalt(p Params, salt []byte) (*header, error) {
	h, err := newHeader(p)
	if err != nil {
		return nil, err
	}
	// same layout as newHeader, with the vault's own salt (so the cached key fits);
	// the nonce prefix stays freshly random for every save
	copy(h.salt, salt)
	copy(h.raw[len(h.raw)-saltLen-prefixLen:], salt)
	return h, nil
}

// ---------- import from browsers and other password managers (CSV) ----------

// ImportCSV reads a password export (Chrome, Edge, Brave, Firefox, Bitwarden, KeePass,
// 1Password, LastPass…) by its column names. It returns the entries; duplicates of
// existing ones (same address, user and password) are skipped by AddImported.
func ImportCSV(r io.Reader) ([]PwEntry, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if !utf8.Valid(raw) {
		return nil, errors.New("το CSV δεν είναι σε κωδικοποίηση UTF-8 (ίσως το άνοιξες και το αποθήκευσες στο Excel). Κάνε ξανά εξαγωγή από το πρόγραμμα, χωρίς να το ανοίξεις")
	}
	cr := csv.NewReader(bytes.NewReader(raw))
	cr.FieldsPerRecord = -1 // strict quotes: a broken line is an error, never a silently merged one
	head, err := cr.Read()
	if err != nil {
		return nil, errors.New("δεν διαβάζεται ως CSV")
	}
	col := map[string]int{}
	for i, h := range head {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = i
	}
	pick := func(names ...string) int {
		for _, n := range names {
			if i, ok := col[n]; ok {
				return i
			}
		}
		return -1
	}
	cTitle := pick("name", "title", "account", "item name")
	cURL := pick("url", "login_uri", "website", "web site", "location", "origin", "uri")
	cUser := pick("username", "login_username", "login name", "user name", "user", "email")
	cPass := pick("password", "login_password")
	cNotes := pick("note", "notes", "extra", "comments", "login_notes")
	cTOTP := pick("totp", "login_totp", "otpauth", "otp")
	cFolder := pick("folder", "grouping", "group")
	if cPass < 0 && cNotes < 0 {
		return nil, errors.New("το CSV δεν έχει στήλη «password»")
	}
	get := func(rec []string, i int) string {
		if i < 0 || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	var out []PwEntry
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New(msgf("το CSV έχει λάθος (%v): δεν εισήχθη τίποτα", err))
		}
		e := PwEntry{
			Title: get(rec, cTitle), URL: get(rec, cURL), Username: get(rec, cUser), Password: get(rec, cPass),
			Notes: get(rec, cNotes), TOTP: get(rec, cTOTP), Folder: get(rec, cFolder),
			ExactHost: true, // a new entry: only on its own host
		}
		if e.Password == "" && e.Username == "" && e.Notes == "" && e.Title == "" && e.URL == "" {
			continue // a completely empty line
		}
		if e.Title == "" {
			e.Title = hostOf(e.URL)
		}
		if e.Title == "" {
			e.Title = e.Username
		}
		out = append(out, e)
	}
	return out, nil
}

// AddImported adds entries, skipping exact duplicates. Returns how many were added.
func (v *PwVault) AddImported(list []PwEntry) int {
	have := map[string]bool{}
	for _, e := range v.Entries {
		have[e.URL+"\x00"+e.Username+"\x00"+e.Password] = true
	}
	n := 0
	for _, e := range list {
		k := e.URL + "\x00" + e.Username + "\x00" + e.Password
		if have[k] {
			continue
		}
		have[k] = true
		e.ID = ""
		v.Upsert(e)
		n++
	}
	return n
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return ""
	}
	return strings.TrimPrefix(p.Hostname(), "www.")
}

// SafeURL returns the address only if it is an http(s) link (never file:, javascript: …).
const maxVaultPlain = 80 << 20

func SafeURL(u string) (string, bool) {
	u = strings.TrimSpace(u)
	if u == "" || strings.ContainsAny(u, "\" <>`\\^{|}") || strings.IndexFunc(u, func(r rune) bool { return r <= 32 || r >= 127 }) >= 0 {
		return "", false
	}
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Hostname() == "" || strings.Trim(p.Hostname(), ".") == "" {
		return "", false
	}
	return p.String(), true
}

// ---------- two-factor codes (TOTP, RFC 6238) ----------

// TOTPCode returns the current code for a secret (base32, or an otpauth:// URI) and
// how many seconds it stays valid.
func TOTPCode(secret string, now time.Time) (code string, remaining int, err error) {
	alg, digits, period := "SHA1", 6, 30
	s := strings.TrimSpace(secret)
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", 0, err
		}
		q := u.Query()
		s = q.Get("secret")
		if !strings.EqualFold(u.Host, "totp") {
			return "", 0, errors.New("υποστηρίζονται μόνο κωδικοί TOTP (χρονικοί)")
		}
		if a := strings.ToUpper(q.Get("algorithm")); a != "" {
			alg = a
		}
		if ds := q.Get("digits"); ds != "" {
			d, err := strconv.Atoi(ds)
			if err != nil || d < 6 || d > 8 {
				return "", 0, errors.New("μη έγκυρο πλήθος ψηφίων 2FA")
			}
			digits = d
		}
		if ps := q.Get("period"); ps != "" {
			pp, err := strconv.Atoi(ps)
			if err != nil || pp < 10 || pp > 300 {
				return "", 0, errors.New("μη έγκυρη περίοδος 2FA")
			}
			period = pp
		}
	}
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(key) < 10 {
		return "", 0, errors.New("μη έγκυρο μυστικό 2FA")
	}
	var hf func() hash.Hash
	switch alg {
	case "SHA1":
		hf = sha1.New
	case "SHA256":
		hf = sha256.New
	case "SHA512":
		hf = sha512.New
	default:
		return "", 0, errors.New("άγνωστος αλγόριθμος 2FA")
	}
	t := now.Unix()
	if t < 0 {
		return "", 0, errors.New("λάθος ρολόι υπολογιστή")
	}
	return hotp(key, uint64(t)/uint64(period), digits, hf), period - int(t%int64(period)), nil
}

func hotp(key []byte, counter uint64, digits int, hf func() hash.Hash) string {
	m := hmac.New(hf, key)
	binary.Write(m, binary.BigEndian, counter)
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// wipeAEAD zeroes the key inside an XChaCha20-Poly1305 cipher object (its only field).
func wipeAEAD(a cipher.AEAD) {
	if a == nil {
		return
	}
	v := reflect.ValueOf(a)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct || v.Elem().Type().Size() != chacha20poly1305.KeySize {
		return
	}
	clear((*[chacha20poly1305.KeySize]byte)(v.UnsafePointer())[:])
}
