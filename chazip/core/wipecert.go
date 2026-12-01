package core

// Wipe certificates («Πιστοποιητικό οριστικής διαγραφής»): a record of one wipe job
// (what, how, when, on which computer, with which result), signed with an Ed25519 key
// made once for this installation (kept DPAPI-protected next to locked.key), and
// rendered to PDF (wipecert_pdf.go). The signed JSON is written next to the PDF and
// attached inside it, so anyone can check that it was not changed since it was issued
// (VerifyCertificate). The signature proves integrity and which installation issued
// it (compare the key fingerprint); it does not prove anything about the disk itself.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Target kinds of a certificate.
const (
	CertFiles     = "files"     // «Σβήσε αρχεία» and Explorer's «Οριστική διαγραφή (Zzip)»
	CertFreeSpace = "freespace" // «Καθαρισμός ελεύθερου χώρου»
	CertTraces    = "traces"    // «Καθαρισμός ιχνών των Windows»
	CertLeftovers = "leftovers" // «Υπολείμματα κλειδωμένων αρχείων»
	CertDisk      = "disk"      // «Σβήσιμο ολόκληρου δίσκου»
	CertDeepClean = "deepclean" // «Βαθύς καθαρισμός»
)

// Results of a certificate item.
const (
	ResOverwritten = "overwritten"  // the data was overwritten in place
	ResDeletedOnly = "deleted-only" // removed, but the data could not be overwritten in place
	ResSkipped     = "skipped"      // left as it was (in use, protected, link…)
	ResFailed      = "failed"
	ResDone        = "done" // a step that is not a single file (free space, a cleaning step)
)

// certFormat names the JSON format (and is part of what is signed).
const certFormat = "zzip-wipe-certificate/1"

// CertMaxItems items are listed one by one; the rest are only counted (Totals, Omitted).
var CertMaxItems = 10000

// CertItem is one line of the certificate.
type CertItem struct {
	Name       string `json:"name,omitempty"`        // file path or step description
	NameHMAC   string `json:"name_hmac,omitempty"`   // instead of Name, when names are hidden (see CertPathHMAC)
	NameSHA256 string `json:"name_sha256,omitempty"` // older certificates: unsalted SHA-256 of the path (read only)
	Size       int64  `json:"size"`                  // bytes
	Result     string `json:"result"`
	Reason     string `json:"reason,omitempty"`
	IsPath     bool   `json:"-"` // Name is a file name (hidden by «Χωρίς ονόματα αρχείων»)
}

// CertDiskInfo describes a whole disk that was wiped.
type CertDiskInfo struct {
	Model  string `json:"model"`
	Serial string `json:"serial"`
	Size   int64  `json:"size"`
	Bus    string `json:"bus"`
}

// CertMethod is the overwrite method.
type CertMethod struct {
	Key      string   `json:"key"` // "dod7", "gutmann"
	Name     string   `json:"name"`
	Passes   int      `json:"passes"`
	Patterns []string `json:"patterns"` // one per pass: "00", "FF", "924924", "random"
	Shuffled bool     `json:"shuffled"` // the fixed patterns are used in a new random order each time
}

// CertTotals counts every item, listed or not.
type CertTotals struct {
	Items       int   `json:"items"`
	Overwritten int   `json:"overwritten"`
	DeletedOnly int   `json:"deleted_only"`
	Skipped     int   `json:"skipped"`
	Failed      int   `json:"failed"`
	Done        int   `json:"done"`
	Bytes       int64 `json:"bytes"` // overwritten or deleted
	Omitted     int   `json:"omitted"`
}

// WipeCertificate is the record of one wipe job. Make it with NewWipeCertificate, Add
// the items while the job runs, then Finish.
type WipeCertificate struct {
	ID          string        `json:"id"`
	Created     time.Time     `json:"created"`
	Computer    string        `json:"computer"`
	User        string        `json:"user"`
	ZzipVersion string        `json:"zzip_version"`
	Target      string        `json:"target"`
	Description string        `json:"description,omitempty"` // e.g. "C:" for free space
	Method      CertMethod    `json:"method"`
	Verify      string        `json:"verify"` // "full", "sample"
	Started     time.Time     `json:"started"`
	Finished    time.Time     `json:"finished"`
	Cancelled   bool          `json:"cancelled"`
	NamesHidden bool          `json:"names_hidden"`
	NameSalt    string        `json:"name_salt,omitempty"` // hex, 16 random bytes: the HMAC key of NameHMAC
	Disk        *CertDiskInfo `json:"disk,omitempty"`
	Totals      CertTotals    `json:"totals"`
	Items       []CertItem    `json:"items"`
	Notes       []string      `json:"notes,omitempty"`
	Errors      []string      `json:"errors,omitempty"`
}

func certTime(t time.Time) time.Time { return t.Round(0).Truncate(time.Second) }

// NewWipeCertificate starts a certificate for a job that starts now.
func NewWipeCertificate(target string, m WipeMethod, verifyFull bool, version string) *WipeCertificate {
	id := make([]byte, 16)
	rand.Read(id)
	h := strings.ToUpper(hex.EncodeToString(id))
	var parts []string
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	now := certTime(time.Now())
	c := &WipeCertificate{
		ID: strings.Join(parts, "-"), Created: now, Started: now,
		ZzipVersion: version, Target: target, Method: certMethod(m), Verify: "sample",
		Items: []CertItem{},
	}
	if verifyFull {
		c.Verify = "full"
	}
	c.Computer, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		c.User = u.Username
	}
	return c
}

func certMethod(m WipeMethod) CertMethod {
	cm := CertMethod{Key: m.Key(), Name: m.Name()}
	pat := func(p []byte) string {
		if p == nil {
			return "random"
		}
		return strings.ToUpper(hex.EncodeToString(p))
	}
	if m == WipeGutmann35 {
		cm.Shuffled = true
		for i := 0; i < 4; i++ {
			cm.Patterns = append(cm.Patterns, "random")
		}
		for _, p := range gutmannPatterns {
			cm.Patterns = append(cm.Patterns, pat(p))
		}
		for i := 0; i < 4; i++ {
			cm.Patterns = append(cm.Patterns, "random")
		}
	} else {
		for _, p := range m.Passes() {
			cm.Patterns = append(cm.Patterns, pat(p.Pattern))
		}
	}
	cm.Passes = len(cm.Patterns)
	return cm
}

// Add records one item (and counts it even when the list is full).
func (c *WipeCertificate) Add(it CertItem) {
	t := &c.Totals
	t.Items++
	switch it.Result {
	case ResOverwritten:
		t.Overwritten++
		t.Bytes += it.Size
	case ResDeletedOnly:
		t.DeletedOnly++
		t.Bytes += it.Size
	case ResDone:
		t.Done++
		t.Bytes += it.Size
	case ResSkipped:
		t.Skipped++
	default:
		it.Result = ResFailed
		t.Failed++
	}
	if len(c.Items) >= CertMaxItems {
		t.Omitted++
		return
	}
	c.Items = append(c.Items, it)
}

// Finish closes the certificate when the job ends.
func (c *WipeCertificate) Finish(cancelled bool) {
	c.Finished = certTime(time.Now())
	c.Cancelled = cancelled
}

// Redacted is a copy with every file name replaced by HMAC-SHA256(salt, path), with a
// random salt made for this certificate and stored in it, for «Χωρίς ονόματα αρχείων».
// Without the path nothing can be learnt (the salt stops precomputed guesses across
// certificates); someone who knows a path can check it (CertFindPath).
func (c *WipeCertificate) Redacted() *WipeCertificate {
	salt := make([]byte, 16)
	rand.Read(salt)
	r := *c
	r.NamesHidden = true
	r.NameSalt = hex.EncodeToString(salt)
	r.Items = make([]CertItem, len(c.Items))
	for i, it := range c.Items {
		if it.IsPath && it.Name != "" {
			it.NameHMAC = certPathHMAC(salt, it.Name)
			it.Name = ""
		}
		r.Items[i] = it
	}
	return &r
}

// certPathNorm is the form of a path that is hashed: Windows paths ignore case and
// accept "/" for "\"; quotes from «Αντιγραφή ως διαδρομή» are dropped.
func certPathNorm(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"`)
	return strings.ToLower(strings.ReplaceAll(p, "/", `\`))
}

func certPathHMAC(salt []byte, path string) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(certPathNorm(path)))
	return hex.EncodeToString(m.Sum(nil))
}

// CertFindPath returns the numbers (1-based, as in the PDF) of the items of c that
// are the file path: by name, by salted HMAC (hidden names) or, for older
// certificates, by the unsalted SHA-256 of the path exactly as it was written.
func CertFindPath(c *WipeCertificate, path string) []int {
	var salt []byte
	if c.NameSalt != "" {
		salt, _ = hex.DecodeString(c.NameSalt)
	}
	var mac string
	if len(salt) > 0 {
		mac = certPathHMAC(salt, path)
	}
	raw := strings.Trim(strings.TrimSpace(path), `"`)
	old := sha256.Sum256([]byte(raw))
	oldHex := hex.EncodeToString(old[:])
	var out []int
	for i, it := range c.Items {
		switch {
		case it.Name != "" && certPathNorm(it.Name) == certPathNorm(path):
		case it.NameHMAC != "" && mac != "" && hmac.Equal([]byte(it.NameHMAC), []byte(mac)):
		case it.NameSHA256 != "" && it.NameSHA256 == oldHex:
		default:
			continue
		}
		out = append(out, i+1)
	}
	return out
}

// SignedCertificate is what is saved: the certificate exactly as signed, and the proof.
type SignedCertificate struct {
	Format      string          `json:"format"`
	Certificate json.RawMessage `json:"certificate"`
	SHA256      string          `json:"sha256"`     // of Certificate (compact)
	PublicKey   string          `json:"public_key"` // Ed25519, base64
	Fingerprint string          `json:"key_fingerprint"`
	Signature   string          `json:"signature"` // Ed25519 over certFormat + "\n" + Certificate, base64

	cert *WipeCertificate
}

// Cert is the signed certificate.
func (s *SignedCertificate) Cert() *WipeCertificate { return s.cert }

// KeyFingerprint is how a public key is shown: SHA-256, first 16 bytes, in groups.
func KeyFingerprint(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	h := strings.ToUpper(hex.EncodeToString(s[:16]))
	var parts []string
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, " ")
}

func certSignedBytes(canon []byte) []byte {
	return append([]byte(certFormat+"\n"), canon...)
}

func signCertificateWith(c *WipeCertificate, priv ed25519.PrivateKey) (*SignedCertificate, error) {
	// normalise through one decode/encode round (invalid UTF-8 in names, time zones),
	// so the signed bytes are exactly what VerifyCertificate will rebuild
	first, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var norm WipeCertificate
	if err := json.Unmarshal(first, &norm); err != nil {
		return nil, err
	}
	canon, err := json.Marshal(&norm)
	if err != nil {
		return nil, err
	}
	c = &norm
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(canon)
	return &SignedCertificate{
		Format:      certFormat,
		Certificate: canon,
		SHA256:      hex.EncodeToString(sum[:]),
		PublicKey:   base64.StdEncoding.EncodeToString(pub),
		Fingerprint: KeyFingerprint(pub),
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, certSignedBytes(canon))),
		cert:        c,
	}, nil
}

// SignCertificate signs with this installation's key (made on first use).
func SignCertificate(c *WipeCertificate) (*SignedCertificate, error) {
	priv, err := certSigningKey()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", msg("το κλειδί υπογραφής δεν είναι διαθέσιμο"), err)
	}
	return signCertificateWith(c, priv)
}

// JSON is the file written next to the PDF (indented; the certificate is checked in
// its compact form, so the indentation does not matter).
func (s *SignedCertificate) JSON() []byte {
	b, _ := json.MarshalIndent(s, "", "  ")
	return append(b, '\n')
}

// ErrCertInvalid: the certificate was changed or is not a Zzip certificate.
var ErrCertInvalid = errors.New("το πιστοποιητικό ΔΕΝ είναι έγκυρο: άλλαξε μετά την έκδοσή του ή δεν είναι πιστοποιητικό του Zzip")

// VerifyCertificate checks a saved .json: the format, that the certificate is in
// canonical form, its SHA-256, and the Ed25519 signature with the key it carries.
// It returns the certificate and the key fingerprint (compare it with the one shown by
// the Zzip that issued it).
func VerifyCertificate(data []byte) (*WipeCertificate, string, error) {
	var s SignedCertificate
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || s.Format != certFormat {
		return nil, "", ErrCertInvalid
	}
	var canon bytes.Buffer
	if err := json.Compact(&canon, s.Certificate); err != nil {
		return nil, "", ErrCertInvalid
	}
	var c WipeCertificate
	d2 := json.NewDecoder(bytes.NewReader(canon.Bytes()))
	d2.DisallowUnknownFields()
	if err := d2.Decode(&c); err != nil {
		return nil, "", ErrCertInvalid
	}
	// canonical: re-encoding gives exactly the signed bytes (no duplicate or reordered
	// keys that a reader could interpret differently)
	again, err := json.Marshal(&c)
	if err != nil || !bytes.Equal(again, canon.Bytes()) {
		return nil, "", ErrCertInvalid
	}
	sum := sha256.Sum256(canon.Bytes())
	if !strings.EqualFold(s.SHA256, hex.EncodeToString(sum[:])) {
		return nil, "", ErrCertInvalid
	}
	pub, err1 := base64.StdEncoding.DecodeString(s.PublicKey)
	sig, err2 := base64.StdEncoding.DecodeString(s.Signature)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return nil, "", ErrCertInvalid
	}
	if !ed25519.Verify(pub, certSignedBytes(canon.Bytes()), sig) {
		return nil, "", ErrCertInvalid
	}
	fp := KeyFingerprint(pub)
	if s.Fingerprint != "" && s.Fingerprint != fp {
		return nil, "", ErrCertInvalid
	}
	return &c, fp, nil
}

// CertJSONPath is where the JSON of a certificate PDF goes: same name, .json.
func CertJSONPath(pdfPath string) string {
	return strings.TrimSuffix(pdfPath, filepath.Ext(pdfPath)) + ".json"
}

// SaveCertificate signs c (redacted when hideNames) and writes the PDF and, next to
// it, the .json. It returns the JSON's path.
func SaveCertificate(c *WipeCertificate, pdfPath string, hideNames bool) (string, error) {
	if hideNames {
		c = c.Redacted()
	}
	s, err := SignCertificate(c)
	if err != nil {
		return "", err
	}
	pdf, err := RenderCertificatePDF(s, filepath.Base(CertJSONPath(pdfPath)))
	if err != nil {
		return "", err
	}
	jp := CertJSONPath(pdfPath)
	if err := writeFileAtomic(jp, s.JSON()); err != nil {
		return "", err
	}
	if err := writeFileAtomic(pdfPath, pdf); err != nil {
		return "", err
	}
	return jp, nil
}

// writeFileAtomic writes through a temporary file in the same folder.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".zzcert-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	f.Chmod(0o644) // a certificate is meant to be shown to others
	_, err = f.Write(data)
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// ---------- the installation's signing key ----------

var (
	certKeyMu sync.Mutex
	certKey   ed25519.PrivateKey // cached
)

func certKeyPath() string { return filepath.Join(lockedDir(), "wipecert.key") }

// certSigningKey loads the key, or makes it on first use. A key that this user can
// never open again (DPAPI) is replaced; earlier certificates stay verifiable, because
// each one carries its public key, but they show the old fingerprint.
func certSigningKey() (ed25519.PrivateKey, error) {
	certKeyMu.Lock()
	defer certKeyMu.Unlock()
	if certKey != nil {
		return certKey, nil
	}
	for attempt := 0; attempt < 2; attempt++ {
		b, err := os.ReadFile(certKeyPath())
		if err == nil {
			seed, uerr := unprotectKey(b)
			if uerr == nil && len(seed) == ed25519.SeedSize {
				certKey = ed25519.NewKeyFromSeed(seed)
				clear(seed)
				return certKey, nil
			}
			clear(seed)
			if uerr != nil && !errors.Is(uerr, errKeyUndecryptable) {
				return nil, uerr // may be temporary: keep the key
			}
			shredQuiet(certKeyPath())
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err := os.MkdirAll(lockedDir(), 0o700); err != nil {
			return nil, err
		}
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		blob, err := protectKey(seed)
		if err != nil {
			clear(seed)
			return nil, err
		}
		f, err := createPrivateFile(certKeyPath(), os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if errors.Is(err, fs.ErrExist) {
			clear(seed)
			continue // made at the same moment by another Zzip: use that one
		}
		if err != nil {
			clear(seed)
			return nil, err
		}
		_, err = f.Write(blob)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(certKeyPath())
			clear(seed)
			return nil, err
		}
		certKey = ed25519.NewKeyFromSeed(seed)
		clear(seed)
		return certKey, nil
	}
	return nil, errors.New("δεν δημιουργήθηκε κλειδί υπογραφής")
}

// CertKeyFingerprint is the fingerprint of this installation's signing key.
func CertKeyFingerprint() (string, error) {
	k, err := certSigningKey()
	if err != nil {
		return "", err
	}
	return KeyFingerprint(k.Public().(ed25519.PublicKey)), nil
}
