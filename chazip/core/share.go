package core

// Sharing a file with up to 5 people, Signal-style:
//   - every user has an identity: an X25519 key pair; the private key is stored
//     encrypted with the user's own password (Argon2id + XChaCha20-Poly1305);
//   - contacts are added from an invitation (QR code or text code) and verified by
//     comparing a 60-digit safety number, computed exactly like Signal's
//     (iterated SHA-512 fingerprints, 12 groups of 5 digits);
//   - a shared archive (format version 2) has a random file key, sealed separately
//     for each recipient with X25519 + HKDF-SHA256 + XChaCha20-Poly1305 (as in age).

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"crypto/ed25519"
	"crypto/mlkem"
	"hash"
	"unicode"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/text/unicode/norm"
)

const (
	VersionShared = 3 // v3: shared and signed by the sender
	VersionPQ     = 4 // v4: like v3, with the file key behind X25519 + ML-KEM-768 (hybrid)
	kdfX25519     = 2
	kdfHybrid     = 3
	stanzaLenV4   = 32 + mlkem.EncapsulationKeySize768 + mlkem.CiphertextSize768 + chacha20poly1305.NonceSizeX + 32 + chacha20poly1305.Overhead
	MaxRecipients = 6 // you + up to 5 people
	stanzaLen     = 32 + chacha20poly1305.NonceSizeX + 32 + chacha20poly1305.Overhead
	wrapInfo      = "zzip v2 file key"
)

var (
	ErrNoIdentity  = errors.New("Το αρχείο είναι κοινόχρηστο: ξεκλείδωσε πρώτα την ταυτότητά σου (καρτέλα «Κοινή χρήση»)")
	ErrNotForYou   = errors.New("Αυτό το αρχείο δεν έχει μοιραστεί με τη δική σου ταυτότητα")
	ErrBadContact  = errors.New("Ο κωδικός επαφής δεν είναι έγκυρος (λάθος αντιγραφή;)")
	ErrTooManyRecp = fmt.Errorf("Μέχρι %d άτομα μαζί με εσένα", MaxRecipients)
)

type stanza struct {
	pub    []byte // recipient public key
	ek     []byte // v4: recipient ML-KEM-768 encapsulation key
	ct     []byte // v4: ML-KEM-768 ciphertext
	nonce  []byte
	sealed []byte // file key sealed for this recipient
}

// ---------- identity ----------

// Contact is someone you can share with.
type Contact struct {
	Name     string `json:"name"`
	Pub      []byte `json:"pub"`
	SignPub  []byte `json:"sign"`
	KEM      []byte `json:"kem,omitempty"`    // ML-KEM-768 encapsulation key (post-quantum)
	KEMSig   []byte `json:"kemsig,omitempty"` // Ed25519 signature of KEM by SignPub (v4 invites)
	Verified bool   `json:"verified"`
	// SignedName: the name came from a v5 code (signed by the contact). A pre-v5 code,
	// whose name nobody signed, may then never rename it (ClassifyInvite).
	SignedName bool `json:"signedName,omitempty"`
	// InviteVersion: the version of the invite ParseInvite read (5: the whole code signed,
	// name included). Not stored.
	InviteVersion int `json:"-"`
}

// kemSigLabel separates the ML-KEM key signature from every other Ed25519 signature.
const kemSigLabel = "zzip ML-KEM-768 key v1\x00"

// KEMSigned reports whether the contact's ML-KEM key is signed with the contact's own
// Ed25519 key (from a v4 invite). Only signed keys are used to encrypt (format v4) and
// in the v2 safety number; show the post-quantum mark only for verified contacts with a
// signed key.
func (c Contact) KEMSigned() bool {
	return validEK(c.KEM) && len(c.SignPub) == ed25519.PublicKeySize && len(c.KEMSig) == ed25519.SignatureSize &&
		ed25519.Verify(c.SignPub, append([]byte(kemSigLabel), c.KEM...), c.KEMSig)
}

// kemSignature: your signature of your own ML-KEM key (it goes in your invite).
func (id *Identity) kemSignature() []byte {
	return ed25519.Sign(id.signKey(), append([]byte(kemSigLabel), id.KEMPublic()...))
}

// Identity is your key pair plus your contacts (all stored encrypted together,
// so nobody can silently swap a contact's key on disk).
type Identity struct {
	Name     string    `json:"name"`
	Priv     []byte    `json:"priv"`
	SignSeed []byte    `json:"sign"` // Ed25519 seed: proves "this file comes from me"
	KEMSeed  []byte    `json:"kem"`  // ML-KEM-768 seed (64 bytes): post-quantum half of sharing
	Contacts []Contact `json:"contacts"`
	Upgraded bool      `json:"-"` // loaded from an older version: save it again
}

func (id *Identity) signKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(id.SignSeed) }

// SignPublic is the key others use to check that a file really comes from you.
func (id *Identity) SignPublic() []byte { return id.signKey().Public().(ed25519.PublicKey) }

func (id *Identity) Public() []byte {
	pub, _ := curve25519.X25519(id.Priv, curve25519.Basepoint)
	return pub
}

// NewIdentity creates a fresh key pair.
func NewIdentity(name string) (*Identity, error) {
	priv := make([]byte, 32)
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	n, err := CleanName(name)
	if err != nil {
		return nil, err
	}
	return &Identity{Name: n, Priv: priv, SignSeed: seed, KEMSeed: kemSeedFrom(seed)}, nil
}

// kemSeedFrom derives the ML-KEM-768 seed from the Ed25519 seed (never from the X25519
// key, which a quantum computer could recover from the public key; the Ed25519 seed is
// only ever used through SHA-512). Being derived, every copy and backup of an identity
// has the same ML-KEM key.
func kemSeedFrom(signSeed []byte) []byte {
	k := make([]byte, mlkem.SeedSize)
	io.ReadFull(hkdf.New(sha256.New, signSeed, nil, []byte("zzip ML-KEM-768 seed v1")), k)
	return k
}

func (id *Identity) kemKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.NewDecapsulationKey768(id.KEMSeed)
}

// KEMPublic is your ML-KEM-768 encapsulation key (1184 bytes; it goes in your invite).
func (id *Identity) KEMPublic() []byte {
	dk, err := id.kemKey()
	if err != nil {
		return nil
	}
	return dk.EncapsulationKey().Bytes()
}

// SaveUpgraded saves an identity that LoadIdentity upgraded (Upgraded): the old file is
// kept as path+".bak" while the file is replaced atomically, and destroyed once the new
// file opens with the password (see Save).
func (id *Identity) SaveUpgraded(path, password string) error {
	if old, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(path+".bak", old, 0o600); err != nil {
			return err
		}
	}
	if err := id.Save(path, password); err != nil {
		return err
	}
	id.Upgraded = false
	return nil
}

// identityParams are the Argon2id settings identity files are saved with (tests lower it).
var identityParams = MaxParams

// Save writes the identity encrypted with the password (atomically).
func (id *Identity) Save(path, password string) error {
	data, err := json.Marshal(id)
	if err != nil {
		return err
	}
	defer clear(data)
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, password, identityParams)
	if err != nil {
		return err
	}
	w.Write(data)
	if err := w.Close(); err != nil {
		return err
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(buf.Bytes())
	if err == nil {
		err = f.Sync() // on the disk before it replaces the old file
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// a backup of the previous file (SaveUpgraded) may be under an old password: once
	// the new file is known to open, it is destroyed
	if _, err := os.Lstat(path + ".bak"); err == nil {
		if _, err := LoadIdentity(path, password); err == nil {
			shredQuiet(path + ".bak")
		}
	}
	return nil
}

// LoadIdentity decrypts the identity file.
func LoadIdentity(path, password string) (*Identity, error) {
	if !passwordOnly(password) { // these formats never open with an identity
		return nil, ErrWrongPassword
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := NewDecryptReader(f, password)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var id Identity
	if err := json.Unmarshal(data, &id); err != nil || len(id.Priv) != 32 {
		return nil, ErrCorrupt
	}
	if len(id.SignSeed) == 0 { // identity from before signed sharing: add a signing key
		id.SignSeed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(id.SignSeed); err != nil {
			return nil, err
		}
		id.Upgraded = true
	}
	if len(id.SignSeed) != ed25519.SeedSize {
		return nil, ErrCorrupt
	}
	if len(id.KEMSeed) == 0 { // identity from before post-quantum sharing (2.2.0)
		id.KEMSeed = kemSeedFrom(id.SignSeed)
		id.Upgraded = true
	}
	if _, err := id.kemKey(); err != nil {
		return nil, ErrCorrupt
	}
	return &id, nil
}

var (
	activeMu sync.RWMutex
	active   *Identity
	extra    = map[string]*Identity{} // other unlocked keys, e.g. the locked-Chrome key
)

// SetExtraIdentity adds (or with nil removes) a named key that can also open shared archives.
func SetExtraIdentity(name string, id *Identity) {
	activeMu.Lock()
	defer activeMu.Unlock()
	if id == nil {
		delete(extra, name)
	} else {
		extra[name] = id
	}
}

func keyring() []*Identity {
	activeMu.RLock()
	defer activeMu.RUnlock()
	var out []*Identity
	if active != nil {
		out = append(out, active)
	}
	for _, id := range extra {
		out = append(out, id)
	}
	return out
}

// SetActiveIdentity makes shared archives openable (nil locks them again).
func SetActiveIdentity(id *Identity) {
	activeMu.Lock()
	active = id
	activeMu.Unlock()
}

// ---------- invitations (QR / text code) ----------

const (
	contactPrefix   = "ZZIP-CONTACT:5:" // the whole body signed by the Ed25519 key (2.4)
	contactPrefixV4 = "ZZIP-CONTACT:4:" // only the ML-KEM key signed by the Ed25519 key
	contactPrefixV3 = "ZZIP-CONTACT:3:" // with the ML-KEM key, unsigned (2.2 test builds)
	contactPrefixV2 = "ZZIP-CONTACT:2:"
	maxInviteLen    = 4096
)

// inviteSigLabel separates the v5 invite signature from every other Ed25519 signature.
const inviteSigLabel = "zzip contact invite v5\x00"

var b64 = base64.RawURLEncoding

// inviteSigned is what a v5 invite signs: the label, the version and every field of the
// body, each with a 2-byte length (name, X25519, Ed25519, ML-KEM key, ML-KEM signature).
func inviteSigned(name, pub, spub, kem, kemSig []byte) []byte {
	m := append([]byte(inviteSigLabel), 5)
	for _, f := range [][]byte{name, pub, spub, kem, kemSig} {
		m = binary.BigEndian.AppendUint16(m, uint16(len(f)))
		m = append(m, f...)
	}
	return m
}

// Invite returns the contact code shown as a QR code or sent as text. It holds only your
// name and PUBLIC keys (X25519, Ed25519, ML-KEM-768 with its Ed25519 signature) and,
// since v5, an Ed25519 signature over all of it: it is not secret, but nobody can change
// the name or a key in it without the code failing.
func (id *Identity) Invite() string {
	name, pub, spub, kem, ksig := []byte(id.Name), id.Public(), id.SignPublic(), id.KEMPublic(), id.kemSignature()
	sig := ed25519.Sign(id.signKey(), inviteSigned(name, pub, spub, kem, ksig))
	body := b64.EncodeToString(name) + ":" + b64.EncodeToString(pub) + ":" + b64.EncodeToString(spub) +
		":" + b64.EncodeToString(kem) + ":" + b64.EncodeToString(ksig) + ":" + b64.EncodeToString(sig)
	sum := sha256.Sum256([]byte(body))
	return contactPrefix + body + ":" + b64.EncodeToString(sum[:4])
}

// ParseInvite reads a contact code: v5 (the whole body, name included, signed by the
// contact's Ed25519 key), v4 (only the ML-KEM key signed: the signature must verify, else
// the code is refused), v3 (ML-KEM key unsigned: kept, but KEMSigned is false, so it is
// never used to encrypt) or v2 (no ML-KEM key). Contact.InviteVersion tells which.
// Spaces and line breaks are ignored; codes over 4096 characters are refused.
//
// A valid code proves only that its keys belong together (v5: and the name was chosen
// by the holder of the Ed25519 key); WHO that is, is up to the safety number. Use
// ClassifyInvite before storing it next to existing contacts.
func ParseInvite(code string) (Contact, error) {
	if len(code) > 4*maxInviteLen {
		return Contact{}, ErrBadContact
	}
	code = strings.Join(strings.Fields(code), "")
	fields, version := 0, 0
	for _, v := range []struct {
		prefix string
		n, v   int
	}{{contactPrefix, 7, 5}, {contactPrefixV4, 6, 4}, {contactPrefixV3, 5, 3}, {contactPrefixV2, 4, 2}} {
		if i := strings.Index(code, v.prefix); i >= 0 {
			code, fields, version = code[i+len(v.prefix):], v.n, v.v
			break
		}
	}
	if fields == 0 || len(code) > maxInviteLen {
		return Contact{}, ErrBadContact
	}
	parts := strings.Split(code, ":")
	if len(parts) != fields {
		return Contact{}, ErrBadContact
	}
	body := strings.Join(parts[:fields-1], ":")
	sum := sha256.Sum256([]byte(body))
	if b64.EncodeToString(sum[:4]) != parts[fields-1] {
		return Contact{}, ErrBadContact
	}
	if len(parts[0]) > 4*40*4/3+4 { // a 40-character name, 4 bytes each
		return Contact{}, ErrBadContact
	}
	rawName, err1 := b64.DecodeString(parts[0])
	pub, err2 := b64.DecodeString(parts[1])
	spub, err3 := b64.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(pub) != 32 || len(spub) != ed25519.PublicKeySize {
		return Contact{}, ErrBadContact
	}
	if !GoodKeys(pub, spub) {
		return Contact{}, ErrBadContact
	}
	c := Contact{Pub: pub, SignPub: spub}
	if fields >= 5 {
		k, err := b64.DecodeString(parts[3])
		if err != nil || !validEK(k) {
			return Contact{}, ErrBadContact
		}
		c.KEM = k
	}
	if fields >= 6 {
		sig, err := b64.DecodeString(parts[4])
		if err != nil || len(sig) != ed25519.SignatureSize {
			return Contact{}, ErrBadContact
		}
		c.KEMSig = sig
		if !c.KEMSigned() { // signed by another key than the one in the same code
			return Contact{}, ErrBadContact
		}
	}
	if fields == 7 { // v5: name, both keys, the ML-KEM key and its signature, all signed
		sig, err := b64.DecodeString(parts[5])
		if err != nil || len(sig) != ed25519.SignatureSize ||
			!ed25519.Verify(spub, inviteSigned(rawName, pub, spub, c.KEM, c.KEMSig), sig) {
			return Contact{}, ErrBadContact
		}
	}
	if c.Name, err1 = CleanName(string(rawName)); err1 != nil {
		return Contact{}, err1
	}
	c.InviteVersion = version
	c.SignedName = version >= 5
	return c, nil
}

// ---------- adding an invite to the contacts ----------

// InviteClass is what ClassifyInvite decided: one of NewContact, SameKeysRename,
// KeyRotation or Conflict.
type InviteClass interface{ inviteClass() }

// NewContact: nobody in the list has any of the invite's keys or its name. Contact is
// what to append (Verified false).
type NewContact struct{ Contact Contact }

// SameKeysRename: the invite is of contact Index, with the same X25519 and Ed25519 keys.
// New is the record to store in place of Old: the new name if Renamed, a newly signed
// ML-KEM key if KEMUpgraded. Policy (documented in docs/pq-design.md): the safety number
// covers keys, not names, so a rename could make a verified contact show up as someone
// else; ANY change (rename or new ML-KEM key) therefore clears Verified, and the UI must
// say so and offer the safety-number dialog again. Nothing changed: Unchanged.
type SameKeysRename struct {
	Index                           int
	Old, New                        Contact
	Renamed, KEMUpgraded, Unchanged bool
}

// KeyRotation: the invite has the NAME of contact Index but none of its keys (a new
// computer, a restored identity... or someone else using the name). New replaces Old
// only after the user confirms «τα κλειδιά άλλαξαν»; New.Verified is false and its
// KEMSig is the invite's.
type KeyRotation struct {
	Index    int
	Old, New Contact
}

// Conflict: the invite cannot be added as it is. Reason is shown to the user.
type Conflict struct {
	Reason string
	Index  int // the contact it conflicts with, -1 if none
}

func (NewContact) inviteClass()     {}
func (SameKeysRename) inviteClass() {}
func (KeyRotation) inviteClass()    {}
func (Conflict) inviteClass()       {}

// sameName compares contact names the way a user reads them (NFC, case-folded).
func sameName(a, b string) bool {
	return strings.EqualFold(norm.NFC.String(strings.TrimSpace(a)), norm.NFC.String(strings.TrimSpace(b)))
}

// ClassifyInvite decides how a parsed invite relates to the stored contacts. Rules:
//   - a key of the invite (X25519, Ed25519 or ML-KEM) stored for a contact together with
//     a DIFFERENT other key is a Conflict, never an overwrite: e.g. a contact's public
//     X25519 key (it is in every invite and every shared file) with someone else's
//     signing key would otherwise turn that contact's signatures into "unknown" and
//     the attacker's into the contact's;
//   - same X25519 + Ed25519 keys: SameKeysRename (a different, signed ML-KEM key under
//     the same signing key is a Conflict: Zzip derives it from the signing key, so it
//     never changes; an unsigned one from a v3 code is a Conflict too, ErrKEMUnsigned);
//   - no key in common but the same name: KeyRotation (to be confirmed);
//   - a rename onto the name of ANOTHER contact: Conflict (names stay unique);
//   - a key of the invite equal to ANY key (any slot, ML-KEM included) of a contact whose
//     X25519 + Ed25519 keys it does not both carry: Conflict;
//   - a rename by a pre-v5 code (unsigned name) of a contact whose name came from a v5
//     code (signed): Conflict; of any other contact: the name is ignored (no rename);
//   - a pre-v5 code (v2–v4: unsigned name) for a NEW contact: Conflict;
//   - no key in common and a name that only LOOKS like a contact's (lookAlike: «Βob»
//     with a Greek Beta, «Вob» with a Cyrillic Ve, «Nίκος» with a Latin N): Conflict,
//     never a KeyRotation. Decision (docs/pq-design.md): a look-alike is the classic
//     impersonation, and confirming a «key change» would REPLACE the real contact with
//     it; a genuinely different person is asked for an invite with a distinct name;
//   - otherwise NewContact.
func ClassifyInvite(existing []Contact, inv Contact) InviteClass {
	eq := func(a, b []byte) bool { return len(a) > 0 && bytes.Equal(a, b) }
	same := -1
	for i, c := range existing {
		mp, ms := eq(c.Pub, inv.Pub), eq(c.SignPub, inv.SignPub)
		switch {
		case mp && ms:
			same = i
		case mp:
			return Conflict{Index: i, Reason: msgf("Η πρόσκληση έχει το κλειδί κρυπτογράφησης της επαφής «%s» με ΑΛΛΟ κλειδί υπογραφής. Δεν την πρόσθεσα: κάποιος ίσως προσπαθεί να εμφανίζεται ως αυτή η επαφή. Ζήτα νέα πρόσκληση από την ίδια και σύγκρινε τον αριθμό ασφαλείας.", c.Name)}
		case ms:
			return Conflict{Index: i, Reason: msgf("Η πρόσκληση χρησιμοποιεί το κλειδί υπογραφής της επαφής «%s» με ΑΛΛΟ κλειδί κρυπτογράφησης. Δεν την πρόσθεσα: κάποιος ίσως προσπαθεί να εμφανίζεται ως άλλος.", c.Name)}
		}
		if mp && ms {
			continue
		}
		// no X25519/Ed25519 match with this contact: none of the invite's keys (ML-KEM
		// included) may be one of ITS keys, in any slot (a key is never shared by two
		// people; a reused one means a forged or mixed-up invite)
		if eq(c.KEM, inv.KEM) {
			return Conflict{Index: i, Reason: msgf("Η πρόσκληση έχει το μετακβαντικό κλειδί της επαφής «%s» με άλλα κλειδιά. Δεν την πρόσθεσα.", c.Name)}
		}
		if sharesKey(c, inv) {
			return Conflict{Index: i, Reason: msgf("Η πρόσκληση επαναχρησιμοποιεί κλειδί της επαφής «%s» με άλλα κλειδιά. Δεν την πρόσθεσα: κάποιος ίσως προσπαθεί να εμφανίζεται ως άλλος.", c.Name)}
		}
	}
	if same >= 0 {
		c := existing[same]
		if inv.Name != c.Name && c.SignedName && inv.InviteVersion < 5 {
			return Conflict{Index: same, Reason: msgf("Το όνομα της επαφής «%s» ήρθε από υπογεγραμμένη πρόσκληση (νέας μορφής)· μια παλιότερη πρόσκληση, χωρίς υπογραφή στο όνομα, δεν μπορεί να το αλλάξει. Ζήτα νέα πρόσκληση από την επαφή.", c.Name)}
		}
		if inv.InviteVersion < 5 {
			// a pre-v5 code's name is not signed: it never renames a contact (its signed
			// ML-KEM key may still upgrade one), so the stored name stays
			inv.Name = c.Name
		}
		for i, o := range existing {
			if i != same && sameName(o.Name, inv.Name) {
				return Conflict{Index: i, Reason: msgf("Υπάρχει ήδη άλλη επαφή με το όνομα «%s». Δεν μετονόμασα την «%s».", o.Name, c.Name)}
			}
			if i != same && lookAlike(o.Name, inv.Name) {
				return Conflict{Index: i, Reason: lookAlikeReason(o.Name) + msgf(" Δεν μετονόμασα την «%s».", c.Name)}
			}
		}
		up := c
		up.KEM, up.KEMSig = append([]byte(nil), c.KEM...), append([]byte(nil), c.KEMSig...)
		r := SameKeysRename{Index: same, Old: c}
		if len(inv.KEM) > 0 && !(bytes.Equal(c.KEM, inv.KEM) && c.KEMSigned()) {
			signed := Contact{SignPub: c.SignPub, KEM: inv.KEM, KEMSig: inv.KEMSig} // the STORED signing key
			switch {
			case !signed.KEMSigned() && bytes.Equal(c.KEM, inv.KEM):
				// the same unsigned key again (v3 code): nothing to change
			case !signed.KEMSigned(): // a v3 code with another key, or one signed by someone else
				return Conflict{Index: same, Reason: ErrKEMUnsigned.Error()}
			case c.KEMSigned():
				return Conflict{Index: same, Reason: msg("Η πρόσκληση έχει άλλο μετακβαντικό κλειδί για την ίδια ταυτότητα (αυτό δεν αλλάζει ποτέ στο Zzip). Δεν την πρόσθεσα.")}
			default:
				up.KEM, up.KEMSig = append([]byte(nil), inv.KEM...), append([]byte(nil), inv.KEMSig...) // always both
				r.KEMUpgraded = true
			}
		}
		if inv.Name != c.Name {
			up.Name, r.Renamed = inv.Name, true
		}
		if r.Renamed {
			up.SignedName = inv.SignedName
		}
		if r.Renamed || r.KEMUpgraded {
			up.Verified = false
		} else {
			r.Unchanged = true
		}
		r.New = up
		return r
	}
	nc := inv
	nc.Verified = false
	nc.KEM, nc.KEMSig = append([]byte(nil), inv.KEM...), append([]byte(nil), inv.KEMSig...)
	for i, c := range existing {
		if sameName(c.Name, inv.Name) {
			if inv.InviteVersion < 5 {
				// an unsigned name must not be able to replace a contact's keys
				return Conflict{Index: i, Reason: msg("Η πρόσκληση είναι παλιάς μορφής (το όνομα δεν είναι υπογεγραμμένο) και δεν προστίθεται ως νέα επαφή. Ζήτα από την επαφή νέα πρόσκληση από ενημερωμένο Zzip.")}
			}
			return KeyRotation{Index: i, Old: c, New: nc}
		}
	}
	for i, c := range existing {
		if lookAlike(c.Name, inv.Name) {
			return Conflict{Index: i, Reason: lookAlikeReason(c.Name) + msg(" Δεν την πρόσθεσα: κάποιος ίσως προσπαθεί να εμφανίζεται ως αυτή η επαφή. Αν είναι άλλο πρόσωπο, ζήτα του πρόσκληση με όνομα που ξεχωρίζει.")}
		}
	}
	if inv.InviteVersion < 5 {
		// v2–v4 codes do not sign the name: a NEW contact is only taken from a v5 code
		return Conflict{Index: -1, Reason: msg("Η πρόσκληση είναι παλιάς μορφής (το όνομα δεν είναι υπογεγραμμένο) και δεν προστίθεται ως νέα επαφή. Ζήτα από την επαφή νέα πρόσκληση από ενημερωμένο Zzip.")}
	}
	return NewContact{Contact: nc}
}

// sharesKey reports whether a and b have a key in common, in any slot (X25519, Ed25519,
// ML-KEM): a key reused across slots is as suspect as one reused in the same slot.
func sharesKey(a, b Contact) bool {
	for _, x := range [][]byte{a.Pub, a.SignPub, a.KEM} {
		for _, y := range [][]byte{b.Pub, b.SignPub, b.KEM} {
			if len(x) > 0 && bytes.Equal(x, y) {
				return true
			}
		}
	}
	return false
}

// lookAlikeReason starts the Conflict text for a name that only looks like contact name.
func lookAlikeReason(name string) string {
	return msgf("Το όνομα μοιάζει με την επαφή «%s» αλλά είναι γραμμένο με άλλους χαρακτήρες (π.χ. ελληνικά ή κυριλλικά γράμματα που μοιάζουν με λατινικά) και έχει άλλα κλειδιά.", name)
}

// ClassifyInvite is ClassifyInvite for the identity's own contacts; an invite with one of
// the identity's OWN keys is a Conflict.
func (id *Identity) ClassifyInvite(inv Contact) InviteClass {
	if bytes.Equal(inv.Pub, id.Public()) || bytes.Equal(inv.SignPub, id.SignPublic()) ||
		(len(inv.KEM) > 0 && bytes.Equal(inv.KEM, id.KEMPublic())) {
		return Conflict{Index: -1, Reason: msg("Αυτή είναι η δική σου πρόσκληση (ή περιέχει το δικό σου κλειδί).")}
	}
	return ClassifyInvite(id.Contacts, inv)
}

// ApplyInvite returns the contact list with the decision applied (a copy; Conflict and
// Unchanged leave it as it was) and the index of the stored contact (-1 for a Conflict).
// For a KeyRotation call it only after the user confirmed that the keys changed.
func ApplyInvite(existing []Contact, d InviteClass) ([]Contact, int) {
	out := append([]Contact(nil), existing...)
	switch d := d.(type) {
	case NewContact:
		return append(out, d.Contact), len(out)
	case SameKeysRename:
		if d.Index >= 0 && d.Index < len(out) {
			out[d.Index] = d.New
			return out, d.Index
		}
	case KeyRotation:
		if d.Index >= 0 && d.Index < len(out) {
			out[d.Index] = d.New
			return out, d.Index
		}
	}
	return out, -1
}

// ErrKEMUnsigned: a newer invite of a known contact whose ML-KEM key is not signed by
// the Ed25519 key you have for that contact.
var ErrKEMUnsigned = errors.New("Το μετακβαντικό κλειδί του κωδικού δεν είναι υπογεγραμμένο από την επαφή που έχεις: δεν το δέχτηκα")

// UpgradeContact takes a known contact's newer invite. The X25519 and Ed25519 keys must
// be the ones you have (else an error), and the ML-KEM key must be signed by the Ed25519
// key you have STORED for the contact (ErrKEMUnsigned otherwise: a v3 invite, or a key
// signed by someone else). changed: the contact gained a signed ML-KEM key or a new one;
// a NEW key clears Verified, because the v2 safety number covers it.
func UpgradeContact(c, inv Contact) (out Contact, changed bool, err error) {
	if !bytes.Equal(c.Pub, inv.Pub) || !bytes.Equal(c.SignPub, inv.SignPub) {
		return c, false, errors.New("Ο κωδικός είναι άλλου ατόμου ή άλλης ταυτότητας (διαφορετικά κλειδιά)")
	}
	if len(inv.KEM) == 0 {
		return c, false, nil
	}
	signed := Contact{SignPub: c.SignPub, KEM: inv.KEM, KEMSig: inv.KEMSig} // the STORED signing key
	if !signed.KEMSigned() {
		return c, false, ErrKEMUnsigned
	}
	if bytes.Equal(c.KEM, inv.KEM) && c.KEMSigned() {
		return c, false, nil
	}
	if !bytes.Equal(c.KEM, inv.KEM) {
		c.Verified = false
	}
	c.KEM = append([]byte(nil), inv.KEM...)
	c.KEMSig = append([]byte(nil), inv.KEMSig...)
	return c, true, nil
}

// SharedPQ reports whether a file shared with these contacts (and you) will be
// post-quantum (format v4): every one of them must have an ML-KEM key.
func SharedPQ(contacts []Contact) bool {
	for _, c := range contacts {
		if !c.KEMSigned() {
			return false
		}
	}
	return true
}

// SharedPQFor is SharedPQ for the recipients' X25519 keys as passed to CreateShared.
func (id *Identity) SharedPQFor(recipients [][]byte) bool {
	for _, r := range recipients {
		if id.kemFor(r) == nil {
			return false
		}
	}
	return true
}

// kemFor finds the ML-KEM key of a recipient: yourself or one of your contacts.
func (id *Identity) kemFor(pub []byte) []byte {
	if id == nil {
		return nil
	}
	if bytes.Equal(pub, id.Public()) {
		return id.KEMPublic()
	}
	for _, c := range id.Contacts {
		if bytes.Equal(c.Pub, pub) && c.KEMSigned() {
			return c.KEM
		}
	}
	return nil
}

func validEK(ek []byte) bool {
	if len(ek) != mlkem.EncapsulationKeySize768 {
		return false
	}
	_, err := mlkem.NewEncapsulationKey768(ek)
	return err == nil
}

// smallOrder: Ed25519 encodings of points of small order (with bit 255 cleared), for
// which signatures can be forged for any message. Same list as libsodium's.
var smallOrder = [][32]byte{
	{},  // order 4
	{1}, // identity
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}

// GoodKeys rejects contact keys that are weak or ambiguous: X25519 keys that are
// non-canonical or of low order, and Ed25519 keys of small order.
func GoodKeys(pub, spub []byte) bool {
	if len(pub) != 32 || len(spub) != ed25519.PublicKeySize || pub[31]&0x80 != 0 {
		return false
	}
	var scalar [32]byte
	rand.Read(scalar[:])
	if _, err := curve25519.X25519(scalar[:], pub); err != nil { // all-zero result = low order
		return false
	}
	var k [32]byte
	copy(k[:], spub)
	k[31] &= 0x7f
	for _, bad := range smallOrder {
		if k == bad {
			return false
		}
	}
	return true
}

// CleanName rejects names that could impersonate someone in the contact list:
// control and invisible characters, bidi overrides, and overlong names.
func CleanName(s string) (string, error) {
	s = strings.TrimSpace(norm.NFC.String(s))
	if s == "" || len([]rune(s)) > 40 {
		return "", errors.New("Το όνομα πρέπει να έχει 1–40 χαρακτήρες")
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) ||
			(r >= 0x2028 && r <= 0x202F) || (r >= 0x2066 && r <= 0x2069) || r == 0xFEFF {
			return "", errors.New("Το όνομα περιέχει αόρατους ή ειδικούς χαρακτήρες")
		}
	}
	return s, nil
}

// ---------- Signal safety numbers ----------

// fingerprintPartV is Signal's displayable fingerprint for one key: SHA-512 iterated
// 5200 times over version || key || id, then 30 digits from the first 30 bytes.
// version 0: X25519 + Ed25519 keys (safety number v1); 2: plus ML-KEM-768 (v2).
func fingerprintPartV(pub []byte, version byte) string {
	h := sha512.New()
	h.Write([]byte{0, version})
	h.Write(pub)
	h.Write(pub) // stable identifier: the key itself
	hash := h.Sum(nil)
	for i := 1; i < 5200; i++ {
		h.Reset()
		h.Write(hash)
		h.Write(pub)
		hash = h.Sum(hash[:0])
	}
	var sb strings.Builder
	for i := 0; i < 30; i += 5 {
		v := uint64(hash[i])<<32 | uint64(hash[i+1])<<24 | uint64(hash[i+2])<<16 | uint64(hash[i+3])<<8 | uint64(hash[i+4])
		fmt.Fprintf(&sb, "%05d", v%100000)
	}
	return sb.String()
}

// ContactSafetyNumber is ContactSafetyNumberV without the version.
func ContactSafetyNumber(me *Identity, c Contact) string {
	n, _ := ContactSafetyNumberV(me, c)
	return n
}

// ContactSafetyNumberV returns the safety number and its version. Version 2 (you have the
// contact's SIGNED ML-KEM key) covers each person's X25519, Ed25519 AND ML-KEM-768 keys;
// version 1 covers X25519 + Ed25519. The two sides get the same version when each has
// the other's v4 invite; otherwise compare ContactSafetyNumberV1. Show the version.
func ContactSafetyNumberV(me *Identity, c Contact) (string, int) {
	a := append(append([]byte{}, me.Public()...), me.SignPublic()...)
	b := append(append([]byte{}, c.Pub...), c.SignPub...)
	if c.KEMSigned() && me.KEMPublic() != nil {
		return safetyNumberV(append(a, me.KEMPublic()...), append(b, c.KEM...), 2), 2
	}
	return safetyNumberV(a, b, 0), 1
}

// ContactSafetyNumberV1 is always the version-1 number (X25519 + Ed25519 keys). When the
// two people see different versions (one of them has only an older invite of the other),
// compare this one, and exchange new invites to get version 2.
func ContactSafetyNumberV1(me *Identity, c Contact) string {
	return safetyNumberV(append(append([]byte{}, me.Public()...), me.SignPublic()...), append(append([]byte{}, c.Pub...), c.SignPub...), 0)
}

func safetyNumber(pubA, pubB []byte) string { return safetyNumberV(pubA, pubB, 0) }

func safetyNumberV(pubA, pubB []byte, version byte) string {
	a, b := fingerprintPartV(pubA, version), fingerprintPartV(pubB, version)
	if a > b {
		a, b = b, a
	}
	all := a + b
	groups := make([]string, 12)
	for i := range groups {
		groups[i] = all[i*5 : i*5+5]
	}
	return strings.Join(groups, " ")
}

// ---------- shared archives (format version 2) ----------

func wrapKey(shared, eph, pub []byte) ([]byte, error) {
	salt := append(append([]byte{}, eph...), pub...)
	k := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte(wrapInfo)), k); err != nil {
		return nil, err
	}
	return k, nil
}

// shared: a file opened with an identity (v3 or v4), not with a password.
func (h *header) shared() bool { return h.version == VersionShared || h.version == VersionPQ }

// NewEncryptWriterTo starts a shared archive readable by each of the public keys and
// signed by sender: recipients can check who made it and that nobody changed it. If
// every recipient's ML-KEM key is known (yourself, or a contact from a v3 invite) the
// file is post-quantum (v4), otherwise v3 (see SharedPQFor).
func NewEncryptWriterTo(w io.Writer, recipients [][]byte, sender *Identity) (io.WriteCloser, error) {
	if sender == nil || len(sender.SignSeed) != ed25519.SeedSize {
		return nil, errors.New("χρειάζεται η ταυτότητα του αποστολέα")
	}
	recipients = uniqueKeys(recipients)
	if len(recipients) == 0 {
		return nil, errors.New("Δεν διαλέχτηκε κανείς")
	}
	if len(recipients) > MaxRecipients {
		return nil, ErrTooManyRecp
	}
	eks := make([][]byte, len(recipients))
	for i, r := range recipients {
		if eks[i] = sender.kemFor(r); eks[i] == nil {
			return newWriterV3(w, recipients, sender)
		}
	}
	return newWriterV4(w, recipients, eks, sender)
}

// RecipientKeyChangedError: an edited shared file would go to a recipient whose ML-KEM
// key in the file differs from the one you have stored for that contact.
type RecipientKeyChangedError struct {
	Name string // the contact's name
	Pub  []byte // the contact's X25519 key
}

func (e *RecipientKeyChangedError) Error() string {
	return msgf("Το μετακβαντικό κλειδί του/της %s μέσα στο αρχείο διαφέρει από αυτό που έχεις αποθηκευμένο. Δεν αποθήκευσα: έλεγξε τον αριθμό ασφαλείας της επαφής.", e.Name)
}

// reencryptWriter writes an edited shared file for the same people as h, signed by the
// editor. Each recipient's ML-KEM key comes from the editor's own contacts (or the
// editor) when known; only for recipients the editor does not know is the key taken from
// the file. A stored key that differs from the file's gives *RecipientKeyChangedError.
// The edit keeps the file's format: a v3 file stays v3 (recipients may still run a version
// that reads only v3; only NEW shared files are upgraded), a v4 file stays v4 unless a
// recipient has no usable ML-KEM key (then v3).
func reencryptWriter(w io.Writer, h *header, editor *Identity) (io.WriteCloser, error) {
	if editor == nil || len(editor.SignSeed) != ed25519.SeedSize {
		return nil, errors.New("χρειάζεται η ταυτότητα του αποστολέα")
	}
	var pubs, eks [][]byte
	pq := true
	for _, st := range h.recip {
		pub := append([]byte{}, st.pub...)
		ek := editor.kemFor(pub)
		switch {
		case ek != nil && h.version == VersionPQ && !bytes.Equal(ek, st.ek):
			name := ""
			for _, c := range editor.Contacts {
				if bytes.Equal(c.Pub, pub) {
					name = c.Name
				}
			}
			return nil, &RecipientKeyChangedError{Name: name, Pub: pub}
		case ek == nil && h.version == VersionPQ && editor.knows(pub):
			// a known contact without a signed key: not post-quantum, never the file's key
		case ek == nil && h.version == VersionPQ:
			ek = append([]byte{}, st.ek...) // someone the editor does not know
		}
		if ek == nil {
			pq = false
		}
		pubs, eks = append(pubs, pub), append(eks, ek)
	}
	if pq && h.version == VersionPQ { // the edit keeps the file's format: v3 stays v3
		return newWriterV4(w, pubs, eks, editor)
	}
	return newWriterV3(w, uniqueKeys(pubs), editor)
}

// knows: pub is the identity's own key or one of its contacts.
func (id *Identity) knows(pub []byte) bool {
	if bytes.Equal(pub, id.Public()) {
		return true
	}
	for _, c := range id.Contacts {
		if bytes.Equal(c.Pub, pub) {
			return true
		}
	}
	return false
}

// hybridWrapKey: the key that seals the file key for one recipient of a v4 file. Both
// shared secrets go in, and the transcript binds the version, the ephemeral key, the
// sender, the recipient's two public keys and the ML-KEM ciphertext.
func hybridWrapKey(xShared, kShared, eph, signer, pub, ek, ct []byte) ([]byte, error) {
	ekSum := sha256.Sum256(ek)
	tr := sha256.New()
	for _, b := range [][]byte{[]byte("zzip v4"), {VersionPQ}, eph, signer, pub, ekSum[:], ct} {
		tr.Write(b)
	}
	ikm := append(append([]byte{}, xShared...), kShared...)
	defer clear(ikm)
	k := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, tr.Sum(nil), []byte("zzip v4 hybrid file key")), k); err != nil {
		return nil, err
	}
	return k, nil
}

func stanzaAD(pub, ek []byte) []byte {
	sum := sha256.Sum256(ek)
	return append(append([]byte{}, pub...), sum[:]...)
}

// newWriterV4: the post-quantum shared format (see docs/pq-design.md).
func newWriterV4(w io.Writer, recipients, eks [][]byte, sender *Identity) (io.WriteCloser, error) {
	if len(recipients) == 0 || len(recipients) > MaxRecipients || len(eks) != len(recipients) {
		return nil, ErrTooManyRecp
	}
	fileKey := make([]byte, 32)
	ephPriv := make([]byte, 32)
	h := &header{version: VersionPQ, chunk: ChunkSize, prefix: make([]byte, prefixLen)}
	for _, b := range [][]byte{fileKey, ephPriv, h.prefix} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}
	defer clear(fileKey)
	defer clear(ephPriv)
	eph, _ := curve25519.X25519(ephPriv, curve25519.Basepoint)
	signer := sender.SignPublic()
	h.eph, h.signer = eph, signer
	raw := []byte(Magic)
	raw = append(raw, VersionPQ, kdfHybrid)
	raw = binary.BigEndian.AppendUint32(raw, h.chunk)
	raw = append(raw, h.prefix...)
	raw = append(raw, eph...)
	raw = append(raw, signer...)
	raw = append(raw, byte(len(recipients)))
	for i, pub := range recipients {
		ek, err := mlkem.NewEncapsulationKey768(eks[i])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", msg("μη έγκυρο μετακβαντικό κλειδί επαφής"), err)
		}
		kShared, ct := ek.Encapsulate()
		xShared, err := curve25519.X25519(ephPriv, pub)
		if err != nil {
			clear(kShared)
			return nil, fmt.Errorf("%s: %w", msg("μη έγκυρο κλειδί επαφής"), err)
		}
		wk, err := hybridWrapKey(xShared, kShared, eph, signer, pub, eks[i], ct)
		clear(xShared)
		clear(kShared)
		if err != nil {
			return nil, err
		}
		a, _ := chacha20poly1305.NewX(wk)
		clear(wk)
		n := make([]byte, chacha20poly1305.NonceSizeX)
		rand.Read(n)
		st := stanza{pub: pub, ek: eks[i], ct: ct, nonce: n, sealed: a.Seal(nil, n, fileKey, stanzaAD(pub, eks[i]))}
		wipeAEAD(a)
		h.recip = append(h.recip, st)
		for _, b := range [][]byte{st.pub, st.ek, st.ct, st.nonce, st.sealed} {
			raw = append(raw, b...)
		}
	}
	h.raw = raw
	aead, err := chacha20poly1305.NewX(fileKey)
	if err != nil {
		return nil, err
	}
	sw := &signingWriter{w: w, h: sha512.New(), key: sender.signKey()}
	inner, err := startWriterOwned(sw, h, aead)
	if err != nil {
		return nil, err
	}
	return &signedCloser{WriteCloser: inner, sw: sw}, nil
}

// newWriterV3: the X25519-only shared format.
func newWriterV3(w io.Writer, recipients [][]byte, sender *Identity) (io.WriteCloser, error) {
	fileKey := make([]byte, 32)
	ephPriv := make([]byte, 32)
	h := &header{version: VersionShared, chunk: ChunkSize, prefix: make([]byte, prefixLen)}
	for _, b := range [][]byte{fileKey, ephPriv, h.prefix} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}
	defer clear(fileKey)
	defer clear(ephPriv)
	eph, _ := curve25519.X25519(ephPriv, curve25519.Basepoint)
	h.eph = eph
	raw := []byte(Magic)
	raw = append(raw, VersionShared, kdfX25519)
	raw = binary.BigEndian.AppendUint32(raw, h.chunk)
	raw = append(raw, h.prefix...)
	raw = append(raw, eph...)
	raw = append(raw, sender.SignPublic()...)
	raw = append(raw, byte(len(recipients)))
	for _, pub := range recipients {
		shared, err := curve25519.X25519(ephPriv, pub)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", msg("μη έγκυρο κλειδί επαφής"), err)
		}
		wk, err := wrapKey(shared, eph, pub)
		clear(shared)
		if err != nil {
			return nil, err
		}
		a, _ := chacha20poly1305.NewX(wk)
		clear(wk)
		n := make([]byte, chacha20poly1305.NonceSizeX)
		rand.Read(n)
		st := stanza{pub: pub, nonce: n, sealed: a.Seal(nil, n, fileKey, pub)}
		wipeAEAD(a)
		h.recip = append(h.recip, st)
		raw = append(raw, st.pub...)
		raw = append(raw, st.nonce...)
		raw = append(raw, st.sealed...)
	}
	h.raw = raw
	aead, err := chacha20poly1305.NewX(fileKey)
	if err != nil {
		return nil, err
	}
	sw := &signingWriter{w: w, h: sha512.New(), key: sender.signKey()}
	inner, err := startWriterOwned(sw, h, aead)
	if err != nil {
		return nil, err
	}
	return &signedCloser{WriteCloser: inner, sw: sw}, nil
}

const sigContext = "zzip v3 sender signature"

// signingWriter hashes everything written (header + chunks) for the trailer signature.
type signingWriter struct {
	w   io.Writer
	h   hash.Hash
	key ed25519.PrivateKey
}

func (s *signingWriter) Write(p []byte) (int, error) {
	s.h.Write(p)
	return s.w.Write(p)
}

type signedCloser struct {
	io.WriteCloser
	sw *signingWriter
}

// Close writes the final chunk, then the 64-byte Ed25519 signature trailer.
func (c *signedCloser) Close() error {
	if err := c.WriteCloser.Close(); err != nil {
		return err
	}
	sig := ed25519.Sign(c.sw.key, append([]byte(sigContext), c.sw.h.Sum(nil)...))
	clear(c.sw.key) // a copy of the sender's signing key, made for this file
	_, err := c.sw.w.Write(sig)
	return err
}

// Wipe abandons the file: the buffered plaintext, the file key and the signing key copy
// are zeroed.
func (c *signedCloser) Wipe() {
	wipe(c.WriteCloser)
	clear(c.sw.key)
}

func uniqueKeys(keys [][]byte) [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	for _, k := range keys {
		if len(k) == 32 && !seen[string(k)] {
			seen[string(k)] = true
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

func readHeaderV2(r io.Reader, first []byte) (*header, error) {
	fixed := make([]byte, 4+prefixLen+32+ed25519.PublicKeySize+1)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return nil, ErrNotArchive
	}
	h := &header{version: first[4], chunk: binary.BigEndian.Uint32(fixed)}
	h.prefix = fixed[4 : 4+prefixLen]
	h.eph = fixed[4+prefixLen : 4+prefixLen+32]
	h.signer = fixed[4+prefixLen+32 : 4+prefixLen+32+ed25519.PublicKeySize]
	n := int(fixed[len(fixed)-1])
	if n == 0 || n > MaxRecipients || h.chunk != ChunkSize {
		return nil, ErrCorrupt
	}
	sl := stanzaLen
	if h.version == VersionPQ {
		sl = stanzaLenV4
	}
	body := make([]byte, n*sl)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, ErrNotArchive
	}
	for i := 0; i < n; i++ {
		s := body[i*sl : (i+1)*sl]
		if h.version == VersionPQ {
			o := 32 + mlkem.EncapsulationKeySize768
			c := o + mlkem.CiphertextSize768
			h.recip = append(h.recip, stanza{pub: s[:32], ek: s[32:o], ct: s[o:c], nonce: s[c : c+24], sealed: s[c+24:]})
			continue
		}
		h.recip = append(h.recip, stanza{pub: s[:32], nonce: s[32:56], sealed: s[56:]})
	}
	h.raw = append(append(append([]byte{}, first...), fixed...), body...)
	return h, nil
}

// openShared finds the stanza for the active identity and unseals the file key.
// The whole header is authenticated by the first chunk afterwards.
func openShared(h *header) (cipher.AEAD, error) {
	ids := keyring()
	if len(ids) == 0 {
		return nil, ErrNoIdentity
	}
	for _, id := range ids {
		if a, err := openSharedWith(h, id); err != ErrNotForYou {
			return a, err
		}
	}
	return nil, ErrNotForYou
}

func openSharedWith(h *header, id *Identity) (cipher.AEAD, error) {
	pub := id.Public()
	for _, st := range h.recip {
		if !bytes.Equal(st.pub, pub) {
			continue
		}
		shared, err := curve25519.X25519(id.Priv, h.eph)
		if err != nil {
			return nil, ErrCorrupt
		}
		if h.version == VersionPQ {
			return openStanzaV4(h, st, id, shared)
		}
		wk, err := wrapKey(shared, h.eph, pub)
		clear(shared)
		if err != nil {
			return nil, err
		}
		a, _ := chacha20poly1305.NewX(wk)
		clear(wk)
		fileKey, err := a.Open(nil, st.nonce, st.sealed, pub)
		wipeAEAD(a)
		if err != nil {
			return nil, ErrCorrupt
		}
		defer clear(fileKey)
		return chacha20poly1305.NewX(fileKey)
	}
	return nil, ErrNotForYou
}

// openStanzaV4 unseals a v4 file key: both the X25519 and the ML-KEM secret are needed.
func openStanzaV4(h *header, st stanza, id *Identity, xShared []byte) (cipher.AEAD, error) {
	defer clear(xShared)
	dk, err := id.kemKey()
	if err != nil {
		return nil, ErrCorrupt
	}
	if !bytes.Equal(st.ek, dk.EncapsulationKey().Bytes()) {
		return nil, ErrCorrupt // sent to another ML-KEM key of ours: cannot be opened
	}
	kShared, err := dk.Decapsulate(st.ct)
	if err != nil {
		return nil, ErrCorrupt
	}
	wk, err := hybridWrapKey(xShared, kShared, h.eph, h.signer, st.pub, st.ek, st.ct)
	clear(kShared)
	if err != nil {
		return nil, err
	}
	a, _ := chacha20poly1305.NewX(wk)
	clear(wk)
	fileKey, err := a.Open(nil, st.nonce, st.sealed, stanzaAD(st.pub, st.ek))
	wipeAEAD(a)
	if err != nil {
		return nil, ErrCorrupt
	}
	defer clear(fileKey)
	return chacha20poly1305.NewX(fileKey)
}

// ArchiveInfo tells whether a file is shared, with which keys, and who signed it.
// (The signature itself is verified while the file is read to the end.)
type ArchiveInfo struct {
	Shared     bool
	PQ         bool // post-quantum (v4)
	Deniable   bool // a deniable (decoy/hidden) archive
	Recipients [][]byte
	Signer     []byte
}

func Inspect(path string) (ArchiveInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return ArchiveInfo{}, err
	}
	defer f.Close()
	h, err := readHeader(f)
	if err != nil {
		return ArchiveInfo{}, err
	}
	info := ArchiveInfo{Shared: h.shared(), PQ: h.version == VersionPQ, Deniable: h.version == VersionDeniable, Signer: append([]byte{}, h.signer...)}
	for _, st := range h.recip {
		info.Recipients = append(info.Recipients, append([]byte{}, st.pub...))
	}
	return info, nil
}

// ---------- key backup: USB stick, another folder, or paper ----------

const backupPrefix = "ZZIP-KEY:1:"

// BackupText returns the identity, encrypted with the password, as text for a paper
// backup (printed as a QR code plus text). Without the password it is useless.
func (id *Identity) BackupText(password string) (string, error) {
	tmp, err := os.CreateTemp("", "zzid")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	tmp.Close()
	defer os.Remove(name)
	if err := id.Save(name, password); err != nil {
		return "", err
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return backupPrefix + base64.RawURLEncoding.EncodeToString(b) + ":" + base64.RawURLEncoding.EncodeToString(sum[:4]), nil
}

// RestoreBackup reads a paper/text backup (spaces and line breaks ignored).
func RestoreBackup(text, password string) (*Identity, error) {
	if !passwordOnly(password) { // these formats never open with an identity
		return nil, ErrWrongPassword
	}
	text = strings.Join(strings.Fields(text), "")
	i := strings.Index(text, backupPrefix)
	if i < 0 {
		return nil, errors.New("Δεν βρέθηκε αντίγραφο κλειδιού Zzip στο κείμενο")
	}
	parts := strings.Split(text[i+len(backupPrefix):], ":")
	if len(parts) != 2 {
		return nil, ErrCorrupt
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrCorrupt
	}
	sum := sha256.Sum256(b)
	if base64.RawURLEncoding.EncodeToString(sum[:4]) != parts[1] {
		return nil, errors.New("Το κείμενο του αντιγράφου έχει λάθος (έλεγξε τους χαρακτήρες)")
	}
	tmp, err := os.CreateTemp("", "zzid")
	if err != nil {
		return nil, err
	}
	tmp.Write(b)
	tmp.Close()
	defer os.Remove(tmp.Name())
	return LoadIdentity(tmp.Name(), password)
}

// ---------- reading signed archives ----------

// tailReader passes everything except the last 64 bytes (the signature) through,
// hashing what it passes; at EOF the held bytes are the signature.
type tailReader struct {
	r    io.Reader
	h    hash.Hash
	buf  []byte
	eof  bool
	tail []byte
}

func newTailReader(r io.Reader, headerRaw []byte) *tailReader {
	t := &tailReader{r: r, h: sha512.New()}
	t.h.Write(headerRaw)
	return t
}

func (t *tailReader) Read(p []byte) (int, error) {
	for !t.eof && len(t.buf) < ed25519.SignatureSize+len(p) {
		chunk := make([]byte, 64<<10)
		n, err := t.r.Read(chunk)
		t.buf = append(t.buf, chunk[:n]...)
		if err == io.EOF {
			t.eof = true
		} else if err != nil {
			return 0, err
		}
	}
	avail := len(t.buf) - ed25519.SignatureSize
	if avail <= 0 {
		if t.eof {
			if len(t.buf) < ed25519.SignatureSize {
				return 0, ErrTruncated
			}
			t.tail = t.buf
			return 0, io.EOF
		}
		return 0, nil
	}
	n := copy(p, t.buf[:avail])
	t.h.Write(p[:n])
	t.buf = t.buf[n:]
	return n, nil
}

func (t *tailReader) verify(signer []byte) error {
	if len(t.tail) != ed25519.SignatureSize || !ed25519.Verify(signer, append([]byte(sigContext), t.h.Sum(nil)...), t.tail) {
		return ErrBadSignature
	}
	return nil
}

var ErrBadSignature = errors.New("Η υπογραφή του αποστολέα δεν είναι έγκυρη: το αρχείο άλλαξε ή δεν προέρχεται από αυτόν")

// ShortTag is 4 hex characters from a key, shown next to names so two contacts
// with the same name can still be told apart.
func ShortTag(pub []byte) string {
	sum := sha256.Sum256(pub)
	const hx = "0123456789abcdef"
	return string([]byte{hx[sum[0]>>4], hx[sum[0]&15], hx[sum[1]>>4], hx[sum[1]&15]})
}

// ContactFor finds the contact whose signing key made a file (nil if unknown).
func (id *Identity) ContactFor(signPub []byte) *Contact {
	for i := range id.Contacts {
		if bytes.Equal(id.Contacts[i].SignPub, signPub) {
			return &id.Contacts[i]
		}
	}
	return nil
}
