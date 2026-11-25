package core

// Emergency access («Πρόσβαση έκτακτης ανάγκης»), offline:
//   - the recovery key can be split with Shamir's secret sharing over GF(256), k of n
//     (e.g. 2 of 2: a trusted person + a sealed envelope; 2 of 3 among three people);
//   - each share (or the whole key) can be locked for one contact («Φάκελος έκτακτης
//     ανάγκης») with the sharing format of «Κοινή χρήση»: only that contact's identity
//     opens it, and it is signed by the owner. The owner's own identity is NOT added,
//     so the owner's identity password never becomes a way to the recovery key.
// Fewer than k shares reveal nothing about the key.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	shareDomain   = "zzip-rks-v1"
	sharePrefix   = "ZZIPRS:"
	shareBytes    = 2 + 4 + 4 + 32 // k, x, set id, kit fingerprint, y
	shareSymbols  = 68             // 336 bits (+4 zero bits)
	MaxShares     = 10
	envelopeMagic = "ZZIP-EMERGENCY:1"
)

// RecoveryShare is one Shamir share of a recovery key.
type RecoveryShare struct {
	K, X byte     // threshold, share number (1…n)
	Set  [4]byte  // random id: shares of different splits never mix
	FP   [4]byte  // kit fingerprint (raw)
	Y    [32]byte // the share
}

// gf256Mul multiplies in GF(2^8) with the AES polynomial, without tables.
func gf256Mul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= -(b & 1) & a
		hi := a >> 7
		a = a<<1 ^ (0x1b & -hi)
		b >>= 1
	}
	return p
}

func gf256Inv(a byte) byte { // a^254
	r := byte(1)
	for i := 0; i < 254; i++ {
		r = gf256Mul(r, a)
	}
	return r
}

// shamirSplit splits each byte of secret with a random polynomial of degree k-1.
// Share i is evaluated at x = i (1…n).
func shamirSplit(secret []byte, k, n int) ([][]byte, error) {
	if k < 1 || n < k || n > 255 {
		return nil, errors.New("μη έγκυρο k ή n")
	}
	coef := make([]byte, k)
	defer clear(coef)
	out := make([][]byte, n)
	for i := range out {
		out[i] = make([]byte, len(secret))
	}
	for b, s := range secret {
		coef[0] = s
		if _, err := rand.Read(coef[1:]); err != nil {
			return nil, err
		}
		for i := 0; i < n; i++ {
			x := byte(i + 1)
			var y byte // Horner
			for j := k - 1; j >= 0; j-- {
				y = gf256Mul(y, x) ^ coef[j]
			}
			out[i][b] = y
		}
	}
	return out, nil
}

// shamirCombine interpolates at x = 0 (Lagrange). xs must be distinct and non-zero.
func shamirCombine(xs []byte, ys [][]byte) []byte {
	out := make([]byte, len(ys[0]))
	for i, xi := range xs {
		// l_i(0) = Π_{j≠i} x_j / (x_j - x_i)   (minus = plus in GF(2^8))
		num, den := byte(1), byte(1)
		for j, xj := range xs {
			if i != j {
				num = gf256Mul(num, xj)
				den = gf256Mul(den, xj^xi)
			}
		}
		l := gf256Mul(num, gf256Inv(den))
		for b := range out {
			out[b] ^= gf256Mul(l, ys[i][b])
		}
	}
	return out
}

// SplitRecoveryKey makes n shares, any k of which give back the key (2 ≤ k ≤ n ≤ 10).
func SplitRecoveryKey(rk RecoveryKey, k, n int) ([]RecoveryShare, error) {
	if k < 2 || n < k || n > MaxShares {
		return nil, fmt.Errorf("Τα μερίδια πρέπει να είναι 2 έως %d και να χρειάζονται τουλάχιστον 2", MaxShares)
	}
	ys, err := shamirSplit(rk[:], k, n)
	if err != nil {
		return nil, err
	}
	var set [4]byte
	if _, err := rand.Read(set[:]); err != nil {
		return nil, err
	}
	var fp [4]byte
	copy(fp[:], rk.Public().fpRaw())
	out := make([]RecoveryShare, n)
	for i := range out {
		out[i] = RecoveryShare{K: byte(k), X: byte(i + 1), Set: set, FP: fp}
		copy(out[i].Y[:], ys[i])
		clear(ys[i])
	}
	return out, nil
}

// CombineRecoveryShares rebuilds the key from at least k shares of the same split
// and checks it against the kit fingerprint carried by the shares.
func CombineRecoveryShares(shares []RecoveryShare) (RecoveryKey, error) {
	if len(shares) == 0 {
		return RecoveryKey{}, errors.New("Δεν δόθηκαν μερίδια")
	}
	first := shares[0]
	seen := map[byte]bool{}
	var xs []byte
	var ys [][]byte
	for _, s := range shares {
		if s.Set != first.Set || s.FP != first.FP || s.K != first.K {
			return RecoveryKey{}, errors.New("Τα μερίδια δεν είναι από το ίδιο μοίρασμα (διαφορετικό κιτ ή διαφορετική φορά)")
		}
		if s.X == 0 || seen[s.X] {
			continue // the same share twice
		}
		seen[s.X] = true
		if len(xs) < int(s.K) {
			xs = append(xs, s.X)
			ys = append(ys, append([]byte{}, s.Y[:]...))
		}
	}
	if len(xs) < int(first.K) {
		return RecoveryKey{}, fmt.Errorf("Χρειάζονται %d διαφορετικά μερίδια· δόθηκαν %d", first.K, len(xs))
	}
	sec := shamirCombine(xs, ys)
	for _, y := range ys {
		clear(y)
	}
	var rk RecoveryKey
	copy(rk[:], sec)
	clear(sec)
	if !bytes.Equal(rk.Public().fpRaw(), first.FP[:]) {
		rk.Wipe()
		return RecoveryKey{}, errors.New("Τα μερίδια δεν δίνουν σωστό κλειδί (κάποιο είναι αλλοιωμένο)")
	}
	return rk, nil
}

func (s RecoveryShare) payload() []byte {
	b := make([]byte, 0, shareBytes)
	b = append(b, s.K, s.X)
	b = append(b, s.Set[:]...)
	b = append(b, s.FP[:]...)
	return append(b, s.Y[:]...)
}

// Groups: the share as 18 groups of 4 characters (same alphabet and checksum as the key).
func (s RecoveryShare) Groups() []string {
	p := s.payload()
	defer clear(p)
	return groups4(encodeChecked(shareDomain, p, shareSymbols))
}

// Text is the share as printed: groups joined with dashes.
func (s RecoveryShare) Text() string { return strings.Join(s.Groups(), "-") }

// QRText is the content of a share's QR code.
func (s RecoveryShare) QRText() string { return "ZZIP-RS:" + strings.Join(s.Groups(), "") }

// Fingerprint of the kit the share belongs to.
func (s RecoveryShare) Fingerprint() string { return fmt.Sprintf("%X", s.FP[:]) }

// Label: «Μερίδιο 2 από 3 (χρειάζονται 2)» – n is not stored, so it is passed in.
func (s RecoveryShare) Label(n int) string {
	if n > 0 {
		return fmt.Sprintf("Μερίδιο %d από %d · χρειάζονται %d", s.X, n, s.K)
	}
	return fmt.Sprintf("Μερίδιο %d · χρειάζονται %d", s.X, s.K)
}

// ParseRecoveryShare reads a typed or scanned share.
func ParseRecoveryShare(text string) (RecoveryShare, error) {
	syms, err := normalizeSymbols(text, sharePrefix)
	if err != nil {
		return RecoveryShare{}, err
	}
	if len(syms) != shareSymbols+checkSymbols {
		return RecoveryShare{}, errors.New("Το μερίδιο δεν έχει τη σωστή μορφή (18 ομάδες των 4 χαρακτήρων)")
	}
	p, err := decodeChecked(shareDomain, syms, shareBytes)
	if err != nil {
		return RecoveryShare{}, err
	}
	defer clear(p)
	s := RecoveryShare{K: p[0], X: p[1]}
	copy(s.Set[:], p[2:6])
	copy(s.FP[:], p[6:10])
	copy(s.Y[:], p[10:])
	if s.K < 2 || s.X == 0 || int(s.X) > MaxShares || int(s.K) > MaxShares {
		return RecoveryShare{}, errors.New("Το μερίδιο δεν είναι έγκυρο")
	}
	return s, nil
}

// RecoveryInput is what the user typed on «Ξέχασα τον κωδικό»: the whole key or a share.
func ParseRecoveryInput(text string) (*RecoveryKey, *RecoveryShare, error) {
	if i := strings.Index(text, envelopeMagic); i >= 0 { // an opened envelope pasted whole
		env, err := parseEnvelopeMessage(text[i:])
		if err != nil {
			return nil, nil, err
		}
		text = env.Secret
	}
	up := strings.ToUpper(text)
	isShare := strings.Contains(up, "RS:")
	if !isShare && !strings.Contains(up, "RK:") {
		syms, err := normalizeSymbols(text, "")
		isShare = err == nil && len(syms) == shareSymbols+checkSymbols
	}
	if isShare {
		s, err := ParseRecoveryShare(text)
		if err != nil {
			return nil, nil, err
		}
		return nil, &s, nil
	}
	rk, err := ParseRecoveryKey(text)
	if err != nil {
		return nil, nil, err
	}
	return &rk, nil, nil
}

// ---------- the envelope for a trusted person ----------

// EmergencyEnvelope is what a trusted contact gets: the whole key (K = N = 1) or one share.
type EmergencyEnvelope struct {
	Owner   string    // who made it (as typed by the owner; the signature says who really)
	FP      string    // kit fingerprint
	Created time.Time //
	K, N    int       // shares needed / made (1, 1 = the whole key)
	Secret  string    // the key or share text, in groups
	For     string    // the contact's name
}

func (e EmergencyEnvelope) message() string {
	var sb strings.Builder
	sb.WriteString(envelopeMagic + "\n")
	fmt.Fprintf(&sb, "owner: %s\nfor: %s\nfp: %s\ncreated: %s\nk: %d\nn: %d\nsecret: %s\n",
		e.Owner, e.For, e.FP, e.Created.UTC().Format(time.RFC3339), e.K, e.N, e.Secret)
	return sb.String()
}

func parseEnvelopeMessage(msg string) (EmergencyEnvelope, error) {
	bad := errors.New("Ο φάκελος έκτακτης ανάγκης δεν είναι έγκυρος")
	lines := strings.Split(strings.ReplaceAll(msg, "\r\n", "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != envelopeMagic {
		return EmergencyEnvelope{}, bad
	}
	var e EmergencyEnvelope
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "owner":
			e.Owner, _ = CleanName(v)
		case "for":
			e.For, _ = CleanName(v)
		case "fp":
			e.FP = strings.ToUpper(v)
		case "created":
			e.Created, _ = time.Parse(time.RFC3339, v)
		case "k":
			e.K, _ = strconv.Atoi(v)
		case "n":
			e.N, _ = strconv.Atoi(v)
		case "secret":
			e.Secret = v
		}
	}
	if e.Secret == "" || e.K < 1 || e.N < e.K || e.N > MaxShares {
		return EmergencyEnvelope{}, bad
	}
	// the secret must be what it claims and belong to the kit named
	if e.K == 1 {
		rk, err := ParseRecoveryKey(e.Secret)
		if err != nil {
			return EmergencyEnvelope{}, err
		}
		ok := rk.Fingerprint() == e.FP
		rk.Wipe()
		if !ok {
			return EmergencyEnvelope{}, bad
		}
	} else {
		s, err := ParseRecoveryShare(e.Secret)
		if err != nil {
			return EmergencyEnvelope{}, err
		}
		if s.Fingerprint() != e.FP || int(s.K) != e.K {
			return EmergencyEnvelope{}, bad
		}
	}
	return e, nil
}

// ErrEnvelopeNotPQ: the contact has no signed post-quantum key, so the envelope could
// only be sealed with X25519 (SealEmergencyEnvelopeOpt with allowClassic to do so).
var ErrEnvelopeNotPQ = errors.New("Η επαφή δεν έχει υπογεγραμμένο μετακβαντικό κλειδί: ζήτα της νέο κωδικό επαφής, ή φτιάξε τον φάκελο χωρίς μετακβαντική προστασία")

// SealEmergencyEnvelope locks the envelope for one contact (post-quantum, format v4),
// signed by the owner; ErrEnvelopeNotPQ if the contact has no signed ML-KEM key.
func SealEmergencyEnvelope(e EmergencyEnvelope, to Contact, owner *Identity) (string, error) {
	return SealEmergencyEnvelopeOpt(e, to, owner, false)
}

// SealEmergencyEnvelopeOpt is SealEmergencyEnvelope; with allowClassic a contact without
// a signed ML-KEM key gets a v3 (X25519 only) envelope instead of an error. It returns
// the text of the file to hand over (a short Greek note + the locked block).
func SealEmergencyEnvelopeOpt(e EmergencyEnvelope, to Contact, owner *Identity, allowClassic bool) (string, error) {
	if owner == nil || len(owner.SignSeed) != ed25519.SeedSize {
		return "", errors.New("χρειάζεται η ταυτότητά σου")
	}
	if !GoodKeys(to.Pub, to.SignPub) {
		return "", ErrBadContact
	}
	if bytes.Equal(to.Pub, owner.Public()) {
		return "", errors.New("Ο φάκελος είναι για άλλον άνθρωπο, όχι για εσένα")
	}
	e.Owner, e.For = owner.Name, to.Name
	if _, err := parseEnvelopeMessage(e.message()); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	var w io.WriteCloser
	var err error
	switch { // only the contact: not the owner
	case to.KEMSigned():
		w, err = newWriterV4(&buf, [][]byte{to.Pub}, [][]byte{to.KEM}, owner)
	case allowClassic:
		w, err = newWriterV3(&buf, [][]byte{to.Pub}, owner)
	default:
		return "", ErrEnvelopeNotPQ
	}
	if err != nil {
		return "", err
	}
	msg := e.message()
	block, err := sealText(&buf, w, msg)
	if err != nil {
		return "", err
	}
	what := "το κλειδί ανάκτησης"
	if e.K > 1 {
		what = fmt.Sprintf("ένα μερίδιο του κλειδιού ανάκτησης (χρειάζονται %d από %d)", e.K, e.N)
	}
	note := fmt.Sprintf("Φάκελος έκτακτης ανάγκης Zzip\r\nΑπό: %s · Για: %s · Κιτ: %s · %s\r\n\r\n"+
		"Περιέχει %s του/της %s. Ανοίγει ΜΟΝΟ με την ταυτότητα Zzip του/της %s:\r\n"+
		"Zzip → Κοινή χρήση → «Πρόσβαση έκτακτης ανάγκης» → «Άνοιγμα φακέλου».\r\n"+
		"Φύλαξέ το και μην το ανοίξεις χωρίς λόγο.\r\n\r\n",
		e.Owner, e.For, FormatFingerprint(e.FP), e.Created.Local().Format("02/01/2006"), what, e.Owner, e.For)
	return note + block, nil
}

// OpenEmergencyEnvelope opens an envelope with the unlocked identity (see
// SetActiveIdentity) and returns it with the signer's key (the owner's signing key:
// compare it with a contact, Identity.ContactFor).
func OpenEmergencyEnvelope(text string) (EmergencyEnvelope, []byte, error) {
	msg, signer, err := DecryptTextShared(text)
	if err != nil {
		return EmergencyEnvelope{}, nil, err
	}
	e, err := parseEnvelopeMessage(msg)
	if err != nil {
		return EmergencyEnvelope{}, nil, err
	}
	return e, signer, nil
}
