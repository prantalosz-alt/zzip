package core

// «Ασφαλές μήνυμα»: zzip-msg v1, a password-locked e-mail that a browser can open
// (web/msg/index.html), and the same inner payload inside EncryptTextTo for contacts.
// The format, the KDF numbers and why they are safe: docs/securemsg-design.md.
//
//	header = "ZZMSG" | 1 | mode 1 | kdf 1 | m KiB u32 | t u8 | p u8 | flags u8 | 0 |
//	         expires u32 | salt 16 | nonce 12 | ctLen u32           (52 bytes, all AAD)
//	ct     = AES-256-GCM(Argon2id(canon(pw), salt, t, m, p, 32), nonce, header, inner)
//	inner  = u32 jsonLen | JSON | attachment bytes | zero padding to MsgPaddedSize
//
// The KDF floor here (64 MiB, t = 3) is for this format ONLY: archives and text armor
// keep the Windows floor. It is safe because the password is machine-generated
// (77.5 bits) or, after an explicit override, scores >= 70 bits.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

const (
	msgMagic        = "ZZMSG"
	msgVersion      = 1
	msgModePassword = 1
	msgKDFArgon2id  = 1
	msgHeaderLen    = 52
	msgTagLen       = 16
	msgMinBucket    = 512

	// MsgFlagReply marks an answer made by the page; MsgFlagServer a blob stored on the
	// zzip-send server; MsgFlagOneRead a server blob that opens once.
	MsgFlagReply   = 1
	MsgFlagServer  = 2
	MsgFlagOneRead = 4
	// MsgFlagOwnPw marks a message locked with a password the user typed (not the
	// generated passphrase): it must use MsgOwnParams, the archives' 1 GiB floor.
	MsgFlagOwnPw  = 8
	msgFlagsKnown = MsgFlagReply | MsgFlagServer | MsgFlagOneRead | MsgFlagOwnPw

	MsgInlineMax      = 4096     // largest padded inner payload that travels in the link itself
	MsgMaxFragment    = 8000     // longer fragments are refused unread
	MsgMaxSubject     = 300      // characters
	MsgMaxBody        = 1 << 20  // bytes
	MsgMaxAttachments = 20       // files packed inside one message
	MsgMaxPacked      = 25 << 20 // attachment bytes packed inside; above: «Στείλε με link»
	MsgMaxTextInner   = 48 << 10 // mode A: the armored block must stay pasteable
	MsgMaxBlob        = SendMaxCipher
	msgMaxJSON        = 8 << 20
	msgTextPrefix     = "ZZIP-MSG/1\n"

	// MsgSendPageURL is the «Στείλε με link» page; MsgPageURL the message page beside it.
	MsgSendPageURL = "https://prantalosz-alt.github.io/zzip-send/"
	MsgPageURL     = MsgSendPageURL + "m/"
)

// MsgParams are the Argon2id parameters of one message.
type MsgParams struct {
	MemKiB uint32
	Time   uint8
	Lanes  uint8
}

var (
	// MsgDefaultParams is what Zzip writes: ~0.45 s in desktop Chromium, ~1.3–2.2 s
	// on a mid-range phone (docs/securemsg-design.md, «Argon2 timing»).
	MsgDefaultParams = MsgParams{MemKiB: 128 << 10, Time: 3, Lanes: 1}
	// MsgFloorParams is the weakest a message may use; MsgCeilParams the heaviest
	// (so a hostile link cannot make a phone allocate gigabytes).
	MsgFloorParams = MsgParams{MemKiB: 64 << 10, Time: 3, Lanes: 1}
	MsgCeilParams  = MsgParams{MemKiB: 256 << 10, Time: 8, Lanes: 1}
	// MsgOwnParams: a password the user typed is weaker than the generated 77-bit
	// passphrase, so it gets the same Argon2id cost as archives (MaxParams, 1 GiB/t4/p4).
	// Such messages must use exactly these: 1 GiB × 4 passes is already ~2–4 s on a
	// desktop, so a crafted link may not ask for more passes (a phone often cannot open
	// it at all; the composer says so).
	MsgOwnParams = MsgParams{MemKiB: 1 << 20, Time: 4, Lanes: 4}
)

var (
	ErrMsgOpen     = errors.New("Λάθος κωδικός, ή το μήνυμα αλλοιώθηκε (αντιγράφηκε όλο το link;)")
	ErrMsgCorrupt  = errors.New("Το κλειδωμένο μήνυμα είναι αλλοιωμένο ή κομμένο")
	ErrMsgVersion  = errors.New("Το μήνυμα φτιάχτηκε από νεότερη έκδοση του Zzip· ενημέρωσε το Zzip")
	ErrMsgWeakKDF  = errors.New("Το μήνυμα χρησιμοποιεί παραμέτρους κλειδώματος εκτός ορίων· δεν ανοίγει")
	ErrMsgBadLink  = errors.New("Δεν βρέθηκε link κλειδωμένου μηνύματος του Zzip (…/m/#m1.… ή …/m/#s1.…)")
	ErrMsgTooLong  = errors.New("Το μήνυμα είναι πολύ μεγάλο για να μπει ολόκληρο στο link")
	ErrMsgTooBig   = fmt.Errorf("Το μήνυμα με τα συνημμένα ξεπερνά τα %d MB", MsgMaxBlob>>20)
	ErrMsgTextBig  = errors.New("Για επαφές το μήνυμα επικολλάται ως κείμενο: τα συνημμένα πρέπει να σταλούν με link")
	ErrMsgWeakPass = errors.New("Ο κωδικός είναι αδύναμος για μήνυμα που ανοίγει και σε κινητό")
)

// Check refuses parameters outside [MsgFloorParams, MsgCeilParams].
func (p MsgParams) Check() error { return p.CheckFor(0) }

// CheckFor checks p for a message with these flags: MsgFlagOwnPw requires exactly
// MsgOwnParams.
func (p MsgParams) CheckFor(flags byte) error {
	if flags&MsgFlagOwnPw != 0 {
		if p != MsgOwnParams {
			return ErrMsgWeakKDF
		}
		return nil
	}
	if p.Lanes != 1 || p.MemKiB%1024 != 0 || p.MemKiB < MsgFloorParams.MemKiB || p.MemKiB > MsgCeilParams.MemKiB ||
		p.Time < MsgFloorParams.Time || p.Time > MsgCeilParams.Time {
		return ErrMsgWeakKDF
	}
	return nil
}

// msgSpaces: what CanonMsgPassword trims (the page trims exactly the same set).
const msgSpaces = " \t\r\n "

// msgSep: what may stand between the words of a phrase: space, tab, «-», «_», «.»,
// «·», no-break space, «–», «—» (the page uses exactly the same set).
const msgSep = ` \t\-_.\x{00B7}\x{00A0}\x{2013}\x{2014}`

// A phrase of 4+ Latin words; separators may also trail («… guppy.» from a sentence).
var msgWordsRe = regexp.MustCompile(`^[A-Za-z]+(?:[` + msgSep + `]+[A-Za-z]+){3,}[` + msgSep + `]*$`)
var msgWordSep = regexp.MustCompile(`[` + msgSep + `]+`)
var msgSixWordsRe = regexp.MustCompile(`^[a-z]+(?:-[a-z]+){5}$`)

// msgGreekKeys maps what the Greek keyboard layout (Windows, Android, iOS) types to the
// Latin key it sits on: «ωελωετ» is «velvet» typed in Greek mode. «;» is the Q key
// (and the Greek question mark, which NFC turns into «;»). Accented vowels map like
// the plain ones. The page has exactly the same table (TestMsgJSInterop).
var msgGreekKeys = map[rune]rune{
	'α': 'a', 'β': 'b', 'ψ': 'c', 'δ': 'd', 'ε': 'e', 'φ': 'f', 'γ': 'g', 'η': 'h', 'ι': 'i', 'ξ': 'j', 'κ': 'k', 'λ': 'l', 'μ': 'm',
	'ν': 'n', 'ο': 'o', 'π': 'p', ';': 'q', 'ρ': 'r', 'σ': 's', 'τ': 't', 'θ': 'u', 'ω': 'v', 'ς': 'w', 'χ': 'x', 'υ': 'y', 'ζ': 'z',
	'Α': 'a', 'Β': 'b', 'Ψ': 'c', 'Δ': 'd', 'Ε': 'e', 'Φ': 'f', 'Γ': 'g', 'Η': 'h', 'Ι': 'i', 'Ξ': 'j', 'Κ': 'k', 'Λ': 'l', 'Μ': 'm',
	'Ν': 'n', 'Ο': 'o', 'Π': 'p', 'Ρ': 'r', 'Σ': 's', 'Τ': 't', 'Θ': 'u', 'Ω': 'v', 'Χ': 'x', 'Υ': 'y', 'Ζ': 'z',
	'ά': 'a', 'έ': 'e', 'ή': 'h', 'ί': 'i', 'ό': 'o', 'ύ': 'y', 'ώ': 'v', 'ϊ': 'i', 'ϋ': 'y', 'ΐ': 'i', 'ΰ': 'y',
	'Ά': 'a', 'Έ': 'e', 'Ή': 'h', 'Ί': 'i', 'Ό': 'o', 'Ύ': 'y', 'Ώ': 'v', 'Ϊ': 'i', 'Ϋ': 'y',
}

// msgWordsCanon: a phrase of 4+ Latin words becomes lower case joined with "-".
func msgWordsCanon(pw string) string {
	if !msgWordsRe.MatchString(pw) {
		return pw
	}
	var w []string
	for _, p := range msgWordSep.Split(pw, -1) {
		if p != "" {
			w = append(w, p)
		}
	}
	return strings.ToLower(strings.Join(w, "-"))
}

// msgFromGreekKeys maps a phrase typed with the Greek layout back to Latin: only when
// it is nothing but Greek letters (and «;») between separators, and the result has
// the shape of a generated passphrase (6 words). ok = false: leave it alone.
func msgFromGreekKeys(pw string) (string, bool) {
	var sb strings.Builder
	greek := false
	for _, r := range pw {
		if l, ok := msgGreekKeys[r]; ok {
			greek = greek || r != ';'
			sb.WriteRune(l)
		} else if strings.ContainsRune(" \t-_.\u00B7\u00A0\u2013\u2014", r) {
			sb.WriteRune(r)
		} else {
			return "", false
		}
	}
	if !greek {
		return "", false
	}
	c := msgWordsCanon(sb.String())
	return c, msgSixWordsRe.MatchString(c)
}

// MsgLooksGreek: pw has Greek letters, so a failed open may be the Greek keyboard
// (the UI then says «Μήπως γράφεις με ελληνικό πληκτρολόγιο;…»).
func MsgLooksGreek(pw string) bool {
	for _, r := range pw {
		if unicode.Is(unicode.Greek, r) {
			return true
		}
	}
	return false
}

// MsgGreekKeysHint is shown when a password with Greek letters does not open a message.
const MsgGreekKeysHint = "Μήπως γράφεις με ελληνικό πληκτρολόγιο; Ο κωδικός είναι με λατινικά."

// CanonMsgPassword is what the KDF gets: trimmed, NFC; a phrase of 4+ Latin words
// (separated by msgSep, which may also trail; any case) becomes lower case joined with
// "-", so a passphrase typed on a phone («Abacus dried …») still opens; a 6-word
// phrase typed with the Greek layout («ωελωετ-θνςινδ-…») is mapped back first.
func CanonMsgPassword(pw string) string {
	pw = norm.NFC.String(strings.Trim(pw, msgSpaces))
	if c, ok := msgFromGreekKeys(pw); ok {
		return c
	}
	return msgWordsCanon(pw)
}

// MsgPasswordOK checks a password for a new message. own = the user chose to type
// their own (after the warning): it must score StrengthBits >= MinStrengthBits.
// Otherwise it must be a generated passphrase (exactly 6 words of the list).
func MsgPasswordOK(pw string, own bool) error {
	c := CanonMsgPassword(pw)
	if !own {
		if isGeneratedShape(c) {
			return nil
		}
		return errors.New("Χρησιμοποίησε τον κωδικό που φτιάχνει το Zzip, ή διάλεξε «Θα γράψω δικό μου κωδικό»")
	}
	if b := StrengthBits(c); b < MinStrengthBits {
		return fmt.Errorf("%w %s", ErrMsgWeakPass, msgf("(~%.0f bit· χρειάζονται τουλάχιστον %d). Προτίμησε τον κωδικό που φτιάχνει το Zzip", b, MinStrengthBits))
	}
	return nil
}

// MsgKey derives the AES-256 key of a message.
func MsgKey(password string, salt []byte, p MsgParams) []byte {
	pw := []byte(CanonMsgPassword(password))
	defer clear(pw)
	return argon2.IDKey(pw, salt, uint32(p.Time), p.MemKiB, p.Lanes, 32)
}

// MsgPaddedSize is the bucket an inner payload of n bytes is padded to: 512, then
// powers of two up to 1 MiB, then whole MiB.
func MsgPaddedSize(n int) int {
	if n <= msgMinBucket {
		return msgMinBucket
	}
	if n <= 1<<20 {
		p := msgMinBucket
		for p < n {
			p <<= 1
		}
		return p
	}
	return (n + 1<<20 - 1) >> 20 << 20
}

// ---------- the inner payload ----------

// MsgAttachment is a file packed inside a message.
type MsgAttachment struct {
	Name string
	Data []byte
}

// MsgFilesLink is a «Στείλε με link» link carried inside the message (attachments too
// big to pack): it is as secret as the text.
type MsgFilesLink struct {
	URL     string
	Files   []SendFile
	Expires time.Time
}

// MsgContent is what a message says.
type MsgContent struct {
	Subject     string
	Body        string
	Thread      [16]byte // the same in a message and its replies
	Time        time.Time
	Attachments []MsgAttachment
	Link        *MsgFilesLink
}

type msgJSON struct {
	V  int          `json:"v"`
	TH string       `json:"th"`
	TS int64        `json:"ts"`
	S  string       `json:"s,omitempty"`
	B  string       `json:"b"`
	A  []msgJSONAtt `json:"a,omitempty"`
	L  *msgJSONLink `json:"l,omitempty"`
}

type msgJSONAtt struct {
	N string `json:"n"`
	Z int64  `json:"z"`
}

type msgJSONLink struct {
	U string     `json:"u"`
	F []SendFile `json:"f,omitempty"`
	E int64      `json:"e,omitempty"`
}

var msgSendLinkRe = regexp.MustCompile(`^` + regexp.QuoteMeta(MsgSendPageURL) + `#[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{43}$`)

// NewMsgThread returns a fresh thread id.
func NewMsgThread() ([16]byte, error) {
	var t [16]byte
	_, err := rand.Read(t[:])
	return t, err
}

// MsgPackedSize is the sum of the attachments' sizes.
func MsgPackedSize(c MsgContent) int64 {
	var n int64
	for _, a := range c.Attachments {
		n += int64(len(a.Data))
	}
	return n
}

func checkMsgContent(c MsgContent) error {
	if !utf8.ValidString(c.Subject) || !utf8.ValidString(c.Body) {
		return errors.New("Το κείμενο δεν είναι έγκυρο UTF-8")
	}
	if utf8.RuneCountInString(c.Subject) > MsgMaxSubject {
		return errors.New(msgf("Το θέμα είναι πολύ μεγάλο (μέχρι %d χαρακτήρες)", MsgMaxSubject))
	}
	if len(c.Body) > MsgMaxBody {
		return errors.New(msgf("Το κείμενο είναι πολύ μεγάλο (μέχρι %d MB)", MsgMaxBody>>20))
	}
	if len(c.Attachments) > MsgMaxAttachments {
		return errors.New(msgf("Μέχρι %d συνημμένα σε ένα μήνυμα", MsgMaxAttachments))
	}
	if MsgPackedSize(c) > MsgMaxPacked {
		return errors.New(msgf("Τα συνημμένα ξεπερνούν τα %d MB που χωρούν μέσα στο μήνυμα", MsgMaxPacked>>20))
	}
	if c.Link != nil && !msgSendLinkRe.MatchString(c.Link.URL) {
		return errors.New("Μη έγκυρο link συνημμένων")
	}
	return nil
}

// encodeMsgInner builds the padded inner payload.
func encodeMsgInner(c MsgContent) ([]byte, error) {
	if err := checkMsgContent(c); err != nil {
		return nil, err
	}
	j := msgJSON{V: 1, TH: base64.RawURLEncoding.EncodeToString(c.Thread[:]), TS: c.Time.Unix(), S: c.Subject, B: c.Body}
	if c.Time.IsZero() {
		j.TS = 0
	}
	for _, a := range c.Attachments {
		j.A = append(j.A, msgJSONAtt{N: SafeSendName(a.Name, sendKindFile), Z: int64(len(a.Data))})
	}
	if c.Link != nil {
		j.L = &msgJSONLink{U: c.Link.URL, F: c.Link.Files}
		if !c.Link.Expires.IsZero() {
			j.L.E = c.Link.Expires.Unix()
		}
	}
	var jb bytes.Buffer
	enc := json.NewEncoder(&jb)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(j); err != nil {
		return nil, err
	}
	js := bytes.TrimRight(jb.Bytes(), "\n")
	defer clear(jb.Bytes()[:jb.Cap()])
	n := 4 + len(js) + int(MsgPackedSize(c))
	if n > MsgMaxBlob {
		return nil, ErrMsgTooBig
	}
	out := make([]byte, 4, MsgPaddedSize(n))
	binary.BigEndian.PutUint32(out, uint32(len(js)))
	out = append(out, js...)
	for _, a := range c.Attachments {
		out = append(out, a.Data...)
	}
	return out[:cap(out)], nil // the rest is zero
}

// msgCleanSubject makes the (sender-chosen) subject safe to show on one line, with the
// test of SafeSendName (invisibleRune): line breaks and other control characters become
// a space; bidi overrides/isolates, zero-width and other format or private-use
// characters become "_", so «‮gpj.exe» cannot pose as something else.
func msgCleanSubject(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case invisibleRune(r):
			return '_'
		}
		return r
	}, strings.ToValidUTF8(s, "_"))
}

// decodeMsgInner parses an inner payload (strictly: sizes add up, padding is zero).
func decodeMsgInner(b []byte) (MsgContent, error) {
	var c MsgContent
	if len(b) < 4 {
		return c, ErrMsgCorrupt
	}
	jl := int(binary.BigEndian.Uint32(b))
	if jl < 2 || jl > msgMaxJSON || jl > len(b)-4 {
		return c, ErrMsgCorrupt
	}
	var j msgJSON
	if err := json.Unmarshal(b[4:4+jl], &j); err != nil || j.V != 1 {
		if err == nil && j.V > 1 {
			return c, ErrMsgVersion
		}
		return c, ErrMsgCorrupt
	}
	th, err := base64.RawURLEncoding.DecodeString(j.TH)
	if err != nil || len(th) != 16 {
		return c, ErrMsgCorrupt
	}
	copy(c.Thread[:], th)
	if utf8.RuneCountInString(j.S) > MsgMaxSubject || len(j.B) > MsgMaxBody || len(j.A) > MsgMaxAttachments || j.TS < 0 {
		return c, ErrMsgCorrupt
	}
	c.Subject, c.Body = msgCleanSubject(j.S), j.B
	if j.TS > 0 {
		c.Time = time.Unix(j.TS, 0)
	}
	rest := b[4+jl:]
	var sum int64
	for _, a := range j.A {
		if a.Z < 0 || a.Z > MsgMaxPacked {
			return c, ErrMsgCorrupt
		}
		sum += a.Z
	}
	if sum > MsgMaxPacked || sum > int64(len(rest)) {
		return c, ErrMsgCorrupt
	}
	for _, x := range rest[sum:] {
		if x != 0 {
			return c, ErrMsgCorrupt
		}
	}
	for _, a := range j.A {
		c.Attachments = append(c.Attachments, MsgAttachment{Name: SafeSendName(a.N, sendKindFile), Data: bytes.Clone(rest[:a.Z])})
		rest = rest[a.Z:]
	}
	if j.L != nil {
		if !msgSendLinkRe.MatchString(j.L.U) || len(j.L.F) > 1000 {
			return c, ErrMsgCorrupt
		}
		c.Link = &MsgFilesLink{URL: j.L.U, Files: j.L.F}
		for i := range c.Link.Files {
			c.Link.Files[i].Name = SafeSendName(c.Link.Files[i].Name, sendKindFile)
		}
		if j.L.E > 0 {
			c.Link.Expires = time.Unix(j.L.E, 0)
		}
	}
	return c, nil
}

// MsgFitsInline reports whether c, locked with a password, travels inside the link
// (its padded payload is at most MsgInlineMax); err: c is not a valid message.
func MsgFitsInline(c MsgContent) (bool, error) {
	inner, err := encodeMsgInner(c)
	defer clear(inner)
	return err == nil && len(inner) <= MsgInlineMax, err
}

// Wipe zeroes the attachments' bytes (strings cannot be wiped in Go).
func (c *MsgContent) Wipe() {
	for i := range c.Attachments {
		clear(c.Attachments[i].Data)
	}
	c.Attachments = nil
	c.Body, c.Subject = "", ""
}

// ---------- mode B: password ----------

// MsgHeader is the authenticated, unencrypted part of a blob.
type MsgHeader struct {
	Params  MsgParams
	Flags   byte
	Expires time.Time // zero: none
	Salt    []byte
	Nonce   []byte
	CTLen   int
}

func (h MsgHeader) Reply() bool   { return h.Flags&MsgFlagReply != 0 }
func (h MsgHeader) Server() bool  { return h.Flags&MsgFlagServer != 0 }
func (h MsgHeader) OneRead() bool { return h.Flags&MsgFlagOneRead != 0 }
func (h MsgHeader) OwnPw() bool   { return h.Flags&MsgFlagOwnPw != 0 }

// MsgSealParams: what a new message uses for this password choice.
func MsgSealParams(own bool) (MsgParams, byte) {
	if own {
		return MsgOwnParams, MsgFlagOwnPw
	}
	return MsgDefaultParams, 0
}

func checkMsgFlags(flags byte, expires uint32) error {
	if flags&^msgFlagsKnown != 0 {
		return ErrMsgCorrupt
	}
	server := flags&MsgFlagServer != 0
	if (flags&MsgFlagOneRead != 0 || expires != 0) && !server {
		return ErrMsgCorrupt
	}
	if server && flags&MsgFlagReply != 0 { // replies are always inline
		return ErrMsgCorrupt
	}
	return nil
}

// ParseMsgHeader checks a blob's header and size without any KDF work.
func ParseMsgHeader(blob []byte) (MsgHeader, error) {
	var h MsgHeader
	if len(blob) < msgHeaderLen || string(blob[:5]) != msgMagic {
		return h, ErrMsgCorrupt
	}
	if blob[5] != msgVersion {
		return h, ErrMsgVersion
	}
	if blob[6] != msgModePassword || blob[7] != msgKDFArgon2id || blob[15] != 0 {
		return h, ErrMsgVersion
	}
	h.Params = MsgParams{MemKiB: binary.BigEndian.Uint32(blob[8:]), Time: blob[12], Lanes: blob[13]}
	h.Flags = blob[14]
	exp := binary.BigEndian.Uint32(blob[16:])
	if err := checkMsgFlags(h.Flags, exp); err != nil {
		return h, err
	}
	if err := h.Params.CheckFor(h.Flags); err != nil {
		return h, err
	}
	if exp != 0 {
		h.Expires = time.Unix(int64(exp), 0)
	}
	h.Salt, h.Nonce = blob[20:36], blob[36:48]
	h.CTLen = int(binary.BigEndian.Uint32(blob[48:]))
	inner := h.CTLen - msgTagLen
	if h.CTLen > MsgMaxBlob-msgHeaderLen || inner < msgMinBucket || MsgPaddedSize(inner) != inner || len(blob) != msgHeaderLen+h.CTLen {
		return h, ErrMsgCorrupt
	}
	return h, nil
}

func msgAEAD(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// SealMsg locks c with a password. flags: MsgFlagServer (and MsgFlagOneRead) for a
// blob that will be uploaded; expires is then the sender's chosen expiry.
func SealMsg(c MsgContent, password string, p MsgParams, flags byte, expires time.Time) ([]byte, error) {
	if err := p.CheckFor(flags); err != nil {
		return nil, err
	}
	var exp uint32
	if !expires.IsZero() {
		exp = uint32(expires.Unix())
	}
	if err := checkMsgFlags(flags, exp); err != nil {
		return nil, errors.New("μη έγκυρος συνδυασμός επιλογών μηνύματος")
	}
	if CanonMsgPassword(password) == "" {
		return nil, errors.New("Χρειάζεται κωδικός")
	}
	// the core enforces what the composer asks: a generated passphrase, or (MsgFlagOwnPw)
	// a typed password of at least MinStrengthBits
	if err := MsgPasswordOK(password, flags&MsgFlagOwnPw != 0); err != nil {
		return nil, err
	}
	inner, err := encodeMsgInner(c)
	if err != nil {
		return nil, err
	}
	defer clear(inner)
	if msgHeaderLen+len(inner)+msgTagLen > MsgMaxBlob {
		return nil, ErrMsgTooBig
	}
	hdr := make([]byte, msgHeaderLen, msgHeaderLen+len(inner)+msgTagLen)
	copy(hdr, msgMagic)
	hdr[5], hdr[6], hdr[7] = msgVersion, msgModePassword, msgKDFArgon2id
	binary.BigEndian.PutUint32(hdr[8:], p.MemKiB)
	hdr[12], hdr[13], hdr[14] = p.Time, p.Lanes, flags
	binary.BigEndian.PutUint32(hdr[16:], exp)
	if _, err := rand.Read(hdr[20:48]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(hdr[48:], uint32(len(inner)+msgTagLen))
	key := MsgKey(password, hdr[20:36], p)
	defer clear(key)
	aead, err := msgAEAD(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(hdr, hdr[36:48], inner, hdr[:msgHeaderLen]), nil
}

// OpenMsg decrypts a blob with a password.
func OpenMsg(blob []byte, password string) (MsgContent, MsgHeader, error) {
	h, err := ParseMsgHeader(blob)
	if err != nil {
		return MsgContent{}, h, err
	}
	key := MsgKey(password, h.Salt, h.Params)
	defer clear(key)
	return openMsgKey(blob, h, key)
}

func openMsgKey(blob []byte, h MsgHeader, key []byte) (MsgContent, MsgHeader, error) {
	aead, err := msgAEAD(key)
	if err != nil {
		return MsgContent{}, h, err
	}
	inner, err := aead.Open(nil, h.Nonce, blob[msgHeaderLen:], blob[:msgHeaderLen])
	if err != nil {
		return MsgContent{}, h, ErrMsgOpen
	}
	defer clear(inner)
	c, err := decodeMsgInner(inner)
	return c, h, err
}

// ---------- links ----------

// MsgInlineLink is page#m1.<blob>: the message travels in the link (no server). It
// fails with ErrMsgTooLong when the padded payload is above MsgInlineMax.
func MsgInlineLink(page string, blob []byte) (string, error) {
	h, err := ParseMsgHeader(blob)
	if err != nil {
		return "", err
	}
	if h.Server() || h.CTLen-msgTagLen > MsgInlineMax {
		return "", ErrMsgTooLong
	}
	return page + "#m1." + base64.RawURLEncoding.EncodeToString(blob), nil
}

// MsgServerLink is page#s1.<id> for a blob uploaded with SendUpload.
func MsgServerLink(page, id string) string { return page + "#s1." + id }

// MsgLinkRef is a parsed message link: Blob (inline) or ID (server).
type MsgLinkRef struct {
	Blob []byte
	ID   string
}

// MsgMaxPaste is the most text ParseMsgLink reads (a link, or a whole pasted e-mail):
// an inline link is at most MsgMaxFragment characters, so 1 MiB leaves ample room for
// the mail around it while keeping the regexes and replacers bounded.
const MsgMaxPaste = 1 << 20

// ErrMsgPasteBig: the pasted text is larger than MsgMaxPaste.
var ErrMsgPasteBig = errors.New("Το κείμενο που επικολλήθηκε είναι πολύ μεγάλο· επικόλλησε μόνο το link του μηνύματος")

var msgLinkStart = regexp.MustCompile(`#(m1|s1)\.`)

// msgSafeLinkRe: an Outlook «Safe Links» wrapper (…safelinks.protection.outlook.com/?url=…).
var msgSafeLinkRe = regexp.MustCompile(`(?i)https?://[a-z0-9.-]*safelinks\.protection\.outlook\.com/[^\s"'<>]*`)

// msgQP undoes what quoted-printable mail leaves in a pasted source: «=» soft line
// breaks and «=3D». (A message link has no «=» of its own.)
var msgQP = strings.NewReplacer("=\r\n", "", "=\n", "", "=3D", "=", "=3d", "=")

// msgUnwrapLinks undoes mail programs' wrapping of a pasted text: quoted-printable,
// then each Outlook Safe Links URL is replaced by its decoded url= parameter (%23 → #).
func msgUnwrapLinks(s string) string {
	if len(s) > MsgMaxPaste {
		return s
	}
	s = msgQP.Replace(s)
	return msgSafeLinkRe.ReplaceAllStringFunc(s, func(w string) string {
		u, err := url.Parse(w)
		if err != nil {
			return w
		}
		if inner := u.Query().Get("url"); inner != "" {
			return inner
		}
		return w
	})
}

// ParseMsgLink finds a message link in s (a link, or a whole pasted e-mail). An inline
// link may have been broken over lines or quoted («> ») by a mail program: the blob's
// own header says how long it is, so exactly that many base64url characters are taken,
// skipping white space and «>». Outlook Safe Links and quoted-printable are undone
// first (msgUnwrapLinks).
func ParseMsgLink(s string) (MsgLinkRef, error) {
	var r MsgLinkRef
	if len(s) > MsgMaxPaste { // before any replace or regex: a huge paste costs nothing
		return r, ErrMsgPasteBig
	}
	s = msgUnwrapLinks(s)
	loc := msgLinkStart.FindStringSubmatchIndex(s)
	if loc == nil {
		return r, ErrMsgBadLink
	}
	rest := s[loc[1]:]
	if s[loc[2]:loc[3]] == "s1" {
		if len(rest) < 16 || !sendIDRe.MatchString(rest[:16]) || (len(rest) > 16 && b64urlChar(rest[16])) {
			return r, ErrMsgBadLink
		}
		r.ID = rest[:16]
		return r, nil
	}
	take := func(n int) (string, bool) {
		var sb strings.Builder
		for i := 0; i < len(rest) && sb.Len() < n; i++ {
			switch c := rest[i]; {
			case b64urlChar(c):
				sb.WriteByte(c)
			case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '>':
			default:
				return sb.String(), sb.Len() == n
			}
		}
		return sb.String(), sb.Len() == n
	}
	head, ok := take(70) // 52 bytes
	if !ok {
		return r, ErrMsgBadLink
	}
	full, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil || len(full) < msgHeaderLen {
		return r, ErrMsgBadLink
	}
	total := msgHeaderLen + int(binary.BigEndian.Uint32(full[48:]))
	chars := (total*8 + 5) / 6
	if total > MsgInlineMax+msgHeaderLen+msgTagLen || chars > MsgMaxFragment {
		return r, ErrMsgTooLong
	}
	all, ok := take(chars)
	if !ok {
		return r, ErrMsgCorrupt
	}
	blob, err := base64.RawURLEncoding.DecodeString(all)
	if err != nil {
		return r, ErrMsgCorrupt
	}
	h, err := ParseMsgHeader(blob)
	if err != nil {
		return r, err
	}
	if h.Server() { // a server object pasted as an inline link
		return r, ErrMsgCorrupt
	}
	r.Blob = blob
	return r, nil
}

func b64urlChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// ---------- mode A: contacts ----------

// SealMsgTo locks c for contacts with EncryptTextTo (v4 hybrid PQ when every
// recipient has a signed ML-KEM key). The result is the usual armored block.
func SealMsgTo(c MsgContent, recipients [][]byte, sender *Identity) (string, error) {
	inner, err := encodeMsgInner(c)
	if err != nil {
		return "", err
	}
	defer clear(inner)
	if len(inner) > MsgMaxTextInner {
		return "", ErrMsgTextBig
	}
	return EncryptTextTo(msgTextPrefix+string(inner), recipients, sender)
}

// MsgFromText recognises a decrypted text (DecryptTextShared) that is a message made
// by SealMsgTo. ok = false: an ordinary text.
func MsgFromText(text string) (c MsgContent, ok bool, err error) {
	if !strings.HasPrefix(text, msgTextPrefix) {
		return c, false, nil
	}
	c, err = decodeMsgInner([]byte(text[len(msgTextPrefix):]))
	return c, true, err
}

// ---------- server mode ----------

// MsgUpload stores a server-held blob (SealMsg with MsgFlagServer) through the
// zzip-send flow; the link is MsgServerLink(page, l.ID).
func (c *SendClient) MsgUpload(ctx context.Context, blob []byte, expiresIn time.Duration, maxOpens int, prog Progress) (SendLink, error) {
	h, err := ParseMsgHeader(blob)
	if err != nil {
		return SendLink{}, err
	}
	if !h.Server() {
		return SendLink{}, errors.New("μόνο μηνύματα για τον διακομιστή")
	}
	return c.SendUpload(ctx, blob, nil, expiresIn, maxOpens, prog)
}

// MsgDownload fetches a server-held message: it uses one open of the link.
func (c *SendClient) MsgDownload(ctx context.Context, id string) ([]byte, error) {
	if !sendIDRe.MatchString(id) {
		return nil, ErrMsgBadLink
	}
	var res struct {
		URL  string `json:"url"`
		Size int64  `json:"size"`
	}
	if err := c.do(ctx, http.MethodGet, c.fn("download?id="+id), nil, 0, "", &res, 0); err != nil {
		return nil, err
	}
	if res.Size < msgHeaderLen || res.Size > MsgMaxBlob || !c.ownsURL(res.URL, "/storage/v1/object/sign/zzip-send/"+id) {
		return nil, errors.New("Μη αναμενόμενη απάντηση από τον διακομιστή")
	}
	buf := bytes.NewBuffer(make([]byte, 0, res.Size))
	if err := c.do(ctx, http.MethodGet, res.URL, nil, 0, "", buf, res.Size); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	h, err := ParseMsgHeader(b)
	if err != nil {
		return nil, err
	}
	if !h.Server() {
		return nil, ErrMsgCorrupt
	}
	return b, nil
}
