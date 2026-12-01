package core

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

const (
	armorBegin = "-----BEGIN ZZIP MESSAGE-----"
	armorEnd   = "-----END ZZIP MESSAGE-----"
)

// maxTextLen is the most a locked text message may hold once decrypted (64 MiB; tests
// lower it). A larger one is refused whole.
var maxTextLen int64 = 64 << 20

// ErrTextTooBig: the decrypted message is larger than maxTextLen.
var ErrTextTooBig = errors.New("Το κλειδωμένο μήνυμα είναι πολύ μεγάλο· δεν ανοίγει")

// EncryptText locks a message and returns it as plain text that can be pasted into an
// email or chat. It uses the same format as files (Argon2id + XChaCha20-Poly1305).
func EncryptText(message, password string, p Params) (string, error) {
	if err := CheckNewPassword(password); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, password, p)
	if err != nil {
		return "", err
	}
	return sealText(&buf, w, message)
}

// EncryptTextTo locks a message for contacts (their public keys), signed by sender.
// No password travels: only the chosen people (and the sender, who is always added
// so they can read what they sent) can open it, and they see who wrote it.
func EncryptTextTo(message string, recipients [][]byte, sender *Identity) (string, error) {
	if sender == nil {
		return "", errors.New("χρειάζεται η ταυτότητά σου")
	}
	var buf bytes.Buffer
	w, err := NewEncryptWriterTo(&buf, append(append([][]byte{}, recipients...), sender.Public()), sender)
	if err != nil {
		return "", err
	}
	return sealText(&buf, w, message)
}

// sealText writes the padded message to w and armors what was written to buf.
func sealText(buf *bytes.Buffer, w io.WriteCloser, message string) (string, error) {
	// hide the exact length: 4-byte length, the text, zero padding up to a multiple of 256
	body := make([]byte, 4, 4+len(message)+256)
	binary.BigEndian.PutUint32(body, uint32(len(message)))
	body = append(body, message...)
	body = append(body, make([]byte, 256-len(body)%256)...)
	_, err := w.Write(body)
	clear(body)
	if err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	enc := base64.StdEncoding.EncodeToString(buf.Bytes())
	var out strings.Builder
	out.WriteString(armorBegin + "\r\n")
	for len(enc) > 64 {
		out.WriteString(enc[:64] + "\r\n")
		enc = enc[64:]
	}
	out.WriteString(enc + "\r\n" + armorEnd + "\r\n")
	return out.String(), nil
}

// DecryptText reverses EncryptText. Mail programs may add spaces, quotes (">") or
// line breaks around the block; they are ignored.
func DecryptText(armored, password string) (string, error) {
	if !passwordOnly(password) { // these formats never open with an identity
		return "", ErrWrongPassword
	}
	raw, err := unarmor(armored)
	if err != nil {
		return "", err
	}
	return openText(raw, password)
}

// TextIsShared reports whether a pasted block was locked for contacts (it opens
// with the user's identity) rather than with a password.
func TextIsShared(armored string) bool {
	raw, err := unarmor(armored)
	if err != nil {
		return false
	}
	h, err := readHeader(bytes.NewReader(raw))
	return err == nil && h.shared()
}

// DecryptTextShared opens a block locked with EncryptTextTo using the unlocked
// identity, and returns the sender's signing key. The whole message is read to its end,
// so the sender's signature is checked before anything is returned; a message larger
// than maxTextLen is refused (ErrTextTooBig), never returned cut and unverified.
func DecryptTextShared(armored string) (msg string, signer []byte, err error) {
	raw, err := unarmor(armored)
	if err != nil {
		return "", nil, err
	}
	h, err := readHeader(bytes.NewReader(raw))
	if err != nil {
		return "", nil, err
	}
	if !h.shared() {
		return "", nil, ErrNeedsPassword
	}
	signer = append([]byte{}, h.signer...)
	msg, err = openText(raw, SignerKey(signer))
	if err != nil {
		return "", nil, err
	}
	return msg, signer, nil
}

func unarmor(armored string) ([]byte, error) {
	i := strings.Index(armored, armorBegin)
	j := -1
	if i >= 0 {
		if k := strings.Index(armored[i+len(armorBegin):], armorEnd); k >= 0 {
			j = i + len(armorBegin) + k
		}
	}
	if i < 0 || j < 0 {
		return nil, errors.New("Δεν βρέθηκε κλειδωμένο μήνυμα Zzip στο κείμενο")
	}
	body := armored[i+len(armorBegin) : j]
	clean := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
			return r
		}
		return -1
	}, body)
	raw, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, ErrCorrupt
	}
	return raw, nil
}

func openText(raw []byte, password string) (string, error) {
	r, err := NewDecryptReader(bytes.NewReader(raw), password)
	if err != nil {
		return "", err
	}
	// read one byte past the limit: a longer message is refused whole, never cut. A cut
	// read would stop before the end, where the sender's signature is checked.
	msg, err := io.ReadAll(io.LimitReader(r, maxTextLen+1))
	defer clear(msg)
	if err != nil {
		return "", err
	}
	if int64(len(msg)) > maxTextLen {
		return "", ErrTextTooBig
	}
	if len(msg) < 4 || int(binary.BigEndian.Uint32(msg)) > len(msg)-4 {
		return "", ErrCorrupt
	}
	return string(msg[4 : 4+binary.BigEndian.Uint32(msg)]), nil
}
