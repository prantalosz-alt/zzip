package main

// «Ξεκλείδωμα με Windows Hello» (opt-in, Settings → Συνεδρία).
//
// The session passwords are sealed to an RSA key that lives in the Microsoft Passport
// key storage provider (the TPM, behind Windows Hello). Sealing needs only the PUBLIC
// key, so Zzip can re-seal silently when the session gains a password; opening needs
// the private key, which Windows releases only after a Hello gesture (PIN, fingerprint,
// face) and with the TPM's own limit on wrong PINs. The files themselves are unchanged:
// still encrypted with the passwords and Argon2id; Hello only replaces typing them on
// this one computer and this one Windows account. Without Hello the passwords still work.
//
// Blob format (stored in the HelloBlob setting, base64):
//
//	"ZH1" | u16 len(wrapped) | wrapped (RSA-OAEP-SHA256 of a 32-byte data key)
//	      | 24-byte nonce | XChaCha20-Poly1305(data key, nonce, packed, ad = "zzip-hello-v1")
//
// packed = u8 count | count × (u16 len | password bytes)

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	helloMagic   = "ZH1"
	helloAD      = "zzip-hello-v1"
	helloMaxPws  = 8 // = the session limit
	helloMinBits = 2048
)

// helloNote is the explanation under the option in Settings.
const helloNote = "Μόνο σε αυτόν τον υπολογιστή και σε αυτόν τον λογαριασμό. Οι κωδικοί της συνεδρίας σφραγίζονται με κλειδί μέσα στο τσιπ ασφαλείας (TPM) και ανοίγουν μόνο με το PIN ή το δαχτυλικό σου· τα Windows μπλοκάρουν τα πολλά λάθος PIN. Τα αρχεία μένουν κρυπτογραφημένα με τον κωδικό σου, που δουλεύει πάντα. Για να το ενεργοποιήσεις, ξεκίνα πρώτα μια συνεδρία."

const helloBlobMsg = "τα στοιχεία του Windows Hello είναι κατεστραμμένα· απενεργοποίησέ το και ενεργοποίησέ το ξανά"

var errHelloBlob = errors.New(helloBlobMsg) // shown through errText

// helloPack serialises the session passwords.
func helloPack(pws []string) ([]byte, error) {
	if len(pws) == 0 || len(pws) > helloMaxPws {
		return nil, errHelloBlob
	}
	b := []byte{byte(len(pws))}
	for _, p := range pws {
		if len(p) == 0 || len(p) > 0xffff {
			return nil, errHelloBlob
		}
		b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
		b = append(b, p...)
	}
	return b, nil
}

func helloUnpack(b []byte) ([]string, error) {
	if len(b) < 1 {
		return nil, errHelloBlob
	}
	n := int(b[0])
	if n == 0 || n > helloMaxPws {
		return nil, errHelloBlob
	}
	b = b[1:]
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if len(b) < 2 {
			return nil, errHelloBlob
		}
		l := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		if l == 0 || len(b) < l {
			return nil, errHelloBlob
		}
		out = append(out, string(b[:l]))
		b = b[l:]
	}
	if len(b) != 0 {
		return nil, errHelloBlob
	}
	return out, nil
}

// helloSeal seals pws to pub. No secret is needed, so it never shows a Hello prompt.
func helloSeal(pub *rsa.PublicKey, pws []string) ([]byte, error) {
	if pub == nil || pub.N.BitLen() < helloMinBits {
		return nil, errHelloBlob
	}
	packed, err := helloPack(pws)
	if err != nil {
		return nil, err
	}
	defer clear(packed)
	dk := make([]byte, chacha20poly1305.KeySize)
	defer clear(dk)
	if _, err := rand.Read(dk); err != nil {
		return nil, err
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dk, nil)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(dk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(helloMagic), 0, 0)
	binary.BigEndian.PutUint16(out[len(helloMagic):], uint16(len(wrapped)))
	out = append(out, wrapped...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, packed, []byte(helloAD)), nil
}

// helloOpen opens a blob; unwrap is the private-key RSA-OAEP-SHA256 decryption (on
// Windows: NCryptDecrypt, which shows the Hello prompt).
func helloOpen(blob []byte, unwrap func([]byte) ([]byte, error)) ([]string, error) {
	m := len(helloMagic)
	if len(blob) < m+2 || string(blob[:m]) != helloMagic {
		return nil, errHelloBlob
	}
	wl := int(binary.BigEndian.Uint16(blob[m:]))
	rest := blob[m+2:]
	if wl == 0 || len(rest) < wl+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errHelloBlob
	}
	dk, err := unwrap(rest[:wl])
	if err != nil {
		return nil, err
	}
	defer clear(dk)
	if len(dk) != chacha20poly1305.KeySize {
		return nil, errHelloBlob
	}
	aead, err := chacha20poly1305.NewX(dk)
	if err != nil {
		return nil, err
	}
	nonce := rest[wl : wl+chacha20poly1305.NonceSizeX]
	packed, err := aead.Open(nil, nonce, rest[wl+chacha20poly1305.NonceSizeX:], []byte(helloAD))
	if err != nil {
		return nil, errHelloBlob
	}
	defer clear(packed)
	return helloUnpack(packed)
}

// parseRSAPublicBlob reads a BCRYPT_RSAPUBLIC_BLOB (NCryptExportKey "RSAPUBLICBLOB"):
// magic "RSA1" | bits | cbPublicExp | cbModulus | cbPrime1 | cbPrime2 (u32 little-endian)
// | exponent | modulus (big-endian).
func parseRSAPublicBlob(b []byte) (*rsa.PublicKey, error) {
	if len(b) < 24 || binary.LittleEndian.Uint32(b) != 0x31415352 {
		return nil, errHelloBlob
	}
	bits := binary.LittleEndian.Uint32(b[4:])
	ce := binary.LittleEndian.Uint32(b[8:])
	cm := binary.LittleEndian.Uint32(b[12:])
	if ce == 0 || ce > 8 || cm == 0 || cm > 1024 || uint64(len(b)) != 24+uint64(ce)+uint64(cm) {
		return nil, errHelloBlob
	}
	e := new(big.Int).SetBytes(b[24 : 24+ce])
	n := new(big.Int).SetBytes(b[24+ce:])
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
		return nil, errHelloBlob
	}
	if n.BitLen() < helloMinBits || uint32(n.BitLen()) > bits {
		return nil, errHelloBlob
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}
