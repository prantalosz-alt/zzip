package core

import (
	"bytes"
	"crypto/cipher"
	"io"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// Forensics: after a stream is read to the end (or abandoned) the decrypted chunk
// buffer and the key inside the cipher are zero; after Close the writer's are too.
func TestStreamBuffersAndKeysWiped(t *testing.T) {
	const pwd = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ψω"
	secret := bytes.Repeat([]byte("ΑΠΟΡΡΗΤΟ "), 5000)
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, pwd, fast)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(secret)
	ew := w.(*encWriter)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if !allZero(ew.buf[:cap(ew.buf)]) || !aeadZero(t, ew.aead) {
		t.Fatal("writer buffer or key not wiped")
	}
	r, err := NewDecryptReader(bytes.NewReader(buf.Bytes()), pwd)
	if err != nil {
		t.Fatal(err)
	}
	d := r.(*decReader)
	plain := d.plain
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal(err)
	}
	if !allZero(plain[:cap(plain)]) || !aeadZero(t, d.aead) || d.plain != nil {
		t.Fatal("reader buffer or key not wiped")
	}
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("read after the end:", err)
	}
	// a borrowed cipher (the password vault's) is never wiped
	h, _ := newHeader(fast)
	a, _ := newAEAD(pwd, h)
	bw, _ := startWriter(&bytes.Buffer{}, h, a)
	bw.Close()
	if aeadZero(t, a) {
		t.Fatal("borrowed cipher wiped")
	}
	// copyWipe clears its buffer and ignores ReaderFrom/WriterTo
	var out bytes.Buffer
	if n, err := copyWipe(&out, bytes.NewReader(secret)); err != nil || n != int64(len(secret)) || !bytes.Equal(out.Bytes(), secret) {
		t.Fatal("copyWipe", n, err)
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// aeadZero: the 32-byte key inside an XChaCha20-Poly1305 object is all zero.
func aeadZero(t *testing.T, a any) bool {
	t.Helper()
	zero, _ := chacha20poly1305.NewX(make([]byte, 32))
	c, ok := a.(cipher.AEAD)
	if !ok {
		t.Fatal("not a cipher")
	}
	n := make([]byte, 24)
	return bytes.Equal(c.Seal(nil, n, []byte("x"), nil), zero.Seal(nil, n, []byte("x"), nil))
}
