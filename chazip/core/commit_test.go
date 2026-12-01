package core

import (
	"bytes"
	"io"
	"testing"
)

const commitPW = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ωχ-commit-test"

// TestCommitRoundTrip: a v6 (committed) archive encrypts and decrypts normally.
func TestCommitRoundTrip(t *testing.T) {
	msg := bytes.Repeat([]byte("committed payload "), 5000)
	var buf bytes.Buffer
	p := fast
	p.Commit = true
	w, err := NewEncryptWriter(&buf, commitPW, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(msg); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// header carries version 6
	if buf.Bytes()[4] != VersionCommitted {
		t.Fatalf("version = %d, want %d", buf.Bytes()[4], VersionCommitted)
	}
	r, err := NewDecryptReader(bytes.NewReader(buf.Bytes()), commitPW)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("round trip mismatch")
	}
}

// TestCommitWrongPassword: the wrong password is caught by the commitment, as ErrWrongPassword.
func TestCommitWrongPassword(t *testing.T) {
	var buf bytes.Buffer
	p := fast
	p.Commit = true
	w, _ := NewEncryptWriter(&buf, commitPW, p)
	w.Write([]byte("secret"))
	w.Close()
	if _, err := NewDecryptReader(bytes.NewReader(buf.Bytes()), commitPW+"x"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

// TestCommitTamperedCommitment: flipping any byte of the stored commitment makes the file
// refuse to open (the commitment is part of the authenticated header).
func TestCommitTamperedCommitment(t *testing.T) {
	var buf bytes.Buffer
	p := fast
	p.Commit = true
	w, _ := NewEncryptWriter(&buf, commitPW, p)
	w.Write([]byte("secret"))
	w.Close()
	b := buf.Bytes()
	off := headerLenCommitted - commitLen // first commitment byte
	b[off] ^= 0x80
	if _, err := NewDecryptReader(bytes.NewReader(b), commitPW); err == nil {
		t.Fatal("tampered commitment opened")
	}
}

// TestV1StillV1: without Params.Commit the format and bytes are the classic v1, so old Zzip
// still opens it. The header must be exactly headerLen and version 1.
func TestV1StillV1(t *testing.T) {
	var buf bytes.Buffer
	w, _ := NewEncryptWriter(&buf, commitPW, fast) // fast has Commit=false
	w.Write([]byte("secret"))
	w.Close()
	if buf.Bytes()[4] != Version {
		t.Fatalf("version = %d, want %d (v1)", buf.Bytes()[4], Version)
	}
	// a v1 file read back must still work
	r, err := NewDecryptReader(bytes.NewReader(buf.Bytes()), commitPW)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
}

// TestCommitKeyIsSeparate: the encryption key and the commitment are independent — the
// commitment stored in the header must not equal the raw Argon2id output (which is the v1
// key), or it would leak the key.
func TestCommitKeyIsSeparate(t *testing.T) {
	var buf bytes.Buffer
	p := fast
	p.Commit = true
	w, _ := NewEncryptWriter(&buf, commitPW, p)
	w.Write([]byte("x"))
	w.Close()
	h, err := readHeader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	master := deriveKey(commitPW, h) // the v1 key = raw Argon2id output
	defer clear(master)
	if bytes.Equal(master, h.commit) {
		t.Fatal("commitment equals the Argon2id output — would leak the key")
	}
	encKey := hkdfKey(master, "zzip file key v6")
	defer clear(encKey)
	if bytes.Equal(encKey, h.commit) {
		t.Fatal("commitment equals the encryption key")
	}
}
