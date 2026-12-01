package core

// Round-3 authorized adversarial confrontation (defensive hardening).
//
// These tests attack the chunked-AEAD *file* stream at the chunk boundary, which the
// existing TestTamper (bit flips, one truncation, trailing bytes) does not cover:
//   - swap two whole chunks            (ordering)
//   - duplicate / replay a chunk       (ordering)
//   - drop a middle chunk cleanly      (ordering, no bit touched)
//   - drop the final chunk             (final-flag reclassification)
// plus a direct "header KDF below the floor" forge rejected before any KDF work, and a
// key-commitment / determinism probe for files and messages.
//
// Every case must be REJECTED (an error, no plaintext). If any returns nil the format is
// malleable and the test fails.

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// chunkBounds returns the byte offsets of each sealed chunk in a v1 stream (after the
// header). Full chunks are ChunkSize+Overhead; the final one is shorter.
func chunkBounds(ct []byte) []int {
	ov := chacha20poly1305.Overhead
	bounds := []int{headerLen}
	o := headerLen
	for o < len(ct) {
		n := ChunkSize + ov
		if o+n >= len(ct) {
			n = len(ct) - o // final (short) chunk
		}
		o += n
		bounds = append(bounds, o)
	}
	return bounds
}

func TestR3ChunkOrdering(t *testing.T) {
	// 2 full chunks + a short final chunk => 3 sealed chunks, boundaries we can cut at.
	d := make([]byte, 2*ChunkSize+5)
	for i := range d {
		d[i] = byte(i)
	}
	ct := enc(t, d)
	// sanity: the honest stream opens.
	if err := readAll(ct, pw); err != nil {
		t.Fatalf("honest stream failed to open: %v", err)
	}
	b := chunkBounds(ct)
	if len(b) != 4 { // [header, end0, end1, end2]
		t.Fatalf("expected 3 chunks, bounds=%v", b)
	}
	hdr := ct[:b[0]]
	c0 := ct[b[0]:b[1]]
	c1 := ct[b[1]:b[2]]
	c2 := ct[b[2]:b[3]]

	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}

	cases := []struct {
		name string
		blob []byte
	}{
		{"swap c0/c1", cat(hdr, c1, c0, c2)},                // ordering via nonce counter
		{"duplicate c0 (replay)", cat(hdr, c0, c0, c1, c2)}, // replay
		{"drop middle c1", cat(hdr, c0, c2)},                // clean removal, no byte flipped
		{"drop final c2", cat(hdr, c0, c1)},                 // c1 (sealed Normal) now read as Final
		{"keep only c0 as whole", cat(hdr, c0)},             // c0 sealed Normal, read as Final
		{"reverse all", cat(hdr, c2, c1, c0)},               // full reorder
	}
	for _, tc := range cases {
		err := readAll(tc.blob, pw)
		if err == nil {
			t.Fatalf("%s: ACCEPTED a manipulated stream (malleable!)", tc.name)
		}
		if !(errors.Is(err, ErrCorrupt) || errors.Is(err, ErrTruncated) || errors.Is(err, ErrWrongPassword)) {
			t.Fatalf("%s: rejected but with unexpected error: %v", tc.name, err)
		}
		t.Logf("%s: rejected with %v", tc.name, err)
	}
}

// TestR3HeaderBelowFloor forges a real header's Argon2 memory below the floor and feeds
// it to the header reader: it must refuse BEFORE deriving any key (ErrKDFBelowFloor),
// never silently accepting a cheap-to-crack file.
func TestR3HeaderBelowFloor(t *testing.T) {
	ct := enc(t, []byte("payload")) // uses fast = 8 MiB, which is >= testKDFFloor (64 KiB)
	// floor during tests is testKDFFloor{MemKiB:64,Time:1,Threads:1}; drop memory under it.
	forge := bytes.Clone(ct)
	// MemKiB is the u32 right after Magic(4)+Version(1)+kdf(1) = offset 6.
	forge[6], forge[7], forge[8], forge[9] = 0, 0, 0, 8 // 8 KiB < 64 KiB floor, still valid()
	_, err := readHeader(bytes.NewReader(forge))
	if !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("below-floor header: got %v, want ErrKDFBelowFloor", err)
	}
	// And via the full decrypt path.
	if err := readAll(forge, pw); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("below-floor decrypt: got %v, want ErrKDFBelowFloor", err)
	}
}

// TestR3NoSecondPassword confirms that in practice no wrong password opens a file: the
// first chunk's Poly1305 tag is checked immediately, so XChaCha20-Poly1305's lack of key
// commitment is not reachable through this format (the tar/zstd framing would also fail).
func TestR3NoSecondPassword(t *testing.T) {
	ct := enc(t, bytes.Repeat([]byte("abc"), 5000))
	for _, p := range []string{
		pw + "x", "Totally-Other-Password-9!xQ", "Αβγ-WRONG-horse-9!xQz7#vLm2", pw[:len(pw)-1],
	} {
		if err := readAll(ct, p); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("password %q: got %v, want ErrWrongPassword", p, err)
		}
	}
}

// TestR3CiphertextNotDeterministic: the same plaintext under the same password never
// produces the same ciphertext (fresh random salt + nonce prefix), so two files cannot
// be made to collide, and a ciphertext cannot be a stable fingerprint of its content.
func TestR3CiphertextNotDeterministic(t *testing.T) {
	d := []byte("the same exact bytes, twice")
	a, b := enc(t, d), enc(t, d)
	if bytes.Equal(a, b) {
		t.Fatal("identical ciphertext for identical plaintext (salt/nonce reuse!)")
	}
	// Both still decrypt to the same plaintext.
	for _, c := range [][]byte{a, b} {
		r, err := NewDecryptReader(bytes.NewReader(c), pw)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		out.ReadFrom(r)
		if !bytes.Equal(out.Bytes(), d) {
			t.Fatal("decrypt mismatch")
		}
	}
}

// TestR3MsgSpliceAndWrongPassword confronts the message format: the whole header is AAD,
// so splicing one message's header onto another's ciphertext, or opening with a wrong
// password, must fail with ErrMsgOpen (never return foreign plaintext).
func TestR3MsgSplice(t *testing.T) {
	c := msgSample(t)
	b1, err := SealMsg(c, msgTestPW, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c2 := c
	c2.Subject = "different subject entirely"
	b2, err := SealMsg(c2, msgTestPW, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	// Both must be the same length (same bucket) for a clean header/body splice.
	if len(b1) == len(b2) {
		spliced := append(bytes.Clone(b1[:msgHeaderLen]), b2[msgHeaderLen:]...)
		if _, _, err := OpenMsg(spliced, msgTestPW); !errors.Is(err, ErrMsgOpen) {
			t.Fatalf("header/body splice: got %v, want ErrMsgOpen", err)
		}
	}
	// Wrong password never yields plaintext.
	for _, p := range []string{msgTestPW + "x", "another-word-list-phrase-here-now"} {
		if _, _, err := OpenMsg(b1, p); err == nil {
			t.Fatalf("wrong msg password %q opened the blob", p)
		}
	}
}
