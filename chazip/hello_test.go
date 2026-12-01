package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"testing"
)

func helloTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func helloUnwrapWith(k *rsa.PrivateKey) func([]byte) ([]byte, error) {
	return func(c []byte) ([]byte, error) { return rsa.DecryptOAEP(sha256.New(), nil, k, c, nil) }
}

func TestHelloRoundTrip(t *testing.T) {
	k := helloTestKey(t)
	pws := []string{"Kx9#mQ2$vL7!pR4@wZ8&nB-Ωχ", "δεύτερος-κωδικός-της-συνεδρίας-42"}
	blob, err := helloSeal(&k.PublicKey, pws)
	if err != nil {
		t.Fatal(err)
	}
	got, err := helloOpen(blob, helloUnwrapWith(k))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, pws) {
		t.Fatalf("got %q", got)
	}
}

// Another TPM key (another computer / account) cannot open the blob.
func TestHelloOtherKeyRefused(t *testing.T) {
	k, other := helloTestKey(t), helloTestKey(t)
	blob, _ := helloSeal(&k.PublicKey, []string{"a-session-password-long-enough"})
	if _, err := helloOpen(blob, helloUnwrapWith(other)); err == nil {
		t.Fatal("opened with another key")
	}
}

// Any changed byte makes the blob refuse to open (nothing half-decrypted).
func TestHelloTamper(t *testing.T) {
	k := helloTestKey(t)
	blob, _ := helloSeal(&k.PublicKey, []string{"a-session-password-long-enough"})
	for _, i := range []int{0, 4, 10, len(blob) - 30, len(blob) - 1} {
		b := append([]byte(nil), blob...)
		b[i] ^= 1
		if _, err := helloOpen(b, helloUnwrapWith(k)); err == nil {
			t.Fatalf("byte %d changed, still opened", i)
		}
	}
	if _, err := helloOpen(blob[:20], helloUnwrapWith(k)); err == nil {
		t.Fatal("truncated blob opened")
	}
}

func TestHelloPackLimits(t *testing.T) {
	if _, err := helloPack(nil); err == nil {
		t.Fatal("empty list packed")
	}
	if _, err := helloPack([]string{""}); err == nil {
		t.Fatal("empty password packed")
	}
	many := make([]string, helloMaxPws+1)
	for i := range many {
		many[i] = "x"
	}
	if _, err := helloPack(many); err == nil {
		t.Fatal("too many passwords packed")
	}
	if _, err := helloUnpack([]byte{1, 0, 5, 'a'}); err == nil {
		t.Fatal("short entry unpacked")
	}
	if _, err := helloUnpack([]byte{1, 0, 1, 'a', 'b'}); err == nil {
		t.Fatal("trailing bytes accepted")
	}
}

func rsaPublicBlob(pub *rsa.PublicKey) []byte {
	e := []byte{1, 0, 1}
	n := pub.N.Bytes()
	b := binary.LittleEndian.AppendUint32(nil, 0x31415352)
	b = binary.LittleEndian.AppendUint32(b, uint32(pub.N.BitLen()))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(e)))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(n)))
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 0)
	return append(append(b, e...), n...)
}

func TestHelloPublicBlob(t *testing.T) {
	k := helloTestKey(t)
	pub, err := parseRSAPublicBlob(rsaPublicBlob(&k.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if pub.N.Cmp(k.N) != 0 || pub.E != k.E {
		t.Fatal("parsed key differs")
	}
	bad := rsaPublicBlob(&k.PublicKey)
	bad[0] = 'X'
	if _, err := parseRSAPublicBlob(bad); err == nil {
		t.Fatal("wrong magic accepted")
	}
	if _, err := parseRSAPublicBlob(rsaPublicBlob(&k.PublicKey)[:40]); err == nil {
		t.Fatal("short blob accepted")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := parseRSAPublicBlob(rsaPublicBlob(&small.PublicKey)); err == nil {
		t.Fatal("1024-bit key accepted")
	}
}
