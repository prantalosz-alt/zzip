package core

// Link-send content padding (x1 #4): the stored size reveals only a bucket, the real
// length travels encrypted, and version-1 links still decode.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
)

// sendEncV1 is SendEncrypt as 2.3 wrote it (version 1, no padding). meta.Pad is
// written as given (to forge a bad v1 link); the stream is the plaintext as given.
func sendEncV1(t testing.TB, key []byte, meta SendMeta, plain []byte) []byte {
	aead, err := sendAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	mj, _ := json.Marshal(meta)
	if pad := (sendMetaPad - len(mj)%sendMetaPad) % sendMetaPad; pad > 0 {
		mj = append(mj, bytes.Repeat([]byte(" "), pad)...)
	}
	prefix := sendRand(t, 8)
	fixed := append([]byte(sendMagic), sendVersionV1, sendChunkLog)
	fixed = append(fixed, prefix...)
	fixed = binary.BigEndian.AppendUint32(fixed, uint32(len(mj)+sendTagSize))
	header := aead.Seal(bytes.Clone(fixed), sendNonce(prefix, sendMetaNonce), mj, bytes.Clone(fixed))
	out := bytes.Clone(header)
	for i := uint32(0); ; i++ {
		n := min(len(plain), SendChunk)
		final := len(plain) <= SendChunk
		out = aead.Seal(out, sendNonce(prefix, i), plain[:n], sendAAD(header, i, final))
		plain = plain[n:]
		if final {
			return out
		}
	}
}

func TestSendPaddedSize(t *testing.T) {
	for n, want := range map[int64]int64{0: 1024, 1: 1024, 1024: 1024, 1025: 2048, 5000: 8192, 1 << 20: 1 << 20,
		1<<20 + 1: 2 << 20, 3<<20 + 5: 4 << 20, 49 << 20: 49 << 20} {
		if got := SendPaddedSize(n); got != want {
			t.Errorf("SendPaddedSize(%d) = %d, want %d", n, got, want)
		}
	}
	if SendCipherSize(sendMetaMax+sendFixedLen, SendPaddedSize(SendMaxPlain)) > SendMaxCipher {
		t.Fatal("the largest link does not fit the server limit once padded")
	}
}

func TestSendPaddingHidesSize(t *testing.T) {
	key := sendRand(t, 32)
	var sizes []int
	for _, n := range []int{1100, 1500, 2000} { // one bucket: 2 KiB
		ct := sendEnc(t, key, SendMeta{Kind: "file", Name: "a.txt", Size: int64(n)}, sendRand(t, n))
		sizes = append(sizes, len(ct))
		m, got, err := SendDecrypt(ct, key)
		if err != nil || len(got) != n || m.Size != int64(n) || m.Pad != 0 || cap(got) != n {
			t.Fatalf("n=%d: %v len=%d cap=%d %+v", n, err, len(got), cap(got), m)
		}
	}
	if sizes[0] != sizes[1] || sizes[1] != sizes[2] {
		t.Fatalf("ciphertext sizes differ inside one bucket: %v", sizes)
	}
	// version 1 links decode; a v1 link that claims padding does not
	for _, n := range sendSizes {
		plain := sendRand(t, n)
		if _, got, err := SendDecrypt(sendEncV1(t, key, SendMeta{Kind: "file", Name: "a", Size: int64(n)}, plain), key); err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("v1 n=%d: %v", n, err)
		}
	}
	if _, _, err := SendDecrypt(sendEncV1(t, key, SendMeta{Kind: "file", Name: "a", Size: 10, Pad: 6}, make([]byte, 16)), key); err == nil {
		t.Fatal("v1 with padding accepted")
	}
}
