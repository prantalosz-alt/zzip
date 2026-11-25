//go:build !windows

package core

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20"
)

// Outside Windows (tests, Linux builds) the keyring is sealed with XChaCha20 under a
// key made once per process, with a fresh nonce for every seal. Same API and behaviour
// as CryptProtectMemory(SAME_PROCESS); the memory is not locked.

var processSealKey = func() []byte {
	k := make([]byte, chacha20.KeySize)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}()

func secureAlloc(n int) ([]byte, bool, func(), error) {
	mem := make([]byte, n)
	return mem, false, func() { clear(mem) }, nil
}

func memXOR(b []byte, tweak uint64) error {
	if len(b) == 0 || len(b)%16 != 0 {
		return errors.New("memory seal: size must be a multiple of 16")
	}
	nonce := make([]byte, chacha20.NonceSizeX)
	binary.BigEndian.PutUint64(nonce, tweak)
	c, err := chacha20.NewUnauthenticatedCipher(processSealKey, nonce)
	if err != nil {
		return err
	}
	c.XORKeyStream(b, b)
	return nil
}

func memSeal(b []byte, tweak uint64) error   { return memXOR(b, tweak) }
func memUnseal(b []byte, tweak uint64) error { return memXOR(b, tweak) }
