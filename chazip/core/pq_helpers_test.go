package core

import (
	"crypto/cipher"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

func curve25519X(priv, pub []byte) ([]byte, error) { return curve25519.X25519(priv, pub) }

func chacha20poly1305NewX(k []byte) (cipher.AEAD, error) { return chacha20poly1305.NewX(k) }
