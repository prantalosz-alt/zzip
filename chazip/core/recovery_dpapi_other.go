//go:build !windows

package core

// protectBlob / unprotectBlob: elsewhere the file is only owner-writable (tests).
func protectBlob(b []byte) ([]byte, error)   { return append([]byte(nil), b...), nil }
func unprotectBlob(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
