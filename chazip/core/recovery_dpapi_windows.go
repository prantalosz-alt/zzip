package core

// protectBlob / unprotectBlob: data readable only by this Windows user (DPAPI).
func protectBlob(b []byte) ([]byte, error)   { return protectKey(b) }
func unprotectBlob(b []byte) ([]byte, error) { return unprotectKey(b) }
