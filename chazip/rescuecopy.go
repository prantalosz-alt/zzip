package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Crash recovery «Μεταφορά σε φάκελο…»: the unlocked copies are COPIED out (a rename
// fails across drives), each copy is flushed to disk and checked by size and SHA-256,
// and only then may the original be destroyed.

// numberedName is "name (n).ext" ("name.ext" for n < 2).
func numberedName(base string, n int) string {
	if n < 2 {
		return base
	}
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" { // ".hidden": no extension of its own
		stem, ext = base, ""
	}
	return fmt.Sprintf("%s (%d)%s", stem, n, ext)
}

// createFree creates dir\base, or "base (2)", "base (3)"… if the name is taken; never
// over an existing file or link (O_EXCL).
func createFree(dir, base string) (*os.File, string, error) {
	for n := 1; n < 10000; n++ {
		p := filepath.Join(dir, numberedName(base, n))
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, p, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", os.ErrExist
}

// errCopyMismatch: the copy read back differs from the original.
//
// The text of these two stays Greek, like core's, because the error is built once at
// init and may outlive a language switch. errText translates it at the boundary where
// it reaches a user, and the English is in the catalogue for that.
const (
	errCopyMismatchText = "το αντίγραφο δεν ταιριάζει με το πρωτότυπο"
	errNotRegularText   = "δεν είναι απλό αρχείο"
)

var errCopyMismatch = errors.New(errCopyMismatchText)

// copyVerified copies src into dir under a free name, flushes it to disk, reads it back
// and compares size and SHA-256 with the original. On any error the partial copy is
// removed and the original is untouched. It returns the new path.
func copyVerified(src, dir string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New(errNotRegularText)
	}
	out, dst, err := createFree(dir, filepath.Base(src))
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		out.Close()
		os.Remove(dst)
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(out, io.TeeReader(in, h))
	if err != nil {
		return fail(err)
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return "", err
	}
	want := h.Sum(nil)
	if st2, err := in.Stat(); err != nil || n != st.Size() || st2.Size() != n {
		os.Remove(dst)
		return "", errCopyMismatch
	}
	back, err := os.Open(dst)
	if err != nil {
		os.Remove(dst)
		return "", err
	}
	h2 := sha256.New()
	m, err := io.Copy(h2, back)
	back.Close()
	if err != nil || m != n || !bytes.Equal(h2.Sum(nil), want) {
		os.Remove(dst)
		return "", errCopyMismatch
	}
	return dst, nil
}

// rescueCopies copies every file in left into dir (copyVerified) and returns the
// originals whose copy was verified (only these may be destroyed) and the others.
func rescueCopies(left []string, dir string) (copied, kept []string) {
	for _, p := range left {
		if _, err := copyVerified(p, dir); err != nil {
			kept = append(kept, p)
			continue
		}
		copied = append(copied, p)
	}
	return copied, kept
}
