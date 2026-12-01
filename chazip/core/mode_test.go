package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A shared file made for my public key must never be accepted where a password file is
// expected (identity files, backups, text), and the approved signer is enforced.
func TestCallerChoosesMode(t *testing.T) {
	me, _ := NewIdentity("me")
	mallory, _ := NewIdentity("mallory")
	SetActiveIdentity(me)
	defer SetActiveIdentity(nil)
	dir := t.TempDir()
	src := filepath.Join(dir, "x.txt")
	os.WriteFile(src, []byte("hello"), 0o644)
	arc := filepath.Join(dir, "x.zzip")
	if _, err := CreateShared(context.Background(), arc, []string{src}, [][]byte{me.Public()}, mallory, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := List(arc, "any password at all here!!"); !errors.Is(err, ErrNeedsIdentity) {
		t.Fatalf("shared file opened in password mode: %v", err)
	}
	if _, err := LoadIdentity(arc, "any password at all here!!"); err == nil {
		t.Fatal("shared file accepted as identity file")
	}
	if _, err := List(arc, SignerKey(me.SignPublic())); !errors.Is(err, ErrOtherSigner) {
		t.Fatalf("wrong signer accepted: %v", err)
	}
	if _, err := List(arc, SignerKey(mallory.SignPublic())); err != nil {
		t.Fatal(err)
	}
	// and a password file is not opened in shared mode
	p := filepath.Join(dir, "p.zzip")
	Create(context.Background(), p, []string{src}, "correct horse battery staple 2026!Qz7#vLm2", fast, nil)
	if _, err := List(p, ""); !errors.Is(err, ErrNeedsPassword) {
		t.Fatalf("password file opened as shared: %v", err)
	}
}
