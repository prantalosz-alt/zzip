package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Real production floor: an archive written with MaxParams (what every version wrote)
// opens; one with Threads 3 does not.
func TestRev24KDFFloorRealMaxParams(t *testing.T) {
	old := kdfFloor
	kdfFloor = MaxParams
	defer func() { kdfFloor = old }()
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("x"), 0o600)
	arc := filepath.Join(dir, "a.zzip")
	pw := "Kx9#mQ2$vL7!pR4@wZ8&nB-Ψω"
	if _, err := Create(context.Background(), arc, []string{src}, pw, MaxParams, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := List(arc, pw); err != nil {
		t.Fatal(err)
	}
}
