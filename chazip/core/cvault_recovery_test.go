package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCVaultRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "V.zzipvault")
	v, err := CreateCVault(dir, "qZ8#vR2!mW5@tY7^pL3&kN9", cvFast)
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "a.txt")
	os.WriteFile(src, []byte("hello"), 0o600)
	if _, _, err := v.AddPaths(context.Background(), []string{src}, "", nil); err != nil {
		t.Fatal(err)
	}
	rk := testKey(t)
	mk, vid, _ := v.RecoverySecret()
	slot := filepath.Join(dir, CVaultRecoveryName)
	if err := SealStoreRecovery(slot, rk.Public(), PurposeCloudVault, mk, vid); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	id, _ := CVaultID(dir)
	got, err := OpenStoreRecovery(slot, rk, PurposeCloudVault, id)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := ResetCVaultPassword(context.Background(), dir, got, "xJ4%bH6*cQ1(dF8)gS2=vT5", cvFast)
	if err != nil {
		t.Fatal(err)
	}
	if len(v2.Entries()) != 1 || len(v2.Problems()) != 0 { // the slot file is not a problem
		t.Fatal(v2.Entries(), v2.Problems())
	}
	v2.Lock()
	if _, err := OpenCVault(context.Background(), dir, "xJ4%bH6*cQ1(dF8)gS2=vT5"); err != nil {
		t.Fatal(err)
	}
	if _, err := ResetCVaultPassword(context.Background(), dir, make([]byte, 32), "xJ4%bH6*cQ1(dF8)gS2=vT5", cvFast); err == nil {
		t.Fatal("foreign master key accepted")
	}
}

// An EMPTY new vault: only the key check value can refuse a foreign master key.
func TestCVaultKCVEmptyVault(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "E.zzipvault")
	v, err := CreateCVault(dir, "qZ8#vR2!mW5@tY7^pL3&kN9", cvFast)
	if err != nil {
		t.Fatal(err)
	}
	mk, _, _ := v.RecoverySecret()
	v.Lock()
	if _, err := ResetCVaultPassword(context.Background(), dir, make([]byte, 32), "xJ4%bH6*cQ1(dF8)gS2=vT5", cvFast); err == nil {
		t.Fatal("foreign master key accepted for an empty vault")
	}
	v2, err := ResetCVaultPassword(context.Background(), dir, mk, "xJ4%bH6*cQ1(dF8)gS2=vT5", cvFast)
	if err != nil {
		t.Fatal(err)
	}
	v2.Lock()
	// the kcv is authenticated: changing it breaks unlocking
	b, _ := os.ReadFile(filepath.Join(dir, cvConfigName))
	var m map[string]any
	json.Unmarshal(b, &m)
	m["kcv"] = "AAAAAAAAAAAAAAAAAAAAAA=="
	b2, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, cvConfigName), b2, 0o600)
	if _, err := OpenCVault(context.Background(), dir, "xJ4%bH6*cQ1(dF8)gS2=vT5"); err == nil {
		t.Fatal("tampered kcv accepted")
	}
}

// Vaults made before the key check value still open (no "kcv" in vault.json).
func TestCVaultWithoutKCVStillOpens(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "O.zzipvault")
	pw := "qZ8#vR2!mW5@tY7^pL3&kN9"
	v, err := CreateCVault(dir, pw, cvFast)
	if err != nil {
		t.Fatal(err)
	}
	mk, vid, _ := v.RecoverySecret()
	v.Lock()
	c, err := cvSeal(pw, mk, vid, cvFast, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.KCV = nil // as an older Zzip wrote it: re-seal without it
	aead, _ := c.kek(pw)
	c.Key = aead.Seal(nil, c.Nonce, mk, c.ad())
	if err := writeCVConfig(dir, c); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, cvConfigName)); strings.Contains(string(b), "kcv") {
		t.Fatal("kcv written")
	}
	v2, err := OpenCVault(context.Background(), dir, pw)
	if err != nil {
		t.Fatal(err)
	}
	v2.Lock()
}
