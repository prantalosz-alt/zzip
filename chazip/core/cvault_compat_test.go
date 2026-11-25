package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Name length is counted like Windows does (UTF-16 units), not in bytes.
func TestCVLongGreekNames(t *testing.T) {
	ok := []string{
		strings.Repeat("π", 127) + ".t", // 256 bytes, 129 units
		strings.Repeat("π", 255),        // 510 bytes
		strings.Repeat("😀", 127) + ".",  // trailing dot: refused below
	}
	if _, err := CVCleanPath(ok[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := CVCleanPath("Φάκελος/" + ok[1]); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Repeat("π", 256), strings.Repeat("😀", 128), ok[2]} {
		if _, err := CVCleanPath(bad); err == nil {
			t.Fatalf("accepted %d units", utf16Len(bad))
		}
	}
	if _, err := CVCleanPath(strings.Repeat("😀", 127) + "a"); err != nil { // 255 units
		t.Fatal(err)
	}
	// the archive extractor applies the same rule
	if _, err := safeJoin(t.TempDir(), "d/"+ok[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := safeJoin(t.TempDir(), strings.Repeat("a", 256)); err == nil {
		t.Fatal("256 ASCII accepted")
	}
	// stored, listed, renamed and read back in the vault
	v, dir, pw := newTestCV(t)
	if _, err := v.WriteFile(context.Background(), ok[0], []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Move(context.Background(), ok[0], "", "Φ/"+ok[1]); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	v = mustOpen(t, dir, pw)
	defer v.Lock()
	if d, _, err := v.ReadAll(context.Background(), cvByPath(t, v, "Φ/"+ok[1]).File, 10); err != nil || string(d) != "x" {
		t.Fatal(err)
	}
}

// writeFutureConfig adds an optional field the way a newer Zzip would (authenticated).
func writeFutureConfig(t *testing.T, dir, pw string, mk []byte, name, val string) {
	t.Helper()
	c, err := readCVConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.extra == nil {
		c.extra = map[string]json.RawMessage{}
	}
	c.extra[name] = json.RawMessage(val)
	aead, _ := c.kek(pw)
	c.Key = aead.Seal(nil, c.Nonce, mk, c.ad())
	if err := writeCVConfig(dir, c); err != nil {
		t.Fatal(err)
	}
}

func TestCVConfigUnknownOptionalFields(t *testing.T) {
	ctx := context.Background()
	v, dir, pw := newTestCV(t)
	mk, _, _ := v.RecoverySecret()
	v.Lock()
	writeFutureConfig(t, dir, pw, mk, "future_opt", `{"a": [1, 2],  "b":"γ"}`)

	v = mustOpen(t, dir, pw) // an older version opens it
	pw2 := cvPw(t)
	if err := v.ChangePassword(pw, pw2, cvFast); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	b, _ := os.ReadFile(filepath.Join(dir, cvConfigName))
	if !strings.Contains(string(b), "future_opt") {
		t.Fatal("unknown field dropped on password change")
	}
	v = mustOpen(t, dir, pw2)
	v.Lock()

	// the unknown field is authenticated: changed, or added without the key, it is refused
	cfg := filepath.Join(dir, cvConfigName)
	good, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, bytes.Replace(good, []byte(`"γ"`), []byte(`"δ"`), 1), 0o600)
	if _, err := OpenCVault(ctx, dir, pw2); !errors.Is(err, ErrCVWrongPassword) {
		t.Fatal("tampered unknown field accepted:", err)
	}
	var m map[string]any
	json.Unmarshal(good, &m)
	m["injected"] = true
	nb, _ := json.Marshal(m)
	os.WriteFile(cfg, nb, 0o600)
	if _, err := OpenCVault(ctx, dir, pw2); err == nil {
		t.Fatal("unauthenticated field accepted")
	}
	os.WriteFile(cfg, good, 0o600)
	v = mustOpen(t, dir, pw2)
	v.Lock()
}

// An existing vault without "kcv" never gets one (older versions would be locked out).
func oldStyleVault(t *testing.T, withManifest bool) (dir, pw string, mk []byte) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "O.zzipvault")
	pw = cvPw(t)
	v, err := CreateCVault(dir, pw, cvFast)
	if err != nil {
		t.Fatal(err)
	}
	mk, vid, _ := v.RecoverySecret()
	v.Lock()
	c, _ := cvSeal(pw, mk, vid, cvFast, nil)
	c.KCV = nil
	aead, _ := c.kek(pw)
	c.Key = aead.Seal(nil, c.Nonce, mk, c.ad())
	writeCVConfig(dir, c)
	if !withManifest {
		os.RemoveAll(filepath.Join(dir, cvManDir))
	}
	return dir, pw, mk
}

func TestCVNoKCVAddedToOldVault(t *testing.T) {
	dir, pw, mk := oldStyleVault(t, true)
	v := mustOpen(t, dir, pw)
	v.WriteFile(context.Background(), "a.txt", []byte("a"))
	pw2 := cvPw(t)
	if err := v.ChangePassword(pw, pw2, cvFast); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if b, _ := os.ReadFile(filepath.Join(dir, cvConfigName)); bytes.Contains(b, []byte(`"kcv":`)) {
		t.Fatal("kcv added on password change")
	}
	v2, err := ResetCVaultPassword(context.Background(), dir, mk, cvPw(t), cvFast)
	if err != nil {
		t.Fatal(err)
	}
	v2.Lock()
	if b, _ := os.ReadFile(filepath.Join(dir, cvConfigName)); bytes.Contains(b, []byte(`"kcv":`)) {
		t.Fatal("kcv added on recovery reset")
	}
	// new vaults do get one
	_, ndir, _ := newTestCV(t)
	if b, _ := os.ReadFile(filepath.Join(ndir, cvConfigName)); !bytes.Contains(b, []byte(`"kcv":`)) {
		t.Fatal("new vault without kcv")
	}
}

func TestCVResetOldVaultNeedsProof(t *testing.T) {
	ctx := context.Background()
	foreign, _ := newCVKey()

	// empty, no kcv, no manifest: nothing to test a key on -> refused, nothing written
	dir, _, mk := oldStyleVault(t, false)
	before, _ := os.ReadFile(filepath.Join(dir, cvConfigName))
	for _, k := range [][]byte{foreign, mk} {
		if _, err := ResetCVaultPassword(ctx, dir, k, cvPw(t), cvFast); !errors.Is(err, errCVUnprovable) {
			t.Fatal("empty old vault:", err)
		}
	}
	after, _ := os.ReadFile(filepath.Join(dir, cvConfigName))
	if !bytes.Equal(before, after) {
		t.Fatal("vault.json changed")
	}
	if _, err := os.Stat(filepath.Join(dir, cvManDir)); !os.IsNotExist(err) {
		t.Fatal("manifest written with an unproven key")
	}

	// with a manifest (or files): the right key passes, a foreign one is refused
	dir, _, mk = oldStyleVault(t, true)
	if _, err := ResetCVaultPassword(ctx, dir, foreign, cvPw(t), cvFast); !errors.Is(err, errCVForeignKey) {
		t.Fatal("foreign key:", err)
	}
	mans, _ := os.ReadDir(filepath.Join(dir, cvManDir))
	if len(mans) != 1 {
		t.Fatal("foreign key wrote a manifest")
	}
	v, err := ResetCVaultPassword(ctx, dir, mk, cvPw(t), cvFast)
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
}

func TestCVCaseOnlyNames(t *testing.T) {
	v, _, _ := newTestCV(t)
	defer v.Lock()
	ctx := context.Background()
	v.WriteFile(ctx, "Case.txt", []byte("1"))
	if _, err := v.WriteFile(ctx, "case.txt", []byte("2")); !errors.Is(err, ErrCVExists) {
		t.Fatal(err)
	}
	raw, _ := newCVID() // as another (non-Windows) device could have written it
	key, _ := newCVKey()
	r, _ := v.writeRec(ctx, raw, cvMeta{Path: "case.txt", Size: 1, Key: key, Ver: 1}, strings.NewReader("2"), nil)
	v.put(r)
	var n int
	for _, e := range v.Entries() {
		if e.Conflict {
			n++
			if e.SameName == "" || strings.EqualFold(e.SameName, e.Path) == false || e.SameName == e.Path {
				t.Fatalf("%+v", e)
			}
		}
	}
	if n != 1 {
		t.Fatal(v.Entries())
	}
}
