package main

import (
	"context"

	"chazip/core"
	"os"
	"path/filepath"
	"testing"
)

func TestChromeVault(t *testing.T) {
	v := chromeVault{dir: filepath.Join(t.TempDir(), "chrome")}
	const pw = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ωχ-chrome"
	if v.state() != vaultNotSetup {
		t.Fatal("state")
	}
	if _, err := v.setup(pw); err != nil {
		t.Fatal(err)
	}
	// first unlock: empty profile
	id, err := v.unlock(pw)
	if err != nil {
		t.Fatal(err)
	}
	if v.state() != vaultOpen {
		t.Fatal("not open")
	}
	// "Chrome" writes its data
	os.MkdirAll(filepath.Join(v.live(), "Default", "Cache"), 0o755)
	os.WriteFile(filepath.Join(v.live(), "Default", "History"), []byte("visited: bank.gr"), 0o644)
	os.WriteFile(filepath.Join(v.live(), "Default", "Login Data"), []byte("passwords"), 0o644)
	os.WriteFile(filepath.Join(v.live(), "Default", "Cache", "big"), make([]byte, 1<<20), 0o644)
	os.WriteFile(filepath.Join(v.live(), "lockfile"), nil, 0o644)
	if err := v.lock(context.Background(), id, nil); err != nil {
		t.Fatal(err)
	}
	if v.state() != vaultLocked || isDir(v.live()) {
		t.Fatal("not locked / live left")
	}
	if _, err := v.unlock("wrong-password-wrong-pass"); err == nil {
		t.Fatal("wrong password unlocked")
	}
	if _, err := v.unlock(pw); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(v.live(), "Default", "History"))
	if string(b) != "visited: bank.gr" {
		t.Fatalf("history %q", b)
	}
	if _, err := os.Stat(filepath.Join(v.live(), "Default", "Cache", "big")); err == nil {
		t.Fatal("cache should not be stored")
	}
	if _, err := os.Stat(filepath.Join(v.live(), "lockfile")); err == nil {
		t.Fatal("lockfile should not be stored")
	}
	// a profile planted by someone else (encrypted to our key, signed by theirs) is refused
	if err := v.lock(context.Background(), id, nil); err != nil {
		t.Fatal(err)
	}
	evil, _ := core.NewIdentity("evil")
	os.MkdirAll(filepath.Join(t.TempDir(), "x"), 0o755)
	plant := filepath.Join(t.TempDir(), "live")
	os.MkdirAll(plant, 0o755)
	os.WriteFile(filepath.Join(plant, "Preferences"), []byte("proxy: evil"), 0o644)
	if _, err := core.CreateShared(context.Background(), v.archive(), []string{plant}, [][]byte{id.Public()}, evil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := v.unlock(pw); err == nil {
		t.Fatal("planted profile accepted")
	}
}
