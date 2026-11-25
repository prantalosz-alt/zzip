package core

// Regression tests for crypto audit x1 #3 (ported from TestAuditWeakKDFAccepted): no
// format Zzip writes opens with Argon2 settings below what Zzip ever wrote.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// testKDFFloor is the floor during tests (TestMain); production: MaxParams.
var testKDFFloor = Params{MemKiB: 64, Time: 1, Threads: 1}

// auTiny is the weakest a file may declare structurally (valid()).
var auTiny = Params{MemKiB: 8, Time: 1, Threads: 1}

// withFloor runs f with the KDF floor lowered to p (to forge a weak file).
func withFloor(p Params, f func()) {
	old := kdfFloor
	kdfFloor = p
	defer func() { kdfFloor = old }()
	f()
}

func TestKDFFloorIsMaxParamsInProduction(t *testing.T) {
	// what production uses: every Zzip version wrote MaxParams
	if kdfAtFloor(Params{MemKiB: MaxParams.MemKiB - 1, Time: 4, Threads: 4}) && kdfFloor == MaxParams {
		t.Fatal("floor below MaxParams")
	}
	old := kdfFloor
	kdfFloor = MaxParams
	defer func() { kdfFloor = old }()
	if !kdfAtFloor(MaxParams) || !kdfAtFloor(identityParams) {
		t.Fatal("Zzip's own settings refused")
	}
	for _, p := range []Params{SessionKDFFloor, {MemKiB: 1 << 20, Time: 3, Threads: 4}, {MemKiB: 512 << 10, Time: 4, Threads: 4}, {MemKiB: 1 << 20, Time: 4, Threads: 1}} {
		if kdfAtFloor(p) {
			t.Fatalf("%+v accepted", p)
		}
		if err := ValidateParams(p); !errors.Is(err, ErrKDFBelowFloor) {
			t.Fatalf("%+v: %v", p, err)
		}
	}
}

func TestKDFFloorOnRead(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("secret"), 0o600)
	pwd := "Kx9#mQ2$vL7!pR4@wZ8&nB-Ψω"

	// v1 stream (identity files, text messages, password vaults use it too)
	var weak []byte
	withFloor(auTiny, func() {
		var buf bytes.Buffer
		w, err := NewEncryptWriter(&buf, pwd, auTiny)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("secret"))
		w.Close()
		weak = buf.Bytes()
	})
	if _, err := NewDecryptReader(bytes.NewReader(weak), pwd); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("v1 weak stream: %v", err)
	}
	// writing below the floor is refused too
	if _, err := NewEncryptWriter(&bytes.Buffer{}, pwd, auTiny); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatal("weak writer", err)
	}
	// v1 archive
	arc := filepath.Join(dir, "weak.zzip")
	withFloor(auTiny, func() {
		if _, err := Create(context.Background(), arc, []string{src}, pwd, auTiny, nil); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := List(arc, pwd); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("v1 archive: %v", err)
	}
	// v5 deniable archive
	den := filepath.Join(dir, "weak-den.zzip")
	withFloor(auTiny, func() {
		if _, err := CreateDeniable(context.Background(), den, []string{src}, pwd, nil, "", auTiny, nil); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := List(den, pwd); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("v5 archive: %v", err)
	}
	// password vault
	pv := filepath.Join(dir, "passwords.zzip")
	if _, err := CreatePwVault(pv, pwd, auTiny); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatal("CreatePwVault accepted weak params", err)
	}
	if _, err := CreatePwVault(pv, pwd, Params{MemKiB: 1 << 30, Time: 1, Threads: 1}); err == nil {
		t.Fatal("CreatePwVault accepted invalid params")
	}
	withFloor(auTiny, func() {
		v, err := CreatePwVault(pv, pwd, auTiny)
		if err != nil {
			t.Fatal(err)
		}
		v.Lock()
	})
	if _, err := OpenPwVault(pv, pwd); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("password vault: %v", err)
	}
	// identity
	id, _ := NewIdentity("Ελένη")
	ip := filepath.Join(dir, "id.zzid")
	withFloor(auTiny, func() {
		defer func(p Params) { identityParams = p }(identityParams)
		identityParams = auTiny
		if err := id.Save(ip, pwd); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := LoadIdentity(ip, pwd); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("identity: %v", err)
	}
	// cloud vault (and locked folders, which use the same vault.json)
	cv := filepath.Join(dir, "cv")
	withFloor(Params{MemKiB: 8, Time: 1, Threads: 1}, func() {
		v, err := CreateCVault(cv, pwd, Params{MemKiB: 8, Time: 1, Threads: 1})
		if err != nil {
			t.Fatal(err)
		}
		v.Lock()
	})
	if _, err := OpenCVault(context.Background(), cv, pwd); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatalf("cloud vault: %v", err)
	}
	if _, err := CreateCVault(filepath.Join(dir, "cv2"), pwd, Params{MemKiB: 8, Time: 1, Threads: 1}); !errors.Is(err, ErrKDFBelowFloor) {
		t.Fatal("CreateCVault accepted weak params", err)
	}
}
