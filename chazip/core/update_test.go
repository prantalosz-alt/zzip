package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateFlow(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, evil, _ := ed25519.GenerateKey(rand.Reader)
	exe := []byte("MZ new zzip binary")
	sum := sha256.Sum256(exe)
	m := UpdateManifest{Version: "1.2.0", File: "Zzip-1.2.0.exe", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(exe)), Notes: "νέα",
		Date: time.Now().UTC().Format("2006-01-02"), Expires: time.Now().UTC().AddDate(0, 0, 60).Format("2006-01-02")}
	good, _ := SignManifest(m, priv.Seed())
	forged, _ := SignManifest(m, evil.Seed())
	var latest []byte
	var file = exe
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.json":
			w.Write(latest)
		case "/Zzip-1.2.0.exe":
			w.Write(file)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	base := srv.URL + "/"
	ctx := context.Background()

	latest = forged
	if _, _, err := CheckUpdate(ctx, base, "1.1.1", pub); err != ErrBadUpdate {
		t.Fatal("forged manifest accepted", err)
	}
	latest = good
	got, ok, err := CheckUpdate(ctx, base, "1.1.1", pub)
	if err != nil || !ok || got.Version != "1.2.0" {
		t.Fatal(got, ok, err)
	}
	if _, ok, _ := CheckUpdate(ctx, base, "1.2.0", pub); ok {
		t.Fatal("same version offered")
	}
	if _, ok, _ := CheckUpdate(ctx, base, "1.10.0", pub); ok {
		t.Fatal("downgrade offered")
	}
	dest := filepath.Join(t.TempDir(), "Zzip-1.2.0.exe")
	file = []byte("MZ evil binary!!!!")
	if err := DownloadUpdate(ctx, base, got, dest); err != ErrBadUpdate {
		t.Fatal("tampered exe accepted", err)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("tampered exe kept")
	}
	file = exe
	if err := DownloadUpdate(ctx, base, got, dest); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != string(exe) {
		t.Fatal("content")
	}
	// a manifest pointing outside the folder is refused even if signed
	bad := m
	bad.File = "../x.exe"
	b2, _ := SignManifest(bad, priv.Seed())
	if _, err := VerifyManifest(b2, pub); err == nil {
		t.Fatal("path in manifest accepted")
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"1.2.0", "1.1.1", true}, {"1.1.1", "1.1.1", false}, {"1.10.0", "1.9.9", true}, {"1.0.9", "1.1.0", false}, {"2.0.0", "1.99.99", true}, {"x", "1.0.0", false}} {
		if NewerVersion(c.a, c.b) != c.want {
			t.Error(c)
		}
	}
}
