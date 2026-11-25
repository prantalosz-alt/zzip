package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// signLicense mirrors the server (Supabase function) for tests.
func signLicense(priv ed25519.PrivateKey, l License) string {
	b, _ := json.Marshal(l)
	p := base64.RawURLEncoding.EncodeToString(b)
	sig := ed25519.Sign(priv, []byte(licensePrefx+p))
	return licensePrefx + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestLicense(t *testing.T) {
	seedB64, err := os.ReadFile("/home/claude/secrets/license-private-key.txt")
	if err != nil {
		t.Skip("no signing key here")
	}
	seed, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(seedB64)))
	priv := ed25519.NewKeyFromSeed(seed)
	now := time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)
	start := now.AddDate(0, 0, -10)
	if st := licenseStatus(now, start, ""); st.Expired || st.Licensed {
		t.Fatal("trial should be running")
	}
	if st := licenseStatus(now, now.AddDate(0, 0, -91), ""); !st.Expired {
		t.Fatal("trial should be over")
	}
	key := signLicense(priv, License{Email: "a@b.gr", Plan: "year", Expires: now.AddDate(1, 0, 0).Unix(), ID: "x"})
	if st := licenseStatus(now, now.AddDate(-2, 0, 0), "  "+key[:30]+"\n"+key[30:]); !st.Licensed {
		t.Fatal("valid licence rejected")
	}
	// forged: change the payload
	forged := strings.Replace(key, key[len(licensePrefx):len(licensePrefx)+10], "AAAAAAAAAA", 1)
	if _, err := parseLicense(forged); err == nil {
		t.Fatal("forged licence accepted")
	}
	// other signer
	_, other, _ := ed25519.GenerateKey(nil)
	if _, err := parseLicense(signLicense(other, License{Email: "x", Expires: 9e9})); err == nil {
		t.Fatal("foreign signature accepted")
	}
	old := signLicense(priv, License{Email: "a@b.gr", Expires: now.AddDate(0, 0, -1).Unix()})
	if st := licenseStatus(now, now.AddDate(-2, 0, 0), old); st.Licensed || !st.Expired {
		t.Fatal("expired licence accepted")
	}
}
