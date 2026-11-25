package core

// Regression tests for x1 #5 / pentest #6 (update freeze and replay), ported from
// zz_pentest_update_test.go.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUpdateFreezeReplayRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	seed := priv.Seed()
	base := UpdateManifest{Version: "2.0.0", File: "Zzip-2.0.0.exe", SHA256: "00000000000000000000000000000000000000000000000000000000000000ab", Size: 1}
	day := func(d int) string { return time.Now().UTC().AddDate(0, 0, d).Format("2006-01-02") }
	with := func(date, exp, ver string) []byte {
		m := base
		m.Date, m.Expires = date, exp
		if ver != "" {
			m.Version, m.File = ver, "Zzip-"+ver+".exe"
		}
		b, _ := SignManifest(m, seed)
		return b
	}
	cases := []struct {
		name     string
		body     []byte
		lastSeen string
		want     error
		newer    bool
	}{
		{"no expires (old manifests)", with("2025-01-01", "", ""), "", ErrBadUpdate, false},
		{"no date", with("", day(30), ""), "", ErrBadUpdate, false},
		{"expired, not newer", with("2025-01-01", "2025-03-01", ""), "", ErrStaleUpdate, false},
		{"expired, NEWER version", with("2025-01-01", "2025-03-01", "9.0.0"), "", ErrStaleUpdate, false},
		{"rollback to an older date", with(day(-10), day(50), ""), day(-1), ErrUpdateRollback, false},
		{"fresh", with(day(-1), day(59), "9.0.0"), day(-1), nil, true},
		{"expires today: still valid", with(day(-60), day(0), ""), "", nil, false},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(c.body) }))
		m, newer, err := CheckUpdateWith(context.Background(), srv.URL+"/", "2.4.0", UpdateCheck{LastSeen: c.lastSeen}, pub)
		srv.Close()
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) || newer != c.newer {
			t.Errorf("%s: newer=%v err=%v", c.name, newer, err)
		}
		if err == nil && NewestManifestDate(c.lastSeen, m, time.Now()) < c.lastSeen {
			t.Errorf("%s: remembered date went back", c.name)
		}
	}
}

func TestUpdateStatus(t *testing.T) {
	now := time.Now()
	if h, _ := UpdateStatus(time.Time{}, nil, now); h != UpdateHealthUnknown {
		t.Fatal(h)
	}
	if h, _ := UpdateStatus(now.Add(-time.Hour), errors.New("offline"), now); h != UpdateHealthOK {
		t.Fatal(h)
	}
	if h, m := UpdateStatus(now.Add(-15*24*time.Hour), errors.New("offline"), now); h != UpdateHealthStale || m == "" {
		t.Fatal(h)
	}
	for _, e := range []error{ErrStaleUpdate, ErrUpdateRollback, ErrBadUpdate} {
		if h, m := UpdateStatus(now, e, now); h != UpdateHealthStale || m == "" {
			t.Fatal(e, h)
		}
	}
	if NewestManifestDate("2026-11-20", UpdateManifest{Date: "2026-10-01"}, time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)) != "2026-11-20" ||
		NewestManifestDate("", UpdateManifest{Date: "2026-10-01"}, time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)) != "2026-10-01" {
		t.Fatal("NewestManifestDate")
	}
}
