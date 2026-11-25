package core

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// rev24 #5: a manifest signed on a PC whose clock ran ahead must not make every correct
// manifest a "rollback" for a year; expiries longer than a release is signed for are
// refused; the stale message points at the clock.
func TestRev24UpdateFreshness(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	ok := UpdateManifest{Version: "2.4.1", Date: "2026-11-20", Expires: "2027-01-19"}
	if err := CheckManifestFresh(ok, UpdateCheck{Now: now}); err != nil {
		t.Fatal("first run:", err)
	}
	if err := CheckManifestFresh(ok, UpdateCheck{Now: now.AddDate(0, 0, 90)}); !errors.Is(err, ErrStaleUpdate) {
		t.Fatal("clock +90d:", err)
	}
	if err := CheckManifestFresh(ok, UpdateCheck{Now: now, LastSeen: "2026-11-20"}); err != nil {
		t.Fatal("same date:", err)
	}
	// a manifest mistakenly dated a year ahead (release PC clock wrong): its date is
	// never remembered...
	fut := UpdateManifest{Version: "2.4.1", Date: "2027-11-20", Expires: "2028-01-19"}
	seen := NewestManifestDate("2026-11-20", fut, now)
	if seen != "2026-11-20" {
		t.Fatalf("future date remembered: %s", seen)
	}
	// ...so the next correct manifest is accepted
	fixed := UpdateManifest{Version: "2.4.2", Date: "2026-11-25", Expires: "2027-01-24"}
	if err := CheckManifestFresh(fixed, UpdateCheck{Now: now.AddDate(0, 0, 4), LastSeen: seen}); err != nil {
		t.Fatal("correct next manifest:", err)
	}
	// a future date stored by an older version is ignored and dropped
	if err := CheckManifestFresh(fixed, UpdateCheck{Now: now.AddDate(0, 0, 4), LastSeen: "2027-11-20"}); err != nil {
		t.Fatal("old stored future date:", err)
	}
	if got := NewestManifestDate("2027-11-20", fixed, now.AddDate(0, 0, 4)); got != "2026-11-25" {
		t.Fatal(got)
	}
	// a date within the 2-day slack is kept (time zones)
	if got := NewestManifestDate("2026-11-20", UpdateManifest{Date: "2026-11-22"}, now); got != "2026-11-22" {
		t.Fatal(got)
	}
	// a 10-year expiry is refused; 60 days + 2 days slack is the most
	long := UpdateManifest{Version: "2.4.1", Date: "2026-11-20", Expires: "2036-11-20"}
	if err := CheckManifestFresh(long, UpdateCheck{Now: now.AddDate(5, 0, 0)}); !errors.Is(err, ErrBadUpdate) {
		t.Fatal("10y expiry:", err)
	}
	if err := CheckManifestFresh(long, UpdateCheck{Now: now}); !errors.Is(err, ErrBadUpdate) {
		t.Fatal("10y expiry, now:", err)
	}
	edge := UpdateManifest{Version: "2.4.1", Date: "2026-11-20", Expires: "2027-01-21"} // 62 days
	if err := CheckManifestFresh(edge, UpdateCheck{Now: now}); err != nil {
		t.Fatal("62 days:", err)
	}
	edge.Expires = "2027-01-22"
	if err := CheckManifestFresh(edge, UpdateCheck{Now: now}); !errors.Is(err, ErrBadUpdate) {
		t.Fatal("63 days:", err)
	}
	if !strings.Contains(ErrStaleUpdate.Error(), "Έλεγξε ότι η ημερομηνία και ώρα του υπολογιστή είναι σωστές") {
		t.Fatal(ErrStaleUpdate)
	}
	_, msg := UpdateStatus(now, ErrStaleUpdate, now)
	if !strings.Contains(msg, "ημερομηνία και ώρα του υπολογιστή") {
		t.Fatal(msg)
	}
}
