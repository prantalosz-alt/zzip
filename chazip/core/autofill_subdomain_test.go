package core

import (
	"errors"
	"strings"
	"testing"
)

// An older entry (no ExactHost) fills by itself only on its own host and its "www.";
// every other subdomain needs a fresh approval bound to that very host.
func TestLegacySubdomainNeedsOwnApproval(t *testing.T) {
	v := testVault(t, PwEntry{ID: "z", Title: "Zendesk", URL: "https://zendesk.com", Username: "u", Password: "P"})
	// approvals as the previous version kept them: on the entry's host and on two
	// subdomains (the old «Πάντα»)
	v.Entries[0].FillOK = []string{"https://zendesk.com", "https://www.zendesk.com", "https://evil.zendesk.com", "a.zendesk.com"}
	never := &askCounter{ans: FillNo}

	// the same pages keep working without a question
	for _, u := range []string{"https://zendesk.com/login", "https://www.zendesk.com/login"} {
		if MatchURL("https://zendesk.com", u) != "exact" {
			t.Fatalf("%s is not exact", u)
		}
		if _, pw, _, _, err := GetApproved(v, "z", u, never.ask); err != nil || pw != "P" {
			t.Fatalf("%s: %v", u, err)
		}
	}
	if len(never.asked) != 0 {
		t.Fatalf("asked on the entry's own host: %v", never.asked)
	}

	// a subdomain: listed, but the old approval does not count
	if items := Lookup(v, "https://evil.zendesk.com/"); len(items) != 1 || items[0].Match != "domain" || items[0].User != "" {
		t.Fatalf("lookup %+v", items)
	}
	if _, pw, _, _, err := GetApproved(v, "z", "https://evil.zendesk.com/", never.ask); !errors.Is(err, ErrFillDenied) || pw != "" {
		t.Fatalf("subdomain filled on an old approval: %q %v", pw, err)
	}
	if len(never.asked) != 1 || never.asked[0] != "Zendesk@https://evil.zendesk.com" {
		t.Fatalf("asked %v", never.asked)
	}
	if _, _, _, _, err := GetApproved(v, "z", "https://a.zendesk.com/", never.ask); !errors.Is(err, ErrFillDenied) {
		t.Fatalf("legacy host-only approval held on a subdomain: %v", err)
	}

	// a fresh «Πάντα» on a.zendesk.com holds there, and only there
	always := &askCounter{ans: FillAlways}
	if _, pw, _, added, err := GetApproved(v, "z", "https://a.zendesk.com/x", always.ask); err != nil || pw != "P" || !added {
		t.Fatalf("approve a: %v added=%v", err, added)
	}
	if _, pw, _, _, err := GetApproved(v, "z", "https://a.zendesk.com/y", never.ask); err != nil || pw != "P" {
		t.Fatalf("approval of a lost: %v", err)
	}
	if items := Lookup(v, "https://a.zendesk.com/"); len(items) != 1 || items[0].User != "u" || items[0].Match != "domain" {
		t.Fatalf("lookup a %+v", items)
	}
	n := len(never.asked)
	if _, _, _, _, err := GetApproved(v, "z", "https://b.zendesk.com/", never.ask); !errors.Is(err, ErrFillDenied) {
		t.Fatalf("approval of a.zendesk.com held on b.zendesk.com: %v", err)
	}
	if len(never.asked) != n+1 {
		t.Fatal("b.zendesk.com was not asked about")
	}
	// nor on http, another port, or deeper below
	for _, u := range []string{"https://x.a.zendesk.com/", "https://a.zendesk.com:8443/"} {
		if _, _, _, _, err := GetApproved(v, "z", u, never.ask); err == nil {
			t.Fatalf("approval of a.zendesk.com held on %s", u)
		}
	}
	// a subdomain approval never counts as one for the entry's own host
	v.Entries[0].FillOK = []string{"sub:https://zendesk.com"}
	if _, _, _, _, err := GetApproved(v, "z", "https://zendesk.com/", never.ask); !errors.Is(err, ErrFillDenied) {
		t.Fatalf("sub: key held on an exact match: %v", err)
	}
	v.Entries[0].FillOK = []string{"sub:https://a.zendesk.com", "https://zendesk.com"}
	if got := strings.Join(v.FillApprovals("z"), " | "); got != "https://a.zendesk.com (υποτομέας) | https://zendesk.com" {
		t.Fatalf("approvals listed as %q", got)
	}

	// «Μόνο τώρα» on a subdomain fills once and keeps nothing
	v.Entries[0].FillOK = nil
	once := &askCounter{ans: FillOnce}
	if _, pw, _, added, err := GetApproved(v, "z", "https://c.zendesk.com/", once.ask); err != nil || pw != "P" || added {
		t.Fatalf("once: %v added=%v", err, added)
	}
	if len(v.Entries[0].FillOK) != 0 {
		t.Fatalf("once kept %v", v.Entries[0].FillOK)
	}
}

// With ExactHost a subdomain never matches at all, whatever was approved.
func TestExactHostSubdomainNoMatch(t *testing.T) {
	v := testVault(t, PwEntry{ID: "z", Title: "Z", URL: "https://zendesk.com", Password: "P", ExactHost: true,
		FillOK: []string{"sub:https://evil.zendesk.com", "https://evil.zendesk.com"}})
	always := &askCounter{ans: FillAlways}
	if _, _, _, _, err := GetApproved(v, "z", "https://evil.zendesk.com/", always.ask); !errors.Is(err, ErrFillNoMatch) {
		t.Fatalf("ExactHost entry on a subdomain: %v", err)
	}
	if len(always.asked) != 0 {
		t.Fatal("asked for an entry that does not match")
	}
	if _, pw, _, _, err := GetApproved(v, "z", "https://www.zendesk.com/", always.ask); err != nil || pw != "P" {
		t.Fatalf("www: %v", err)
	}
}
