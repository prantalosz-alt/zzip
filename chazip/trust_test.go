package main

import (
	"path/filepath"
	"testing"
)

func TestTrustTempOpenPolicy(t *testing.T) {
	for name, want := range map[string]bool{
		"setup.exe": true, "run.BAT": true, "x.lnk": true, "a.ps1": true, "d/s.cmd": true,
		"notes.docx": false, "a.pdf": false, "pic.jpg": false, "noext": false,
	} {
		p := policyForTempOpen(name)
		if p.confirm != want || p.markWeb != want {
			t.Errorf("%s: %+v, want %v", name, p, want)
		}
	}
}

func TestTrustBrowserIdentity(t *testing.T) {
	cases := []struct {
		id, orig, prod string
		ok             bool
	}{
		{"chrome", "chrome.exe", "Google Chrome", true},
		{"chrome", "CHROME.EXE", " Google Chrome ", true},
		{"chrome", "GoogleUpdate.exe", "Google Update", false}, // Google-signed, not the browser
		{"chrome", "chrome.exe", "", false},
		{"chrome", "", "Google Chrome", false},
		{"chrome", "chrome.exe", "Chromium", false},
		{"edge", "msedge.exe", "Microsoft Edge", true},
		{"edge", "notepad.exe", "Microsoft® Windows® Operating System", false},
		{"brave", "brave.exe", "Brave Browser", true},
		{"brave", "chrome.exe", "Brave", true},
		{"nope", "chrome.exe", "Google Chrome", false},
	}
	for _, c := range cases {
		if browserVersionOK(c.id, c.orig, c.prod) != c.ok {
			t.Errorf("%+v", c)
		}
	}
	for id, pubs := range browserPublishers {
		if browserForPublishers(pubs) != id {
			t.Errorf("publishers of %s", id)
		}
		if _, ok := browserIdentities[id]; !ok {
			t.Errorf("no identity for %s", id)
		}
	}
	if browserForPublishers([]string{"The Document Foundation"}) != "" || browserForPublishers(nil) != "" {
		t.Fatal("non-browser publishers")
	}
}

func TestTrustBrowserCandidates(t *testing.T) {
	got := browserCandidates([]string{"PF", "", "PF86", "pf"}, "LAD", "Google", "chrome.exe")
	want := []string{filepath.Join("PF", "Google", "chrome.exe"), filepath.Join("PF86", "Google", "chrome.exe"), filepath.Join("LAD", "Google", "chrome.exe")}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v", got)
		}
	}
	if got[len(got)-1] != filepath.Join("LAD", "Google", "chrome.exe") {
		t.Fatal("per-user folder must come last")
	}
	if c := browserCandidates(nil, "", "G", "c.exe"); len(c) != 0 {
		t.Fatal(c)
	}
}

func TestTrustRevocationVerdict(t *testing.T) {
	for hr, want := range map[uint32]int{
		0: revocationOK, hrCryptERevocationOffline: revocationUnknown, hrCryptENoRevocationCheck: revocationUnknown,
		hrCertERevocationFailure: revocationUnknown, hrCertERevoked: revocationBad, hrCryptERevoked: revocationBad,
		0x800B0100: revocationBad, // TRUST_E_NOSIGNATURE
	} {
		if revocationVerdict(hr) != want {
			t.Errorf("%#x", hr)
		}
	}
}
