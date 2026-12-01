package main

import (
	"path/filepath"
	"strings"
)

// Trust decisions kept free of Windows calls so they can be tested anywhere: which
// temporary copies count as programs, which browser binary is the real one, where the
// browser is looked for first, and how a revocation answer is read.

// tempOpenPolicy: what «Άνοιγμα με πρόγραμμα» must do for one entry before it runs.
type tempOpenPolicy struct {
	confirm bool // ask first (program or script), with «Όχι» as the default button
	markWeb bool // give the decrypted copy the Mark of the Web (ZoneId=3) so SmartScreen checks it
}

// policyForTempOpen: programs and scripts (isProgramFile, lockedbanner.go) are asked
// about and marked as coming from the Internet; documents are opened as before.
func policyForTempOpen(name string) tempOpenPolicy {
	p := isProgramFile(name)
	return tempOpenPolicy{confirm: p, markWeb: p || isActiveContent(name)}
}

// isActiveContent: documents that can carry code (macros, scripts) without being
// programs themselves. Not asked about like a program, but marked from the Internet
// so Office Protected View / the browser SmartScreen still weighs in.
func isActiveContent(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".xlsb", ".pptm", ".potm", ".ppam", ".ppsm", ".sldm",
		".html", ".htm", ".xhtml", ".svg", ".one", ".onepkg", ".cab":
		return true
	}
	return false
}

// browserPublishers: the code-signing subject that must have signed each browser.
var browserPublishers = map[string][]string{
	"chrome": {"Google LLC"},
	"edge":   {"Microsoft Corporation"},
	"brave":  {"Brave Software, Inc."},
}

// browserIdentity: what the signed VERSIONINFO of the browser's main program says.
// A valid publisher signature alone is not enough: Google and Microsoft sign many
// programs (updaters, tools), and any of them copied over a per-user chrome.exe would
// pass a publisher-only check.
type browserIdentity struct {
	original []string // accepted OriginalFilename values
	product  string   // ProductName must start with this
}

var browserIdentities = map[string]browserIdentity{
	"chrome": {original: []string{"chrome.exe"}, product: "Google Chrome"},
	// Chromium-based builds may keep Chromium's own OriginalFilename (chrome.exe); the
	// product name still has to be theirs.
	"edge":  {original: []string{"msedge.exe", "chrome.exe"}, product: "Microsoft Edge"},
	"brave": {original: []string{"brave.exe", "chrome.exe"}, product: "Brave"},
}

// browserForPublishers: the browser id whose publisher list is exactly pubs ("" if none),
// so every caller of verifyPublisher with browserPublishers[id] also gets the identity check.
func browserForPublishers(pubs []string) string {
	for id, want := range browserPublishers {
		if len(want) != len(pubs) {
			continue
		}
		same := true
		for i := range want {
			if want[i] != pubs[i] {
				same = false
				break
			}
		}
		if same {
			return id
		}
	}
	return ""
}

// browserVersionOK: the OriginalFilename / ProductName read from the file match browser id.
func browserVersionOK(id, original, product string) bool {
	want, ok := browserIdentities[id]
	if !ok {
		return false
	}
	original, product = strings.TrimSpace(original), strings.TrimSpace(product)
	if product == "" || !strings.HasPrefix(strings.ToLower(product), strings.ToLower(want.product)) {
		return false
	}
	for _, o := range want.original {
		if strings.EqualFold(original, o) {
			return true
		}
	}
	return false
}

// browserCandidates: where to look for the browser, in order. Machine-wide folders
// (Program Files, not writable without admin) always come before the per-user folder
// (%LOCALAPPDATA%, writable by any program the user runs). Empty and repeated bases
// are skipped.
func browserCandidates(machine []string, user, vendor, exe string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(base string) {
		base = strings.TrimSpace(base)
		if base == "" {
			return
		}
		p := filepath.Join(base, vendor, exe)
		if k := strings.ToLower(filepath.Clean(p)); !seen[k] {
			seen[k] = true
			out = append(out, p)
		}
	}
	for _, b := range machine {
		add(b)
	}
	add(user)
	return out
}

// WinVerifyTrust results that concern revocation (winerror.h).
const (
	hrCertERevoked            = 0x800B010C
	hrCertERevocationFailure  = 0x800B010E
	hrCryptERevoked           = 0x80092010
	hrCryptENoRevocationCheck = 0x80092012
	hrCryptERevocationOffline = 0x80092013
)

const (
	revocationOK      = iota // signature valid, not revoked
	revocationUnknown        // revocation could not be checked (offline, nothing cached)
	revocationBad            // revoked, or the signature is invalid
)

// revocationVerdict reads the result of a revocation-checking (cache-only) verification.
// «Unknown» is a soft failure: the caller falls back to a check without revocation, so
// an offline PC never waits for or is refused by the network.
func revocationVerdict(hr uint32) int {
	switch hr {
	case 0:
		return revocationOK
	case hrCertERevocationFailure, hrCryptENoRevocationCheck, hrCryptERevocationOffline:
		return revocationUnknown
	}
	return revocationBad
}
