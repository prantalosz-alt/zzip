package main

import (
	"os"
	"os/exec"
	"testing"
)

// TestPopupFixtures runs testdata/popup.spec.js: extension/popup.js with a stubbed
// browser API (Playwright). The 2FA code is cleared from the clipboard after 30 s only
// if it is still there; «denied» from Zzip has its message. Skipped without Playwright.
func TestPopupFixtures(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	pw := os.Getenv("ZZIP_PLAYWRIGHT")
	if pw == "" {
		pw = "/opt/npm-tools/node_modules/playwright"
	}
	if _, err := os.Stat(pw); err != nil {
		t.Skip("Playwright not installed")
	}
	cmd := exec.Command(node, "testdata/popup.spec.js", "extension")
	cmd.Env = append(os.Environ(), "ZZIP_PLAYWRIGHT="+pw, "LANG=C.UTF-8", "LC_ALL=C.UTF-8")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
