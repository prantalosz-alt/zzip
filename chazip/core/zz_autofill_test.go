package core

import "testing"

// The cases of zz_pentest_af_test.go (pentest #7), with the answers now required.
func TestPentestAutofillCases(t *testing.T) {
	for _, c := range [][3]string{
		{"https://bank.gr/login", "https://bank.gr:8443/", ""},
		{"http://localhost:3000/admin", "http://localhost:9999/", ""},
		{"http://localhost:3000/admin", "https://localhost:1/", ""},
		{"https://bank.gr", "https://evil.bank.gr/", "domain"}, // below the saved host: shown as "domain", never "exact"
		{"https://www.bank.gr", "https://x.bank.gr/", ""},
		{"https://a.github.io", "https://b.github.io/", ""},
		{"https://bank.gr", "https://bank.gr.evil.com/", ""},
		{"https://bank.gr", "https://user@bank.gr/", ""},
		{"https://192.168.1.1", "https://192.168.1.1:4443/", ""},
		{"https://[::1]:8443", "https://[::1]:8443/", "exact"},
		{"https://[::1]:8443", "https://[::1]:8444/", ""},
		{"https://bank.gr:99999", "https://bank.gr/", ""},
		{"https://www.github.io", "https://github.io/", ""},
	} {
		if got := MatchURL(c[0], c[1]); got != c[2] {
			t.Errorf("MatchURL(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
