package core

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatchURL(t *testing.T) {
	cases := []struct {
		entry, page, want string
	}{
		// exact
		{"https://example.com", "https://example.com/login", "exact"},
		{"example.com", "https://example.com/", "exact"},
		{"https://www.example.com/a", "https://example.com/b", "exact"},
		{"https://example.com", "https://www.example.com/", "exact"},
		{"https://EXAMPLE.com", "https://example.COM/", "exact"},
		{"https://example.com.", "https://example.com/", "exact"},
		{"https://example.com", "https://example.com./", "exact"},
		{"https://example.com:8443", "https://example.com/", ""},     // ports are compared (pentest #7)
		{"https://example.com", "https://example.com:444/x?y#z", ""}, // ports are compared
		{"https://example.com:443", "https://example.com/", "exact"}, // the default port, written
		{"https://example.com", "https://example.com:443/", "exact"},
		{"https://example.com:8443", "https://example.com:08443/", "exact"},
		{"http://example.com", "https://example.com/", "exact"}, // http entry, https page: an upgrade
		{"http://example.com:80", "https://example.com/", ""},   // ... only without a port
		{"http://example.com", "https://example.com:8443/", ""},
		// domain
		{"https://example.com", "https://login.example.com/", "domain"},
		{"https://accounts.example.com", "https://example.com/", ""},
		{"https://a.example.com", "https://b.example.com/", ""},
		{"https://victim.zendesk.com", "https://evil.zendesk.com/", ""},
		{"https://victim.atlassian.net", "https://evil.atlassian.net/", ""},
		{"https://accounts.google.com", "https://sites.google.com/", ""},
		{"https://victim.zendesk.com", "https://help.victim.zendesk.com/", "domain"},
		{"https://www.example.com", "https://login.example.com/", ""}, // www. never widens (pentest #7)
		{"https://www.example.com", "https://a.www.example.com/", "domain"},
		{"https://www.co.uk", "https://co.uk/", ""},
		{"https://shop.example.co.uk", "https://www.example.co.uk/", ""},
		{"https://example.co.uk", "https://shop.example.co.uk/", "domain"},
		{"https://example.com.gr", "https://my.example.com.gr/", "domain"},
		// lookalikes
		{"https://paypal.com", "https://paypal.com.evil.com/", ""},
		{"https://paypal.com", "https://evil-paypal.com/", ""},
		{"https://paypal.com", "https://paypalcom.evil/", ""},
		{"https://paypal.com", "https://paypal.co/", ""},
		{"https://paypal.com", "https://xn--pypal-4ve.com/", ""},   // Cyrillic а
		{"https://paypal.com", "https://pаypal.com/", ""},          // the same, as Unicode
		{"https://paypal.com", "https://paypal.com@evil.com/", ""}, // userinfo trick
		{"https://paypal.com@evil.com", "https://evil.com/", ""},   // entries with user info never match
		{"https://paypal.com@evil.com", "https://paypal.com/", ""},
		{"https://evil.com/paypal.com", "https://paypal.com/", ""},
		{"https://paypal.com", "https://evil.com/?u=https://paypal.com", ""},
		{"https://paypal.com", "https://evil.com/#paypal.com", ""},
		// public suffixes: nobody shares a suffix
		{"https://a.github.io", "https://b.github.io/", ""},
		{"https://github.io", "https://evil.github.io/", ""},
		{"https://a.github.io", "https://a.github.io/", "exact"},
		{"https://a.github.io", "https://x.a.github.io/", ""}, // private suffix: no domain matching
		{"https://example.co.uk", "https://evil.co.uk/", ""},
		{"https://co.uk", "https://evil.co.uk/", ""},
		{"https://example.com.gr", "https://evil.com.gr/", ""},
		{"https://com.gr", "https://example.com.gr/", ""},
		{"https://com", "https://example.com/", ""},
		{"https://blogspot.com", "https://evil.blogspot.com/", ""},
		{"https://a.blogspot.com", "https://b.blogspot.com/", ""},
		// IDN
		{"https://xn--bcher-kva.de", "https://bücher.de/", "exact"},
		{"https://xn--bcher-kva.de", "https://BÜCHER.de/", "exact"},
		{"https://xn--bcher-kva.de", "https://xn--bcher-kva.de/", "exact"},
		{"https://xn--bcher-kva.de", "https://shop.xn--bcher-kva.de/", "domain"},
		{"https://bucher.de", "https://bücher.de/", ""},
		{"https://bücher.de", "https://bücher.de/", ""}, // entries must be ASCII (SafeURL)
		{"https://example.com", "https://xn--zz-zzz.com/", ""},
		// IPs: exact only
		{"https://192.168.1.10", "https://192.168.1.10/", "exact"},
		{"https://192.168.1.10:8443", "https://192.168.1.10/x", ""},
		{"https://192.168.1.10:8443", "https://192.168.1.10:8443/x", "exact"},
		{"https://192.168.1.10", "https://192.168.1.11/", ""},
		{"https://10.0.0.1", "https://1.0.0.1/", ""},
		{"https://[::1]", "https://[0:0::1]/", "exact"},
		{"https://[2001:db8::1]", "https://[2001:db8::2]/", ""},
		{"https://1.2.3", "https://1.2.3/", ""},
		{"https://example.com", "https://93.184.216.34/", ""},
		// http pages: only this computer
		{"http://localhost:3000", "http://localhost:3000/", "exact"},
		{"http://localhost:3000", "http://localhost:8080/", ""}, // never across ports
		{"http://127.0.0.1", "http://127.0.0.1:8000/", ""},
		{"http://127.0.0.1:8000", "http://127.0.0.1:8000/", "exact"},
		{"http://localhost:3000", "https://localhost:3000/", ""},
		{"localhost", "http://localhost/", ""}, // an address without scheme is https
		{"https://localhost", "http://localhost/", ""},
		{"https://example.com", "http://example.com/", ""},
		{"http://example.com", "http://example.com/", ""},
		{"http://[::1]", "http://[::1]/", ""},
		{"http://127.0.0.2", "http://127.0.0.2/", ""},
		// other pages
		{"https://example.com", "javascript:alert(1)//example.com", ""},
		{"https://example.com", "data:text/html,example.com", ""},
		{"https://example.com", "file:///C:/example.com", ""},
		{"https://example.com", "file://example.com/x", ""},
		{"https://example.com", "chrome://settings", ""},
		{"https://example.com", "chrome-extension://heeohnemmnpemfpkhfnielnppiimhmgd/popup.html", ""},
		{"https://example.com", "about:blank", ""},
		{"https://example.com", "ftp://example.com/", ""},
		{"https://example.com", "wss://example.com/", ""},
		{"https://example.com", "blob:https://example.com/123", ""},
		{"https://example.com", "https:example.com", ""},
		{"https://example.com", "//example.com/", ""},
		{"https://example.com", "example.com", ""},
		{"https://example.com", "", ""},
		{"https://example.com", "https://", ""},
		{"https://example.com", "https://./", ""},
		{"https://example.com", "https://example..com/", ""},
		{"https://example.com", "https://.example.com/", ""},
		{"https://example.com", "https://[fe80::1%25eth0]/", ""},
		{"https://example.com", "https://exa mple.com/", ""},
		{"https://example.com", "https://example.com\x00.evil.com/", ""},
		{"https://example.com", "https://" + strings.Repeat("a", 20000) + ".com/", ""},
		// bad entries
		{"", "https://example.com/", ""},
		{"   ", "https://example.com/", ""},
		{"javascript:alert(1)", "https://example.com/", ""},
		{"file:///C:/x", "https://example.com/", ""},
		{"https://", "https://example.com/", ""},
		{"https://.", "https://example.com/", ""},
		{"ftp://example.com", "https://example.com/", ""},
		{"https://exa mple.com", "https://example.com/", ""},
		{"https://example.com/<script>", "https://example.com/", ""},
	}
	for _, c := range cases {
		if got := MatchURL(c.entry, c.page); got != c.want {
			t.Errorf("MatchURL(%q, %q) = %q, want %q", c.entry, c.page, got, c.want)
		}
	}
}

func TestPageHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://WWW.Example.com./x":  "example.com",
		"https://bücher.de/":          "xn--bcher-kva.de",
		"http://localhost:1/":         "localhost",
		"http://example.com/":         "",
		"file:///C:/x":                "",
		"https://paypal.com@evil.com": "",
	} {
		if got := PageHost(in); got != want {
			t.Errorf("PageHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func testVault(t *testing.T, entries ...PwEntry) *PwVault {
	t.Helper()
	v := &PwVault{Path: filepath.Join(t.TempDir(), "v.zzip"), key: make([]byte, 32)}
	for _, e := range entries {
		v.Upsert(e)
	}
	return v
}

func TestLookup(t *testing.T) {
	v := testVault(t,
		PwEntry{ID: "1", Title: "zeta", URL: "https://login.example.com", Username: "z", Password: "pz"},
		PwEntry{ID: "2", Title: "Alpha", URL: "https://example.com", Username: "a", Password: "pa"},
		PwEntry{ID: "3", Title: "beta", URL: "https://www.example.com/login", Username: "b", Password: "pb"},
		PwEntry{ID: "4", Title: "Other", URL: "https://example.org", Username: "o", Password: "po"},
		PwEntry{ID: "5", Title: "No URL", Username: "n", Password: "pn"},
		PwEntry{ID: "6", Title: "Gamma", URL: "https://shop.example.com", Username: "g", Password: "pg"},
		PwEntry{ID: "7", Title: "Evil", URL: "https://example.com.evil.com", Username: "e", Password: "pe"},
	)
	items := Lookup(v, "https://shop.example.com/signin")
	var got []string
	for _, it := range items {
		got = append(got, it.ID+":"+it.Match)
	}
	want := "6:exact 2:domain" // a saved www.example.com is not widened to shop.example.com (pentest #7)
	if strings.Join(got, " ") != want {
		t.Fatalf("Lookup = %v, want %s", got, want)
	}
	b, _ := json.Marshal(AfList(items))
	if strings.Contains(string(b), "pa") && strings.Contains(string(b), "password") {
		t.Fatalf("list reply holds passwords: %s", b)
	}
	if bytes.Contains(b, []byte(`"pa"`)) || bytes.Contains(b, []byte(`"pb"`)) {
		t.Fatalf("list reply holds passwords: %s", b)
	}
	if n := len(Lookup(v, "http://example.com/")); n != 0 {
		t.Fatalf("http page matched %d entries", n)
	}
	if n := len(Lookup(v, "javascript:x")); n != 0 {
		t.Fatalf("javascript page matched %d entries", n)
	}
	if Lookup(nil, "https://example.com/") != nil {
		t.Fatal("nil vault matched")
	}
}

func TestLookupLimitAndLocked(t *testing.T) {
	v := testVault(t)
	for i := 0; i < 80; i++ {
		v.Upsert(PwEntry{ID: NewPwID(), Title: "t" + string(rune('A'+i%26)), URL: "https://example.com", Password: "x"})
	}
	v.Upsert(PwEntry{ID: "exact1", Title: "zzz", URL: "https://a.example.com", Password: "x"})
	items := Lookup(v, "https://a.example.com/")
	if len(items) != MaxAutofillItems {
		t.Fatalf("got %d items, want %d", len(items), MaxAutofillItems)
	}
	if items[0].ID != "exact1" {
		t.Fatalf("exact match not first: %+v", items[0])
	}
	for i := 2; i < len(items); i++ {
		if strings.ToLower(items[i-1].Title) > strings.ToLower(items[i].Title) {
			t.Fatalf("not sorted by title at %d", i)
		}
	}
	v.Lock()
	if Lookup(v, "https://example.com/") != nil {
		t.Fatal("locked vault listed entries")
	}
	if _, _, _, ok := getForFill(v, "exact1", "https://example.com/"); ok {
		t.Fatal("locked vault filled")
	}
}

func TestGetForFill(t *testing.T) {
	v := testVault(t,
		PwEntry{ID: "a1", Title: "A", URL: "https://example.com", Username: "u", Password: "secret", TOTP: "JBSWY3DPEHPK3PXP"},
		PwEntry{ID: "b2", Title: "B", URL: "https://other.com", Username: "u2", Password: "s2"},
		PwEntry{ID: "c3", Title: "C", URL: "https://example.com", Username: "u3", Password: "s3", TOTP: "not base32!"},
	)
	u, p, code, ok := getForFill(v, "a1", "https://accounts.example.com/login")
	if !ok || u != "u" || p != "secret" || len(code) != 6 {
		t.Fatalf("GetForFill = %q %q %q %v", u, p, code, ok)
	}
	if _, _, code, ok := getForFill(v, "c3", "https://example.com/"); !ok || code != "" {
		t.Fatalf("bad TOTP secret: code %q ok %v", code, ok)
	}
	for _, c := range []struct{ id, page string }{
		{"b2", "https://example.com/"}, // the id is real but belongs to another site
		{"a1", "https://evil.com/"},    // wrong page
		{"a1", "http://example.com/"},  // downgraded page
		{"a1", "https://example.com.evil.com/"},
		{"zz", "https://example.com/"}, // no such id
		{"", "https://example.com/"},
		{"a1", ""},
	} {
		if _, p, _, ok := getForFill(v, c.id, c.page); ok || p != "" {
			t.Errorf("getForFill(%q, %q) filled", c.id, c.page)
		}
	}
	// the entry's address changes after the list: the new check wins
	e := v.Entries[0]
	e.URL = "https://changed.org"
	v.Upsert(e)
	if _, _, _, ok := getForFill(v, "a1", "https://example.com/"); ok {
		t.Fatal("filled after the entry moved to another site")
	}
}

func TestFraming(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMsg(&buf, AfFill("u", "p<&>", "")); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	if n := binary.LittleEndian.Uint32(raw); int(n) != len(raw)-4 {
		t.Fatalf("length %d, body %d", n, len(raw)-4)
	}
	if string(raw[4:]) != `{"ok":true,"user":"u","password":"p<&>","totp":""}` {
		t.Fatalf("body %s", raw[4:])
	}
	b, err := ReadMsg(bytes.NewReader(raw), MaxAutofillIn)
	if err != nil || string(b) != string(raw[4:]) {
		t.Fatalf("ReadMsg = %q, %v", b, err)
	}
	// clean EOF between messages
	if _, err := ReadMsg(bytes.NewReader(nil), 10); err != io.EOF {
		t.Fatalf("empty stream: %v", err)
	}
	// too big, zero, truncated
	big := make([]byte, 4)
	binary.LittleEndian.PutUint32(big, MaxAutofillIn+1)
	if _, err := ReadMsg(bytes.NewReader(big), MaxAutofillIn); err == nil {
		t.Fatal("oversized message accepted")
	}
	huge := []byte{0xff, 0xff, 0xff, 0xff}
	if _, err := ReadMsg(bytes.NewReader(huge), MaxAutofillIn); err == nil {
		t.Fatal("4 GiB message accepted")
	}
	if _, err := ReadMsg(bytes.NewReader([]byte{0, 0, 0, 0}), MaxAutofillIn); err == nil {
		t.Fatal("empty message accepted")
	}
	if _, err := ReadMsg(bytes.NewReader([]byte{10, 0, 0, 0, '{'}), MaxAutofillIn); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated body: %v", err)
	}
	if _, err := ReadMsg(bytes.NewReader([]byte{10, 0}), MaxAutofillIn); err == nil || err == io.EOF {
		t.Fatalf("truncated length: %v", err)
	}
	if err := WriteFrame(io.Discard, make([]byte, MaxAutofillOut+1)); err == nil {
		t.Fatal("oversized reply written")
	}
	// replies keep the fields the extension needs even when false / empty
	for v, want := range map[*AutofillResponse]string{
		ptr(AfStatus(false, false, "1.4.0")): `{"ok":true,"running":false,"unlocked":false,"version":"1.4.0"}`,
		ptr(AfList(nil)):                     `{"ok":true,"items":[]}`,
		ptr(AfError(AfErrNoMatch)):           `{"ok":false,"error":"nomatch"}`,
		ptr(AutofillResponse{OK: true}):      `{"ok":true}`,
	} {
		b, _ := json.Marshal(v)
		if string(b) != want {
			t.Errorf("got %s, want %s", b, want)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestParseAutofillRequest(t *testing.T) {
	ok := []string{
		`{"op":"status"}`,
		`{"op":"show"}`,
		`{"op":"list","url":"https://example.com/"}`,
		`{"op":"get","id":"0a1b2c3d4e5f6071","url":"https://example.com/"}`,
		`{"op":"status","extra":1}`,
	}
	bad := []string{
		``, `null`, `[]`, `{}`, `{"op":"STATUS"}`, `{"op":"delete"}`, `{"op":1}`,
		`{"op":"list"}`, `{"op":"get","url":"https://x.com"}`, `{"op":"get","id":"a"}`,
		`{"op":"get","id":"../x","url":"https://x.com"}`,
		`{"op":"get","id":"` + strings.Repeat("a", 65) + `","url":"https://x.com"}`,
		`{"op":"list","url":"https://` + strings.Repeat("a", 17000) + `"}`,
	}
	for _, s := range ok {
		if _, err := ParseAutofillRequest([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range bad {
		if _, err := ParseAutofillRequest([]byte(s)); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

func TestValidOrigin(t *testing.T) {
	ids := []string{"heeohnemmnpemfpkhfnielnppiimhmgd"}
	if !ValidOrigin("chrome-extension://heeohnemmnpemfpkhfnielnppiimhmgd/", ids) {
		t.Fatal("own extension refused")
	}
	for _, s := range []string{
		"chrome-extension://heeohnemmnpemfpkhfnielnppiimhmgd",
		"chrome-extension://heeohnemmnpemfpkhfnielnppiimhmgd//",
		"chrome-extension://heeohnemmnpemfpkhfnielnppiimhmgdx/",
		"chrome-extension://HEEOHNEMMNPEMFPKHFNIELNPPIIMHMGD/",
		"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
		"chrome-extension:///",
		"chrome-extension://heeohnemmnpemfpkhfnielnppiimhmgd/ ",
		"https://heeohnemmnpemfpkhfnielnppiimhmgd/",
		"",
	} {
		if ValidOrigin(s, ids) {
			t.Errorf("%q accepted", s)
		}
	}
	if ValidOrigin("chrome-extension:///", []string{""}) {
		t.Error("empty id accepted")
	}
	m, err := NativeHostManifest(`C:\Program Files\Zzip\Zzip.exe`, ids)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(m, &got); err != nil {
		t.Fatal(err)
	}
	if got["name"] != "com.zzip.autofill" || got["type"] != "stdio" || got["path"] != `C:\Program Files\Zzip\Zzip.exe` {
		t.Fatalf("manifest %s", m)
	}
	if o := got["allowed_origins"].([]any); len(o) != 1 || o[0] != "chrome-extension://heeohnemmnpemfpkhfnielnppiimhmgd/" {
		t.Fatalf("origins %v", o)
	}
}
