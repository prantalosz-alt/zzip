package core

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// askCounter answers every question with ans and records what was asked.
type askCounter struct {
	ans   FillAnswer
	asked []string
}

func (a *askCounter) ask(title, host string) FillAnswer {
	a.asked = append(a.asked, title+"@"+host)
	return a.ans
}

func TestFillApprovalAnswers(t *testing.T) {
	v := testVault(t,
		PwEntry{ID: "a1", Title: "Τράπεζα", URL: "https://bank.gr", Username: "maria", Password: "secret", TOTP: "JBSWY3DPEHPK3PXP"},
	)
	page := "https://bank.gr/login"

	// «Όχι» (and no answer at all): nothing, and nothing kept
	no := &askCounter{ans: FillNo}
	if u, p, code, added, err := GetApproved(v, "a1", page, no.ask); !errors.Is(err, ErrFillDenied) || u != "" || p != "" || code != "" || added {
		t.Fatalf("«Όχι» filled: %q %q %q %v %v", u, p, code, added, err)
	}
	if strings.Join(no.asked, ",") != "Τράπεζα@https://bank.gr" {
		t.Fatalf("question %v", no.asked)
	}
	if _, _, _, _, err := GetApproved(v, "a1", page, nil); !errors.Is(err, ErrFillDenied) {
		t.Fatalf("no way to ask: %v", err)
	}
	if _, _, _, _, err := GetApproved(v, "a1", page, func(string, string) FillAnswer { return FillAnswer(42) }); !errors.Is(err, ErrFillDenied) {
		t.Fatalf("unknown answer: %v", err)
	}

	// «Μόνο τώρα»: filled, nothing kept: the next fill asks again
	once := &askCounter{ans: FillOnce}
	u, p, code, added, err := GetApproved(v, "a1", page, once.ask)
	if err != nil || u != "maria" || p != "secret" || len(code) != 6 || added {
		t.Fatalf("«Μόνο τώρα»: %q %q %q %v %v", u, p, code, added, err)
	}
	if len(v.FillApprovals("a1")) != 0 {
		t.Fatal("«Μόνο τώρα» was kept")
	}
	GetApproved(v, "a1", page, once.ask)
	if len(once.asked) != 2 {
		t.Fatalf("«Μόνο τώρα» did not ask again: %v", once.asked)
	}

	// «Πάντα»: kept for this entry and this exact host; not asked again
	always := &askCounter{ans: FillAlways}
	if _, p, _, added, err := GetApproved(v, "a1", page, always.ask); err != nil || p != "secret" || !added {
		t.Fatalf("«Πάντα»: %q %v %v", p, added, err)
	}
	if got := v.FillApprovals("a1"); len(got) != 1 || got[0] != "https://bank.gr" {
		t.Fatalf("approvals %v", got)
	}
	never := &askCounter{ans: FillNo}
	if _, p, _, added, err := GetApproved(v, "a1", "https://bank.gr/other", never.ask); err != nil || p != "secret" || added || len(never.asked) != 0 {
		t.Fatalf("approved host asked again: %v %v %v", never.asked, added, err)
	}
}

func TestFillApprovalPerHost(t *testing.T) {
	v := testVault(t,
		PwEntry{ID: "a1", Title: "A", URL: "https://example.com", Password: "pa"}, // an old entry: subdomains too
		PwEntry{ID: "b2", Title: "B", URL: "https://example.com", Password: "pb"},
		PwEntry{ID: "l3", Title: "L", URL: "http://localhost:8080", Password: "pl"},
	)
	always := &askCounter{ans: FillAlways}
	if _, _, _, _, err := GetApproved(v, "a1", "https://example.com/", always.ask); err != nil {
		t.Fatal(err)
	}
	// another host (subdomain, www.), another entry, another port: each asks
	for _, c := range []struct{ id, page, host string }{
		{"a1", "https://login.example.com/", "https://login.example.com"},
		{"a1", "https://www.example.com/", "https://www.example.com"},
		{"b2", "https://example.com/", "https://example.com"},
		{"l3", "http://localhost:8080/", "http://localhost:8080"},
	} {
		no := &askCounter{ans: FillNo}
		if _, _, _, _, err := GetApproved(v, c.id, c.page, no.ask); !errors.Is(err, ErrFillDenied) || len(no.asked) != 1 || !strings.HasSuffix(no.asked[0], "@"+c.host) {
			t.Errorf("%s on %s: asked %v, %v", c.id, c.page, no.asked, err)
		}
	}
	// an entry that does not match is never asked about
	no := &askCounter{ans: FillAlways}
	if _, _, _, _, err := GetApproved(v, "a1", "https://evil.com/", no.ask); !errors.Is(err, ErrFillNoMatch) || len(no.asked) != 0 {
		t.Fatalf("non-matching page: %v %v", no.asked, err)
	}
	if _, _, _, _, err := GetApproved(v, "zz", "https://example.com/", no.ask); !errors.Is(err, ErrFillNoMatch) {
		t.Fatalf("unknown id: %v", err)
	}
	if title, host, ok := FillQuestion(v, "l3", "http://localhost:8080/x"); !ok || title != "L" || host != "http://localhost:8080" {
		t.Fatalf("FillQuestion = %q %q %v", title, host, ok)
	}
	if _, _, ok := FillQuestion(v, "l3", "http://localhost:9090/"); ok {
		t.Fatal("FillQuestion on another port")
	}
}

// The entry changes, is deleted or the vault locks while the question is open: nothing.
func TestFillApprovalChangedWhileAsking(t *testing.T) {
	for name, change := range map[string]func(v *PwVault){
		"moved": func(v *PwVault) {
			e := v.Entries[0]
			e.URL = "https://example.com/elsewhere"
			v.Upsert(e)
		},
		"exact": func(v *PwVault) {
			e := v.Entries[0]
			e.ExactHost = true
			v.Upsert(e)
		},
		"deleted": func(v *PwVault) { v.Delete("a1") },
		"locked":  func(v *PwVault) { v.Lock() },
	} {
		t.Run(name, func(t *testing.T) {
			v := testVault(t, PwEntry{ID: "a1", Title: "A", URL: "https://example.com", Password: "pa"})
			u, p, _, added, err := GetApproved(v, "a1", "https://login.example.com/", func(string, string) FillAnswer {
				change(v)
				return FillAlways
			})
			if !errors.Is(err, ErrFillNoMatch) || u != "" || p != "" || added {
				t.Fatalf("filled after %s: %q %v %v", name, p, added, err)
			}
			if v.key != nil && len(v.FillApprovals("a1")) != 0 {
				t.Fatal("approval kept")
			}
		})
	}
}

// The approvals live in the encrypted vault: kept by Save, by editing the entry with the
// same address, dropped when the address changes and by ForgetFillApprovals.
func TestFillApprovalsKept(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pw.zzip")
	const pw = "correct horse battery staple 2026!"
	v, err := CreatePwVault(p, pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	v.Upsert(PwEntry{ID: "a1", Title: "A", URL: "https://example.com", Password: "pa"})
	v.Upsert(PwEntry{ID: "b2", Title: "B", URL: "https://other.org", Password: "pb"})
	always := func(string, string) FillAnswer { return FillAlways }
	GetApproved(v, "a1", "https://example.com/", always)
	GetApproved(v, "a1", "https://www.example.com/", always)
	GetApproved(v, "b2", "https://other.org/", always)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	v, err = OpenPwVault(p, pw)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(v.FillApprovals("a1"), " "); got != "https://example.com https://www.example.com" {
		t.Fatalf("after reopening: %q", got)
	}
	// the editor saves the entry (its form has no approvals): they stay
	e := v.Entries[0]
	e.FillOK, e.Notes = nil, "νέα σημείωση"
	v.Upsert(e)
	if len(v.FillApprovals("a1")) != 2 {
		t.Fatal("editing the entry dropped its approvals")
	}
	// a form cannot bring approvals of its own
	e.FillOK = []string{"evil.com"}
	v.Upsert(e)
	if strings.Contains(strings.Join(v.FillApprovals("a1"), " "), "evil") {
		t.Fatal("Upsert took approvals from its argument")
	}
	// a new address: the old approvals go
	e.URL = "https://example.net"
	v.Upsert(e)
	if len(v.FillApprovals("a1")) != 0 {
		t.Fatal("approvals kept after the address changed")
	}
	if n := v.ForgetFillApprovals("b2"); n != 1 || len(v.FillApprovals("b2")) != 0 {
		t.Fatalf("ForgetFillApprovals(b2) = %d", n)
	}
	GetApproved(v, "a1", "https://example.net/", always)
	GetApproved(v, "b2", "https://other.org/", always)
	if n := v.ForgetFillApprovals(""); n != 2 {
		t.Fatalf("ForgetFillApprovals(all) = %d", n)
	}
	v.Lock()
}

// "list" gives ids and titles; a user name only for an entry approved on that host.
func TestLookupNoSecrets(t *testing.T) {
	v := testVault(t,
		PwEntry{ID: "a1", Title: "Τράπεζα", URL: "https://bank.gr", Username: "maria@example.com", Password: "pa-secret", TOTP: "JBSWY3DPEHPK3PXP", Notes: "PIN 1234"},
		PwEntry{ID: "b2", Title: "Δεύτερος", URL: "https://bank.gr", Username: "giannis@example.com", Password: "pb-secret"},
	)
	check := func(items []AutofillItem, approvedUser string) {
		t.Helper()
		b, _ := json.Marshal(AfList(items))
		for _, s := range []string{"pa-secret", "pb-secret", "JBSWY3DPEHPK3PXP", "PIN", "password", "totp", "giannis"} {
			if strings.Contains(string(b), s) {
				t.Fatalf("list reply holds %q: %s", s, b)
			}
		}
		if approvedUser == "" && strings.Contains(string(b), "maria") {
			t.Fatalf("user name of an unapproved entry: %s", b)
		}
		if approvedUser != "" && !strings.Contains(string(b), approvedUser) {
			t.Fatalf("approved entry without its user name: %s", b)
		}
	}
	check(Lookup(v, "https://bank.gr/"), "")
	GetApproved(v, "a1", "https://bank.gr/", func(string, string) FillAnswer { return FillAlways })
	check(Lookup(v, "https://bank.gr/"), "maria@example.com")
	check(Lookup(v, "https://www.bank.gr/"), "") // approved for bank.gr only
}

// ExactHost (every new entry): the very host only, never its subdomains.
func TestExactHost(t *testing.T) {
	exact := PwEntry{ID: "e1", Title: "E", URL: "https://bank.gr", Password: "pe", ExactHost: true}
	old := PwEntry{ID: "o1", Title: "O", URL: "https://bank.gr", Password: "po"}
	for _, c := range []struct {
		page, exact, old string
	}{
		{"https://bank.gr/login", "exact", "exact"},
		{"https://www.bank.gr/login", "exact", "exact"}, // www. is the same site
		{"https://login.bank.gr/", "", "domain"},
		{"https://a.b.bank.gr/", "", "domain"},
		{"https://bank.gr.evil.com/", "", ""},
		{"http://bank.gr/", "", ""},
	} {
		if got := MatchEntryURL(exact, c.page); got != c.exact {
			t.Errorf("exact entry on %s: %q, want %q", c.page, got, c.exact)
		}
		if got := MatchEntryURL(old, c.page); got != c.old {
			t.Errorf("old entry on %s: %q, want %q", c.page, got, c.old)
		}
	}
	v := testVault(t, exact, old)
	var ids []string
	for _, it := range Lookup(v, "https://login.bank.gr/") {
		ids = append(ids, it.ID)
	}
	if strings.Join(ids, " ") != "o1" {
		t.Fatalf("Lookup on a subdomain = %v", ids)
	}
	if _, _, _, ok := getForFill(v, "e1", "https://login.bank.gr/"); ok {
		t.Fatal("exact-host entry filled on a subdomain")
	}
	if _, _, _, _, err := GetApproved(v, "e1", "https://login.bank.gr/", func(string, string) FillAnswer { return FillAlways }); !errors.Is(err, ErrFillNoMatch) {
		t.Fatalf("exact-host entry asked about on a subdomain: %v", err)
	}
	// imported entries are new entries: exact host
	list, err := ImportCSV(strings.NewReader("name,url,username,password\nBank,https://bank.gr,u,p\n"))
	if err != nil || len(list) != 1 || !list[0].ExactHost {
		t.Fatalf("imported entry: %+v %v", list, err)
	}
	// the flag survives JSON (the vault file), and an old entry without it stays wide
	var back []PwEntry
	b, _ := json.Marshal([]PwEntry{exact, old})
	if json.Unmarshal(b, &back) != nil || !back[0].ExactHost || back[1].ExactHost {
		t.Fatalf("JSON: %s", b)
	}
	if strings.Contains(string(b[strings.Index(string(b), `"o1"`):]), "exactHost") {
		t.Fatalf("an old entry gained the flag: %s", b)
	}
}

func TestAfDeniedCode(t *testing.T) {
	b, _ := json.Marshal(AfError(AfErrDenied))
	if string(b) != `{"ok":false,"error":"denied"}` {
		t.Fatalf("%s", b)
	}
}

// r45 LOW: the scheme is part of the approval. «Πάντα» on https does not hold on http
// (an unencrypted page of the same host), nor the reverse; an approval kept by an older
// version (host only) still holds, on https only.
func TestFillApprovalScheme(t *testing.T) {
	v := testVault(t,
		PwEntry{ID: "a", Title: "Bank", URL: "https://bank.gr", Password: "P", ExactHost: true},
		PwEntry{ID: "o", Title: "Old", URL: "https://bank.gr", Password: "P"},
		PwEntry{ID: "l", Title: "Local", URL: "http://localhost", Password: "P"},
	)
	v.Entries[1].FillOK = []string{"bank.gr"} // as an older version kept it
	always := func(string, string) FillAnswer { return FillAlways }
	never := &askCounter{ans: FillNo}
	if _, _, _, _, err := GetApproved(v, "a", "https://bank.gr/login", always); err != nil {
		t.Fatal(err)
	}
	if _, pw, _, _, err := GetApproved(v, "a", "https://bank.gr:443/x", never.ask); err != nil || pw != "P" {
		t.Fatalf("https approval: %v", err)
	}
	if _, pw, _, _, err := GetApproved(v, "a", "http://bank.gr/", never.ask); err == nil || pw != "" {
		t.Fatalf("an https approval filled an http page: %q %v", pw, err)
	}
	// the old approval: https yes, http asks
	if _, pw, _, _, err := GetApproved(v, "o", "https://bank.gr/", never.ask); err != nil || pw != "P" {
		t.Fatalf("old approval lost on https: %v", err)
	}
	if _, _, _, _, err := GetApproved(v, "o", "http://bank.gr/", never.ask); err == nil {
		t.Fatal("old approval held on http")
	}
	if got := v.FillApprovals("o"); len(got) != 1 || got[0] != "https://bank.gr" {
		t.Fatalf("old approval listed as %v", got)
	}
	// an entry saved with http matches its https page too: «Πάντα» there must not hold
	// on the plain http page (which anyone on the network can fake), nor the reverse
	if _, _, _, _, err := GetApproved(v, "l", "https://localhost/", always); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := GetApproved(v, "l", "http://localhost/", never.ask); !errors.Is(err, ErrFillDenied) {
		t.Fatalf("an https approval filled http: %v", err)
	}
	if items := Lookup(v, "http://localhost/"); len(items) != 1 || items[0].User != "" {
		t.Fatalf("user name shown without approval: %+v", items)
	}
	if got := strings.Join(v.FillApprovals("l"), " "); got != "https://localhost" {
		t.Fatalf("approvals %q", got)
	}
	// an old host-only approval of an http entry: https only
	v.Entries[2].FillOK = []string{"localhost"}
	if _, _, _, _, err := GetApproved(v, "l", "http://localhost/", never.ask); !errors.Is(err, ErrFillDenied) {
		t.Fatalf("old approval held on http: %v", err)
	}
	if _, _, _, _, err := GetApproved(v, "l", "https://localhost/", never.ask); err != nil {
		t.Fatalf("old approval lost on https: %v", err)
	}
}
