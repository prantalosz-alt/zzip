package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPwVaultRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "passwords.zzip")
	pw := "correct horse battery staple 2026!"
	v, err := CreatePwVault(p, pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	v.Upsert(PwEntry{Title: "Τράπεζα", URL: "https://bank.gr", Username: "giannis", Password: "Old-Pass-123"})
	id := v.Entries[0].ID
	e := v.Entries[0]
	e.Password = "New-Pass-456"
	v.Upsert(e)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "giannis") || strings.Contains(string(raw), "New-Pass") {
		t.Fatal("plaintext in file")
	}
	if _, err := OpenPwVault(p, "wrong password wrong password!"); err != ErrWrongPassword {
		t.Fatal("wrong password:", err)
	}
	w, err := OpenPwVault(p, pw)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Entries) != 1 || w.Entries[0].ID != id || w.Entries[0].Password != "New-Pass-456" ||
		len(w.Entries[0].History) != 1 || w.Entries[0].History[0].Password != "Old-Pass-123" {
		t.Fatalf("%+v", w.Entries)
	}
	// the vault is a normal .zzip too
	ents, err := List(p, pw)
	if err != nil || len(ents) != 1 || ents[0].Name != "passwords.json" {
		t.Fatal(ents, err)
	}
	// tampering is detected
	raw[len(raw)-5] ^= 1
	os.WriteFile(p, raw, 0o600)
	if _, err := OpenPwVault(p, pw); err == nil {
		t.Fatal("tampered vault opened")
	}
	// the previous version is kept as .bak
	if _, err := OpenPwVault(p+".bak", pw); err != nil {
		t.Fatal("backup:", err)
	}
	w.Lock()
	if w.Save() == nil {
		t.Fatal("saved while locked")
	}
}

func TestImportCSV(t *testing.T) {
	chrome := "name,url,username,password,note\nexample.com,https://www.example.com/login,me@x.gr,pa55,σημείωση\n,https://shop.gr/,a,b,\n"
	l, err := ImportCSV(strings.NewReader(chrome))
	if err != nil || len(l) != 2 || l[0].Title != "example.com" || l[0].Notes != "σημείωση" || l[1].Title != "shop.gr" {
		t.Fatal(l, err)
	}
	bw := "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,,login,Git,,,0,https://git.x,dev,pw,JBSWY3DPEHPK3PXP\n"
	l, err = ImportCSV(strings.NewReader(bw))
	if err != nil || len(l) != 1 || l[0].Username != "dev" || l[0].TOTP != "JBSWY3DPEHPK3PXP" || l[0].Folder != "Work" {
		t.Fatal(l, err)
	}
	v := &PwVault{key: []byte("x")}
	if n := v.AddImported(append(l, l...)); n != 1 {
		t.Fatal("dupes", n)
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 test vector: secret "12345678901234567890", T=59 → 94287082 (8 digits)
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, _, err := TOTPCode("otpauth://totp/x?secret="+secret+"&digits=8", time.Unix(59, 0))
	if err != nil || code != "94287082" {
		t.Fatal(code, err)
	}
	code, rem, _ := TOTPCode(secret, time.Unix(1111111109, 0))
	if code != "081804" || rem != 1 {
		t.Fatal(code, rem)
	}
}

func TestSafeURL(t *testing.T) {
	for _, bad := range []string{"javascript:alert(1)", "file:///c:/x", `\\srv\share`, ""} {
		if _, ok := SafeURL(bad); ok {
			t.Error("accepted", bad)
		}
	}
	if u, ok := SafeURL("bank.gr/login"); !ok || u != "https://bank.gr/login" {
		t.Error(u)
	}
}

func TestPwVaultChangePassword(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.zzip")
	v, err := CreatePwVault(p, "correct horse battery staple 2026!", fast)
	if err != nil {
		t.Fatal(err)
	}
	v.Upsert(PwEntry{Title: "x", Password: "y"})
	v.Save()
	if err := v.ChangePassword("another very long master pass 99#", fast); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPwVault(p, "correct horse battery staple 2026!"); err == nil {
		t.Fatal("old password still opens")
	}
	if _, err := os.Stat(p + ".bak"); err == nil {
		t.Fatal("old-password backup kept")
	}
	w, err := OpenPwVault(p, "another very long master pass 99#")
	if err != nil || len(w.Entries) != 1 {
		t.Fatal(err)
	}
	w.Upsert(PwEntry{Title: "z"})
	if err := w.Save(); err != nil { // the new key works for later saves too
		t.Fatal(err)
	}
	if _, err := OpenPwVault(p, "another very long master pass 99#"); err != nil {
		t.Fatal(err)
	}
}

func TestImportCSVStrict(t *testing.T) {
	broken := "name,url,username,password\na,https://a,u,\"p1\nb,https://b,u2,p2\nc,https://c,u3,p3\n"
	if l, err := ImportCSV(strings.NewReader(broken)); err == nil {
		t.Fatalf("broken CSV accepted: %d entries", len(l))
	}
	if _, err := ImportCSV(strings.NewReader("name,password\nx,\xe1\xe2\xe3\n")); err == nil {
		t.Fatal("non-UTF-8 accepted")
	}
	notes := "type,name,notes,login_password\nnote,Συναγερμός,κωδικός 1234,\n"
	l, err := ImportCSV(strings.NewReader(notes))
	if err != nil || len(l) != 1 || l[0].Notes != "κωδικός 1234" {
		t.Fatal(l, err)
	}
}

func TestPwVaultLockDuringChange(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.zzip")
	v, _ := CreatePwVault(p, "correct horse battery staple 2026!", fast)
	v.Upsert(PwEntry{Title: "keep me", Password: "x"})
	v.Save()
	v.Lock() // locked before the change finishes
	if err := v.ChangePassword("another very long master pass 99#", fast); err == nil {
		t.Fatal("changed a locked vault")
	}
	w, err := OpenPwVault(p, "correct horse battery staple 2026!")
	if err != nil || len(w.Entries) != 1 {
		t.Fatal("vault damaged", err)
	}
	if w.Counter < 2 {
		t.Fatal("counter", w.Counter)
	}
}

func TestTOTPStrict(t *testing.T) {
	for _, u := range []string{"otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0"} {
		if _, _, err := TOTPCode(u, time.Now()); err == nil {
			t.Error("accepted", u)
		}
	}
	if _, ok := SafeURL(`https://x.gr/?a=" -new-window file:///c:/`); ok {
		t.Error("quote accepted")
	}
}

func TestAuditEHardening(t *testing.T) {
	for _, bad := range []string{`https://x.com/?a" --foo "b`, `https://"x`, "https://:80", "https://..", "https://x.com/‮", "https://x.com/{a}", "https://x.com/a|b"} {
		if _, ok := SafeURL(bad); ok {
			t.Errorf("SafeURL accepted %q", bad)
		}
	}
	if _, ok := SafeURL("example.com/login?a=1&b=2"); !ok {
		t.Error("SafeURL rejected a normal URL")
	}
	if _, _, err := TOTPCode("AA", time.Now()); err == nil {
		t.Error("tiny TOTP secret accepted")
	}
	if _, _, err := TOTPCode("JBSWY3DPEHPK3PXP", time.Unix(-5, 0)); err == nil {
		t.Error("pre-1970 clock accepted")
	}
	for _, v := range []string{"v1.0.1", "+1.0.0", "-0.0.1", "01.0.0", "1.0.01", " 1.0.0", "1.0.0\n"} {
		if parseVersion(v) != nil {
			t.Errorf("version %q accepted", v)
		}
	}
	if !NewerVersion("1.3.0", "1.2.10") == false && parseVersion("1.3.0") == nil {
		t.Error("canonical version rejected")
	}
}
