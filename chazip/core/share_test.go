package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharing(t *testing.T) {
	me, _ := NewIdentity("Γιάννης")
	ana, _ := NewIdentity("Άννα")
	eve, _ := NewIdentity("Eve")
	// invitation round trip (QR/text) and Signal safety numbers
	c, err := ParseInvite("  " + ana.Invite()[:20] + "\n" + ana.Invite()[20:])
	if err != nil || c.Name != "Άννα" || string(c.Pub) != string(ana.Public()) {
		t.Fatal(c, err)
	}
	bad := ana.Invite()
	if _, err := ParseInvite(bad[:len(bad)-3] + "AAA"); err == nil {
		t.Fatal("corrupted code accepted")
	}
	sn1, sn2 := ContactSafetyNumber(me, Contact{Pub: ana.Public(), SignPub: ana.SignPublic()}), ContactSafetyNumber(ana, Contact{Pub: me.Public(), SignPub: me.SignPublic()})
	if sn1 != sn2 || len(strings.ReplaceAll(sn1, " ", "")) != 60 {
		t.Fatal(sn1, sn2)
	}
	if ContactSafetyNumber(me, Contact{Pub: eve.Public(), SignPub: eve.SignPublic()}) == sn1 {
		t.Fatal("same safety number for different keys")
	}
	// identity file: encrypted, wrong password fails
	dir := t.TempDir()
	idp := filepath.Join(dir, "me.zzid")
	me.Contacts = append(me.Contacts, Contact{Name: c.Name, Pub: c.Pub, Verified: true})
	if err := me.Save(idp, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(idp, pw+"x"); err == nil {
		t.Fatal("identity opened with wrong password")
	}
	me2, err := LoadIdentity(idp, pw)
	if err != nil || len(me2.Contacts) != 1 {
		t.Fatal(err)
	}
	// shared archive: me + Άννα can open, Eve cannot, no identity cannot
	src := filepath.Join(dir, "κοινό.txt")
	os.WriteFile(src, []byte("για τους δυο μας"), 0o644)
	arc := filepath.Join(dir, "shared.zzip")
	if _, err := CreateShared(context.Background(), arc, []string{src}, [][]byte{me.Public(), ana.Public()}, me, nil); err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(nil)
	if _, err := List(arc, ""); err != ErrNoIdentity {
		t.Fatalf("no identity: %v", err)
	}
	SetActiveIdentity(eve)
	if _, err := List(arc, ""); err != ErrNotForYou {
		t.Fatalf("eve: %v", err)
	}
	for _, who := range []*Identity{me2, ana} {
		SetActiveIdentity(who)
		l, err := List(arc, "")
		if err != nil || len(l) != 1 {
			t.Fatalf("%s: %v", who.Name, err)
		}
	}
	// edit by Άννα keeps both recipients
	ed := filepath.Join(dir, "edit.txt")
	os.WriteFile(ed, []byte("αλλαγή από την Άννα"), 0o644)
	if err := Replace(context.Background(), arc, "", "κοινό.txt", ed, MaxParams); err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(me2)
	if err := Verify(arc, "", map[string]string{"κοινό.txt": ed}); err != nil {
		t.Fatal(err)
	}
	info, _ := Inspect(arc)
	if !info.Shared || len(info.Recipients) != 2 {
		t.Fatal(info)
	}
	// tampering with a recipient stanza is detected
	b, _ := os.ReadFile(arc)
	b[60] ^= 1
	os.WriteFile(arc, b, 0o644)
	if _, err := List(arc, ""); err == nil {
		t.Fatal("tampered header accepted")
	}
	// at most 6 keys
	var many [][]byte
	for i := 0; i < 7; i++ {
		x, _ := NewIdentity("x")
		many = append(many, x.Public())
	}
	if _, err := CreateShared(context.Background(), filepath.Join(dir, "m.zzip"), []string{src}, many, me, nil); err != ErrTooManyRecp {
		t.Fatalf("got %v", err)
	}
	SetActiveIdentity(nil)
}

func TestBackup(t *testing.T) {
	id, _ := NewIdentity("Κώστας")
	txt, err := id.BackupText(pw)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := ""
	for i := 0; i < len(txt); i += 40 {
		wrapped += txt[i:min(i+40, len(txt))] + "\n  "
	}
	back, err := RestoreBackup(wrapped, pw)
	if err != nil || string(back.Public()) != string(id.Public()) {
		t.Fatal(err)
	}
	if _, err := RestoreBackup(txt, pw+"!"); err == nil {
		t.Fatal("restored with wrong password")
	}
}

func TestSenderSignature(t *testing.T) {
	me, _ := NewIdentity("Me")
	bob, _ := NewIdentity("Bob")
	eve, _ := NewIdentity("Eve")
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("from me"), 0o644)
	arc := filepath.Join(dir, "a.zzip")
	if _, err := CreateShared(context.Background(), arc, []string{src}, [][]byte{me.Public(), bob.Public()}, me, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := Inspect(arc)
	if string(info.Signer) != string(me.SignPublic()) {
		t.Fatal("signer not recorded")
	}
	// Eve forges a file "from me": she can encrypt to Bob but her signature key differs.
	forged := filepath.Join(dir, "forged.zzip")
	CreateShared(context.Background(), forged, []string{src}, [][]byte{bob.Public()}, eve, nil)
	fi, _ := Inspect(forged)
	if string(fi.Signer) == string(me.SignPublic()) {
		t.Fatal("forgery claims my key")
	}
	// Eve swaps the signer field in the header to mine: the signature check must fail.
	b, _ := os.ReadFile(forged)
	off := 6 + 4 + 16 + 32
	copy(b[off:off+32], me.SignPublic())
	os.WriteFile(forged, b, 0o644)
	SetActiveIdentity(bob)
	defer SetActiveIdentity(nil)
	if _, err := List(forged, ""); err == nil {
		t.Fatal("swapped signer accepted")
	}
	// tampering with the last chunk or the signature is detected
	b, _ = os.ReadFile(arc)
	b[len(b)-1] ^= 1
	os.WriteFile(arc+"2", b, 0o644)
	if _, err := List(arc+"2", ""); err == nil {
		t.Fatal("bad signature accepted")
	}
	if _, err := List(arc, ""); err != nil {
		t.Fatal(err)
	}
	// bad names are rejected
	for _, n := range []string{"", "Al\u200dice", "x\nverified", "\u202eecilA", strings.Repeat("A", 41)} {
		if _, err := CleanName(n); err == nil {
			t.Errorf("accepted %q", n)
		}
	}
}

func TestOldIdentityUpgrades(t *testing.T) {
	id, _ := NewIdentity("Παλιός")
	id.SignSeed = nil // as saved by the previous version
	p := filepath.Join(t.TempDir(), "old.zzid")
	if err := id.Save(p, pw); err != nil {
		t.Fatal(err)
	}
	got, err := LoadIdentity(p, pw)
	if err != nil || !got.Upgraded || len(got.SignSeed) != 32 || string(got.Priv) != string(id.Priv) {
		t.Fatal(err)
	}
}
