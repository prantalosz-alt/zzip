package core

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newID(t *testing.T, name string) *Identity {
	t.Helper()
	id, err := NewIdentity(name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func addContact(t *testing.T, me, other *Identity, invite string) Contact {
	t.Helper()
	c, err := ParseInvite(invite)
	if err != nil {
		t.Fatal(err)
	}
	me.Contacts = append(me.Contacts, c)
	return c
}

// v2 invite (no post-quantum key), as older versions made it.
func inviteV2(id *Identity) string {
	body := b64.EncodeToString([]byte(id.Name)) + ":" + b64.EncodeToString(id.Public()) + ":" + b64.EncodeToString(id.SignPublic())
	sum := shaPrefix(body)
	return contactPrefixV2 + body + ":" + sum
}

func shaPrefix(body string) string {
	h := sha256.Sum256([]byte(body))
	return b64.EncodeToString(h[:4])
}

func headerVersion(t *testing.T, path string) byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || len(b) < 5 {
		t.Fatal(err)
	}
	return b[4]
}

func shareAndOpen(t *testing.T, sender, reader *Identity, recips [][]byte) (string, error) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "msg.txt")
	os.WriteFile(src, []byte("τα μυστικά του 2027"), 0o600)
	out := filepath.Join(dir, "s.zzip")
	if _, err := CreateShared(context.Background(), out, []string{src}, recips, sender, nil); err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(reader)
	defer SetActiveIdentity(nil)
	_, err := List(out, "")
	return out, err
}

func TestPQRoundTripAndFallback(t *testing.T) {
	alice, bob, carol := newID(t, "Alice"), newID(t, "Bob"), newID(t, "Carol")
	addContact(t, alice, bob, bob.Invite())
	addContact(t, alice, carol, inviteV2(carol)) // an old invite: no ML-KEM key
	if !SharedPQ(alice.Contacts[:1]) || SharedPQ(alice.Contacts) {
		t.Fatal("SharedPQ")
	}
	// all recipients post-quantum: v4, both can open
	if !alice.SharedPQFor([][]byte{bob.Public(), alice.Public()}) {
		t.Fatal("SharedPQFor")
	}
	out, err := shareAndOpen(t, alice, bob, [][]byte{bob.Public(), alice.Public()})
	if err != nil || headerVersion(t, out) != VersionPQ {
		t.Fatal(err, headerVersion(t, out))
	}
	if info, _ := Inspect(out); !info.PQ || !info.Shared {
		t.Fatal(info)
	}
	SetActiveIdentity(alice)
	if _, err := List(out, ""); err != nil {
		t.Fatal(err)
	}
	// someone else: not for them
	SetActiveIdentity(carol)
	if _, err := List(out, ""); !errors.Is(err, ErrNotForYou) {
		t.Fatal(err)
	}
	SetActiveIdentity(nil)
	// a recipient without ML-KEM key: the whole file falls back to v3, still opens
	if alice.SharedPQFor([][]byte{bob.Public(), carol.Public()}) {
		t.Fatal("mixed reported PQ")
	}
	out3, err := shareAndOpen(t, alice, carol, [][]byte{bob.Public(), carol.Public()})
	if err != nil || headerVersion(t, out3) != VersionShared {
		t.Fatal(err, headerVersion(t, out3))
	}
	if _, err := shareAndOpen(t, alice, bob, [][]byte{bob.Public(), carol.Public()}); err != nil {
		t.Fatal("v3 not readable by a PQ identity:", err)
	}
	// text messages: v4 too
	txt, err := EncryptTextTo("γεια", [][]byte{bob.Public()}, alice)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := unarmor(txt)
	if raw[4] != VersionPQ || !TextIsShared(txt) {
		t.Fatal("text not v4")
	}
	SetActiveIdentity(bob)
	defer SetActiveIdentity(nil)
	msg, signer, err := DecryptTextShared(txt)
	if err != nil || msg != "γεια" || !bytes.Equal(signer, alice.SignPublic()) {
		t.Fatal(msg, err)
	}
	// an edit by a recipient keeps the file post-quantum and readable by all
	SetActiveIdentity(bob)
	id0, _ := HeaderID(out)
	src := filepath.Join(t.TempDir(), "msg.txt")
	os.WriteFile(src, []byte("νέα έκδοση"), 0o600)
	if err := ReplaceChecked(context.Background(), out, "", "msg.txt", src, fast, id0); err != nil {
		t.Fatal(err)
	}
	if headerVersion(t, out) != VersionPQ {
		t.Fatal("edit dropped to v3")
	}
	SetActiveIdentity(alice)
	if _, err := List(out, ""); err != nil {
		t.Fatal(err)
	}
}

func TestPQTamper(t *testing.T) {
	alice, bob := newID(t, "Alice"), newID(t, "Bob")
	addContact(t, alice, bob, bob.Invite())
	out, err := shareAndOpen(t, alice, bob, [][]byte{bob.Public()})
	if err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(out)
	st := 6 + 4 + prefixLen + 32 + 32 + 1 // first stanza
	ek := st + 32
	ct := ek + mlkem.EncapsulationKeySize768
	nonce := ct + mlkem.CiphertextSize768
	sealed := nonce + 24
	for name, off := range map[string]int{
		"prefix": 10, "eph": 6 + 4 + prefixLen + 1, "signer": 6 + 4 + prefixLen + 32 + 1,
		"pub": st + 1, "ek": ek + 100, "ct": ct + 7, "nonce": nonce + 3, "sealed": sealed + 5,
		"body": len(orig) - 200, "signature": len(orig) - 3,
	} {
		b := append([]byte{}, orig...)
		b[off] ^= 0x01
		os.WriteFile(out, b, 0o600)
		SetActiveIdentity(bob)
		_, err := List(out, "")
		SetActiveIdentity(nil)
		if err == nil {
			t.Fatal("tampered", name, "accepted")
		}
	}
}

func TestPQIdentityMigrationAndKeys(t *testing.T) {
	defer func(p Params) { identityParams = p }(identityParams)
	identityParams = fast // 1 GiB Argon2id per save/load is too much for the test machine
	id := newID(t, "Old")
	if len(id.KEMSeed) != mlkem.SeedSize || !bytes.Equal(id.KEMSeed, kemSeedFrom(id.SignSeed)) || len(id.KEMPublic()) != mlkem.EncapsulationKeySize768 {
		t.Fatal("kem key")
	}
	// an identity saved before 2.2.0 (no "kem"): gets the same, derived, key on load
	old := *id
	old.KEMSeed = nil
	dir := t.TempDir()
	p := filepath.Join(dir, "identity.zzid")
	pw := "correct horse battery staple 2026!"
	if err := old.Save(p, pw); err != nil {
		t.Fatal(err)
	}
	back, err := LoadIdentity(p, pw)
	if err != nil || !back.Upgraded || !bytes.Equal(back.KEMPublic(), id.KEMPublic()) {
		t.Fatal(err, back.Upgraded)
	}
	if err := back.SaveUpgraded(p, pw); err != nil || back.Upgraded {
		t.Fatal(err)
	}
	if _, err := os.Stat(p + ".bak"); !os.IsNotExist(err) {
		t.Fatal("the backup under the old file is kept after a good save") // 2.2 review L1
	}
	if again, _ := LoadIdentity(p, pw); again == nil || again.Upgraded {
		t.Fatal("not saved")
	}
	// a contact upgrades with its newer invite; another identity's invite is refused
	other := newID(t, "Bob")
	c, _ := ParseInvite(inviteV2(other))
	c.Verified = true
	if len(c.KEM) != 0 {
		t.Fatal("v2 invite with KEM")
	}
	inv, _ := ParseInvite(other.Invite())
	up, changed, err := UpgradeContact(c, inv)
	if err != nil || !changed || up.Verified || !bytes.Equal(up.KEM, other.KEMPublic()) {
		t.Fatal(up, changed, err)
	}
	if _, _, err := UpgradeContact(c, mustParse(t, newID(t, "X").Invite())); err == nil {
		t.Fatal("different identity accepted")
	}
}

func mustParse(t *testing.T, code string) Contact {
	c, err := ParseInvite(code)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInviteLimits(t *testing.T) {
	id := newID(t, "Ελένη")
	inv := id.Invite()
	c, err := ParseInvite("δες:\n" + inv[:100] + " \n " + inv[100:])
	if err != nil || c.Name != "Ελένη" || !bytes.Equal(c.KEM, id.KEMPublic()) {
		t.Fatal(err)
	}
	if len(inv) > maxInviteLen {
		t.Fatal("own invite over the limit", len(inv))
	}
	inv = inviteV4(id) // the per-field checks of a v4 code (v5: TestInviteV5Signed)
	parts := strings.Split(strings.TrimPrefix(inv, contactPrefixV4), ":")
	rebuild := func(p []string) string {
		body := strings.Join(p[:5], ":")
		return contactPrefixV4 + body + ":" + shaPrefix(body)
	}
	bad := map[string]string{
		"huge":       contactPrefixV4 + strings.Repeat("A", 5000),
		"too long":   strings.Repeat(" ", 20000) + inv,
		"short kem":  rebuild([]string{parts[0], parts[1], parts[2], b64.EncodeToString(make([]byte, 100)), parts[4]}),
		"bad kem":    rebuild([]string{parts[0], parts[1], parts[2], b64.EncodeToString(bytes.Repeat([]byte{0xFF}, mlkem.EncapsulationKeySize768)), parts[4]}),
		"long name":  rebuild([]string{b64.EncodeToString([]byte(strings.Repeat("ω", 300))), parts[1], parts[2], parts[3], parts[4]}),
		"other kem":  rebuild([]string{parts[0], parts[1], parts[2], b64.EncodeToString(newID(t, "M").KEMPublic()), parts[4]}),
		"no sig":     rebuild([]string{parts[0], parts[1], parts[2], parts[3], b64.EncodeToString(make([]byte, 64))}),
		"checksum":   inv[:len(inv)-2] + "AA",
		"extra part": inv + ":x",
	}
	for name, code := range bad {
		if _, err := ParseInvite(code); err == nil {
			t.Fatal("accepted:", name)
		}
	}
	if _, err := base64.RawURLEncoding.DecodeString(parts[3]); err != nil {
		t.Fatal(err)
	}
}

func TestSafetyNumbersV2(t *testing.T) {
	me, bob := newID(t, "Me"), newID(t, "Bob")
	c := mustParse(t, bob.Invite())
	n2, v := ContactSafetyNumberV(me, c)
	if v != 2 || len(strings.ReplaceAll(n2, " ", "")) != 60 {
		t.Fatal(n2, v)
	}
	// both sides compute the same number
	mine := mustParse(t, me.Invite())
	if back, v2 := ContactSafetyNumberV(bob, mine); back != n2 || v2 != 2 {
		t.Fatal("not symmetric")
	}
	// changes when either key changes
	c2 := c
	c2.KEM = newID(t, "Mallory").KEMPublic()
	if n, _ := ContactSafetyNumberV(me, c2); n == n2 {
		t.Fatal("ML-KEM key not covered")
	}
	c3 := c
	c3.Pub = newID(t, "M2").Public()
	if n, _ := ContactSafetyNumberV(me, c3); n == n2 {
		t.Fatal("X25519 key not covered")
	}
	// without ML-KEM: version 1, the old number
	old := mustParse(t, inviteV2(bob))
	n1, v1 := ContactSafetyNumberV(me, old)
	if v1 != 1 || n1 == n2 || n1 != safetyNumber(append(me.Public(), me.SignPublic()...), append(old.Pub, old.SignPub...)) {
		t.Fatal("v1")
	}
}

// A quantum attacker recovers X25519 secrets but not ML-KEM ones: with the X25519 shared
// secret alone (ML-KEM secret unknown) the file key must stay sealed.
func TestPQNeedsBothSecrets(t *testing.T) {
	alice, bob := newID(t, "Alice"), newID(t, "Bob")
	addContact(t, alice, bob, bob.Invite())
	out, err := shareAndOpen(t, alice, bob, [][]byte{bob.Public()})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(out)
	h, err := readHeader(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	st := h.recip[0]
	x, _ := curve25519X(bob.Priv, h.eph)
	for _, k := range [][]byte{make([]byte, 32), x} { // guessed / X25519-only "secrets"
		wk, _ := hybridWrapKey(x, k, h.eph, h.signer, st.pub, st.ek, st.ct)
		a, _ := chacha20poly1305NewX(wk)
		if _, err := a.Open(nil, st.nonce, st.sealed, stanzaAD(st.pub, st.ek)); err == nil {
			t.Fatal("opened without the ML-KEM secret")
		}
	}
	// and the real pair opens it
	dk, _ := bob.kemKey()
	ks, _ := dk.Decapsulate(st.ct)
	wk, _ := hybridWrapKey(x, ks, h.eph, h.signer, st.pub, st.ek, st.ct)
	a, _ := chacha20poly1305NewX(wk)
	if _, err := a.Open(nil, st.nonce, st.sealed, stanzaAD(st.pub, st.ek)); err != nil {
		t.Fatal("the real secrets do not open it")
	}
}
