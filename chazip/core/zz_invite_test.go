package core

// Regression tests for pentest #1 and #2 (contacts/invites), ported from
// zz_pentest_contact_test.go: a forged invite with a contact's public X25519 key and
// someone else's signing key, and a verified contact renamed by his own invite.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"strings"
	"testing"
)

// inviteV4 is the invite 2.2–2.3 wrote (only the ML-KEM key signed).
func inviteV4(id *Identity) string {
	body := b64.EncodeToString([]byte(id.Name)) + ":" + b64.EncodeToString(id.Public()) +
		":" + b64.EncodeToString(id.SignPublic()) + ":" + b64.EncodeToString(id.KEMPublic()) +
		":" + b64.EncodeToString(id.kemSignature())
	sum := sha256.Sum256([]byte(body))
	return contactPrefixV4 + body + ":" + b64.EncodeToString(sum[:4])
}

// forgeInviteV4: a v4 invite with a chosen name and X25519 key but the Ed25519 +
// ML-KEM keys of signer (it parses: v4 binds neither the name nor the X25519 key).
func forgeInviteV4(name string, x25519 []byte, signer *Identity) string {
	body := b64.EncodeToString([]byte(name)) + ":" + b64.EncodeToString(x25519) +
		":" + b64.EncodeToString(signer.SignPublic()) + ":" + b64.EncodeToString(signer.KEMPublic()) +
		":" + b64.EncodeToString(signer.kemSignature())
	sum := sha256.Sum256([]byte(body))
	return contactPrefixV4 + body + ":" + b64.EncodeToString(sum[:4])
}

// forgeInviteV5 is the same with a v5 signature by signer (valid: the attacker signs).
func forgeInviteV5(name string, x25519 []byte, signer *Identity) string {
	n, sp, kem, ks := []byte(name), signer.SignPublic(), signer.KEMPublic(), signer.kemSignature()
	sig := signEd(signer, inviteSigned(n, x25519, sp, kem, ks))
	body := strings.Join([]string{b64.EncodeToString(n), b64.EncodeToString(x25519), b64.EncodeToString(sp),
		b64.EncodeToString(kem), b64.EncodeToString(ks), b64.EncodeToString(sig)}, ":")
	sum := sha256.Sum256([]byte(body))
	return contactPrefix + body + ":" + b64.EncodeToString(sum[:4])
}

func signEd(id *Identity, m []byte) []byte { return ed25519.Sign(id.signKey(), m) }

func mustInvite(t *testing.T, code string) Contact {
	t.Helper()
	c, err := ParseInvite(code)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInviteV5Signed(t *testing.T) {
	bob := newID(t, "Bob")
	inv := bob.Invite()
	if !strings.HasPrefix(inv, "ZZIP-CONTACT:5:") || len(inv) > maxInviteLen {
		t.Fatal(len(inv), inv[:20])
	}
	c := mustInvite(t, inv)
	if c.InviteVersion != 5 || c.Name != "Bob" || !c.KEMSigned() || !bytes.Equal(c.Pub, bob.Public()) {
		t.Fatalf("%+v", c)
	}
	// every field is covered by the signature: change one, fix the checksum -> refused
	parts := strings.Split(strings.TrimPrefix(inv, contactPrefix), ":")
	other := newID(t, "Mallory")
	repl := [][2]string{
		{b64.EncodeToString([]byte("Alice")), ""},
		{b64.EncodeToString(other.Public()), ""},
		{b64.EncodeToString(other.SignPublic()), ""},
		{b64.EncodeToString(other.KEMPublic()), ""},
		{b64.EncodeToString(other.kemSignature()), ""},
		{b64.EncodeToString(make([]byte, 64)), ""},
	}
	for i := range repl {
		p := append([]string(nil), parts...)
		p[i] = repl[i][0]
		body := strings.Join(p[:6], ":")
		sum := sha256.Sum256([]byte(body))
		if _, err := ParseInvite(contactPrefix + body + ":" + b64.EncodeToString(sum[:4])); err == nil {
			t.Errorf("field %d changed: accepted", i)
		}
	}
	// the old versions still parse
	if c4 := mustInvite(t, inviteV4(bob)); c4.InviteVersion != 4 || !c4.KEMSigned() {
		t.Fatalf("v4: %+v", c4)
	}
}

// PoC A (pentest #1): Bob's X25519 key with Mallory's signing key must never replace
// Bob's contact, in either invite version.
func TestInviteHijackIsConflict(t *testing.T) {
	victim, bob, mallory := newID(t, "Victim"), newID(t, "Bob"), newID(t, "Mallory")
	bobC := mustInvite(t, bob.Invite())
	bobC.Verified = true
	victim.Contacts = []Contact{bobC}
	for name, code := range map[string]string{
		"v4": forgeInviteV4("Bob", bob.Public(), mallory),
		"v5": forgeInviteV5("Bob", bob.Public(), mallory),
		// another name does not help either
		"v5 renamed": forgeInviteV5("Bobby", bob.Public(), mallory),
	} {
		got := mustInvite(t, code)
		d := victim.ClassifyInvite(got)
		if _, ok := d.(Conflict); !ok {
			t.Fatalf("%s: %T %+v", name, d, d)
		}
		after, i := ApplyInvite(victim.Contacts, d)
		if i != -1 || len(after) != 1 || !bytes.Equal(after[0].SignPub, bob.SignPublic()) || !after[0].Verified {
			t.Fatalf("%s: contacts changed: %+v", name, after)
		}
	}
	if f := victim.ContactFor(mallory.SignPublic()); f != nil {
		t.Fatal("Mallory's key maps to a contact")
	}
	if victim.ContactFor(bob.SignPublic()) == nil || !victim.SharedPQFor([][]byte{bob.Public()}) {
		t.Fatal("Bob lost")
	}
	// Bob's signing key with another X25519 key, and Bob's ML-KEM key alone: Conflict
	for _, inv := range []Contact{
		{Name: "Bob", Pub: mallory.Public(), SignPub: bob.SignPublic()},
		{Name: "Bob2", Pub: mallory.Public(), SignPub: mallory.SignPublic(), KEM: bob.KEMPublic()},
	} {
		if _, ok := victim.ClassifyInvite(inv).(Conflict); !ok {
			t.Fatalf("%+v not a conflict", inv)
		}
	}
	// one's own invite
	if _, ok := victim.ClassifyInvite(mustInvite(t, victim.Invite())).(Conflict); !ok {
		t.Fatal("own invite accepted")
	}
}

// PoC B (pentest #2): a verified contact renaming himself loses Verified and is reported.
func TestInviteRenameClearsVerified(t *testing.T) {
	victim, bob := newID(t, "Victim"), newID(t, "Bob")
	bobC := mustInvite(t, bob.Invite())
	bobC.Verified = true
	victim.Contacts = []Contact{bobC}
	// v4 tampering of the name (unsigned there) of a contact that came from a v5 code:
	// refused (rev24), a signed v5 rename is only a rename, and it is unverified
	parts := strings.Split(strings.TrimPrefix(inviteV4(bob), contactPrefixV4), ":")
	parts[0] = b64.EncodeToString([]byte("Alice"))
	body := strings.Join(parts[:5], ":")
	sum := sha256.Sum256([]byte(body))
	forged := mustInvite(t, contactPrefixV4+body+":"+b64.EncodeToString(sum[:4]))
	if _, ok := victim.ClassifyInvite(forged).(Conflict); !ok {
		t.Fatal("a pre-v5 code renamed a contact whose name came from a v5 code")
	}
	bob.Name = "Alice"
	for _, got := range []Contact{mustInvite(t, bob.Invite())} {
		d, ok := victim.ClassifyInvite(got).(SameKeysRename)
		if !ok || !d.Renamed || d.Unchanged || d.New.Verified || d.New.Name != "Alice" || !d.Old.Verified {
			t.Fatalf("%+v", d)
		}
		after, i := ApplyInvite(victim.Contacts, d)
		if i != 0 || after[0].Verified || victim.Contacts[0].Name != "Bob" {
			t.Fatal("not applied as a copy")
		}
	}
	// the same invite again: Unchanged, Verified kept
	bob.Name = "Bob"
	d, ok := victim.ClassifyInvite(mustInvite(t, bob.Invite())).(SameKeysRename)
	if !ok || !d.Unchanged || !d.New.Verified {
		t.Fatalf("%+v", d)
	}
	// a rename onto another contact's name: Conflict
	carol := newID(t, "Carol")
	victim.Contacts = append(victim.Contacts, mustInvite(t, carol.Invite()))
	bob.Name = "carol"
	if _, ok := victim.ClassifyInvite(mustInvite(t, bob.Invite())).(Conflict); !ok {
		t.Fatal("rename onto another contact's name")
	}
}

// A real key change under the same name is a KeyRotation (to confirm), with the new
// invite's KEMSig and Verified cleared; an unrelated invite is a NewContact.
func TestInviteRotationAndNew(t *testing.T) {
	victim, bob := newID(t, "Victim"), newID(t, "Bob")
	bobC := mustInvite(t, bob.Invite())
	bobC.Verified = true
	victim.Contacts = []Contact{bobC}
	bob2 := newID(t, "bob") // Bob's new computer
	d, ok := victim.ClassifyInvite(mustInvite(t, bob2.Invite())).(KeyRotation)
	if !ok || d.Index != 0 || d.New.Verified || !d.New.KEMSigned() || !bytes.Equal(d.New.KEMSig, bob2.kemSignature()) ||
		!bytes.Equal(d.Old.Pub, bob.Public()) {
		t.Fatalf("%+v", d)
	}
	after, _ := ApplyInvite(victim.Contacts, d)
	victim.Contacts = after
	if !victim.SharedPQFor([][]byte{bob2.Public()}) || victim.ContactFor(bob.SignPublic()) != nil {
		t.Fatal("rotation not applied with its KEM signature")
	}
	if _, ok := victim.ClassifyInvite(mustInvite(t, newID(t, "Dora").Invite())).(NewContact); !ok {
		t.Fatal("new contact")
	}
}

// A contact from a v2 code (no ML-KEM key) gets a signed key from a v4/v5 code
// (KEMUpgraded, Verified cleared, KEMSig copied); a v3 code's unsigned key never does.
func TestInviteKEMUpgrade(t *testing.T) {
	victim, bob := newID(t, "Victim"), newID(t, "Bob")
	old := Contact{Name: "Bob", Pub: bob.Public(), SignPub: bob.SignPublic(), Verified: true}
	victim.Contacts = []Contact{old}
	d, ok := victim.ClassifyInvite(mustInvite(t, bob.Invite())).(SameKeysRename)
	if !ok || !d.KEMUpgraded || d.Renamed || d.New.Verified || !d.New.KEMSigned() {
		t.Fatalf("%+v", d)
	}
	mallory := newID(t, "M")
	v3 := mustInvite(t, inviteV3(bob, mallory.KEMPublic()))
	if c, ok := victim.ClassifyInvite(v3).(Conflict); !ok || c.Reason != ErrKEMUnsigned.Error() {
		t.Fatalf("v3 key: %+v", c)
	}
}

// FuzzInviteClassify (from zz_pentest_fuzz_test.go): no input panics ParseInvite, and a
// parsed invite always classifies without panicking.
func FuzzInviteClassify(f *testing.F) {
	id, _ := NewIdentity("Bob")
	f.Add(id.Invite())
	f.Add(inviteV4(id))
	f.Add("ZZIP-CONTACT:5:a:b:c:d:e:f:g")
	f.Add("ZZIP-CONTACT:4:a:b:c:d:e:f")
	me, _ := NewIdentity("Me")
	me.Contacts = []Contact{mustParseF(id.Invite())}
	f.Fuzz(func(t *testing.T, s string) {
		if c, err := ParseInvite(s); err == nil {
			ApplyInvite(me.Contacts, me.ClassifyInvite(c))
		}
	})
}

func mustParseF(s string) Contact { c, _ := ParseInvite(s); return c }
