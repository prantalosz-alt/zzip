package core

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func rvForgeV4(name string, x25519 []byte, signer *Identity) string {
	body := b64.EncodeToString([]byte(name)) + ":" + b64.EncodeToString(x25519) +
		":" + b64.EncodeToString(signer.SignPublic()) + ":" + b64.EncodeToString(signer.KEMPublic()) +
		":" + b64.EncodeToString(signer.kemSignature())
	sum := sha256.Sum256([]byte(body))
	return contactPrefixV4 + body + ":" + b64.EncodeToString(sum[:4])
}

func rvForgeV2(name string, x25519, spub []byte) string {
	body := b64.EncodeToString([]byte(name)) + ":" + b64.EncodeToString(x25519) + ":" + b64.EncodeToString(spub)
	sum := sha256.Sum256([]byte(body))
	return contactPrefixV2 + body + ":" + b64.EncodeToString(sum[:4])
}

// rev24 PoCs: mixed keys are Conflicts; a pre-v5 code never renames a contact whose
// name came from a v5 code; a v5 name cannot be tampered with.
func TestRev24InvitePoCs(t *testing.T) {
	victim, _ := NewIdentity("Victim")
	bob, _ := NewIdentity("Bob")
	mallory, _ := NewIdentity("Mallory")
	bobC, _ := ParseInvite(bob.Invite())
	bobC.Verified = true
	victim.Contacts = []Contact{bobC}

	for label, code := range map[string]string{
		"A-v4":                    rvForgeV4("Bob", bob.Public(), mallory),
		"A-v2":                    rvForgeV2("Bob", bob.Public(), mallory.SignPublic()),
		"A-v2-bobsign-mallorypub": rvForgeV2("Bob", mallory.Public(), bob.SignPublic()),
	} {
		got, err := ParseInvite(code)
		if err != nil {
			continue
		}
		if _, ok := victim.ClassifyInvite(got).(Conflict); !ok {
			t.Errorf("%s: not a conflict", label)
		}
	}
	// B: Bob's keys in a v4 code (name unsigned) renamed "Alice": refused
	parts := strings.Split(strings.TrimPrefix(rvForgeV4("Bob", bob.Public(), bob), contactPrefixV4), ":")
	parts[0] = b64.EncodeToString([]byte("Alice"))
	body := strings.Join(parts[:5], ":")
	sum := sha256.Sum256([]byte(body))
	got, err := ParseInvite(contactPrefixV4 + body + ":" + b64.EncodeToString(sum[:4]))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := victim.ClassifyInvite(got).(Conflict); !ok {
		t.Fatal("B: a pre-v5 code renamed a contact that came from a v5 code")
	}
	// the stored flag survives the JSON of the contact list
	if !bobC.SignedName {
		t.Fatal("v5 contact not marked")
	}
	// the same v4 code with the SAME name is fine (nothing renamed)
	if c, err := ParseInvite(rvForgeV4("Bob", bob.Public(), bob)); err != nil {
		t.Fatal(err)
	} else if d, ok := victim.ClassifyInvite(c).(SameKeysRename); !ok || d.Renamed {
		t.Fatalf("same name via v4: %#v", victim.ClassifyInvite(c))
	}
	// a contact that itself came from a v4 code is NOT renamed by one either (hardening
	// A6: a pre-v5 code's name is unsigned, so it never renames; the name is kept)
	oldC, _ := ParseInvite(rvForgeV4("Bob", bob.Public(), bob))
	victim.Contacts = []Contact{oldC}
	if d, ok := victim.ClassifyInvite(got).(SameKeysRename); !ok || d.Renamed || d.New.Name != "Bob" {
		t.Fatal("v4 contact renamed by a v4 code")
	}
	victim.Contacts = []Contact{bobC}
	// v5 name tamper
	p5 := strings.Split(strings.TrimPrefix(bob.Invite(), contactPrefix), ":")
	p5[0] = b64.EncodeToString([]byte("Alice"))
	b5 := strings.Join(p5[:6], ":")
	s5 := sha256.Sum256([]byte(b5))
	if _, err := ParseInvite(contactPrefix + b5 + ":" + b64.EncodeToString(s5[:4])); err == nil {
		t.Error("v5 rename accepted")
	}
}

// rev24 #4: Mallory's own valid v5 invite with a name that LOOKS like «Bob» is a
// Conflict naming «Bob», never a NewContact (two «Bob» in the list) and never a
// KeyRotation (confirming it would replace the real Bob).
func TestRev24LookAlikeNames(t *testing.T) {
	victim, _ := NewIdentity("Victim")
	bob, _ := NewIdentity("Bob")
	nikos, _ := NewIdentity("Νίκος")
	mallory, _ := NewIdentity("Mallory")
	bc, _ := ParseInvite(bob.Invite())
	nc, _ := ParseInvite(nikos.Invite())
	victim.Contacts = []Contact{bc, nc}
	for _, tc := range []struct{ name, like string }{
		{"Βob", "Bob"},     // Greek capital Beta
		{"Вob", "Bob"},     // Cyrillic capital Ve
		{"Bοb", "Bob"},     // Greek small omicron
		{"Bоb", "Bob"},     // Cyrillic small o
		{"Ｂob", "Bob"},     // full-width B (NFKC)
		{"Bób", "Bob"},     // diacritic
		{"Nίκος", "Νίκος"}, // Latin N in a Greek name
		{"Νικος", "Νίκος"}, // without the accent
	} {
		m := *mallory
		m.Name = tc.name
		c, err := ParseInvite(m.Invite())
		if err != nil {
			t.Fatalf("%q: %v", tc.name, err)
		}
		d := victim.ClassifyInvite(c)
		cf, ok := d.(Conflict)
		if !ok {
			t.Errorf("%q: %T, want Conflict", tc.name, d)
			continue
		}
		if !strings.Contains(cf.Reason, "Το όνομα μοιάζει με την επαφή «"+tc.like+"»") {
			t.Errorf("%q: %s", tc.name, cf.Reason)
		}
	}
	// exactly the same name (case and spaces aside) stays a KeyRotation, a different
	// name a NewContact
	for name, want := range map[string]string{"Bob": "rot", "BOB": "rot", "Bob ": "rot", "ΝΊΚΟΣ": "rot", "Bobby": "new", "Νίκη": "new", "Maria": "new"} {
		m := *mallory
		m.Name = name
		c, err := ParseInvite(m.Invite())
		if err != nil {
			t.Fatal(err)
		}
		switch victim.ClassifyInvite(c).(type) {
		case KeyRotation:
			if want != "rot" {
				t.Errorf("%q: KeyRotation", name)
			}
		case NewContact:
			if want != "new" {
				t.Errorf("%q: NewContact", name)
			}
		default:
			t.Errorf("%q: %#v", name, victim.ClassifyInvite(c))
		}
	}
	// Bob renaming himself to a look-alike of another contact: Conflict
	b2 := *bob
	b2.Name = "Nίκος"
	c, _ := ParseInvite(b2.Invite())
	if _, ok := victim.ClassifyInvite(c).(Conflict); !ok {
		t.Fatal("rename onto a look-alike of another contact")
	}
	if !lookAlike("Βob", "Bob") || !lookAlike("Nίκος", "Νίκος") || lookAlike("Bob", "Rob") || lookAlike("Μαρία", "Maria") {
		t.Fatal("lookAlike")
	}
}
