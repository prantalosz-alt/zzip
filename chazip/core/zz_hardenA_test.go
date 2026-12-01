package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// strong enough for CheckNewPassword (random characters, no words)
const hardenPW = "q7#Vz9!Kp4&Lm2$Xr8@Tn"

// 1. The core refuses a long but weak password when it CREATES something; opening an
// archive made earlier with a weak password still works.
func TestHardenWeakPasswordRefusedOnCreate(t *testing.T) {
	if StrengthBits(hardenPW) < MinStrengthBits {
		t.Fatalf("test password too weak: %.1f", StrengthBits(hardenPW))
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, weak := range []string{
		"aaaaaaaaaaaaaaaaaaaaaaaa",
		"Password1!Password1!Password1!",
		"correct horse battery staple",
	} {
		if StrengthBits(weak) >= MinStrengthBits {
			t.Fatalf("%q scores %.1f", weak, StrengthBits(weak))
		}
		if _, err := Create(context.Background(), filepath.Join(dir, "w.zzip"), []string{src}, weak, fast, nil); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("Create %q: %v", weak, err)
		}
		if _, err := EncryptText("x", weak, fast); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("EncryptText %q: %v", weak, err)
		}
	}
	if _, err := Create(context.Background(), filepath.Join(dir, "s.zzip"), []string{src}, "short", fast, nil); !errors.Is(err, ErrShortPassword) {
		t.Fatalf("short: %v", err)
	}
	if _, err := Create(context.Background(), filepath.Join(dir, "ok.zzip"), []string{src}, hardenPW, fast, nil); err != nil {
		t.Fatal(err)
	}
	blk, err := EncryptText("γεια", hardenPW, fast)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptText(blk, hardenPW); err != nil || got != "γεια" {
		t.Fatal(got, err)
	}
	// an old block locked with a weak (but long) password still opens
	weak := "aaaaaaaaaaaaaaaaaaaaaaaa"
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, weak, fast) // how an older Zzip locked it
	if err != nil {
		t.Fatal(err)
	}
	old, err := sealText(&buf, w, "παλιό")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptText(old, weak); err != nil || got != "παλιό" {
		t.Fatal("old weak block does not open:", got, err)
	}
}

// 2. Separators between words are worth 0 bits: CanonMsgPassword makes them all «-».
func TestHardenSeparatorsZeroBits(t *testing.T) {
	base := StrengthBits("correct-horse-battery-staple")
	for _, v := range []string{
		"correct horse battery staple",
		"correct_horse.battery-staple",
		"correct--horse  battery..staple",
		"correct—horse·battery–staple",
		"correct-horse-battery-staple-",
	} {
		if b := StrengthBits(v); b != base {
			t.Errorf("%q: %.2f bits, %q: %.2f", v, b, "correct-horse-battery-staple", base)
		}
	}
	// each word still counts; only the separators are free
	if StrengthBits("correct-horse-battery-staple-orange") <= base {
		t.Fatal("another word adds nothing")
	}
	// other separators («/», «!») keep their few bits
	if StrengthBits("correct/horse/battery/staple") <= base {
		t.Fatal("«/» should still cost something")
	}
	if !isWordSep([]rune(" -_.")) || isWordSep([]rune("-!")) || isWordSep(nil) {
		t.Fatal("isWordSep")
	}
}

// 3. SealMsg itself enforces the message password rules.
func TestHardenSealMsgPassword(t *testing.T) {
	c := MsgContent{Subject: "s", Body: "b", Time: time.Unix(1700000000, 0)}
	// a typed password without MsgFlagOwnPw: refused even if strong
	if _, err := SealMsg(c, hardenPW, MsgFloorParams, 0, time.Time{}); err == nil {
		t.Fatal("typed password accepted as a generated passphrase")
	}
	// 6 words, but not from the list
	if _, err := SealMsg(c, "aaaa-bbbb-cccc-dddd-eeee-ffff", MsgFloorParams, 0, time.Time{}); err == nil {
		t.Fatal("non-list words accepted")
	}
	// own password, weak: refused before any key derivation
	if _, err := SealMsg(c, "correct horse battery staple", MsgOwnParams, MsgFlagOwnPw, time.Time{}); !errors.Is(err, ErrMsgWeakPass) {
		t.Fatalf("weak own password: %v", err)
	}
	// a generated passphrase works and opens
	pw, err := GenerateMsgPassphrase()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := SealMsg(c, pw, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := OpenMsg(blob, strings.ToUpper(strings.ReplaceAll(pw, "-", " "))); err != nil || got.Body != "b" {
		t.Fatal(got, err)
	}
}

// 4. A shared text larger than maxTextLen is refused whole: never returned cut and
// without its signature checked.
func TestHardenTextTooBigRefused(t *testing.T) {
	old := maxTextLen
	maxTextLen = 8 << 10
	defer func() { maxTextLen = old }()
	defer SetActiveIdentity(nil)
	victim, mallory := newID(t, "Victim"), newID(t, "Mallory")
	big := strings.Repeat("A", int(maxTextLen)+1000)
	block, err := EncryptTextTo(big, [][]byte{victim.Public()}, mallory)
	if err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(victim)
	if got, _, err := DecryptTextShared(block); !errors.Is(err, ErrTextTooBig) || got != "" {
		t.Fatalf("over the limit: %d bytes, %v", len(got), err)
	}
	// the same with the end (signature) forged: still refused, never returned cut
	raw, err := unarmor(block)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	forged := armorBegin + "\r\n" + base64.StdEncoding.EncodeToString(raw) + "\r\n" + armorEnd
	if got, _, err := DecryptTextShared(forged); err == nil || got != "" {
		t.Fatalf("forged big message returned %d bytes", len(got))
	}
	// under the limit it opens, and the signer is reported
	small := strings.Repeat("B", 1000)
	block, err = EncryptTextTo(small, [][]byte{victim.Public()}, mallory)
	if err != nil {
		t.Fatal(err)
	}
	if got, signer, err := DecryptTextShared(block); err != nil || got != small || string(signer) != string(mallory.SignPublic()) {
		t.Fatal(err)
	}
	// password blocks too
	blk, err := EncryptText(big, hardenPW, fast)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptText(blk, hardenPW); !errors.Is(err, ErrTextTooBig) {
		t.Fatalf("password block over the limit: %v", err)
	}
}

// hardenInviteV5 is a valid v5 invite signed by signer with a chosen ML-KEM key (signer
// signs it: an ML-KEM public key is public, anybody can sign it).
func hardenInviteV5(name string, signer *Identity, kem []byte) string {
	pub, spub := signer.Public(), signer.SignPublic()
	ksig := ed25519.Sign(signer.signKey(), append([]byte(kemSigLabel), kem...))
	sig := ed25519.Sign(signer.signKey(), inviteSigned([]byte(name), pub, spub, kem, ksig))
	body := b64.EncodeToString([]byte(name)) + ":" + b64.EncodeToString(pub) + ":" + b64.EncodeToString(spub) +
		":" + b64.EncodeToString(kem) + ":" + b64.EncodeToString(ksig) + ":" + b64.EncodeToString(sig)
	sum := sha256.Sum256([]byte(body))
	return contactPrefix + body + ":" + b64.EncodeToString(sum[:4])
}

func hardenInviteV4(name string, id *Identity) string {
	body := b64.EncodeToString([]byte(name)) + ":" + b64.EncodeToString(id.Public()) +
		":" + b64.EncodeToString(id.SignPublic()) + ":" + b64.EncodeToString(id.KEMPublic()) +
		":" + b64.EncodeToString(id.kemSignature())
	sum := sha256.Sum256([]byte(body))
	return contactPrefixV4 + body + ":" + b64.EncodeToString(sum[:4])
}

func hardenInviteV2(name string, id *Identity) string {
	body := b64.EncodeToString([]byte(name)) + ":" + b64.EncodeToString(id.Public()) + ":" + b64.EncodeToString(id.SignPublic())
	sum := sha256.Sum256([]byte(body))
	return contactPrefixV2 + body + ":" + b64.EncodeToString(sum[:4])
}

// 5. An invite that carries another contact's ML-KEM key (or reuses any key of another
// contact) is a Conflict, never a NewContact.
func TestHardenInviteKEMReuse(t *testing.T) {
	victim, bob, carol, mallory := newID(t, "Victim"), newID(t, "Bob"), newID(t, "Carol"), newID(t, "Mallory")
	victim.Contacts = []Contact{mustInvite(t, bob.Invite())}
	// Mallory's own keys + Bob's ML-KEM key, all validly signed by Mallory
	inv := mustInvite(t, hardenInviteV5("Mallory", mallory, bob.KEMPublic()))
	if !inv.KEMSigned() {
		t.Fatal("setup: forged KEM not signed")
	}
	if d, ok := victim.ClassifyInvite(inv).(Conflict); !ok || d.Index != 0 {
		t.Fatalf("Bob's ML-KEM key under other keys: %#v", victim.ClassifyInvite(inv))
	}
	// the same, with Carol already stored: the forged invite is Carol's own keys +
	// Bob's ML-KEM key (a known contact's invite that reuses another contact's key)
	victim.Contacts = append(victim.Contacts, mustInvite(t, carol.Invite()))
	inv = mustInvite(t, hardenInviteV5("Carol", carol, bob.KEMPublic()))
	if d, ok := victim.ClassifyInvite(inv).(Conflict); !ok || d.Index != 0 {
		t.Fatalf("Carol's invite with Bob's ML-KEM key: %#v", victim.ClassifyInvite(inv))
	}
	// cross-slot reuse is caught too
	if !sharesKey(Contact{Pub: []byte{1, 2}}, Contact{SignPub: []byte{1, 2}}) ||
		sharesKey(Contact{Pub: []byte{1}}, Contact{KEM: []byte{2}}) || sharesKey(Contact{}, Contact{}) {
		t.Fatal("sharesKey")
	}
	// an unrelated v5 invite is still a NewContact
	if _, ok := victim.ClassifyInvite(mustInvite(t, newID(t, "Dora").Invite())).(NewContact); !ok {
		t.Fatal("new contact")
	}
}

// 6. A NEW contact needs a v5 invite (signed name); a pre-v5 invite of an existing
// contact never renames it (its signed ML-KEM key may still upgrade the contact).
func TestHardenInviteOldVersions(t *testing.T) {
	victim, bob, dora := newID(t, "Victim"), newID(t, "Bob"), newID(t, "Dora")
	for _, code := range []string{hardenInviteV4("Dora", dora), hardenInviteV2("Dora", dora)} {
		c := mustInvite(t, code)
		if d, ok := victim.ClassifyInvite(c).(Conflict); !ok || d.Index != -1 {
			t.Fatalf("v%d new contact: %#v", c.InviteVersion, victim.ClassifyInvite(c))
		}
	}
	// an existing contact (stored from an old v2 code, no ML-KEM key, unsigned name)
	old := mustInvite(t, hardenInviteV2("Bob", bob))
	old.Verified = true
	victim.Contacts = []Contact{old}
	// a v4 code with another name: the ML-KEM key upgrades, the name stays
	d, ok := victim.ClassifyInvite(mustInvite(t, hardenInviteV4("Robert", bob))).(SameKeysRename)
	if !ok || d.Renamed || d.New.Name != "Bob" || !d.KEMUpgraded || !d.New.KEMSigned() {
		t.Fatalf("v4 rename: %#v", d)
	}
	// a v2 code with another name: nothing changes
	d, ok = victim.ClassifyInvite(mustInvite(t, hardenInviteV2("Robert", bob))).(SameKeysRename)
	if !ok || d.Renamed || !d.Unchanged || d.New.Name != "Bob" || !d.New.Verified {
		t.Fatalf("v2 rename: %#v", d)
	}
	// the v4 name never collides with another contact either (it is ignored)
	victim.Contacts = append(victim.Contacts, mustInvite(t, dora.Invite()))
	if _, ok := victim.ClassifyInvite(mustInvite(t, hardenInviteV4("Dora", bob))).(SameKeysRename); !ok {
		t.Fatal("ignored v4 name treated as a rename onto Dora")
	}
	// a v5 code still renames
	bob.Name = "Robert"
	d, ok = victim.ClassifyInvite(mustInvite(t, bob.Invite())).(SameKeysRename)
	if !ok || !d.Renamed || d.New.Name != "Robert" || d.New.Verified {
		t.Fatalf("v5 rename: %#v", d)
	}
	// a shared file from a contact stored from an old code still opens (nothing in the
	// open path depends on the invite version)
	victim.Contacts = []Contact{old}
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("από παλιά επαφή"), 0o600)
	arc := filepath.Join(dir, "a.zzip")
	if _, err := CreateShared(context.Background(), arc, []string{src}, [][]byte{victim.Public()}, bob, nil); err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(victim)
	defer SetActiveIdentity(nil)
	if _, err := List(arc, ""); err != nil {
		t.Fatal("shared file from an old contact:", err)
	}
	if c := victim.ContactFor(bob.SignPublic()); c == nil || c.Name != "Bob" {
		t.Fatal("old contact not found by signing key")
	}
}

// ParseMsgLink reads at most MsgMaxPaste bytes; a link inside a big (but allowed) paste
// is still found.
func TestHardenMsgPasteLimit(t *testing.T) {
	if _, err := ParseMsgLink(strings.Repeat("=3D", MsgMaxPaste/3+1)); !errors.Is(err, ErrMsgPasteBig) {
		t.Fatalf("huge paste: %v", err)
	}
	if got := msgUnwrapLinks(strings.Repeat("=3D", MsgMaxPaste/3+1)); len(got) != 3*(MsgMaxPaste/3+1) {
		t.Fatal("msgUnwrapLinks worked on a huge text")
	}
	pw, _ := GenerateMsgPassphrase()
	blob, err := SealMsg(MsgContent{Body: "x"}, pw, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	link, err := MsgInlineLink(MsgPageURL, blob)
	if err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("mail text ", (MsgMaxPaste-len(link)-100)/20)
	if r, err := ParseMsgLink(pad + "\n" + link + "\n" + pad); err != nil || string(r.Blob) != string(blob) {
		t.Fatalf("link in a big e-mail: %v", err)
	}
}

// The subject of a received message has no bidi overrides, zero-width or control
// characters left (as attachment names).
func TestHardenMsgSubjectCleaned(t *testing.T) {
	subj := "Τιμολόγιο‮fdp.exe​\r\nνέα γραμμή⁦x⁩"
	inner, err := encodeMsgInner(MsgContent{Subject: subj, Body: "b"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeMsgInner(inner)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Subject {
		if invisibleRune(r) {
			t.Fatalf("invisible %U left in %q", r, c.Subject)
		}
	}
	if c.Subject != "Τιμολόγιο_fdp.exe_  νέα γραμμή_x_" {
		t.Fatalf("%q", c.Subject)
	}
	if msgCleanSubject("Γεια σου 👋🏽 κόσμε") != "Γεια σου 👋🏽 κόσμε" {
		t.Fatal("plain subject changed")
	}
}
