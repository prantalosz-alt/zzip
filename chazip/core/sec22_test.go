package core

// Regression tests for the 2.2 security review (ported proofs of concept and fixes).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v3 invite (ML-KEM key, no signature), as 2.2 test builds made it; kem may be anyone's.
func inviteV3(id *Identity, kem []byte) string {
	body := b64.EncodeToString([]byte(id.Name)) + ":" + b64.EncodeToString(id.Public()) + ":" +
		b64.EncodeToString(id.SignPublic()) + ":" + b64.EncodeToString(kem)
	sum := sha256.Sum256([]byte(body))
	return contactPrefixV3 + body + ":" + b64.EncodeToString(sum[:4])
}

// M3 (PoC 1): Mallory attaches her ML-KEM key to Alice's public keys in an unsigned code.
func TestSec22ForgedKEMRefused(t *testing.T) {
	alice, mallory, bob := newID(t, "Alice"), newID(t, "Mallory"), newID(t, "Bob")
	c := mustParse(t, alice.Invite())
	if !c.KEMSigned() {
		t.Fatal("own v4 invite not signed")
	}
	c.Verified = true
	bob.Contacts = []Contact{c}
	// the forged v3 code still parses, but its key is unsigned and is refused as an upgrade
	forged := mustParse(t, inviteV3(alice, mallory.KEMPublic()))
	if forged.KEMSigned() {
		t.Fatal("v3 key reported signed")
	}
	if _, _, err := UpgradeContact(c, forged); !errors.Is(err, ErrKEMUnsigned) {
		t.Fatal(err)
	}
	// a v4 code with Mallory's key signed by MALLORY's signing key, under Alice's keys
	body := b64.EncodeToString([]byte("Alice")) + ":" + b64.EncodeToString(alice.Public()) + ":" +
		b64.EncodeToString(alice.SignPublic()) + ":" + b64.EncodeToString(mallory.KEMPublic()) + ":" +
		b64.EncodeToString(mallory.kemSignature())
	sum := sha256.Sum256([]byte(body))
	if _, err := ParseInvite(contactPrefixV4 + body + ":" + b64.EncodeToString(sum[:4])); err == nil {
		t.Fatal("v4 code signed by another key accepted")
	}
	// and an existing contact given that (unparseable) key directly: still refused
	fake := Contact{Pub: alice.Public(), SignPub: alice.SignPublic(), KEM: mallory.KEMPublic(), KEMSig: mallory.kemSignature()}
	if _, _, err := UpgradeContact(c, fake); !errors.Is(err, ErrKEMUnsigned) {
		t.Fatal(err)
	}
	// a NEW contact from a v3 code: its key is never used to encrypt (v3 file, not v4)
	bob.Contacts = []Contact{forged}
	var buf bytes.Buffer
	w, err := NewEncryptWriterTo(&buf, [][]byte{alice.Public()}, bob)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("secret"))
	w.Close()
	if buf.Bytes()[4] != VersionShared {
		t.Fatal("unsigned ML-KEM key used")
	}
	if SharedPQ([]Contact{forged}) {
		t.Fatal("SharedPQ with an unsigned key")
	}
	// the genuine v4 code upgrades a v2 contact; the safety number becomes v2
	old := mustParse(t, inviteV2(alice))
	up, changed, err := UpgradeContact(old, c)
	if err != nil || !changed || !up.KEMSigned() {
		t.Fatal(up, changed, err)
	}
	if _, v := ContactSafetyNumberV(bob, up); v != 2 {
		t.Fatal("v2 expected")
	}
	if _, v := ContactSafetyNumberV(bob, forged); v != 1 {
		t.Fatal("unsigned key in the safety number")
	}
}

// L9: the v1 number is always available, and equals the v1 number of either side.
func TestSec22SafetyNumberV1(t *testing.T) {
	me, bob := newID(t, "Me"), newID(t, "Bob")
	newer, older := mustParse(t, bob.Invite()), mustParse(t, inviteV2(bob))
	v1a := ContactSafetyNumberV1(me, newer)
	if v1a != ContactSafetyNumberV1(me, older) || v1a != ContactSafetyNumberV1(bob, mustParse(t, inviteV2(me))) {
		t.Fatal("v1 numbers differ")
	}
	if n, _ := ContactSafetyNumberV(me, older); n != v1a {
		t.Fatal("version 1 is not the v1 number")
	}
}

// L4: an edit re-encrypts with the editor's STORED keys; a different key in the file stops it.
func TestSec22ReencryptPrefersStoredKeys(t *testing.T) {
	alice, bob, mallory := newID(t, "Alice"), newID(t, "Bob"), newID(t, "Mallory")
	alice.Contacts = []Contact{mustParse(t, bob.Invite())}
	bob.Contacts = []Contact{mustParse(t, alice.Invite())}
	var buf bytes.Buffer
	w, _ := NewEncryptWriterTo(&buf, [][]byte{alice.Public(), bob.Public()}, alice)
	w.Write([]byte("v1"))
	w.Close()
	h, err := readHeader(bytes.NewReader(buf.Bytes()))
	if err != nil || h.version != VersionPQ {
		t.Fatal(err)
	}
	// the file carries Mallory's ML-KEM key for Alice (as a malicious sender could put it)
	for i := range h.recip {
		if bytes.Equal(h.recip[i].pub, alice.Public()) {
			h.recip[i].ek = mallory.KEMPublic()
		}
	}
	var out bytes.Buffer
	_, err = reencryptWriter(&out, h, bob)
	var kc *RecipientKeyChangedError
	if !errors.As(err, &kc) || kc.Name != "Alice" {
		t.Fatal(err)
	}
	// someone Bob does not know keeps the key from the file
	carol := newID(t, "Carol")
	alice.Contacts = append(alice.Contacts, mustParse(t, carol.Invite()))
	buf.Reset()
	w, _ = NewEncryptWriterTo(&buf, [][]byte{alice.Public(), bob.Public(), carol.Public()}, alice)
	w.Write([]byte("v1"))
	w.Close()
	h, _ = readHeader(bytes.NewReader(buf.Bytes()))
	out.Reset()
	ew, err := reencryptWriter(&out, h, bob)
	if err != nil {
		t.Fatal(err)
	}
	ew.Write([]byte("v2"))
	ew.Close()
	if out.Bytes()[4] != VersionPQ {
		t.Fatal("edit not v4")
	}
	// a known contact without a signed key: the edit is v3, never the file's key
	bob.Contacts[0].KEMSig = nil
	out.Reset()
	if ew, err = reencryptWriter(&out, h, bob); err != nil {
		t.Fatal(err)
	}
	ew.Write([]byte("v3"))
	ew.Close()
	if out.Bytes()[4] != VersionShared {
		t.Fatal("unsigned stored contact used the file's key")
	}
}

// L3: emergency envelopes are post-quantum, or refused unless explicitly allowed.
func TestSec22EnvelopesPQ(t *testing.T) {
	owner, ana := newID(t, "Owner"), newID(t, "Ana")
	rk := testKey(t)
	e := EmergencyEnvelope{FP: rk.Fingerprint(), Created: time.Now(), K: 1, N: 1, Secret: rk.Text()}
	txt, err := SealEmergencyEnvelope(e, mustParse(t, ana.Invite()), owner)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := unarmor(txt[strings.Index(txt, "-----"):])
	if raw[4] != VersionPQ {
		t.Fatal("envelope not v4")
	}
	SetActiveIdentity(ana)
	defer SetActiveIdentity(nil)
	if _, signer, err := OpenEmergencyEnvelope(txt); err != nil || !bytes.Equal(signer, owner.SignPublic()) {
		t.Fatal(err)
	}
	old := mustParse(t, inviteV2(ana))
	if _, err := SealEmergencyEnvelope(e, old, owner); !errors.Is(err, ErrEnvelopeNotPQ) {
		t.Fatal(err)
	}
	if txt, err := SealEmergencyEnvelopeOpt(e, old, owner, true); err != nil {
		t.Fatal(err)
	} else if raw, _ := unarmor(txt[strings.Index(txt, "-----"):]); raw[4] != VersionShared {
		t.Fatal("allowed classic envelope not v3")
	}
}

// L1 (PoC 3): the .bak under the old password is destroyed once the new file opens.
func TestSec22IdentityBakDestroyed(t *testing.T) {
	defer func(p Params) { identityParams = p }(identityParams)
	identityParams = fast
	d := t.TempDir()
	p := filepath.Join(d, "identity.zzid")
	id := newID(t, "Me")
	if err := id.Save(p, "old password 1234567"); err != nil {
		t.Fatal(err)
	}
	if err := id.SaveUpgraded(p, "old password 1234567"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p + ".bak"); !os.IsNotExist(err) {
		t.Fatal(".bak kept after a successful save")
	}
	id.Save(p, "brand new password 98765")
	if _, err := LoadIdentity(p+".bak", "old password 1234567"); err == nil {
		t.Fatal("bak still opens with the old password")
	}
	// a stale .bak (e.g. left by a crash) goes at the next save too
	os.WriteFile(p+".bak", []byte("old"), 0o600)
	id.Save(p, "brand new password 98765")
	if _, err := os.Stat(p + ".bak"); !os.IsNotExist(err) {
		t.Fatal("stale .bak kept")
	}
	if _, err := os.Stat(p + ".tmp"); !os.IsNotExist(err) {
		t.Fatal(".tmp left")
	}
}

// H1/M2: with or without a hidden part, CreateDeniable makes the same temporary parts,
// and Params.Deniable makes every password lock deniable.
func TestSec22DeniableFootprint(t *testing.T) {
	fx := denSetup(t)
	var seen []string
	denPartHook = func(p string) {
		fi, _ := os.Stat(p)
		seen = append(seen, filepath.Ext(p)+":"+fi.Mode().Perm().String())
	}
	defer func() { denPartHook = nil }()
	CreateDeniable(context.Background(), filepath.Join(fx.dir, "a.zzip"), []string{fx.outerDir}, pwOuter, []string{fx.hiddenDir}, pwHidden, fast, nil)
	with := append([]string{}, seen...)
	seen = nil
	CreateDeniable(context.Background(), filepath.Join(fx.dir, "b.zzip"), []string{fx.outerDir}, pwOuter, nil, "", fast, nil)
	if len(with) != 2 || !equalStrings(with, seen) {
		t.Fatal(with, seen)
	}
	if ents, _ := os.ReadDir(fx.dir); len(ents) != 4 { // outer, hidden, a.zzip, b.zzip: no leftovers
		t.Fatal(ents)
	}
	if _, err := CreateDeniable(context.Background(), filepath.Join(fx.dir, "c.zzip"), []string{fx.outerDir}, pwOuter, []string{fx.hiddenDir}, "", fast, nil); err == nil {
		t.Fatal("hidden files without a password accepted")
	}
	// the setting: Create and the in-place lock write v5
	dp := fast
	dp.Deniable = true
	src := filepath.Join(fx.dir, "letter.txt")
	os.WriteFile(src, bytes.Repeat([]byte("Αγαπητέ φίλε,\n"), 200), 0o600)
	out, err := EncryptFileInPlaceAs(context.Background(), src, "", pwOuter, dp, true)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); b[4] != VersionDeniable {
		t.Fatal("not deniable")
	}
	if got := names(t, out, pwOuter); !equalStrings(got, []string{"letter.txt"}) {
		t.Fatal(got)
	}
	// a small decoy: the reserve is 256 KiB, not megabytes
	if st, _ := os.Stat(out); st.Size() > 300<<10 {
		t.Fatal("overhead too big:", st.Size())
	}
}

// M1 (PoC 2): two snapshots, before and after an edit of the hidden part, show that the
// second slot is in use. This cannot be avoided without the hidden password; it is
// documented (docs/hidden-design.md) and the UI warns in cloud folders. The test pins the
// documented behaviour, so a change to it is noticed.
func TestSec22SnapshotLimitDocumented(t *testing.T) {
	fx := denSetup(t)
	arc := filepath.Join(fx.dir, "box.zzip")
	if _, err := CreateDeniable(context.Background(), arc, []string{fx.outerDir}, pwOuter, []string{fx.hiddenDir}, pwHidden, fast, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(arc)
	_, id, err := ReadEntry(context.Background(), arc, pwHidden, "hidden/diary.txt", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceEntryBytes(context.Background(), arc, pwHidden, "hidden/diary.txt", []byte("ΝΕΟ"), fast, id); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(arc)
	f, _ := os.Open(arc)
	_, idx, d, _, err := denOpen(f, pwOuter)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	slot := func(b []byte, i int) []byte { return b[denPrefixLen+i*slotLen : denPrefixLen+(i+1)*slotLen] }
	decoy := func(b []byte) []byte { return b[denHeaderLen : denHeaderLen+d.length] }
	if !bytes.Equal(slot(before, idx), slot(after, idx)) || !bytes.Equal(decoy(before), decoy(after)) || bytes.Equal(slot(before, 1-idx), slot(after, 1-idx)) {
		t.Fatal("snapshot behaviour changed: update docs/hidden-design.md")
	}
	doc, _ := os.ReadFile(filepath.Join("..", "docs", "hidden-design.md"))
	if !bytes.Contains(doc, []byte("Two copies of the same archive")) {
		t.Fatal("the limit is not documented")
	}
}

// QA #10: editing a v3 shared file keeps it v3, even when every recipient now has a
// signed ML-KEM key (people on 2.1 must still open it); a v4 file stays v4.
func TestEditKeepsSharedVersion(t *testing.T) {
	alice, bob := newID(t, "Alice"), newID(t, "Bob")
	alice.Contacts = []Contact{mustParse(t, inviteV2(bob))} // v3 file: Bob had no PQ key yet
	dir := t.TempDir()
	src := filepath.Join(dir, "msg.txt")
	os.WriteFile(src, []byte("v1"), 0o600)
	arc := filepath.Join(dir, "s.zzip")
	if _, err := CreateShared(context.Background(), arc, []string{src}, [][]byte{alice.Public(), bob.Public()}, alice, nil); err != nil {
		t.Fatal(err)
	}
	if headerVersion(t, arc) != VersionShared {
		t.Fatal("expected v3")
	}
	// now both have each other's signed PQ keys; Bob edits the file
	alice.Contacts = []Contact{mustParse(t, bob.Invite())}
	bob.Contacts = []Contact{mustParse(t, alice.Invite())}
	SetActiveIdentity(bob)
	defer SetActiveIdentity(nil)
	edit := func() {
		t.Helper()
		id0, _ := HeaderID(arc)
		os.WriteFile(src, []byte("edited"), 0o600)
		if err := ReplaceChecked(context.Background(), arc, "", "msg.txt", src, fast, id0); err != nil {
			t.Fatal(err)
		}
	}
	edit()
	if headerVersion(t, arc) != VersionShared {
		t.Fatal("edit upgraded v3 to v4")
	}
	SetActiveIdentity(alice)
	if _, err := List(arc, ""); err != nil {
		t.Fatal(err)
	}
	// a new shared file is v4, and its edits stay v4
	if _, err := CreateShared(context.Background(), arc, []string{src}, [][]byte{alice.Public(), bob.Public()}, alice, nil); err != nil {
		t.Fatal(err)
	}
	SetActiveIdentity(bob)
	edit()
	if headerVersion(t, arc) != VersionPQ {
		t.Fatal("v4 edit not v4")
	}
}
