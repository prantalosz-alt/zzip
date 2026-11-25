package core

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestSharedText(t *testing.T) {
	me, _ := NewIdentity("Γιώργος")
	ana, _ := NewIdentity("Μαρία")
	eve, _ := NewIdentity("Eve")
	defer SetActiveIdentity(nil)
	msg := "Γεια σου Μαρία,\r\nο κωδικός της πόρτας είναι 4711."
	block, err := EncryptTextTo(msg, [][]byte{ana.Public()}, me)
	if err != nil {
		t.Fatal(err)
	}
	if !TextIsShared(block) || strings.Contains(block, "4711") {
		t.Fatal("not a shared block / plaintext leaked")
	}
	// the recipient reads it and sees the sender
	SetActiveIdentity(ana)
	got, signer, err := DecryptTextShared("> " + strings.ReplaceAll(block, "\r\n", "\r\n> "))
	if err != nil || got != msg || !bytes.Equal(signer, me.SignPublic()) {
		t.Fatal(got, err)
	}
	// the sender can read what they sent
	SetActiveIdentity(me)
	if got, _, err := DecryptTextShared(block); err != nil || got != msg {
		t.Fatal("sender cannot read own message", err)
	}
	// anyone else cannot
	SetActiveIdentity(eve)
	if _, _, err := DecryptTextShared(block); err == nil {
		t.Fatal("a stranger opened the message")
	}
	// a password never opens it, and a password block is not "shared"
	if _, err := DecryptText(block, "Correct-Horse-Battery-Staple-99"); err == nil {
		t.Fatal("shared block opened with a password")
	}
	pwBlock, _ := EncryptText("x", "Correct-Horse-Battery-Staple-99", Params{MemKiB: 8 * 1024, Time: 1, Threads: 1})
	if TextIsShared(pwBlock) {
		t.Fatal("password block reported as shared")
	}
	if _, _, err := DecryptTextShared(pwBlock); err == nil {
		t.Fatal("password block opened as shared")
	}
	// tampering anywhere is detected (signature / AEAD)
	SetActiveIdentity(ana)
	raw, _ := unarmor(block)
	for _, pos := range []int{len(raw) - 1, len(raw) - 70, len(raw) / 2} {
		bad := append([]byte{}, raw...)
		bad[pos] ^= 1
		arm := armorBegin + "\n" + base64.StdEncoding.EncodeToString(bad) + "\n" + armorEnd
		if _, _, err := DecryptTextShared(arm); err == nil {
			t.Fatalf("tampered byte %d accepted", pos)
		}
	}
	// Eve re-signs Ana's ciphertext? She cannot: a message "from Eve" to Ana opens,
	// but names Eve as the signer.
	fake, _ := EncryptTextTo("από τον Γιώργο", [][]byte{ana.Public()}, eve)
	if _, signer, err := DecryptTextShared(fake); err != nil || !bytes.Equal(signer, eve.SignPublic()) {
		t.Fatal("signer not reported correctly", err)
	}
}
