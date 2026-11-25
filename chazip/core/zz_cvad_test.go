package core

import (
	"encoding/json"
	"errors"
	"testing"
)

// cvConfig.ad(): the legacy encoding stays byte for byte for existing vaults, but a
// config whose legacy bytes are ambiguous (an extra field name with a NUL) is never
// authenticated by them (x1: length-prefix the fields).
func TestCVConfigADAmbiguity(t *testing.T) {
	v, dir, pw := newTestCV(t)
	mk, _, _ := v.RecoverySecret()
	v.Lock()
	writeFutureConfig(t, dir, pw, mk, "a", `"1"`)
	c, _ := readCVConfig(dir)
	c.extra["b"] = json.RawMessage(`"2"`)
	aead, _ := c.kek(pw)
	c.Key = aead.Seal(nil, c.Nonce, mk, c.ad())
	if !c.legacyADOK() {
		t.Fatal("plain names must use the legacy encoding")
	}
	legacy := c.adLegacy()
	if err := writeCVConfig(dir, c); err != nil {
		t.Fatal(err)
	}
	mustOpen(t, dir, pw).Lock()

	// the same legacy bytes from ONE field named "a\x00\"1\"\x00x:b"
	f, _ := readCVConfig(dir)
	f.extra = map[string]json.RawMessage{"a\x00\"1\"\x00x:b": json.RawMessage(`"2"`)}
	if string(f.adLegacy()) != string(legacy) {
		t.Fatal("test does not build a collision")
	}
	if _, err := f.unwrap(pw); !errors.Is(err, ErrCVWrongPassword) {
		t.Fatal("ambiguous legacy encoding accepted:", err)
	}
	// such a config, sealed by a newer version, uses (and opens with) adV2
	g, _ := readCVConfig(dir)
	g.extra = map[string]json.RawMessage{"x\x00y": json.RawMessage(`1`)}
	aead, _ = g.kek(pw)
	g.Key = aead.Seal(nil, g.Nonce, mk, g.ad())
	if string(g.ad()) != string(g.adV2()) {
		t.Fatal("unsafe name sealed with the legacy encoding")
	}
	if got, err := g.unwrap(pw); err != nil || string(got) != string(mk) {
		t.Fatal("adV2 does not open", err)
	}
}
