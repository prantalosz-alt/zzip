package main

import (
	"bytes"
	"errors"
	"testing"
)

func TestDecodeTextRoundTrips(t *testing.T) {
	cases := map[string][]byte{
		"utf8 lf":   []byte("γεια\nσου\n"),
		"utf8 crlf": []byte("γεια\r\nσου\r\n"),
		"utf8 bom":  append([]byte{0xEF, 0xBB, 0xBF}, "κείμενο\r\n"...),
		"utf16le":   {0xFF, 0xFE, 'a', 0, 0xB1, 0x03, '\n', 0}, // "aα\n"
		"utf16be":   {0xFE, 0xFF, 0, 'a', 0x03, 0xB1},
		"greek1253": {0xE3, 0xE5, 0xE9, 0xDC, '\r', '\n'}, // "γειά"
		"empty":     {},
	}
	for name, b := range cases {
		d, err := decodeText(b)
		if err != nil || d.readOnly != "" {
			t.Fatalf("%s: err %v, readOnly %q", name, err, d.readOnly)
		}
		back, ok := encodeText(d.text, d.enc, d.crlf)
		if !ok || !bytes.Equal(back, b) {
			t.Fatalf("%s: round trip %x != %x", name, back, b)
		}
	}
	if d, _ := decodeText([]byte{0xE3, 0xE5, 0xE9, 0xDC}); d.enc != encGreek || d.text != "γειά" {
		t.Fatalf("greek: %q", d.text)
	}
}

func TestDecodeTextReadOnlyAndRefused(t *testing.T) {
	readOnly := map[string][]byte{
		"latin1 no greek": {'c', 'a', 'f', 0xE9, 0x20, 0x81}, // undefined in 1253
		"binary-ish":      {0x80, 0x80, 'a'},                 // no Greek-range bytes
		"bad utf8 bom":    {0xEF, 0xBB, 0xBF, 0xC3},          // invalid after BOM
		"odd utf16":       {0xFF, 0xFE, 'a', 0, 'b'},         // odd length
		"lone surrogate":  {0xFF, 0xFE, 0x00, 0xD8, 'a', 0},  // unpaired
		"lone cr":         []byte("a\rb"),                    // old Mac line end
	}
	for name, b := range readOnly {
		d, err := decodeText(b)
		if err != nil || d.readOnly == "" {
			t.Fatalf("%s: should open read-only (err %v)", name, err)
		}
	}
	if _, err := decodeText([]byte("a\x00b")); !errors.Is(err, errTextNUL) {
		t.Fatalf("NUL: %v", err)
	}
	if _, err := decodeText([]byte{0xFF, 0xFE, 'a', 0, 0, 0}); !errors.Is(err, errTextNUL) {
		t.Fatalf("UTF-16 NUL: %v", err)
	}
	d, _ := decodeText([]byte("a\r\nb\nc"))
	if !d.mixed || d.readOnly != "" {
		t.Fatalf("mixed line ends: %+v", d)
	}
	if _, ok := encodeText("€ ok ☃", encGreek, false); ok {
		t.Fatal("snowman fits Windows-1253?")
	}
}
