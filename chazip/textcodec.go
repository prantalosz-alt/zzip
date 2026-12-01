package main

// Text encodings of the in-memory editor (textview_windows.go): decoding is strict, so a
// file is only ever saved back in exactly the form it came in, or after the user agreed.

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"chazip/core"

	"golang.org/x/text/encoding/charmap"
)

// text encodings kept on save
const (
	encUTF8 = iota
	encUTF8BOM
	encUTF16LE
	encUTF16BE
	encGreek // Windows-1253, for old Greek text files
)

// errTextNUL: the file has NUL characters, which the editor cannot hold. Its text is a
// catalogue key, translated where it is shown (errText), never at init: the language is
// not yet known when this runs.
const errTextNULMsg = "Αυτό το αρχείο δεν είναι απλό κείμενο (έχει χαρακτήρες NUL) και δεν ανοίγει στον επεξεργαστή του Zzip. Άνοιξέ το με «Ξεκλείδωμα σε φάκελο…»."

var errTextNUL = errors.New(errTextNULMsg)

// decodedText is a file's text as the editor shows it, and how to write it back.
type decodedText struct {
	text     string // with CRLF line ends, for the edit control
	enc      int
	crlf     bool   // the file uses CRLF
	mixed    bool   // CRLF and LF both: saving makes them all CRLF (asked first)
	readOnly string // why it must not be saved ("" = it may)
}

const roEncoding = "Μόνο ανάγνωση: η κωδικοποίηση του αρχείου δεν αναγνωρίστηκε με σιγουριά, οπότε δεν αποθηκεύεται για να μην αλλοιωθεί."

// greekCandidate: not UTF-8, but plausibly old Greek Windows text — it has bytes of the
// Greek range and none that Windows-1253 leaves undefined.
func greekCandidate(b []byte) bool {
	greek := false
	for _, c := range b {
		switch c {
		case 0x81, 0x88, 0x8A, 0x8C, 0x8D, 0x8E, 0x8F, 0x90, 0x98, 0x9A, 0x9C, 0x9D, 0x9E, 0x9F, 0xAA, 0xD2, 0xFF:
			return false
		}
		if c == 0xB6 || (c >= 0xB8 && c <= 0xFE) {
			greek = true
		}
	}
	return greek
}

// decodeText turns file bytes into editor text. Anything that would not come back
// byte for byte on save opens read-only; NUL characters are refused.
func decodeText(b []byte) (decodedText, error) {
	var d decodedText
	var s string
	switch {
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		s, d.enc = string(b[3:]), encUTF8BOM
		if !utf8.Valid(b[3:]) {
			s, d.readOnly = strings.ToValidUTF8(s, "�"), T(roEncoding)
		}
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		s, d.enc = decodeUTF16(b[2:], false), encUTF16LE
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		s, d.enc = decodeUTF16(b[2:], true), encUTF16BE
	case utf8.Valid(b):
		s, d.enc = string(b), encUTF8
	case greekCandidate(b):
		g, err := charmap.Windows1253.NewDecoder().Bytes(b)
		if err != nil || bytes.ContainsRune(g, utf8.RuneError) {
			s, d.enc, d.readOnly = strings.ToValidUTF8(string(b), "�"), encUTF8, T(roEncoding)
		} else {
			s, d.enc = string(g), encGreek
		}
		core.Zero(g)
	default:
		s, d.enc, d.readOnly = strings.ToValidUTF8(string(b), "�"), encUTF8, T(roEncoding)
	}
	if strings.ContainsRune(s, 0) {
		return d, errTextNUL
	}
	nCRLF := strings.Count(s, "\r\n")
	d.crlf = nCRLF > 0
	d.mixed = d.crlf && nCRLF != strings.Count(s, "\n")
	if strings.Count(s, "\r") != nCRLF && d.readOnly == "" {
		d.readOnly = T("Μόνο ανάγνωση: το αρχείο έχει αλλαγές γραμμής που δεν θα έμεναν ίδιες με την αποθήκευση.")
	}
	d.text = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
	if d.readOnly == "" && !d.mixed { // saving it unchanged must give back the same bytes
		if back, ok := encodeText(d.text, d.enc, d.crlf); !ok || !bytes.Equal(back, b) {
			d.readOnly = T(roEncoding)
		}
	}
	return d, nil
}

func decodeUTF16(b []byte, big bool) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		if big {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	return string(utf16.Decode(u)) // an odd last byte or a lone surrogate fails the round trip
}

// encodeText is decodeText in reverse (s with CRLF line ends). ok is false when the
// text no longer fits the old Greek encoding.
func encodeText(s string, enc int, crlf bool) (b []byte, ok bool) {
	if !crlf {
		s = strings.ReplaceAll(s, "\r\n", "\n")
	}
	switch enc {
	case encUTF8BOM:
		return append([]byte{0xEF, 0xBB, 0xBF}, s...), true
	case encUTF16LE, encUTF16BE:
		u := utf16.Encode([]rune(s))
		b = make([]byte, 2+2*len(u))
		if enc == encUTF16LE {
			b[0], b[1] = 0xFF, 0xFE
		} else {
			b[0], b[1] = 0xFE, 0xFF
		}
		for i, c := range u {
			if enc == encUTF16LE {
				b[2+2*i], b[3+2*i] = byte(c), byte(c>>8)
			} else {
				b[2+2*i], b[3+2*i] = byte(c>>8), byte(c)
			}
		}
		return b, true
	case encGreek:
		g, err := charmap.Windows1253.NewEncoder().Bytes([]byte(s))
		if err != nil {
			return nil, false
		}
		return g, true
	}
	return []byte(s), true
}
