package core

// Look-alike contact names. «Bob» written with a Greek Beta («Βob»), a Cyrillic Ve
// («Вob») or a Greek omicron («Bοb») reads exactly like the contact «Bob». A name's
// skeleton is how it looks, not how it is spelled: NFKC (full-width and compatibility
// forms), diacritics removed (NFD without combining marks), invisible characters and
// spaces removed, Greek and Cyrillic letters that look like Latin ones mapped to them,
// then lower case. Two names with the same skeleton look the same to a reader.

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// confusables maps a letter to the Latin letter it looks like (both cases, before
// lower-casing: the uppercase Greek Eta «Η» looks like «H», its lowercase «η» like «n»).
var confusables = map[rune]rune{
	// Greek capitals
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N',
	'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X', 'Ϲ': 'C', 'Ϳ': 'J',
	// Greek small letters
	'α': 'a', 'β': 'b', 'γ': 'y', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ϲ': 'c', 'ϳ': 'j', 'ω': 'w', 'ς': 'σ',
	// Cyrillic capitals
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C',
	'Т': 'T', 'У': 'Y', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S', 'Ԁ': 'D', 'Һ': 'H', 'Ү': 'Y',
	'Ԛ': 'Q', 'Ԝ': 'W', 'Ӏ': 'I', 'Ё': 'E', 'Ї': 'I',
	// Cyrillic small letters
	'а': 'a', 'в': 'b', 'е': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c',
	'т': 't', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ү': 'y',
	'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l', 'ё': 'e', 'ї': 'i',
	// Latin and digits that pass for each other
	'0': 'o', '1': 'l', 'I': 'l', '|': 'l',
}

// nameSkeleton is the look of a name (see above).
func nameSkeleton(s string) string {
	s = norm.NFKC.String(s)
	var b strings.Builder
	for _, r := range norm.NFD.String(s) {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) ||
			unicode.IsSpace(r) || unicode.IsControl(r) || r == 0x200B || r == 0xFEFF {
			continue // diacritics, invisible characters, spaces
		}
		if m, ok := confusables[r]; ok {
			r = m
		}
		r = unicode.ToLower(r)
		if m, ok := confusables[r]; ok { // a lowercase look-alike reached by lower-casing
			r = m
		}
		b.WriteRune(r)
	}
	return b.String()
}

// lookAlike: the names look the same to a reader (same skeleton), whatever their letters.
func lookAlike(a, b string) bool {
	sa, sb := nameSkeleton(a), nameSkeleton(b)
	return sa != "" && sa == sb
}
