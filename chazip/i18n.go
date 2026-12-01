// i18n: the UI language, with the Greek source text as the key.
//
// Every translatable string stays written in Greek at its call site, wrapped in T,
// Tf or Tn. The Greek text IS the catalogue key, so there are no keys to invent, no
// key file to keep in step, and the Greek source stays readable and greppable:
//
//	Label{Text: T("Ασφάλεια")}
//	a.setStatus(Tf("%d στοιχεία στη λίστα.", n))
//	lbl.SetText(Tn(n, "%d αρχείο", "%d αρχεία"))
//
// A missing translation falls back to the Greek key — the app never panics and never
// shows an empty label. TestCatalogueCovers (i18n_test.go) is what turns the gap into
// a failure, at test time rather than at run time.
package main

import (
	"fmt"
	"strings"
)

// lang is a UI language. The zero value is Greek, the source language, so a binary
// that never calls setLang behaves exactly as before this file existed.
type lang int

const (
	langEL lang = iota // Ελληνικά — the source language, always complete
	langEN             // English
	langES             // Español
	langDE             // Deutsch
	langFR             // Français
	langIT             // Italiano
	langPT             // Português
)

// langInfo: the BCP-47 tag, the name shown in the language picker (in that language,
// as every OS picker does it) and the Windows primary language IDs that select it.
type langMeta struct {
	Tag     string
	Native  string
	WinPrim []uint16 // LANGID primary language, low 10 bits of GetUserDefaultUILanguage
}

var langMetas = [...]langMeta{
	langEL: {"el", "Ελληνικά", []uint16{0x08}},
	langEN: {"en", "English", []uint16{0x09}},
	langES: {"es", "Español", []uint16{0x0A}},
	langDE: {"de", "Deutsch", []uint16{0x07}},
	langFR: {"fr", "Français", []uint16{0x0C}},
	langIT: {"it", "Italiano", []uint16{0x10}},
	langPT: {"pt", "Português", []uint16{0x16}},
}

// langOrder is the order of the language picker: the user's own first.
var langOrder = []lang{langEL, langEN, langES, langDE, langFR, langIT, langPT}

// catalogue[l][greek] = the translation. langEL is deliberately absent: Greek is the
// key, so T on a Greek UI is a map miss that returns the key, i.e. itself.
var catalogue = map[lang]map[string]string{}

// register is called from the generated per-language file's init.
func register(l lang, m map[string]string) {
	if catalogue[l] == nil {
		catalogue[l] = m
		return
	}
	for k, v := range m {
		catalogue[l][k] = v
	}
}

// uiLang is the language the UI draws in. Read it only through curLang.
var uiLang = langEL

func curLang() lang { return uiLang }

// setLang switches the language. Everything drawn after this call is in the new
// language; widgets already created keep their text until they are rebuilt, which is
// why the Settings page asks for a restart (see langFromSettings).
func setLang(l lang) {
	if int(l) < 0 || int(l) >= len(langMetas) {
		l = langEL
	}
	uiLang = l
}

// langByTag resolves "de", "de-AT", "pt_BR" to a language; ok is false for anything
// the app does not ship.
func langByTag(tag string) (lang, bool) {
	t := strings.ToLower(tag)
	if i := strings.IndexAny(t, "-_"); i > 0 {
		t = t[:i]
	}
	for i, m := range langMetas {
		if m.Tag == t {
			return lang(i), true
		}
	}
	return langEL, false
}

// T translates a plain label. el is the Greek source text and the catalogue key.
func T(el string) string {
	if m := catalogue[uiLang]; m != nil {
		if s, ok := m[el]; ok && s != "" {
			return s
		}
	}
	return el
}

// Tf translates a format string and fills it. The Greek format string is the key, so
// the verbs are part of the key and TestFormatVerbsMatch checks that every
// translation keeps the same verbs in a compatible order (use %[1]s to reorder).
func Tf(el string, a ...any) string {
	return fmt.Sprintf(T(el), a...)
}

// Tn picks the singular or plural form by n and fills it with n. Both forms are Greek
// format strings and both are catalogue keys; each language's file translates both.
//
// This is also the fix for the «1 αρχεία» class of bug: the count and the choice of
// form are decided in one place, so no call site can print a plural with 1.
//
//	Tn(n, "%d αρχείο", "%d αρχεία")   // 1 αρχείο · 3 αρχεία · 1 file · 3 files
//
// All seven shipped languages use the one/other split, so two forms are enough; a
// language with more (Polish, Russian, Arabic) would need pluralForms below extended.
func Tn(n int, one, other string) string {
	if pluralIsOne(uiLang, n) {
		return Tf(one, n)
	}
	return Tf(other, n)
}

// pluralIsOne is the CLDR "one" rule for the shipped languages. el, de, es, it all
// use n == 1; en uses n == 1; fr and pt treat 0 and 1 as singular.
func pluralIsOne(l lang, n int) bool {
	switch l {
	case langFR, langPT:
		return n == 0 || n == 1
	default:
		return n == 1
	}
}

// Tkeys of a form: pluralKeys lists every key a Tn call needs, so the coverage test
// can see both forms. Call sites register their pairs here only when the pair is not
// literal at the call site; literal pairs are found by the source scan.
var pluralKeys [][2]string

// langSetting is the registry value under HKCU\Software\Zzip that holds the chosen
// language as a BCP-47 tag ("en", "el"). Empty or absent means "follow Windows".
const langSetting = "Lang"

// initLang decides the language at startup, before any window is created:
//
//  1. the explicit choice in HKCU\Software\Zzip\Lang, if it names a shipped language;
//  2. otherwise the Windows UI language (GetUserDefaultUILanguage), which gives a
//     Greek Windows a Greek Zzip and a German Windows a German one;
//  3. otherwise English.
//
// Greek is therefore never forced on a non-Greek system, and a Greek system never
// loses its Greek.
func initLang(stored string) lang {
	if l, ok := langByTag(stored); ok {
		return l
	}
	if l, ok := osLang(); ok {
		return l
	}
	return langEN
}

// errText translates an error that core returned as a Greek sentence.
//
// core speaks Greek: its sentinels (core.ErrMsgWeakKDF and the rest) and its
// fmt.Errorf text are Greek, and core must not import this package. errText is the
// single boundary where that Greek becomes the UI language:
//
//   - a sentinel's whole text is a catalogue key, so it translates exactly;
//   - a wrapped error ("%w (…)") translates the sentinel part and leaves the rest,
//     which is why core keeps the Greek nouns out of the wrap where it can;
//   - anything unknown falls through as Greek, which is a visible, reportable bug
//     rather than a crash or a blank dialog.
//
// Everything that shows err.Error() to a user goes through this.
func errText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if t := T(s); t != s {
		return t
	}
	// a wrapped sentinel: translate the longest known prefix, keep the tail
	if m := catalogue[uiLang]; m != nil {
		best, bestT := "", ""
		for k, v := range m {
			if len(k) > len(best) && strings.HasPrefix(s, k) {
				best, bestT = k, v
			}
		}
		if best != "" {
			return bestT + s[len(best):]
		}
	}
	return s
}
