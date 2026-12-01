package core

// The language of the text core produces. core must not import the UI, so it cannot
// call the catalogue (T/Tf/Tn of i18n.go) directly. Instead the UI hands core its
// catalogue once, as a Translator, and core asks it for every sentence it composes:
//
//	msg("Ακυρώθηκε")                                  // a whole sentence
//	msgf("Μέχρι %d MB συνολικά ανά link", n)          // a sentence with values
//	msgn(n, "%d υπόλειμμα", "%d υπολείμματα")         // singular / plural
//
// The Greek text stays at the call site and IS the catalogue key, exactly as in the
// UI package, so there are no ids to invent and the Greek source stays greppable.
//
// Two kinds of core text deliberately do NOT go through this:
//
//   - error sentinels. Their Greek text is the key and the UI translates it at the
//     boundary with errText(err), so core's sentinels keep comparing and wrapping as
//     before. An error that embeds a value cannot have its finished text in the
//     catalogue, so those are composed with msgf and are already translated; the ones
//     core itself recognises (ErrCancelled, ErrUnsafeName) are sentinels compared with
//     errors.Is, never by their text.
//   - whole strings core only hands over, never composes: LFReason…, TraceCategories,
//     DocTypeNames, the reasons of wipedisk.go and shred.go, PrivacyFacts and the
//     like. Each of those is itself a key, so the UI translates it with T() where it
//     draws it. Nothing is gained by translating them earlier, and keeping them Greek
//     keeps a value that is persisted or compared stable.
//
// Without a translator installed, msg/msgf/msgn are the Greek source text formatted
// exactly as before this file existed, so a build that never calls SetTranslator
// behaves identically.

import "fmt"

// Translator is the UI's catalogue seen from core. The UI type that satisfies it is
// three one-line methods over T, Tf and Tn (see i18n_core.go in the UI package).
type Translator interface {
	// T translates a plain sentence; el is the Greek source text and the key.
	T(el string) string
	// Tf translates a format string and fills it.
	Tf(el string, a ...any) string
	// Tn picks the form by n and fills it with n; both forms are keys.
	Tn(n int, one, other string) string
}

// greekSource is the zero configuration: the Greek source text, formatted the way
// core formatted it before it was translatable. Its Tn is the CLDR «one» rule of
// Greek (n == 1), which is what plural() did.
type greekSource struct{}

func (greekSource) T(el string) string { return el }

func (greekSource) Tf(el string, a ...any) string { return fmt.Sprintf(el, a...) }

func (greekSource) Tn(n int, one, other string) string {
	if n == 1 {
		return fmt.Sprintf(one, n)
	}
	return fmt.Sprintf(other, n)
}

// translator is read by every message core composes. It is written once, at startup.
var translator Translator = greekSource{}

// SetTranslator installs the UI's catalogue. Call it once, at startup, before the
// first window and before any worker goroutine — like the UI's own uiLang, it is not
// guarded and is not meant to change while the app is drawing. nil restores Greek.
func SetTranslator(t Translator) {
	if t == nil {
		t = greekSource{}
	}
	translator = t
}

// msg translates one whole sentence of core's own text.
func msg(el string) string { return translator.T(el) }

// msgf translates a format string and fills it with a.
func msgf(el string, a ...any) string { return translator.Tf(el, a...) }

// msgn translates a count: one is the singular form, other the plural, both filled
// with n. This is the «1 αρχεία» fix on core's side: the count and the choice of form
// are made in one place, so no call site can print a plural with 1.
func msgn(n int, one, other string) string { return translator.Tn(n, one, other) }
