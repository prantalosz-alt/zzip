// The package boundary: how the Greek that core produces reaches the user's language.
//
// core is a separate package and must not import the UI, so it cannot call T, Tf or
// Tn. Instead this file hands core the catalogue once, at init, and core asks for the
// text it composes (core/i18n.go: msg, msgf, msgn). There are three kinds of core
// text, and a UI file shows each of them like this:
//
//  1. an error from core — ALWAYS through errText:
//
//     if err := core.Lock(...); err != nil {
//     a.setStatus(errText(err))                // never err.Error()
//     }
//
//     A sentinel's whole Greek text is a catalogue key, so it translates exactly; an
//     error that embeds a value (a name, a count, a system error) core composes with
//     msgf, so its text already arrives in the user's language and errText passes it
//     through. Nothing in the UI should match on an error's text: compare with
//     errors.Is against the sentinel (core.ErrCancelled, core.ErrWrongPassword, …).
//
//  2. text core composed for the screen — use it as it is, do NOT wrap it in T:
//
//     for _, c := range core.DiskChecks(d) {  // c.Title, c.Sub: already translated
//     rows = append(rows, row{c.Title, c.Sub})
//     }
//
//     Check.Title/Sub, PrivacyItem, CVWarning.Text, Leftover.Why, KeptFile.Reason,
//     the recovery-kit PDF, the wipe certificate PDF, the UAC question of the deep
//     clean and of the disk wipe, core.DriveName, core.ScanAgeGR, WipeMethod.Name,
//     UpdateStatus and RelockReport.NewFilesText all come back in the user's
//     language. T() on them is harmless (a miss returns its argument) but pointless.
//
//  3. an exported Greek constant or table that core only hands over, never composes,
//     because its value is also an id that code compares or stores — the UI
//     translates these itself, with T(), where it draws them:
//
//     Label{Text: T(core.LFReasonCloud)}            // and the other LFReason…
//     Label{Text: T(core.ClockWrongText)}
//     Label{Text: T(core.MsgGreekKeysHint)}
//     Label{Text: T(core.LeftoverLimits)}
//     Label{Text: T(core.NewFilesTitle)}
//     Label{Text: T(core.DocTypeNames[t])}          // «Κείμενα» is the only Greek one
//     Label{Text: T(core.DocPlaceNames[p])}
//     Label{Text: T(core.BitLockerUnknownNote)}
//     Label{Text: T(cat.Title)}, T(cat.Why)         // core.TraceCategories
//     Label{Text: T(skip.Reason)}                   // shred/wipedisk reasons
//
//     Their English is already in i18n_en_core.go, so T() is all that is needed.
//     Do not compare a translated value with the constant: compare first, draw after.
//
// Counts: core says «%d αρχείο / %d αρχεία» through msgn, which lands on Tn here, so
// no core text can print a plural with 1. On the UI side use Tn for the same reason.
//
// A key that is missing from a language falls back to Greek, never to empty, and
// i18n_done_core_test.go turns that gap into a test failure.
package main

import "chazip/core"

// coreCatalogue is this package's catalogue, seen from core: three one-line methods
// that read uiLang at the moment of the call, so a language switch reaches core too.
type coreCatalogue struct{}

func (coreCatalogue) T(el string) string { return T(el) }

func (coreCatalogue) Tf(el string, a ...any) string { return Tf(el, a...) }

func (coreCatalogue) Tn(n int, one, other string) string { return Tn(n, one, other) }

// init installs it before main runs, so no UI file has to remember to: core is
// translatable from the first line of the first window, and a Greek build is
// unchanged because T on a Greek UI returns its key.
func init() { core.SetTranslator(coreCatalogue{}) }
