package main

import (
	"fmt"
	"testing"
	"time"
)

// demoDE / demoFR are a few real translations of the page names and subtitles, used
// only to prove that the existing fit tests catch a too-long label once they are run
// per language. The shipped German catalogue replaces them.
var demoDE = map[string]string{
	"Κλείδωμα":            "Verschlüsseln",
	"Ξεκλείδωμα":          "Entschlüsseln",
	"Κείμενο / email":     "Text / E-Mail",
	"Έλεγχος && διαγραφή": "Prüfen && löschen",
	"Κοινή χρήση":         "Gemeinsam nutzen",
	"Σχετικά":             "Über Zzip",
	"Κωδικοί":             "Kennwörter",
	"Φάκελος cloud":       "Cloud-Ordner",
	"Τα αρχεία μου":       "Meine Dateien",
	"Κλειδωμένοι φάκελοι": "Gesperrte Ordner",
	"Επισκόπηση":          "Übersicht",
	"Κλείδωσε αρχεία και φακέλους με κωδικό.":                     "Dateien und Ordner mit einem Kennwort verschlüsseln.",
	"Άνοιξε ένα .zzip, δες τι έχει ή επεξεργάσου ένα αρχείο του.": "Öffnen Sie eine .zzip-Datei, sehen Sie sich ihren Inhalt an oder bearbeiten Sie eine darin enthaltene Datei.",
}

var demoFR = map[string]string{
	"Κλείδωμα":            "Verrouiller",
	"Ξεκλείδωμα":          "Déverrouiller",
	"Κοινή χρήση":         "Partager",
	"Κλειδωμένοι φάκελοι": "Dossiers verrouillés",
	"Κλείδωσε αρχεία και φακέλους με κωδικό.": "Verrouillez fichiers et dossiers avec un mot de passe.",
}

// forEachLang runs body once per language with that language selected, restoring the
// previous one afterwards. Every existing fit test (sceneFits, textsApart,
// TestPagesFit, TestDashLayoutFits) becomes per-language by wrapping its body in this
// and routing the Greek literals in its fixtures through T.
func forEachLang(t *testing.T, langs []lang, body func(t *testing.T, l lang)) {
	t.Helper()
	old := curLang()
	defer setLang(old)
	for _, l := range langs {
		l := l
		t.Run(langMetas[l].Tag, func(t *testing.T) {
			setLang(l)
			body(t, l)
		})
	}
}

// TestI18nHeaderFitsPerLang: the real uiHeaderScene, at the real minimum width and
// every font size, for every language. A label that no longer fits its box fails here.
//
// Run with -i18n-demo to see it fail on the demo German catalogue; without it the
// German entries are not registered and only the languages in shippedLangs run.
func TestI18nHeaderFitsPerLang(t *testing.T) {
	m := newTextMeasure()
	now := time.Date(2026, 11, 22, 10, 40, 0, 0, time.Local)
	forEachLang(t, append([]lang{langEL}, shippedLangs...), func(t *testing.T, l lang) {
		for _, sc := range []float64{1, 1.5} {
			for _, fs := range []float64{1, 1.3, 1.75} {
				for _, w0 := range []int{546, 700, 1000} {
					w := int(float64(w0) * sc)
					for i, name := range pageNames {
						id := fmt.Sprintf("%s w=%d fs=%.2f sc=%.1f header %s", langMetas[l].Tag, w0, fs, sc, name)
						sceneFits(t, id, uiHeaderScene(plainLabel(T(name)), T(pageSubs[i]), now, w, sc, fs, m), m)
					}
				}
			}
		}
	})
}

// TestI18nDemoOverflowIsCaught is the negative control: it registers the demo German
// and French catalogues, measures every page name and subtitle in the header's own
// slot width, and reports what grows. It never fails — its job is to show that the
// measurement is real and that German is the language that breaks the layout.
func TestI18nDemoOverflowIsCaught(t *testing.T) {
	m := newTextMeasure()
	old := curLang()
	defer setLang(old)
	register(langDE, demoDE)
	register(langFR, demoFR)
	for _, l := range []lang{langDE, langFR} {
		setLang(l)
		var worst float64
		var worstK, worstV string
		grew := 0
		for _, k := range pageNames {
			v := T(k)
			if v == k {
				continue
			}
			el, tr := m.width(dfSemi, 15, k), m.width(dfSemi, 15, v)
			if tr > el {
				grew++
				if r := tr / el; r > worst {
					worst, worstK, worstV = r, k, v
				}
			}
		}
		t.Logf("%s: %d of %d page names grew; worst %q -> %q +%.0f%%",
			langMetas[l].Tag, grew, len(pageNames), worstK, worstV, (worst-1)*100)
	}
	// and the same for the subtitles, which wrap but still bound the header's height
	setLang(langDE)
	for i, s := range pageSubs {
		if s == "" {
			continue
		}
		v := T(s)
		if v == s {
			continue
		}
		el, tr := m.width(dfBody, 12, s), m.width(dfBody, 12, v)
		t.Logf("sub %d: de %+.0f%% (%0.f -> %.0f px of single-line text)", i, (tr/el-1)*100, el, tr)
	}
}
