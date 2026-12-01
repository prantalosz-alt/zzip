package main

import "testing"

// The language must be chosen before anything draws, and the picker must offer every
// shipped language. These guard the wiring, which no other test covers.
func TestLangWiring(t *testing.T) {
	old := curLang()
	defer setLang(old)

	// stored setting wins over the system language
	if got := initLang("en"); got != langEN {
		t.Errorf("stored en: %v", got)
	}
	if got := initLang("el"); got != langEL {
		t.Errorf("stored el: %v", got)
	}
	// an unknown or empty setting falls back (osLang is a stub off Windows: English)
	if got := initLang("zz"); got != langEN {
		t.Errorf("unknown tag: %v", got)
	}

	// every shipped language is reachable from the picker, and named in itself
	for _, l := range shippedLangs {
		found := false
		for _, o := range langOrder {
			if o == l {
				found = true
			}
		}
		if !found {
			t.Errorf("%s is shipped but not in the picker", langMetas[l].Tag)
		}
		if langMetas[l].Native == "" || langMetas[l].Tag == "" {
			t.Errorf("%v has no name or tag", l)
		}
	}
	// Greek is first: the picker opens on the user's own language
	if langOrder[0] != langEL {
		t.Error("Greek must come first in the picker")
	}
	// setLang really switches the catalogue
	setLang(langEN)
	if got := T("Ασφάλεια"); got == "Ασφάλεια" {
		t.Error("English did not take effect")
	}
	setLang(langEL)
	if got := T("Ασφάλεια"); got != "Ασφάλεια" {
		t.Errorf("Greek is the source, got %q", got)
	}
}
