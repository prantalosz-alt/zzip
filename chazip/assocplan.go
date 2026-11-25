package main

// What the .zzip file association writes under HKCU\Software\Classes, kept apart from
// the registry code (assoc_windows.go) so it can be tested.

import "strconv"

const (
	ext     = ".zzip"
	progID  = "Zzip.Archive"
	appName = "Zzip"

	// assocTypeName is what Explorer shows in «Τύπος» and «Ιδιότητες».
	assocTypeName = "Κλειδωμένο αρχείο Zzip"
	assocInfoTip  = "Κλειδωμένο (κρυπτογραφημένο) αρχείο Zzip. Διπλό κλικ: ανοίγει στο Zzip, που το ξεκλειδώνει με τη συνεδρία ή τον κωδικό του."
	assocOpenVerb = "Άνοιγμα με Zzip"

	// fileIconIndex is the .zzip icon in Zzip.exe: the second icon group (the padlock on
	// a page, zzipfile.ico); 0 is the app icon (tools/mkrsrc).
	fileIconIndex = 1
)

// assocPlan is every value (regValue, chromemigrate.go; here Key is under
// HKCU\Software\Classes and Name "" is the default value) the association needs for exe, in the order it is written
// (the ProgID first, the extension last, so Explorer never points at a half-made ProgID).
func assocPlan(exe string) []regValue {
	q := `"` + exe + `"`
	return []regValue{
		{progID, "", assocTypeName},
		{progID, "FriendlyTypeName", assocTypeName},
		{progID, "InfoTip", assocInfoTip},
		{progID + `\DefaultIcon`, "", q + "," + strconv.Itoa(fileIconIndex)},
		{progID + `\shell`, "", "open"},
		{progID + `\shell\open`, "", assocOpenVerb},
		{progID + `\shell\open`, "Icon", q + ",0"},
		{progID + `\shell\open\command`, "", openCommand(exe)},
		{ext, "", progID},
	}
}

// assocKeys are the keys registerAssociation creates under the ProgID, deepest first
// (the order they are removed in).
var assocKeys = []string{progID + `\shell\open\command`, progID + `\shell\open`, progID + `\shell`, progID + `\DefaultIcon`, progID}

func openCommand(exe string) string { return `"` + exe + `" "%1"` }
