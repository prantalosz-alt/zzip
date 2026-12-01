package main

// The files of group 1, converted to T/Tf/Tn (i18n.go) with their English in
// i18n_en_1.go. Appending them here is what puts them under the guards of
// i18n_test.go: TestI18nNoStrayGreek, TestCatalogueCovers, TestFormatVerbsMatch.
func init() {
	i18nDone = append(i18nDone,
		"assocplan.go",
		"chromevault.go",
		"dash_windows.go",
		"dashlayout.go",
		"dashmodel.go",
		"lo_windows.go",
		"pdfview_windows.go",
		"recyclebinui_windows.go",
		"safego.go",
		"shredsafe.go",
		"ui_pages.go",
		"wipecertui_windows.go",
	)
}
