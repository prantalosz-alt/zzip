package main

// Group 3's converted files. The guards in i18n_test.go run on everything in
// i18nDone, so a file only appears here once it passes TestI18nNoStrayGreek,
// TestCatalogueCovers, TestFormatVerbsMatch and TestTnPlural.
func init() {
	i18nDone = append(i18nDone,
		"afapproveui_windows.go",
		"assoc_windows.go",
		"backupui_windows.go",
		"chromemigrate.go",
		"chromeui_windows.go",
		"crashlog_windows.go",
		"crashsan.go",
		"dashprot.go",
		"deepclean_windows.go",
		"memview_windows.go",
		"sessionplan.go",
		"ui_style.go",
		"update_windows.go",
	)
}
