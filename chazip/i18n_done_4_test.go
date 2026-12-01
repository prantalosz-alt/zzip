package main

// Group 4's share of the conversion: these files hand every Greek string they hold to
// T, Tf or Tn, and every key they use is in i18n_en_4.go. The guards in i18n_test.go
// are enforced on them from here on.
func init() {
	i18nDone = append(i18nDone,
		"wipeui_windows.go",
		"shareui_windows.go",
		"session_windows.go",
		"sendui_windows.go",
		"scanui_windows.go",
		"shred_windows.go",
		"shredconfirm_windows.go",
		"license.go",
		"autofill_windows.go",
		"chromelock_windows.go",
		"textcodec.go",
		"clip_windows.go",
		"main_other.go",
	)
}
