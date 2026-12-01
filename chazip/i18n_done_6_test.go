package main

// Group 6 of the i18n conversion: the files below hand every user-visible Greek string
// to T, Tf or Tn, and i18n_en_6.go holds the English for every key they use.
func init() {
	i18nDone = append(i18nDone,
		"chromelnk.go",
		"chromemigrateui_windows.go",
		"chromesqlite.go",
		"dashlayout_prot.go",
		"deepclean_helper_windows.go",
		"deniableui_windows.go",
		"lockfolderui_windows.go",
		"openfile_windows.go",
		"qr.go",
		"schedclean_windows.go",
		"shredmenu_windows.go",
		"sigcheck_windows.go",
	)
}
