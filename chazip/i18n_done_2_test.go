package main

// Group 2's converted files: the cloud folder, the passwords page, secure messages, the
// banner and version texts, Settings, the in-memory text editor, the browser-fill
// approval, the score cards' Windows side, the idle locks, the folder-permission
// warning, the elevated disk-wipe helper and the session-duration question.
//
// Each file is added only once it passes TestI18nNoStrayGreek, TestCatalogueCovers,
// TestFormatVerbsMatch and TestTnPlural.
func init() {
	i18nDone = append(i18nDone,
		"aclwarn_windows.go",
		"afapprove.go",
		"cvaultui_windows.go",
		"dashprot_windows.go",
		"idle_windows.go",
		"lockedbanner.go",
		"officeclean.go",
		"pwui_windows.go",
		"securemsgui_windows.go",
		"sessiondur_windows.go",
		"settings_windows.go",
		"textview_windows.go",
		"wipedisk_helper_windows.go",
	)
}
