package main

// The defence files (defense*.go): every user-visible Greek string goes through T, Tf
// or Tn, and i18n_en_defense.go holds the English for every key they use.
func init() {
	i18nDone = append(i18nDone,
		"defense.go",
		"defense_windows.go",
	)
}
