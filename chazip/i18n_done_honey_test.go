package main

// «Παγίδες»: these files hand every Greek string to T, Tf or Tn, and i18n_en_honey.go
// holds the English for every key they use.
func init() {
	i18nDone = append(i18nDone,
		"honey.go",
		"honey_windows.go",
		"honeyui_windows.go",
	)
}
