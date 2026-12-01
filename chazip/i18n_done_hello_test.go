package main

// «Windows Hello»: these files hand every Greek string to T, Tf or Tn (or errText for
// the sentinels), and i18n_en_hello.go holds the English for every key they use.
func init() {
	i18nDone = append(i18nDone,
		"hello.go",
		"hello_windows.go",
	)
}
