//go:build !windows

package main

// osLang: there is no OS UI language outside Windows; the tests set the language
// themselves and the default is English.
func osLang() (lang, bool) { return langEN, true }
