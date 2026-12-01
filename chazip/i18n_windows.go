package main

import "golang.org/x/sys/windows"

var procGetUserDefaultUILanguage = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetUserDefaultUILanguage")

// osLang is the Windows UI language as a primary LANGID (the low 10 bits of the
// LANGID: 0x09 English, 0x08 Greek, 0x07 German …). Regional variants collapse onto
// their base language, so de-AT and pt-BR resolve like de and pt.
func osLang() (lang, bool) {
	r, _, _ := procGetUserDefaultUILanguage.Call()
	prim := uint16(r) & 0x3FF
	for i, m := range langMetas {
		for _, p := range m.WinPrim {
			if p == prim {
				return lang(i), true
			}
		}
	}
	return langEL, false
}
