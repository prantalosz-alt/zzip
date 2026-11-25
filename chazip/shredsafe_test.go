package main

import "testing"

func TestDisplayPath(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\me\report.docx`:              `C:\Users\me\report.docx`,
		`C:\Έγγραφα\σημείωση.txt`:              `C:\Έγγραφα\σημείωση.txt`,
		"C:\\x\\invoice\u202Excod.exe":         `C:\x\invoice[U+202E]xcod.exe`,
		"C:\\a\u2066b\u2069\u200e\u200f\u061c": `C:\a[U+2066]b[U+2069][U+200E][U+200F][U+061C]`,
		"C:\\a\nb\tc\x7f\u0085":                `C:\a[U+000A]b[U+0009]c[U+007F][U+0085]`,
		"C:\\bad\xff":                          `C:\bad[?]`,
	} {
		if got := displayPath(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestRawPathRefusal(t *testing.T) {
	for _, ok := range []string{`C:\Users\me\a.txt`, `d:\x`, `E:/x/y`, `C:\`} {
		if why := rawPathRefusal(ok); why != "" {
			t.Errorf("%q refused: %s", ok, why)
		}
	}
	for _, bad := range []string{
		`\\server\share\a.txt`, `//server/share/a`, `\\?\C:\a.txt`, `\\.\PhysicalDrive0`, `\\?\UNC\srv\s\a`,
		`\??\C:\a`, `\Windows\a`, `a.txt`, `C:a.txt`, `C:`, ``, `1:\a`, `C:\a.txt:secret`, `C:\x\CON:`, "C:\\a\x00b",
	} {
		if rawPathRefusal(bad) == "" {
			t.Errorf("%q accepted", bad)
		}
	}
}
