package main

import "testing"

// rev24: Office leftovers are matched only in the exact shapes Office gives our copies,
// never a look-alike name of the user's own files.
func TestRev24OfficeLookAlikes(t *testing.T) {
	tag, ok := officeTag(`C:\Users\u\AppData\Local\Zzip\open\x\Έγγραφο-3fa9c1.docx`)
	if !ok {
		t.Fatal("own copy not tagged")
	}
	cases := map[string]bool{
		"AutoRecovery save of Έγγραφο-3fa9c1.asd": true,  // ours
		"~$γραφο-3fa9c1.docx":                     true,  // ours (Word's owner file)
		"~$Έγγραφο-3fa9c1.xlsx":                   true,  // ours (Excel's owner file)
		"Έγγραφο-3fa9c1((Unsaved-30912345)).docx": true,  // ours (UnsavedFiles)
		"Έγγραφο-3fa9c1":                          true,  // ours (a folder)
		"Έγγραφο-3fa9c1_123456":                   true,  // ours (Excel's folder)
		"Έγγραφο-3fa9c1_12a":                      false, // not Excel's shape
		"ΕΓΓΡΑΦΟ-3FA9C1.docx":                     false, // user's, upper case Greek
		"Παράγραφο-3fa9c1.docx":                   false, // user's word ending in γραφο
		"Έγγραφο-3fa9c1 (2).docx":                 false, // user's copy w/ same tag
		"Εγγραφο-3fa9c1.docx":                     false, // no tonos
		"Έγγραφο-3fa9c2.docx":                     false, // other tag
		"Eγγραφο-3fa9c1.docx":                     false, // Latin E
		"γραφo-3fa9c1.docx":                       false, // Latin o
		"Έγγραφο-3fa9c10.docx":                    false, // longer hex
		"ΠαλιόΈγγραφο-3fa9c1.docx":                false, // inside another word
		"~$ραφο-3fa9c1.docx":                      false, // more than two letters dropped
	}
	for c, want := range cases {
		if got := officeLeftoverMatch(c, tag); got != want {
			t.Errorf("%q: match=%v, want %v", c, got, want)
		}
	}
	for _, p := range []string{`C:\x\Έγγραφο-3FA9C1.docx`, `C:\x\Έγγραφο-3fa9c.docx`, `C:\x\Εγγραφο-3fa9c1.docx`, `C:\x\Έγγραφο-3fa9c1.tar.gz`} {
		if tg, ok := officeTag(p); ok {
			t.Errorf("officeTag(%q)=%q", p, tg)
		}
	}
}
