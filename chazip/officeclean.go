package main

// Office keeps its own copies of an open document: AutoRecover (.asd, .xar, PowerPoint
// AutoRecovery), «UnsavedFiles» and "~$" owner files. For the temporary copies Zzip
// opens (named «Έγγραφο-<6 random hex>.ext», openfile_windows.go) those are found by
// that random tag and shredded when the session ends; nothing else is ever touched.

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// officeTag is what identifies our copy in Office's file names: «γραφο-<hex>». Word's
// owner file drops the first two letters ("~$γραφο-…"), so the tag starts after them.
func officeTag(copyPath string) (string, bool) {
	base := copyPath[strings.LastIndexAny(copyPath, `\/`)+1:] // Windows paths, also in tests
	base = strings.TrimSuffix(base, filepath.Ext(base))
	const prefix = "Έγγραφο-"
	if !strings.HasPrefix(base, prefix) {
		return "", false
	}
	hex := base[len(prefix):]
	if len(hex) != 6 {
		return "", false
	}
	for _, c := range hex {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return "γραφο-" + hex, true
}

// officeLeftoverMatch: name (a file or folder in an Office autosave place) belongs to
// the copy with this tag. Only the exact shapes Office gives them count (rev24): the
// whole «Έγγραφο-<hex>» as a word of its own («AutoRecovery save of Έγγραφο-3fa9c1.asd»,
// Excel's «Έγγραφο-3fa9c1_123456» folder, «…((Unsaved-…))»), or an owner file «~$» + the name
// with at most its first two letters dropped. Never a look-alike: other letter case,
// «Παράγραφο-…», a longer hex, «Έγγραφο-3fa9c1 (2).docx» (the user's own copy).
func officeLeftoverMatch(name, tag string) bool {
	hex, ok := strings.CutPrefix(tag, "γραφο-")
	if !ok || len(hex) != 6 {
		return false
	}
	full := "Έγγραφο-" + hex
	if rest, ok := strings.CutPrefix(name, "~$"); ok { // owner file (Word drops letters)
		for _, p := range []string{full, "γγραφο-" + hex, "γραφο-" + hex} {
			if r, ok := strings.CutPrefix(rest, p); ok && officeTail(r) {
				return true
			}
		}
		return false
	}
	i := strings.Index(name, full)
	if i < 0 {
		return false
	}
	if before, _ := utf8.DecodeLastRuneInString(name[:i]); i > 0 && (unicode.IsLetter(before) || unicode.IsDigit(before)) {
		return false
	}
	return officeTail(name[i+len(full):])
}

// officeTail: what may follow the tag in an Office leftover: nothing, an extension,
// Office's «((Unsaved-…))» / «((Autorecovered-…))» marker, or the «_<digits>» of
// Excel's per-document AutoRecover folder.
func officeTail(r string) bool {
	if d, ok := strings.CutPrefix(r, "_"); ok {
		return d != "" && strings.Trim(d, "0123456789") == ""
	}
	return r == "" || strings.HasPrefix(r, ".") || strings.HasPrefix(r, "((")
}
