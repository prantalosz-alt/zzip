package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNumberedName(t *testing.T) {
	for _, c := range [][3]any{{"a.docx", 1, "a.docx"}, {"a.docx", 2, "a (2).docx"}, {"a.tar.gz", 3, "a.tar (3).gz"}, {"noext", 2, "noext (2)"}, {".hidden", 2, ".hidden (2)"}} {
		if got := numberedName(c[0].(string), c[1].(int)); got != c[2] {
			t.Errorf("%v: %q", c, got)
		}
	}
}

func TestRescueCopies(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	a := filepath.Join(src, "report.docx")
	b := filepath.Join(src, "notes.txt")
	os.WriteFile(a, []byte("secret report"), 0o600)
	os.WriteFile(b, []byte("notes"), 0o600)
	os.WriteFile(filepath.Join(dst, "report.docx"), []byte("someone else's"), 0o600) // taken
	missing := filepath.Join(src, "gone.txt")
	copied, kept := rescueCopies([]string{a, missing, b}, dst)
	if len(copied) != 2 || copied[0] != a || copied[1] != b || len(kept) != 1 || kept[0] != missing {
		t.Fatal(copied, kept)
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "report.docx")); string(got) != "someone else's" {
		t.Fatal("existing file overwritten:", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "report (2).docx")); string(got) != "secret report" {
		t.Fatal("copy:", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "notes.txt")); string(got) != "notes" {
		t.Fatal("copy:", string(got))
	}
	// the originals are left for the caller to destroy
	if _, err := os.Stat(a); err != nil {
		t.Fatal(err)
	}
	// a destination that cannot be written: nothing is reported copied
	if c, k := rescueCopies([]string{a}, filepath.Join(dst, "no", "such")); len(c) != 0 || len(k) != 1 {
		t.Fatal(c, k)
	}
}
