package core

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreDeniedSystemAndStartup(t *testing.T) {
	t.Setenv("ProgramData", `D:\PData`)
	deny := []string{
		`C:\Windows\System32\evil.dll`,
		`C:\windows`,
		`c:\WINDOWS\x.txt`,
		`C:\Program Files\App\app.exe`,
		`C:\Program Files (x86)\App\a.dll`,
		`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk`,
		`C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk`,
		`C:\Users\u\AppData\Roaming\Microsoft\Windows\START MENU\Programs\x.lnk`,
		`C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu`,
		`C:\Users\u\AppData\Roaming\Microsoft\Excel\XLSTART\book.xlsm`,
		`C:\Users\u\AppData\Roaming\Microsoft\Word\STARTUP\t.dotm`,
		`C:\PROGRA~1\App\app.exe`,
		`C:\Users\u\APPDAT~1\x.txt`,
		`C:\$Recycle.Bin\S-1\x`,
		`C:\System Volume Information\x`,
		`C:\Recovery\x`,
		`D:\PData\x.txt`,                       // where the environment puts ProgramData
		`d:\pdata`,                             // the folder itself
		`/tmp/a/Start Menu/Programs/Startup/x`, // a real path, other separators
	}
	for _, p := range deny {
		if err := restoreDenied(p); !errors.Is(err, ErrRestoreSystemFolder) {
			t.Errorf("%q accepted", p)
		}
	}
	allow := []string{
		`C:\Users\u\Desktop\notes.txt`,
		`C:\Users\u\Documents\Windows notes\x.txt`, // "Windows" not at the root
		`C:\Data\Program Files backup.zip`,
		`D:\PDataX\x.txt`, // only a prefix of ProgramData's name
		`C:\Users\u\~$draft.docx`,
		`C:\Users\u\file~1x.txt`,
		`C:\elsewhere\new name.md`,
	}
	for _, p := range allow {
		if err := restoreDenied(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
}

func TestRestoreRecycleItemDeniedTargets(t *testing.T) {
	b := newFakeBin(t)
	b.populate()
	m := b.items()
	a := m["AAAAAA.TXT"]
	for _, target := range []string{
		`C:\Windows\System32\notes.txt`,
		`C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\notes.txt`,
		`C:\PROGRA~1\notes.txt`,
	} {
		if _, err := RestoreRecycleItem(a, target); !errors.Is(err, ErrRestoreSystemFolder) {
			t.Fatalf("%q: %v", target, err)
		}
	}
	// refused before anything is created, and the item is still in the bin
	for _, d := range []string{"Windows", "PROGRA~1", "Users"} {
		if _, err := os.Lstat(filepath.Join(b.orig, d)); !os.IsNotExist(err) {
			t.Fatalf("%s was created for a refused restore", d)
		}
	}
	if _, err := os.Lstat(a.RPath); err != nil {
		t.Fatal("$R moved by a refused restore")
	}
	// a normal place still works
	if _, err := RestoreRecycleItem(a, ""); err != nil {
		t.Fatal(err)
	}
}
