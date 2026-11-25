package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"chazip/core"
)

// r45 M2: a profile reached through a junction higher up (C:\Users\X or AppData moved
// to another disk) is wiped: its files are recorded against the profile's real path.
// Before, ShredPaths checked every folder up to the drive root and refused them all.
func TestChromeWipeThroughLinkedAppData(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a symlink")
	}
	base := t.TempDir()
	realUD := filepath.Join(base, "D", "maria", "AppData", "Local", "Google", "Chrome", "User Data")
	writeFile(t, filepath.Join(realUD, "Default", "Login Data"), []byte("passwords"))
	writeFile(t, filepath.Join(realUD, "Default", "History"), []byte("history"))
	writeFile(t, filepath.Join(realUD, "Default", "Cache", "f_000001"), []byte("cached"))
	os.MkdirAll(filepath.Join(base, "C", "Users", "maria"), 0o700)
	if err := os.Symlink(filepath.Join(base, "D", "maria", "AppData"), filepath.Join(base, "C", "Users", "maria", "AppData")); err != nil {
		t.Fatal(err)
	}
	ud := filepath.Join(base, "C", "Users", "maria", "AppData", "Local", "Google", "Chrome", "User Data")
	var targets []core.ShredTarget
	for _, p := range normalProfileDirs(ud) {
		for _, it := range wipeTargetsIn(p, []string{"Login Data", "History"}, []string{"Cache"}) {
			if len(it.Targets) != len(it.Files) {
				t.Fatalf("%s: %d targets for %d files", it.Rel, len(it.Targets), len(it.Files))
			}
			targets = append(targets, it.Targets...)
		}
	}
	if len(targets) != 3 {
		t.Fatalf("found %d files", len(targets))
	}
	outs, err := core.ShredTargets(t.Context(), targets, nil)
	if err != nil {
		t.Fatal(err)
	}
	tl := tallyShred(outs, nil)
	if tl.failed() || tl.Overwritten != 3 {
		t.Fatalf("%+v\n%s", tl, tl.message("αρχεία"))
	}
	for _, f := range []string{"Login Data", "History", filepath.Join("Cache", "f_000001")} {
		if _, err := os.Lstat(filepath.Join(realUD, "Default", f)); !os.IsNotExist(err) {
			t.Errorf("%s not wiped", f)
		}
	}
	// the CSV route: a file listed from its own folder, also through the link
	csv := filepath.Join(base, "C", "Users", "maria", "AppData", "Chrome Passwords.csv")
	writeFile(t, csv, []byte("name,url,username,password\n"))
	outs, _ = core.ShredTargets(t.Context(), core.RecordInFolders([]string{csv}), nil)
	if tl := tallyShred(outs, nil); tl.failed() || tl.Overwritten != 1 {
		t.Fatalf("csv: %+v", tl)
	}
}

// r45 M2/M3: the outcomes are reported apart. A file whose folder changed is not
// "open", and one only deleted (cloud/OneDrive) is not called «οριστικά».
func TestShredTallyMessage(t *testing.T) {
	busyErr := errors.New("sharing violation")
	outs := []core.ShredOutcome{
		{Path: filepath.Join("p", "History"), ShredInfo: core.ShredInfo{Overwritten: true}},
		{Path: filepath.Join("p", "Cookies"), ShredInfo: core.ShredInfo{Overwritten: true}},
		{Path: filepath.Join("OneDrive", "Chrome Passwords.csv"), ShredInfo: core.ShredInfo{Reason: "συμπιεσμένο, αραιό ή αρχείο cloud"}},
	}
	tl := tallyShred(outs, func(err error) bool { return err == busyErr })
	msg := tl.message("αρχεία")
	if tl.failed() || tl.Overwritten != 2 || tl.Gone != 3 || len(tl.DeletedOnly) != 1 {
		t.Fatalf("%+v", tl)
	}
	if !strings.Contains(msg, "Σβήστηκαν οριστικά 2 αρχεία") || !strings.Contains(msg, "Μόνο διαγράφηκαν") || !strings.Contains(msg, "Chrome Passwords.csv") {
		t.Fatalf("%s", msg)
	}
	// only delete-only: nothing is called «οριστικά»
	only := tallyShred(outs[2:], nil)
	if m := only.message("αρχεία CSV"); strings.Contains(m, "οριστικά") || !strings.Contains(m, "Μόνο διαγράφηκαν") {
		t.Fatalf("%s", m)
	}
	outs = append(outs,
		core.ShredOutcome{Path: filepath.Join("p", "Login Data"), Err: core.ErrShredSwapped},
		core.ShredOutcome{Path: filepath.Join("p", "Web Data"), Err: busyErr},
		core.ShredOutcome{Path: filepath.Join("p", "Top Sites"), Err: core.ErrShredNoIdentity})
	tl = tallyShred(outs, func(err error) bool { return err == busyErr })
	msg = tl.message("αρχεία")
	if !tl.failed() || len(tl.Swapped) != 1 || len(tl.Busy) != 1 || len(tl.Failed) != 1 {
		t.Fatalf("%+v", tl)
	}
	sw := msg[strings.Index(msg, "Δεν πειράχτηκαν"):]
	sw = sw[:strings.Index(sw, "\n\n")]
	if !strings.Contains(sw, "Login Data") || strings.Contains(sw, "ανοιχτ") || !strings.Contains(sw, "junction") {
		t.Fatalf("swapped reported as: %q", sw)
	}
	if !strings.Contains(msg, "ανοιχτά σε άλλο πρόγραμμα (1):\nWeb Data") || !strings.Contains(msg, "Top Sites: "+core.ErrShredNoIdentity.Error()) {
		t.Fatalf("%s", msg)
	}
}
