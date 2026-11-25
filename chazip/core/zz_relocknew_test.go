package core

// Regression tests for pentest #3 (ported from zz_pentest_relock_test.go): a «Save As»
// copy in the extraction folder is reported at relock, never touched silently, and can
// be locked or shredded on request.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRelockReportsSaveAsCopy(t *testing.T) {
	_, dest, journal, tr := relockSetup(t)
	saveAs := filepath.Join(dest, "έκθεση - τελικό.docx")
	os.WriteFile(saveAs, []byte("ΑΠΟΡΡΗΤΟ: τελική έκθεση με τις αλλαγές"), 0o600)
	sub := filepath.Join(dest, "υπο")
	os.MkdirAll(sub, 0o700)
	auto := filepath.Join(sub, "~WRL0001.tmp")
	os.WriteFile(auto, []byte("autorecover"), 0o600)
	// not reported: a link, an archive, a file outside the folder, an old file
	outside := filepath.Join(filepath.Dir(dest), "outside.txt")
	os.WriteFile(outside, []byte("x"), 0o600)
	os.Symlink(outside, filepath.Join(dest, "link.txt"))
	os.WriteFile(filepath.Join(dest, "κλειδωμένο.zzip"), []byte(Magic+"rest"), 0o600)
	old := filepath.Join(dest, "παλιό.txt")
	os.WriteFile(old, []byte("old"), 0o600)
	tr.mu.Lock()
	for i := range tr.files { // pretend the extraction happened later than old's times
		tr.files[i].Added = time.Now().Add(time.Hour)
	}
	tr.mu.Unlock()
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	// every file is older than the (pretended) extraction: none is reported
	if len(rep.NewFiles) != 0 {
		t.Fatalf("files older than the extraction reported: %+v", rep.NewFiles)
	}
	_, dest, journal, tr = relockSetup(t)
	saveAs = filepath.Join(dest, "έκθεση - τελικό.docx")
	os.WriteFile(saveAs, []byte("ΑΠΟΡΡΗΤΟ: τελική έκθεση με τις αλλαγές"), 0o600)
	os.MkdirAll(filepath.Join(dest, "υπο"), 0o700)
	auto = filepath.Join(dest, "υπο", "~WRL0001.tmp")
	os.WriteFile(auto, []byte("autorecover"), 0o600)
	os.Symlink(saveAs, filepath.Join(dest, "link.docx"))
	os.WriteFile(filepath.Join(dest, "κλειδωμένο.zzip"), []byte(Magic+"rest"), 0o600)
	rep = tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.Shredded) != 2 || len(rep.NewFiles) != 2 || rep.AllLocked() {
		t.Fatalf("report: %+v", rep)
	}
	got := map[string]int64{}
	for _, nf := range rep.NewFiles {
		got[nf.Path] = nf.Size
	}
	if got[saveAs] == 0 || got[auto] == 0 {
		t.Fatalf("new files: %+v", rep.NewFiles)
	}
	// reported only: still there, journal gone
	if _, err := os.Stat(saveAs); err != nil {
		t.Fatal("touched silently")
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("journal still present")
	}

	// «Σβήσ' τα» refuses a file that changed since the report, then shreds as listed
	var lockList, shredList []NewFile
	for _, nf := range rep.NewFiles {
		if nf.Path == saveAs {
			lockList = append(lockList, nf)
		} else {
			shredList = append(shredList, nf)
		}
	}
	os.WriteFile(auto, []byte("autorecover, longer now"), 0o600)
	if s, k := ShredNewFiles(shredList, nil); len(s) != 0 || len(k) != 1 || k[0].Reason != ErrNewFileChanged.Error() {
		t.Fatalf("changed file shredded: %v %v", s, k)
	}
	st, _ := os.Lstat(auto)
	shredList[0].Size, shredList[0].ModTime = st.Size(), newestTime(st)
	if s, k := ShredNewFiles(shredList, nil); len(s) != 1 || len(k) != 0 {
		t.Fatalf("shred: %v %v", s, k)
	}
	if _, err := os.Stat(auto); !os.IsNotExist(err) {
		t.Fatal("not shredded")
	}

	// «Κλείδωσέ τα»: a weak session password is refused, a strong one locks and shreds
	if l, k := LockNewFiles(context.Background(), sessionEnv("weak password weak password"), lockList); len(l) != 0 || len(k) != 1 || k[0].Reason != ErrWeakSessionPassword.Error() {
		t.Fatalf("weak password: %v %v", l, k)
	}
	if _, err := os.Stat(saveAs); err != nil {
		t.Fatal("plaintext lost after a refused lock")
	}
	l, k := LockNewFiles(context.Background(), sessionEnv(rpw), lockList)
	if len(l) != 1 || len(k) != 0 {
		t.Fatalf("lock: %v %v", l, k)
	}
	if _, err := os.Stat(saveAs); !os.IsNotExist(err) {
		t.Fatal("plaintext left after locking")
	}
	if got := entryText(t, l[0], rpw, filepath.Base(saveAs)); got != "ΑΠΟΡΡΗΤΟ: τελική έκθεση με τις αλλαγές" {
		t.Fatal(got)
	}
	// a path outside the folder is never acted on
	if _, k := ShredNewFiles([]NewFile{{Path: filepath.Join(filepath.Dir(dest), "x"), Root: dest}}, nil); len(k) != 1 {
		t.Fatal("outside path accepted")
	}
}

func TestRelockReportAllLocked(t *testing.T) {
	if !(RelockReport{Shredded: []string{"a"}}).AllLocked() {
		t.Fatal("clean report")
	}
	for _, r := range []RelockReport{{NewFiles: []NewFile{{Path: "x"}}}, {NewFilesMore: true}, {Kept: []KeptFile{{}}}, {Gone: []string{"g"}}, {Waiting: 1}} {
		if r.AllLocked() {
			t.Fatalf("%+v says all locked", r)
		}
	}
	txt := RelockReport{NewFiles: []NewFile{{Path: `C:\out\τελικό.docx`, Size: 2048}}}.NewFilesText()
	if !strings.Contains(txt, NewFilesTitle) || !strings.Contains(txt, "τελικό.docx (2.0 KB)") || (RelockReport{}).NewFilesText() != "" {
		t.Fatal(txt)
	}
}

// StillNewFile: a list kept from an earlier session end is shown only for files that
// are still exactly what was reported.
func TestStillNewFile(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "αντίγραφο.docx")
	os.WriteFile(p, []byte("plain"), 0o600)
	fi, _ := os.Lstat(p)
	nf := NewFile{Path: p, Size: fi.Size(), ModTime: newestTime(fi), Root: root}
	if !StillNewFile(nf) {
		t.Fatal("the same file was not recognised")
	}
	if StillNewFile(NewFile{Path: p, Size: nf.Size, ModTime: nf.ModTime, Root: filepath.Join(root, "άλλος")}) {
		t.Fatal("a file outside its extraction folder was accepted")
	}
	os.WriteFile(p, []byte("changed!"), 0o600)
	if StillNewFile(nf) {
		t.Fatal("a changed file was accepted")
	}
	os.Remove(p)
	os.Symlink(filepath.Join(root, "x"), p)
	if StillNewFile(nf) {
		t.Fatal("a link was accepted")
	}
}
