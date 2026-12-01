package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

var honeyTestRec = honeyRecord{Path: "/d/Κωδικοί.xlsx", Size: 100, SHA256: "aa", ModTime: 5, FileID: "1:7"}

func honeyObsOf(r honeyRecord) *honeyObs {
	return &honeyObs{Path: r.Path, Size: r.Size, SHA256: r.SHA256, ModTime: r.ModTime, FileID: r.FileID, Regular: true}
}

// The pure decision, case by case.
func TestHoneyDecide(t *testing.T) {
	r := honeyTestRec
	same := honeyObsOf(r)
	content := honeyObsOf(r)
	content.SHA256, content.ModTime = "bb", 6
	sameSizeTime := honeyObsOf(r) // content rewritten, size and time put back
	sameSizeTime.SHA256 = "bb"
	replaced := honeyObsOf(r)
	replaced.FileID = "1:8"
	replacedIdentical := honeyObsOf(r) // same bytes, same time, other file
	replacedIdentical.FileID = "1:9"
	link := honeyObsOf(r)
	link.Link = true
	locked := honeyObsOf(r)
	locked.SHA256, locked.NoHash = "", true
	moved := *honeyObsOf(r)
	moved.Path = "/d/x.bin"
	movedNoID := moved
	movedNoID.FileID = "1:99" // copied then deleted: same bytes, other file
	other := honeyObs{Path: "/d/other.txt", Size: 100, SHA256: "cc", FileID: "1:3", Regular: true}

	cases := []struct {
		name string
		cur  *honeyObs
		sib  []honeyObs
		want honeyKind
	}{
		{"nothing changed", same, nil, honeyOK},
		{"locked by a reader, rest equal", locked, nil, honeyOK},
		{"content changed", content, nil, honeyChanged},
		{"content changed, size and time restored", sameSizeTime, nil, honeyChanged},
		{"replaced with the same name", replaced, nil, honeyReplaced},
		{"replaced with identical bytes", replacedIdentical, nil, honeyReplaced},
		{"replaced by a link", link, nil, honeyReplaced},
		{"renamed (same file ID)", nil, []honeyObs{other, moved}, honeyRenamed},
		{"renamed (same bytes)", nil, []honeyObs{movedNoID}, honeyRenamed},
		{"deleted", nil, []honeyObs{other}, honeyDeleted},
		{"deleted, empty folder", nil, nil, honeyDeleted},
	}
	for _, c := range cases {
		if got, _ := honeyDecide(r, c.cur, c.sib); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if _, now := honeyDecide(r, nil, []honeyObs{moved}); now != moved.Path {
		t.Errorf("rename target: %q", now)
	}
}

// plant1 plants one decoy into a fresh folder.
func honeyPlant1(t *testing.T) (string, honeyRecord) {
	t.Helper()
	dir := t.TempDir()
	recs, err := honeyPlant(dir, 1, []string{"Κωδικοί τράπεζας.xlsx"}, rand.Reader)
	if err != nil || len(recs) != 1 {
		t.Fatalf("plant: %v %v", recs, err)
	}
	return dir, recs[0]
}

func honeyKindsOf(recs []honeyRecord) []honeyKind {
	var out []honeyKind
	for _, e := range honeyScan(recs) {
		out = append(out, e.Kind)
	}
	return out
}

// The same five cases end to end, on real files.
func TestHoneyScanOnDisk(t *testing.T) {
	t.Run("nothing changed", func(t *testing.T) {
		_, r := honeyPlant1(t)
		if k := honeyKindsOf([]honeyRecord{r}); len(k) != 0 {
			t.Fatalf("events on an untouched decoy: %v", k)
		}
	})
	t.Run("content changed", func(t *testing.T) {
		_, r := honeyPlant1(t)
		f, err := os.OpenFile(r.Path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteAt([]byte("encrypted"), 10)
		f.Close()
		// put the time back, as careful malware would: the hash still sees it
		mt := time.Unix(0, r.ModTime)
		os.Chtimes(r.Path, mt, mt)
		if k := honeyKindsOf([]honeyRecord{r}); len(k) != 1 || k[0] != honeyChanged {
			t.Fatalf("got %v", k)
		}
	})
	t.Run("renamed", func(t *testing.T) {
		dir, r := honeyPlant1(t)
		if err := os.Rename(r.Path, filepath.Join(dir, "x.locked")); err != nil {
			t.Fatal(err)
		}
		ev := honeyScan([]honeyRecord{r})
		if len(ev) != 1 || ev[0].Kind != honeyRenamed || filepath.Base(ev[0].Now) != "x.locked" {
			t.Fatalf("got %+v", ev)
		}
	})
	t.Run("deleted", func(t *testing.T) {
		_, r := honeyPlant1(t)
		os.Remove(r.Path)
		if k := honeyKindsOf([]honeyRecord{r}); len(k) != 1 || k[0] != honeyDeleted {
			t.Fatalf("got %v", k)
		}
	})
	t.Run("replaced with the same name", func(t *testing.T) {
		dir, r := honeyPlant1(t)
		old, _ := os.ReadFile(r.Path)
		tmp := filepath.Join(dir, "tmp")
		os.WriteFile(tmp, old, 0o644) // identical bytes, other file
		mt := time.Unix(0, r.ModTime)
		os.Chtimes(tmp, mt, mt)
		if err := os.Rename(tmp, r.Path); err != nil {
			t.Fatal(err)
		}
		if k := honeyKindsOf([]honeyRecord{r}); len(k) != 1 || k[0] != honeyReplaced {
			t.Fatalf("got %v", k)
		}
	})
	t.Run("replaced by a symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need a privilege on Windows")
		}
		dir, r := honeyPlant1(t)
		os.Remove(r.Path)
		os.WriteFile(filepath.Join(dir, "real"), nil, 0o644)
		os.Symlink(filepath.Join(dir, "real"), r.Path)
		if k := honeyKindsOf([]honeyRecord{r}); len(k) != 1 || k[0] != honeyReplaced {
			t.Fatalf("got %v", k)
		}
	})
}

func TestHoneyPlantSafety(t *testing.T) {
	dir := t.TempDir()
	// an existing file with a decoy name is never overwritten
	mine := filepath.Join(dir, "Κωδικοί τράπεζας.xlsx")
	os.WriteFile(mine, []byte("δικό μου"), 0o644)
	names := []string{"Κωδικοί τράπεζας.xlsx", "Διαβατήριο σκαναρισμένο.pdf", "Φορολογική δήλωση.pdf"}
	recs, err := honeyPlant(dir, honeyPerFolder, names, rand.Reader)
	if err != nil || len(recs) != honeyPerFolder {
		t.Fatalf("plant: %v %v", recs, err)
	}
	if b, _ := os.ReadFile(mine); string(b) != "δικό μου" {
		t.Fatal("an existing file was overwritten")
	}
	for _, r := range recs {
		if r.Path == mine {
			t.Fatal("recorded the user's own file as a decoy")
		}
		b, err := os.ReadFile(r.Path)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) < honeyMinSize || len(b) > honeyMaxSize || b[0] != 0 ||
			bytes.HasPrefix(b, []byte("MZ")) || bytes.HasPrefix(b, []byte("PK")) {
			t.Fatalf("decoy content: %d bytes, starts %x", len(b), b[:4])
		}
		if r.FileID == "" || r.SHA256 == "" || r.Size != int64(len(b)) {
			t.Fatalf("incomplete record %+v", r)
		}
	}
	// all names taken: refused, nothing written
	if _, err := honeyPlant(dir, 1, names[:1], rand.Reader); err == nil {
		t.Fatal("planted with every name taken")
	}
	// a path separator in a name is never followed
	if recs, _ := honeyPlant(dir, 1, []string{"../escape.pdf"}, rand.Reader); len(recs) != 0 {
		t.Fatal("a name with a separator was used")
	}
}

func TestHoneyDirCheck(t *testing.T) {
	dir := t.TempDir()
	if err := honeyDirCheck(dir); err != nil {
		t.Fatalf("a plain folder refused: %v", err)
	}
	if honeyDirCheck("relative/dir") == nil || honeyDirCheck(filepath.Join(dir, "missing")) == nil {
		t.Fatal("relative or missing folder accepted")
	}
	if honeyDirCheck(filepath.VolumeName(dir)+string(filepath.Separator)) == nil {
		t.Fatal("drive root accepted")
	}
	if runtime.GOOS != "windows" {
		if honeyDirCheck("/etc") == nil || honeyDirCheck("/usr/share") == nil {
			t.Fatal("system folder accepted")
		}
		real := filepath.Join(dir, "real")
		os.Mkdir(real, 0o755)
		link := filepath.Join(dir, "link")
		if os.Symlink(real, link) == nil {
			if honeyDirCheck(link) == nil {
				t.Fatal("symlinked folder accepted")
			}
			if honeyDirCheck(filepath.Join(link, ".")) == nil {
				t.Fatal("symlink via Clean accepted")
			}
			sub := filepath.Join(real, "sub")
			os.Mkdir(sub, 0o755)
			if honeyDirCheck(filepath.Join(link, "sub")) == nil {
				t.Fatal("folder under a symlink accepted")
			}
			if _, err := honeyPlant(filepath.Join(link, "sub"), 1, []string{"a.pdf"}, rand.Reader); err == nil {
				t.Fatal("planted through a symlink")
			}
		}
	}
}

func TestHoneyRemove(t *testing.T) {
	dir := t.TempDir()
	recs, err := honeyPlant(dir, 2, []string{"a.pdf", "b.xlsx"}, rand.Reader)
	if err != nil || len(recs) != 2 {
		t.Fatal(recs, err)
	}
	// b was replaced by someone: it must stay
	os.WriteFile(recs[1].Path, []byte("someone else's"), 0o644)
	n, kept := honeyRemove(recs)
	if n != 1 || len(kept) != 1 || kept[0] != recs[1].Path {
		t.Fatalf("removed %d, kept %v", n, kept)
	}
	if _, err := os.Stat(recs[0].Path); !os.IsNotExist(err) {
		t.Fatal("unchanged decoy not removed")
	}
	if _, err := os.Stat(recs[1].Path); err != nil {
		t.Fatal("a changed file was deleted")
	}
	// already gone counts as removed
	if n, kept := honeyRemove(recs[:1]); n != 1 || len(kept) != 0 {
		t.Fatalf("gone decoy: %d %v", n, kept)
	}
}

func TestHoneyStoredForm(t *testing.T) {
	recs := []honeyRecord{honeyTestRec, {Path: "relative", Size: 1}}
	got := honeyDecodeRecords(honeyEncodeRecords(recs))
	if len(got) != 1 || got[0] != honeyTestRec {
		t.Fatalf("round trip: %+v", got)
	}
	if honeyDecodeRecords("{broken") != nil || honeyEncodeRecords(nil) != "" {
		t.Fatal("broken or empty form")
	}
	abs := func(s string) string { return filepath.Join(t.TempDir(), s) }
	var dirs []string
	for i := 0; i < 8; i++ {
		dirs = append(dirs, abs("d"))
	}
	dirs = append(dirs, dirs[0], "relative")
	f := honeyDecodeFolders(honeyEncodeFolders(dirs))
	if len(f) != honeyMaxFolders {
		t.Fatalf("folders: %v", f)
	}
}

func TestHoneyBaitNamesHarmless(t *testing.T) {
	for _, l := range []lang{langEL, langEN} {
		old := curLang()
		setLang(l)
		names := honeyBaitNames()
		setLang(old)
		for _, n := range names {
			ext := filepath.Ext(n)
			switch ext {
			case ".xlsx", ".docx", ".pdf", ".txt":
			default:
				t.Errorf("%q: extension %q", n, ext)
			}
			if filepath.Base(n) != n {
				t.Errorf("%q has a separator", n)
			}
		}
	}
}
