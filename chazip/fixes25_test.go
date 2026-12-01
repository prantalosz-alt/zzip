package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCloudDriveLetters(t *testing.T) {
	dirs := map[string]bool{`G:\.shortcut-targets-by-id`: true}
	isDirF := func(p string) bool { return dirs[p] }
	clouds := []cloudTarget{
		{"Google Drive", `G:\My Drive`},
		{"OneDrive", `C:\Users\x\OneDrive`},
		{"Dropbox", `D:\Dropbox`},       // one level under D:, but D: is no Google Drive
		{"Box", `H:\`},                  // a whole drive
		{"Google Drive", `C:\My Drive`}, // the system drive never goes
		{"Weird", `\\server\share\x`},
	}
	got := cloudDriveLetters(clouds, "C:", isDirF)
	if strings.Join(got, ",") != "G:,H:" {
		t.Errorf("got %v, want [G: H:]", got)
	}
}

func TestWithTimeout(t *testing.T) {
	if v, ok := withTimeout("t", time.Second, func() int { return 7 }); !ok || v != 7 {
		t.Errorf("quick: %d %v", v, ok)
	}
	var release atomic.Bool
	start := time.Now()
	_, ok := withTimeout("t", 50*time.Millisecond, func() int {
		for !release.Load() {
			time.Sleep(time.Millisecond)
		}
		return 1
	})
	release.Store(true)
	if ok || time.Since(start) > 2*time.Second {
		t.Errorf("hung call: ok=%v after %v", ok, time.Since(start))
	}
	start = time.Now()
	if _, ok := withTimeout("t", 5*time.Second, func() int { panic("boom") }); ok || time.Since(start) > time.Second {
		t.Errorf("panic: ok=%v after %v (must return at once)", ok, time.Since(start))
	}
}

func TestClickGate(t *testing.T) {
	var g clickGate
	g.press("pfix:disk:bin", 1)
	if id := g.release("pfix:disk:bin", 1); id != "pfix:disk:bin" {
		t.Errorf("same item, same layout: %q", id)
	}
	g.press("a", 1)
	if id := g.release("b", 1); id != "" {
		t.Errorf("down on a, up on b: %q", id)
	}
	g.press("a", 1)
	if id := g.release("a", 2); id != "" {
		t.Errorf("layout changed in between: %q", id)
	}
	if id := g.release("a", 1); id != "" {
		t.Errorf("up without down: %q", id)
	}
	g.press("", 1)
	if id := g.release("", 1); id != "" {
		t.Errorf("empty: %q", id)
	}
	g.press("a", 1)
	g.cancel()
	if id := g.release("a", 1); id != "" {
		t.Errorf("cancelled: %q", id)
	}
}

func TestLayoutSig(t *testing.T) {
	a := &dashScene{W: 800, H: 600, hits: []dashHit{{"x", frect{10, 10, 100, 30}}, {"y", frect{10, 50, 100, 30}}}}
	b := &dashScene{W: 800, H: 600, hits: []dashHit{{"x", frect{10, 10, 100, 30}}, {"y", frect{10, 50, 100, 30}}}}
	if a.layoutSig() != b.layoutSig() {
		t.Error("same layout, different signature")
	}
	b.hits[1].R.y = 90 // a refresh pushed the card down
	if a.layoutSig() == b.layoutSig() {
		t.Error("moved item, same signature")
	}
	c := &dashScene{W: 800, H: 600, hits: []dashHit{{"x", frect{10, 10, 100, 30}}, {"z", frect{10, 50, 100, 30}}}}
	if a.layoutSig() == c.layoutSig() {
		t.Error("other item in the same place, same signature")
	}
}

func TestProtMemoNoteDeletedBatch(t *testing.T) {
	var m protMemo
	if m.noteDeleted([]string{`\\server\x`, "rel"}, 5) {
		t.Error("no drive letters: nothing to save")
	}
	if !m.noteDeleted([]string{`C:\a.pdf`, `c:\b.pdf`, `D:\c.pdf`}, 9) {
		t.Fatal("a batch with drives")
	}
	if len(m.Deleted) != 2 || m.Deleted[driveKey("C:")] != 9 || m.Deleted[driveKey("D:")] != 9 {
		t.Errorf("deleted: %v", m.Deleted)
	}
}

// protNoteDeleted / actRecord are called once per batch, after the loop.
func TestLockJobSavesOncePerBatch(t *testing.T) {
	b, err := os.ReadFile("scanui_windows.go")
	if err != nil {
		t.Skip(err)
	}
	src := string(b)
	i := strings.Index(src, "func (a *app) lockFindingsJob(")
	j := strings.Index(src[i:], "\n}\n")
	body := src[i : i+j]
	loopEnd := strings.Index(body, "\t// once per batch")
	if loopEnd < 0 {
		t.Fatal("batch marker missing")
	}
	if strings.Contains(body[:loopEnd], "protNoteDeleted(") || strings.Contains(body[:loopEnd], "actRecord") {
		t.Error("the log is saved inside the per-file loop")
	}
	if !strings.Contains(body[loopEnd:], "protNoteDeleted(ok...)") || !strings.Contains(body[loopEnd:], "actRecordN(") {
		t.Error("the batch save after the loop is missing")
	}
}

func TestLockAskShowsSafeFullPaths(t *testing.T) {
	paths := []string{`C:\Users\x\Documents\invoice.pdf`, "C:\\Users\\x\\Desktop\\fdp.\u202Eexe.docx"}
	items := lockAskItems(paths)
	if items[0] != paths[0] {
		t.Errorf("full path changed: %q", items[0])
	}
	if strings.ContainsRune(items[1], '\u202E') || !strings.Contains(items[1], "[U+202E]") {
		t.Errorf("bidi override not written out: %q", items[1])
	}
	if !strings.Contains(lockAskTitle(1), "1 αρχείο") || !strings.Contains(lockAskTitle(3), "3 αρχεία") {
		t.Error(lockAskTitle(1), lockAskTitle(3))
	}
	if d := lockAskDetails(2, true); !strings.Contains(d, "2 αρχεία είναι σε φάκελο cloud") || !strings.Contains(d, "ΣΒΗΣΤΟΥΝ") {
		t.Error(d)
	}
	if d := lockAskDetails(0, false); strings.Contains(d, "cloud") || strings.Contains(d, "ΣΒΗΣΤΟΥΝ") {
		t.Error(d)
	}
}

// The scan page's lock asks with the file list, not a count in a message box.
func TestLockConfirmListsFiles(t *testing.T) {
	b, err := os.ReadFile("scanui_windows.go")
	if err != nil {
		t.Skip(err)
	}
	src := string(b)
	i := strings.Index(src, "func (a *app) lockFindingsWith(")
	body := src[i : i+strings.Index(src[i:], "a.run(")]
	if !strings.Contains(body, "a.askLockFiles(") || strings.Contains(body, "walk.MsgBox(") {
		t.Error("lockFindingsWith must confirm with askLockFiles")
	}
}

// The dashboard counts and «Κλείδωσέ τα» use the scan results only.
func TestDashboardUsesScanFindings(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Skip(err)
		}
		return string(b)
	}
	dp := read("dashprot_windows.go")
	for _, fn := range []string{"func (a *app) dashLockType(", "func (a *app) protInputs("} {
		i := strings.Index(dp, fn)
		if i < 0 {
			continue
		}
		body := dp[i : i+strings.Index(dp[i:], "\n}\n")]
		if strings.Contains(body, "range a.findings") {
			t.Errorf("%s ranges over a.findings (may be a folder's listing)", fn)
		}
	}
	if strings.Contains(read("dash_windows.go"), "len(a.findings)") {
		t.Error("dash_windows.go counts a.findings")
	}
	sc := read("scanui_windows.go")
	i := strings.Index(sc, "func (a *app) lockWholeFolder(")
	if body := sc[i:]; strings.Contains(body[:strings.Index(body, "\n}\n")], "scanFindings =") {
		t.Error("lockWholeFolder overwrites the scan results")
	}
}

// The leftover dialog: «Αργότερα» is the default and the cancel button, the shred
// button a dangerPill behind a second Yes/No whose default is No.
func TestChromeLeftoverDialogSafe(t *testing.T) {
	b, err := os.ReadFile("chromeui_windows.go")
	if err != nil {
		t.Skip(err)
	}
	src := string(b)
	i := strings.Index(src, "func (a *app) chromeLeftoverChoice(")
	body := src[i : i+strings.Index(src[i:], "\n}\n")]
	for _, want := range []string{"DefaultButton: &laterBtn", "CancelButton: &laterBtn", "dangerPill(PushButton{Text: T(\"Σβήσε", "MsgBoxDefButton2", "chromeShredConfirm("} {
		if !strings.Contains(body, want) {
			t.Errorf("chromeLeftoverChoice lacks %q", want)
		}
	}
	if strings.Contains(body, "DefaultButton: &shredBtn") {
		t.Error("shred is still the default")
	}
	dp, _ := os.ReadFile("dashprot_windows.go")
	if !strings.Contains(string(dp), "a.chromeRecoverFix(ctx)") {
		t.Error("«Διόρθωσε» br:recover must go through chromeRecoverFix")
	}
	if !strings.Contains(chromeShredConfirm("Chrome"), "Chrome") {
		t.Error(chromeShredConfirm("Chrome"))
	}
}

// Every program Zzip starts is named by its full path.
func TestExecUsesFullPaths(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	more, _ := filepath.Glob("core/*.go")
	bare := regexp.MustCompile(`exec\.Command(Context)?\((ctx, )?"`)
	for _, f := range append(files, more...) {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, l := range strings.Split(string(b), "\n") {
			if bare.MatchString(l) {
				t.Errorf("%s:%d: program by bare name: %s", f, n+1, strings.TrimSpace(l))
			}
		}
	}
}
