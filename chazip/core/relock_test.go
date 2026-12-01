package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// xorProt stands in for DPAPI: sealed, and the paths are not readable on the disk.
type xorProt struct{}

func (xorProt) Protect(b []byte) ([]byte, error) {
	out := append([]byte("SEALED"), b...)
	for i := 6; i < len(out); i++ {
		out[i] ^= 0x5A
	}
	return out, nil
}
func (xorProt) Unprotect(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte("SEALED")) {
		return nil, errors.New("not sealed")
	}
	out := append([]byte(nil), b[6:]...)
	for i := range out {
		out[i] ^= 0x5A
	}
	return out, nil
}

// rpw is a session password strong enough for new archives (lockBeside checks it).
const rpw = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ψω"

// relockSetup: an archive with two documents, extracted and tracked.
func relockSetup(t *testing.T) (arc, dest, journal string, tr *Tracker) {
	t.Helper()
	if StrengthBits(rpw) < MinStrengthBits {
		t.Fatal("test password too weak")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	os.MkdirAll(src, 0o700)
	os.WriteFile(filepath.Join(src, "έκθεση.docx"), []byte("αρχική έκθεση"), 0o600)
	os.WriteFile(filepath.Join(src, "πίνακας.xlsx"), []byte("αρχικός πίνακας"), 0o600)
	arc = filepath.Join(dir, "έγγραφα.zzip")
	if _, err := Create(context.Background(), arc, []string{filepath.Join(src, "έκθεση.docx"), filepath.Join(src, "πίνακας.xlsx")}, rpw, fast, nil); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(src)
	dest = filepath.Join(dir, "out")
	id, _ := HeaderID(arc)
	got, err := ExtractList(context.Background(), arc, rpw, dest, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("ExtractList: %v %v", got, err)
	}
	journal = filepath.Join(dir, "state", "relock.journal")
	tr, err = OpenTracker(journal, xorProt{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Track(context.Background(), TrackedFromExtract(got, arc, dest, id)...); err != nil {
		t.Fatal(err)
	}
	return
}

func sessionEnv(pws ...string) RelockEnv {
	return RelockEnv{
		Params: fast,
		WithPassword: func(try func(string) error) error {
			err := errors.New("καμία")
			for _, p := range pws {
				if err = try(p); !errors.Is(err, ErrWrongPassword) {
					return err
				}
			}
			return err
		},
		WithMainPassword: func(f func(string) error) error { return f(pws[0]) },
	}
}

func entryText(t *testing.T, arc, password, name string) string {
	t.Helper()
	data, _, err := ReadEntry(context.Background(), arc, password, name, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestExtractListOnlyEntries(t *testing.T) {
	_, dest, _, tr := relockSetup(t)
	// a file the user put there later is never tracked or touched
	mine := filepath.Join(dest, "δικό μου.txt")
	os.WriteFile(mine, []byte("δικό μου"), 0o600)
	if tr.Len() != 2 {
		t.Fatalf("tracked %d", tr.Len())
	}
	tr.Relock(context.Background(), sessionEnv(rpw))
	if b, err := os.ReadFile(mine); err != nil || string(b) != "δικό μου" {
		t.Fatal("a file that was not extracted was touched")
	}
}

func TestRelockUnchangedAndChanged(t *testing.T) {
	arc, dest, journal, tr := relockSetup(t)
	raw, _ := os.ReadFile(journal)
	if bytes.Contains(raw, []byte("docx")) || !bytes.HasPrefix(raw, []byte("SEALED")) {
		t.Fatal("journal not protected")
	}
	os.WriteFile(filepath.Join(dest, "πίνακας.xlsx"), []byte("νέος πίνακας με αλλαγές"), 0o600)
	var order []string
	env := sessionEnv(pw2, rpw) // the right password is the second one: tried silently
	env.OnShred = func(p string) { order = append(order, filepath.Base(p)) }
	rep := tr.Relock(context.Background(), env)
	if len(rep.Shredded) != 1 || len(rep.WrittenBack) != 1 || len(rep.Kept) != 0 || len(rep.NewArchives) != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if order[0] != "έκθεση.docx" {
		t.Fatalf("unchanged files must be shredded first: %v", order)
	}
	for _, n := range []string{"έκθεση.docx", "πίνακας.xlsx"} {
		if _, err := os.Stat(filepath.Join(dest, n)); !os.IsNotExist(err) {
			t.Fatalf("%s still on the disk", n)
		}
	}
	if got := entryText(t, arc, rpw, "πίνακας.xlsx"); got != "νέος πίνακας με αλλαγές" {
		t.Fatalf("edit not written back: %q", got)
	}
	if got := entryText(t, arc, rpw, "έκθεση.docx"); got != "αρχική έκθεση" {
		t.Fatalf("other entry changed: %q", got)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) || tr.Len() != 0 {
		t.Fatal("empty journal must be removed")
	}
}

func TestRelockTwoChangedSameArchive(t *testing.T) {
	arc, dest, _, tr := relockSetup(t)
	os.WriteFile(filepath.Join(dest, "πίνακας.xlsx"), []byte("Π2"), 0o600)
	os.WriteFile(filepath.Join(dest, "έκθεση.docx"), []byte("Ε2"), 0o600)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.WrittenBack) != 2 || len(rep.NewArchives) != 0 {
		t.Fatalf("both must go back into the same archive: %+v", rep)
	}
	if entryText(t, arc, rpw, "πίνακας.xlsx") != "Π2" || entryText(t, arc, rpw, "έκθεση.docx") != "Ε2" {
		t.Fatal("contents")
	}
}

func TestRelockArchiveMissing(t *testing.T) {
	arc, dest, _, tr := relockSetup(t)
	os.Remove(arc)
	doc := filepath.Join(dest, "έκθεση.docx")
	os.WriteFile(doc, []byte("αλλαγμένη έκθεση"), 0o600)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.NewArchives) != 1 || rep.NewArchives[0] != doc+".zzip" || len(rep.Shredded) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if _, err := os.Stat(doc); !os.IsNotExist(err) {
		t.Fatal("plaintext left")
	}
	if got := entryText(t, doc+".zzip", rpw, "έκθεση.docx"); got != "αλλαγμένη έκθεση" {
		t.Fatalf("new archive: %q", got)
	}
}

// Sec23 #11: a weak session password never locks a new archive; the file waits.
func TestRelockWeakSessionPasswordKeeps(t *testing.T) {
	arc, dest, _, tr := relockSetup(t)
	os.Remove(arc)
	doc := filepath.Join(dest, "έκθεση.docx")
	os.WriteFile(doc, []byte("αλλαγή"), 0o600)
	rep := tr.Relock(context.Background(), sessionEnv("aaaaaaaaaaaaaaaaaaaaaaaa"))
	if len(rep.NewArchives) != 0 || len(rep.Kept) != 1 || !strings.Contains(rep.Kept[0].Reason, "αδύναμος") {
		t.Fatalf("report: %+v", rep)
	}
	if b, _ := os.ReadFile(doc); string(b) != "αλλαγή" || tr.Len() != 1 {
		t.Fatal("the edit must stay, tracked")
	}
}

func TestRelockArchiveSwapped(t *testing.T) {
	arc, dest, _, tr := relockSetup(t)
	newArchive(t, filepath.Dir(arc), "έγγραφα", rpw) // someone replaced it: never write into it
	os.WriteFile(filepath.Join(dest, "έκθεση.docx"), []byte("μυστικές αλλαγές"), 0o600)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.NewArchives) != 1 || len(rep.WrittenBack) != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if es, _ := List(arc, rpw); len(es) != 1 || es[0].Name != "έγγραφα.txt" {
		t.Fatalf("swapped archive was written to: %v", es)
	}
}

func TestRelockCloudChanged(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "από-cloud.pdf")
	os.WriteFile(p, []byte("pdf"), 0o600)
	fs, err := TrackedFromFiles([]string{p}, []string{"Φάκελος/από-cloud.pdf"}, filepath.Join(dir, "vault"), dir)
	if err != nil || !fs[0].Cloud {
		t.Fatal(err)
	}
	tr, _ := OpenTracker(filepath.Join(dir, "j"), xorProt{})
	if err := tr.Track(context.Background(), fs...); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, []byte("pdf με σημειώσεις"), 0o600)
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.NewArchives) != 1 || entryText(t, rep.NewArchives[0], rpw, "από-cloud.pdf") != "pdf με σημειώσεις" {
		t.Fatalf("report: %+v", rep)
	}
}

func TestRelockFileLocked(t *testing.T) {
	arc, dest, journal, tr := relockSetup(t)
	doc := filepath.Join(dest, "έκθεση.docx")
	os.WriteFile(doc, []byte("ανοιχτό στο Word"), 0o600)
	open := map[string]bool{doc: true}
	var asked []string
	env := sessionEnv(rpw)
	env.InUse = func(p string) bool { return open[p] }
	env.CloseUsers = func(ps []string) { asked = append(asked, ps...) } // the program refuses
	rep := tr.Relock(context.Background(), env)
	if len(asked) != 1 || asked[0] != doc {
		t.Fatalf("CloseUsers: %v", asked)
	}
	if len(rep.Kept) != 1 || rep.Kept[0].Path != doc || !strings.Contains(rep.Kept[0].Reason, "ανοιχτό") || len(rep.Shredded) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if b, _ := os.ReadFile(doc); string(b) != "ανοιχτό στο Word" {
		t.Fatal("a file in use must stay as it is")
	}
	// it stays in the journal; in the same run, once the program closed it, it goes back
	env.CloseUsers = func(ps []string) {
		for _, p := range ps {
			delete(open, p)
		}
	}
	rep = tr.Relock(context.Background(), env)
	if len(rep.WrittenBack) != 1 || entryText(t, arc, rpw, "έκθεση.docx") != "ανοιχτό στο Word" {
		t.Fatalf("second run: %+v", rep)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("journal left")
	}
}

func TestRelockCrashJournalRecovery(t *testing.T) {
	arc, dest, journal, _ := relockSetup(t) // Zzip "crashes" here: only the journal is left
	os.WriteFile(filepath.Join(dest, "πίνακας.xlsx"), []byte("μετά το κρασάρισμα"), 0o600)
	os.Remove(filepath.Join(dest, "έκθεση.docx")) // the user deleted one meanwhile
	tr2, err := OpenTracker(journal, xorProt{})
	if err != nil || tr2.Len() != 2 || len(tr2.Unconfirmed()) != 2 {
		t.Fatalf("recovered %d files: %v", tr2.Len(), err)
	}
	// Sec23 #10: entries of an earlier run are not acted on until the user confirms
	rep := tr2.Relock(context.Background(), sessionEnv(rpw))
	if rep.Waiting != 2 || len(rep.Shredded)+len(rep.WrittenBack)+len(rep.Gone) != 0 {
		t.Fatalf("unconfirmed entries were acted on: %+v", rep)
	}
	tr2.ConfirmAll()
	// without the right password the changed file waits, nothing is lost
	rep = tr2.Relock(context.Background(), sessionEnv(pw2))
	if len(rep.Gone) != 1 || len(rep.Kept) != 1 || tr2.Len() != 1 {
		t.Fatalf("wrong password: %+v len %d", rep, tr2.Len())
	}
	if _, err := os.Stat(filepath.Join(dest, "πίνακας.xlsx")); err != nil {
		t.Fatal("changed file lost without a password")
	}
	rep = tr2.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.WrittenBack) != 1 || entryText(t, arc, rpw, "πίνακας.xlsx") != "μετά το κρασάρισμα" {
		t.Fatalf("after crash: %+v", rep)
	}
	os.WriteFile(journal, []byte("garbage"), 0o600)
	if _, err := OpenTracker(journal, xorProt{}); err == nil {
		t.Fatal("unreadable journal must be reported")
	}
}

// Sec23 #2 (ported PoC): after Track the extraction folder is replaced by a link to
// another folder holding a different file with the same name. Nothing may be written
// into the archive and nothing may be shredded.
func TestSec23RelockParentLinkSwap(t *testing.T) {
	arc, dest, _, tr := relockSetup(t)
	victim := filepath.Join(filepath.Dir(dest), "victim")
	os.MkdirAll(victim, 0o700)
	os.WriteFile(filepath.Join(victim, "πίνακας.xlsx"), []byte("VICTIM DATA"), 0o600)
	os.WriteFile(filepath.Join(victim, "έκθεση.docx"), []byte("αρχική έκθεση"), 0o600) // even same content
	os.RemoveAll(dest)
	if err := os.Symlink(victim, dest); err != nil {
		t.Skip("no symlinks:", err)
	}
	rep := tr.Relock(context.Background(), sessionEnv(rpw))
	if len(rep.Shredded)+len(rep.WrittenBack)+len(rep.NewArchives) != 0 || len(rep.Kept) != 2 {
		t.Fatalf("report: %+v", rep)
	}
	for _, k := range rep.Kept {
		if k.Reason != reasonSwapped {
			t.Fatalf("reason: %+v", k)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(victim, "πίνακας.xlsx")); string(b) != "VICTIM DATA" {
		t.Fatal("victim file touched")
	}
	if _, err := os.Stat(filepath.Join(victim, "έκθεση.docx")); err != nil {
		t.Fatal("victim file with the same content was shredded")
	}
	if got := entryText(t, arc, rpw, "πίνακας.xlsx"); got != "αρχικός πίνακας" {
		t.Fatalf("archive entry overwritten: %q", got)
	}
}

// Sec23 #10 (ported PoC): a forged journal entry (no identity recorded by Zzip, earlier
// run) never makes Zzip shred a file, even after the user confirms.
func TestSec23ForgedJournal(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "thesis.docx")
	os.WriteFile(victim, []byte("my thesis"), 0o600)
	sum, n, _ := hashFile(victim)
	j := filepath.Join(dir, "relock.journal")
	forged := &Tracker{path: j, prot: xorProt{}, confirmed: map[string]bool{},
		files: []TrackedFile{{Path: victim, Archive: filepath.Join(dir, "none.zzip"), Entry: "x", Size: n, SHA256: sum, Root: dir}}}
	forged.save()
	tr2, _ := OpenTracker(j, xorProt{})
	if rep := tr2.Relock(context.Background(), sessionEnv(rpw)); rep.Waiting != 1 {
		t.Fatalf("unconfirmed: %+v", rep)
	}
	tr2.ConfirmAll()
	rep := tr2.Relock(context.Background(), sessionEnv(rpw))
	if _, err := os.Stat(victim); err != nil || len(rep.Shredded) != 0 {
		t.Fatalf("forged entry shredded %s: %+v", victim, rep)
	}
	// and Track refuses a file outside the extraction folder
	if err := tr2.Track(context.Background(), TrackedFile{Path: victim, Root: filepath.Join(dir, "elsewhere")}); err == nil {
		t.Fatal("Track outside Root")
	}
}

// trackManyFiles writes n files under one extraction root and the records for them.
func trackManyFiles(tb testing.TB, n int) (*Tracker, []TrackedFile) {
	tb.Helper()
	dir := tb.TempDir()
	root := filepath.Join(dir, "εξαγωγή")
	const perDir = 500
	for i := 0; i < (n+perDir-1)/perDir; i++ {
		if err := os.MkdirAll(filepath.Join(root, fmt.Sprintf("φ%03d", i)), 0o700); err != nil {
			tb.Fatal(err)
		}
	}
	files := make([]TrackedFile, 0, n)
	for i := 0; i < n; i++ {
		p := filepath.Join(root, fmt.Sprintf("φ%03d", i/perDir), fmt.Sprintf("Έγγραφο-%05d.txt", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			tb.Fatal(err)
		}
		files = append(files, TrackedFile{Path: p, Archive: filepath.Join(dir, "a.zzip"),
			Entry: fmt.Sprintf("Έγγραφο-%05d.txt", i), Size: 1, Root: root, Added: time.Now()})
	}
	tr, err := OpenTracker(filepath.Join(dir, "relock.journal"), xorProt{})
	if err != nil {
		tb.Fatal(err)
	}
	return tr, files
}

// fix25 #3: Track indexes the journal by path instead of comparing every new file with
// every tracked one. 50,000 entries used to mean ~1.25 billion EqualFold comparisons on
// a goroutine nothing could stop; now it is linear and takes a context.
func TestTrackManyFilesFast(t *testing.T) {
	if testing.Short() {
		t.Skip("50,000 files")
	}
	const n = 50000
	tr, files := trackManyFiles(t, n)
	st := time.Now()
	if err := tr.Track(context.Background(), files...); err != nil {
		t.Fatal(err)
	}
	took := time.Since(st)
	t.Logf("%d entries tracked in %v", n, took)
	if tr.Len() != n {
		t.Fatalf("tracked %d of %d", tr.Len(), n)
	}
	if took > 60*time.Second { // the quadratic version needed many minutes
		t.Fatalf("%d entries took %v", n, took)
	}
	// tracking the same files again replaces the records, it never duplicates them
	st = time.Now()
	if err := tr.Track(context.Background(), files...); err != nil {
		t.Fatal(err)
	}
	if tr.Len() != n {
		t.Fatalf("after tracking them again: %d entries", tr.Len())
	}
	if took2 := time.Since(st); took2 > 60*time.Second {
		t.Fatalf("the second pass took %v", took2)
	}
	// the journal on the disk still holds exactly these paths, in its own format
	again, err := OpenTracker(tr.path, xorProt{})
	if err != nil {
		t.Fatal(err)
	}
	if again.Len() != n {
		t.Fatalf("journal has %d entries", again.Len())
	}
	if p := again.Pending(); p[0].Path != files[0].Path || p[n-1].Path != files[n-1].Path {
		t.Fatal("the journal's order or paths changed")
	}
}

// A cancelled context stops Track before it opens the files: nothing is tracked and
// nothing is written to the journal (fix25 #3).
func TestTrackCancelled(t *testing.T) {
	tr, files := trackManyFiles(t, 4)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tr.Track(ctx, files...); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if tr.Len() != 0 {
		t.Fatalf("tracked %d entries after a cancel", tr.Len())
	}
	if _, err := os.Stat(tr.path); !os.IsNotExist(err) {
		t.Fatalf("journal written: %v", err)
	}
}

func BenchmarkTrack50k(b *testing.B) {
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		tr, files := trackManyFiles(b, 50000)
		b.StartTimer()
		if err := tr.Track(context.Background(), files...); err != nil {
			b.Fatal(err)
		}
	}
}
