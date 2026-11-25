package core

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- full verification ----

func TestVerifyFullCatchesAnyByte(t *testing.T) {
	defer func(v bool) { VerifyFull = v }(VerifyFull)
	const size = 5*wipeChunk + 333
	corruptAt := int64(2*wipeChunk + 12345) // not in the sampled ranges (start, end, every GiB)
	d := newMemDisk(size)
	d.corrupt = corruptAt
	VerifyFull = false
	if err := overwrite(context.Background(), d, d, size, WipeDoD7.Passes(), 0, nil); err != nil {
		t.Fatal("sampled verify should miss it:", err)
	}
	d = newMemDisk(size)
	d.corrupt = corruptAt
	VerifyFull = true
	var n int64
	err := overwrite(context.Background(), d, d, size, WipeDoD7.Passes(), 0, func(k int64) { n += k })
	if !errors.Is(err, ErrWipeVerify) {
		t.Fatal(err)
	}
	// clean run: progress = passes + one full read
	d = newMemDisk(size)
	n = 0
	if err := overwrite(context.Background(), d, d, size, WipeDoD7.Passes(), 0, func(k int64) { n += k }); err != nil {
		t.Fatal(err)
	}
	if n != size*verifyWork(7) || verifyWork(7) != 8 {
		t.Fatal(n, verifyWork(7))
	}
}

// A temporary file standing in for a raw disk: the full read-back is sector-aligned too.
func TestVerifyFullDiskStandIn(t *testing.T) {
	defer func(v bool) { VerifyFull = v }(VerifyFull)
	VerifyFull = true
	p := filepath.Join(t.TempDir(), "disk.img")
	size := int64(3*wipeChunk + 5*512)
	os.WriteFile(p, bytes.Repeat([]byte{0xA5}, int(size)), 0o600)
	f, _ := os.OpenFile(p, os.O_RDWR, 0)
	defer f.Close()
	a := &alignCheck{f: f, t: t, align: 512}
	tg := wipeTarget{w: a, r: alignReader{a}, sync: f.Sync, size: size, align: 512}
	if err := runPasses(context.Background(), tg, WipeDoD7.Passes(), nil); err != nil {
		t.Fatal(err)
	}
	// the free-space wipe's totals include the read-back
	defer func(l int64) { freeSpaceLimit = l }(freeSpaceLimit)
	freeSpaceLimit = 2<<20 + 7
	var last, total int64
	if _, err := WipeFreeSpace(context.Background(), t.TempDir(), func(d, tt int64) { last, total = d, tt }); err != nil {
		t.Fatal(err)
	}
	if total != freeSpaceLimit*8 || last != total {
		t.Fatal(last, total)
	}
}

type alignReader struct{ a *alignCheck }

func (r alignReader) ReadAt(b []byte, off int64) (int, error) {
	if off%r.a.align != 0 || int64(len(b))%r.a.align != 0 || uintptrOf(b)%4096 != 0 {
		r.a.t.Fatalf("unaligned read %d+%d", off, len(b))
	}
	return r.a.f.ReadAt(b, off)
}

// ---- names, times, streams, links ----

func TestScrubDirNames(t *testing.T) {
	seen := map[int]bool{}
	for i := 0; i < 40; i++ {
		n := scrubName(i)
		if len(n)%15 != 0 || len(n) < 15 || len(n) > 255 || !strings.HasSuffix(n, ".tmp") {
			t.Fatal(len(n), n)
		}
		if (i%2 == 0) != strings.HasPrefix(n, "!") || (i%2 == 1) != strings.HasPrefix(n, "~$") {
			t.Fatal("order", n)
		}
		seen[len(n)] = true
	}
	if len(seen) != 17 {
		t.Fatal("not every entry-set size", len(seen))
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("keep"), 0o600)
	outside := t.TempDir()
	os.Symlink(outside, filepath.Join(dir, "link"))
	ScrubDirNames([]string{dir, dir, filepath.Join(dir, "link"), "/nonexistent-zz"})
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Fatal(ents)
	}
	if e, _ := os.ReadDir(outside); len(e) != 0 {
		t.Fatal("followed a link")
	}
	// many entries: 2 × entries, capped
	defer func(m int) { scrubMax = m }(scrubMax)
	scrubMax = 30
	for i := 0; i < 50; i++ {
		os.WriteFile(filepath.Join(dir, randomName()), nil, 0o600)
	}
	ScrubDirNames([]string{dir})
	if ents, _ := os.ReadDir(dir); len(ents) != 52 {
		t.Fatal(len(ents))
	}
}

func TestNameLenAndNoReplace(t *testing.T) {
	for name, want := range map[string]int{"a.b": 15, "zznameS2big.txt": 15, "zznameS2big.txt1": 30, strings.Repeat("Ω", 31): 45, strings.Repeat("x", 300): 255} {
		if got := nameLen(filepath.Join("/d", name)); got != want {
			t.Fatal(name, got, want)
		}
	}
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	os.WriteFile(a, []byte("A"), 0o600)
	os.WriteFile(b, []byte("someone else's file"), 0o600)
	f, _ := openExclusive(a)
	if err := renameDeleteHandle(f, b); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(b); string(got) != "someone else's file" {
		t.Fatal("rename replaced an existing file")
	}
	if _, err := os.Stat(a); !os.IsNotExist(err) {
		t.Fatal("not deleted")
	}
}

func TestFailedExtractShredded(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	os.MkdirAll(src, 0o755)
	for i := 0; i < 5; i++ {
		os.WriteFile(filepath.Join(src, randomName()), bigText("PLAINTEXT "), 0o600)
	}
	arc := filepath.Join(dir, "a.zzip")
	if _, err := Create(context.Background(), arc, []string{src}, testPW, fast, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err := Extract(ctx, arc, testPW, filepath.Join(dir, "out"), func(d, tt int64) {
		if calls++; calls == 2 {
			cancel()
		}
	})
	if err == nil {
		t.Skip("finished before the cancel")
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), "partial") || e.Name() == "out" {
			t.Fatal("partial extraction left:", e.Name())
		}
	}
}

// ---- journal churn ----

func TestChurnJournals(t *testing.T) {
	defer func(b int64, n int) { churnBytes, churnBatch = b, n }(churnBytes, churnBatch)
	churnBytes, churnBatch = 300*churnOpBytes, 64
	dir := t.TempDir()
	var last, total int64
	if err := ChurnJournals(context.Background(), dir, func(d, tt int64) { last, total = d, tt }); err != nil {
		t.Fatal(err)
	}
	if total != 300 || last != 300 {
		t.Fatal(last, total)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("left behind", ents)
	}
	ctx, cancel := context.WithCancel(context.Background())
	err := ChurnJournals(ctx, dir, func(d, tt int64) { cancel() })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("left behind after cancel", ents)
	}
	// as a step of the free-space wipe: before the fill, counted in the progress
	defer func(l int64) { freeSpaceLimit = l }(freeSpaceLimit)
	freeSpaceLimit = 1<<20 + 3
	var tot int64
	if _, err := WipeFreeSpaceOpts(context.Background(), dir, func(d, tt int64) { tot = tt }, FreeSpaceOptions{Churn: true}); err != nil {
		t.Fatal(err)
	}
	if tot != freeSpaceLimit*int64(len(Method.Passes()))+300*(64<<10) {
		t.Fatal(tot)
	}
	// a churn folder left by a crash is cleaned up
	stale := filepath.Join(dir, churnPrefix+"0123456789abcdef")
	os.Mkdir(stale, 0o700)
	os.WriteFile(filepath.Join(stale, randomNameLen(200)), []byte("x"), 0o600)
	cleanupFillersIn([]string{dir})
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale churn folder kept")
	}
}

// ---- traces of files opened for editing ----

func TestScrubOpenTraces(t *testing.T) {
	freshIndex(t)
	b := t.TempDir()
	root := filepath.Join(b, "Zzip", ".zzip-open")
	sess := filepath.Join(root, "abc123")
	os.MkdirAll(sess, 0o700)
	os.WriteFile(filepath.Join(sess, "salaries.docx"), []byte("x"), 0o600)
	recent := filepath.Join(b, "Recent")
	jump := filepath.Join(recent, "AutomaticDestinations")
	back := filepath.Join(b, "Backstage")
	note := filepath.Join(b, "TabState")
	for _, d := range []string{jump, back, note} {
		os.MkdirAll(d, 0o700)
	}
	w := func(p string, data []byte) { os.WriteFile(p, data, 0o600) }
	w(filepath.Join(recent, "salaries.docx.lnk"), mkLnk(filepath.Join(sess, "salaries.docx")))
	w(filepath.Join(recent, "other.docx.lnk"), mkLnk(filepath.Join(b, "Documents", "other.docx")))
	w(filepath.Join(jump, "a.automaticDestinations-ms"), mkJumpList(filepath.Join(sess, "salaries.docx")))
	w(filepath.Join(jump, "b.automaticDestinations-ms"), utf16le(`C:\Users\me\Documents\other.docx`))
	// never destroyed: a list that also holds other files, Explorer's Quick Access list,
	// a list not read here (CustomDestinations), and one that cannot be parsed
	w(filepath.Join(jump, "c.automaticDestinations-ms"), mkJumpList(filepath.Join(sess, "salaries.docx"), filepath.Join(b, "Documents", "other.docx")))
	w(filepath.Join(jump, quickAccessJumpList), mkJumpList(filepath.Join(sess, "salaries.docx")))
	w(filepath.Join(jump, "d.customDestinations-ms"), utf16le(filepath.Join(sess, "salaries.docx")))
	w(filepath.Join(jump, "e.automaticDestinations-ms"), append([]byte("hdr"), utf16le(filepath.Join(sess, "salaries.docx"))...))
	// Notepad: the tab of a file inside root goes (with its state files); a tab whose
	// TEXT mentions the folder but shows another file (or none) stays
	w(filepath.Join(note, "{1}.bin"), mkTab(filepath.Join(sess, "salaries.docx"), 1))
	w(filepath.Join(note, "{1}.0.bin"), []byte("NP\x01state"))
	w(filepath.Join(note, "{2}.bin"), append(mkTab(filepath.Join(b, "notes.txt"), 1), utf16le(filepath.Join(sess, "salaries.docx"))...))
	w(filepath.Join(note, "{3}.bin"), append(mkTab("", 0), utf16le(filepath.Join(sess, "salaries.docx"))...))
	w(filepath.Join(back, "nav.json"), []byte(`{"p":"C:\\USERS\\ME\\APPDATA\\LOCAL\\ZZIP\\.ZZIP-OPEN\\X\\a.docx"}`)) // other case, marker only
	w(filepath.Join(note, "tab.bin"), utf16le("just a note"))
	old := openPlacesFn
	openPlacesFn = func() openPlaces {
		return openPlaces{recent: recent, jump: []string{jump}, backstage: []string{back}, notepad: []string{note}}
	}
	defer func() { openPlacesFn = old }()
	n, err := ScrubOpenTraces(root)
	if err != nil || n != 5 { // .lnk, jump list a, backstage, Notepad tab {1} and its state file
		t.Fatal(n, err)
	}
	for _, p := range []string{filepath.Join(jump, "a.automaticDestinations-ms"), filepath.Join(note, "{1}.bin"), filepath.Join(note, "{1}.0.bin")} {
		if _, err := os.Stat(p); err == nil {
			t.Fatal("kept:", p)
		}
	}
	for _, p := range []string{filepath.Join(recent, "other.docx.lnk"), filepath.Join(jump, "b.automaticDestinations-ms"), filepath.Join(note, "tab.bin"), filepath.Join(sess, "salaries.docx"),
		filepath.Join(jump, "c.automaticDestinations-ms"), filepath.Join(jump, quickAccessJumpList), filepath.Join(jump, "d.customDestinations-ms"), filepath.Join(jump, "e.automaticDestinations-ms"),
		filepath.Join(note, "{2}.bin"), filepath.Join(note, "{3}.bin")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal("touched:", p)
		}
	}
	if n, _ := ScrubOpenTraces(root); n != 0 {
		t.Fatal("second call", n)
	}
	if _, err := ScrubOpenTraces("relative"); err == nil {
		t.Fatal("relative root accepted")
	}
	if _, err := ScrubOpenTraces("/"); err == nil {
		t.Fatal("drive root accepted")
	}
	// a generic folder name is matched only as a whole path, never by its last name
	ex, lo := openNeedles(`C:\Temp`)
	if hasNeedle(utf16le(`D:\Other\Temp\x`), ex, lo) || !hasNeedle(utf16le(`c:\temp\x`), ex, lo) {
		t.Fatal("needles")
	}
}

// ---- privacy report ----

func TestPrivacyReport(t *testing.T) {
	f := privacyFacts{fs: "NTFS", ssd: 1, trim: 0, bitlocker: 0, restore: 1, hiber: 1, clearPF: 0, index: 1, oneDrive: 1}
	in := buildPrivacy("C:", f)
	risks := 0
	for _, it := range in.Items {
		if it.Title == "" || it.State == "" {
			t.Fatal(it)
		}
		if it.Risk {
			risks++
			if it.Advice == "" {
				t.Fatal("risk without advice", it)
			}
		}
	}
	if risks != 7 || len(in.Items) != 8 {
		t.Fatal(risks, len(in.Items))
	}
	if r := buildPrivacy("C:", unknownFacts()); len(r.Items) != 4 { // unknowns that matter stay listed
		t.Fatal(len(r.Items))
	}
	if r := PrivacyReport(t.TempDir()); len(r.Items) == 0 {
		t.Fatal("empty report")
	}
}

// ---- the administrator steps ----

func TestDeepCleanHelper(t *testing.T) {
	setupRuns(t)
	o := DeepCleanAdmin{Volumes: []string{"C:", "d:"}, DeleteShadows: true, DeleteUSN: true, HibernateOff: true, ClearPagefile: true, Retrim: true}
	dir, id, _ := NewWipeRun()
	args := DeepCleanArgs(o, dir, id)
	if args[0] != "--deep-clean-admin" {
		t.Fatal(args)
	}
	back, d2, i2, ok := parseDeepClean(args[1:])
	if !ok || d2 != dir || i2 != id || len(back.Volumes) != 2 || back.Volumes[1] != "D:" || !back.Retrim {
		t.Fatal(back, ok)
	}
	for _, bad := range [][]string{{dir, id, "C", "-"}, {dir, id, `\\x:`, "-"}, {dir, id, "C:", "format"}, {dir, id, "C:,../", "-"}, {dir, id, "-"}} {
		if RunDeepCleanHelper(bad) != wipeExitArgs {
			t.Fatal("accepted", bad)
		}
	}
	var calls []string
	pf := 0
	oldT, oldP := deepTool, deepSetPagefile
	defer func() { deepTool, deepSetPagefile = oldT, oldP }()
	deepTool = func(ctx context.Context, exe string, a ...string) error {
		calls = append(calls, exe+" "+strings.Join(a, " "))
		if exe == "fsutil.exe" && a[len(a)-1] == "D:" {
			return errors.New("not NTFS")
		}
		return nil
	}
	deepSetPagefile = func() error { pf++; return nil }
	if c := RunDeepCleanHelper(args[1:]); c != wipeExitError {
		t.Fatal("exit", c)
	}
	want := []string{
		"vssadmin.exe delete shadows /for=C: /all /quiet", "fsutil.exe usn deletejournal /d C:",
		"vssadmin.exe delete shadows /for=D: /all /quiet", "fsutil.exe usn deletejournal /d D:",
		"powercfg.exe /h off", "defrag.exe C: /L", "defrag.exe D: /L",
	}
	if !equalStrings(calls, want) || pf != 1 {
		t.Fatalf("%q %d", calls, pf)
	}
	st, ok := ReadWipeStatus(dir, id)
	if !ok || st.State != "error" || st.Done != 8 || st.Total != 8 || !strings.Contains(st.Error, "USN") {
		t.Fatal(st)
	}
	if f := FinishWipeStatus(st, true, wipeExitError); f.State != "error" || f.Error != st.Error {
		t.Fatal(f)
	}
	// stop between steps
	deepTool = func(ctx context.Context, exe string, a ...string) error {
		StopWipe(dir)
		time.Sleep(30 * time.Millisecond)
		return nil
	}
	if c := RunDeepCleanHelper(args[1:]); c != wipeExitStopped {
		t.Fatal("exit", c)
	}
	// a bad run folder: nothing runs
	calls = nil
	deepTool = func(ctx context.Context, exe string, a ...string) error { calls = append(calls, exe); return nil }
	if c := RunDeepCleanHelper([]string{filepath.Join(t.TempDir(), "x"), strings.Repeat("ab", 16), "C:", "usn"}); c != wipeExitRunDir || len(calls) != 0 {
		t.Fatal(c, calls)
	}
}

func TestTraceCategoryDefaults(t *testing.T) {
	cs, err := ScanTraces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		risky := c.ID == "officecache" || c.ID == "notepad" // can lose unsynced / unsaved work
		if c.Default == risky {
			t.Fatal(c.ID, c.Default)
		}
	}
}
