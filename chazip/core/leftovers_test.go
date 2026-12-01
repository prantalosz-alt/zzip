package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// TestMain keeps the fingerprint index of every test in this package in a temporary
// folder (archives are created and originals shredded by many tests).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "zzip-locked-")
	if err != nil {
		panic(err)
	}
	lockedDir = func() string { return dir }
	// test-only override of the KDF floor (crypto.go): fixtures use cheap Argon2 settings
	// (fast = 8 MiB, cvFast = 64 KiB) instead of Zzip's 1 GiB; still refused below this.
	kdfFloor = testKDFFloor
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func resetFP() {
	fpMu.Lock()
	fpKeys, fpCache, fpReset = nil, nil, false
	fpMu.Unlock()
}

// freshIndex gives a test its own empty index.
func freshIndex(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := lockedDir
	resetFP()
	lockedDir = func() string { return dir }
	t.Cleanup(func() {
		resetFP()
		lockedDir = old
	})
	return dir
}

const testPW = "correct horse battery staple 2026!Qz7#vLm2"

func bigText(s string) []byte { return []byte(strings.Repeat(s, 8<<10/len(s)+1)) } // > 4 KiB

// liveCount: the live fingerprints of exactly this content.
func liveCount(data []byte) int {
	idx := loadLockedIndex()
	if idx.keys == nil {
		return 0
	}
	h := idx.keys.contentMAC()
	h.Write(data)
	sum := h.Sum(nil)
	n := 0
	for _, c := range idx.candidates(int64(len(data))) {
		if bytes.Equal(c[:], sum) {
			n++
		}
	}
	return n
}

func TestFingerprintsOnlyForDestroyedOriginals(t *testing.T) {
	dir := freshIndex(t)
	src := t.TempDir()
	thesis := bigText("Η διατριβή μου, κεφάλαιο 1. ")
	small := []byte("tiny secret, under 4 KiB")
	kept := bigText("kept original, only backed up. ")
	w := func(n string, b []byte) string {
		p := filepath.Join(src, n)
		os.WriteFile(p, b, 0o644)
		return p
	}
	// a backup (originals kept): nothing recorded
	pk := w("kept.docx", kept)
	if _, err := Create(context.Background(), filepath.Join(src, "backup.zzip"), []string{pk}, testPW, fast, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptFileInPlaceAs(context.Background(), pk, filepath.Join(src, "k2.zzip"), testPW, fast, false); err != nil {
		t.Fatal(err)
	}
	if liveCount(kept) != 0 {
		t.Fatal("kept original fingerprinted")
	}
	// locked and destroyed: recorded (not the small one)
	pt, ps := w("thesis.docx", thesis), w("pin.txt", small)
	out, err := EncryptFileInPlaceAs(context.Background(), pt, "", testPW, fast, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptFileInPlaceAs(context.Background(), ps, "", testPW, fast, true); err != nil {
		t.Fatal(err)
	}
	if liveCount(thesis) != 1 || liveCount(small) != 0 {
		t.Fatal(liveCount(thesis), liveCount(small))
	}
	// privacy: no names, paths or content; owner-only files; whole records
	idxb, _ := os.ReadFile(filepath.Join(dir, "locked.idx"))
	if len(idxb) == 0 || len(idxb)%lockedRecSize != 0 {
		t.Fatal(len(idxb))
	}
	for _, s := range []string{"thesis", "pin", "docx", src, "κεφάλαιο"} {
		if bytes.Contains(idxb, []byte(s)) {
			t.Fatal("index contains", s)
		}
	}
	var sz [8]byte
	binary.LittleEndian.PutUint64(sz[:], uint64(len(thesis)))
	if bytes.Contains(idxb, sz[:]) {
		t.Fatal("index contains the plain size")
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{"locked.idx", "locked.key"} {
			if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm() != 0o600 {
				t.Fatal(f, err)
			}
		}
	}
	// unlocked again: withdrawn (tombstone), so the restored file is not a leftover
	if err := Extract(context.Background(), out, testPW, filepath.Join(src, "Unlocked"), nil); err != nil {
		t.Fatal(err)
	}
	if liveCount(thesis) != 0 {
		t.Fatal("restored file still fingerprinted")
	}
	// locked and destroyed again: back in
	if _, err := EncryptFileInPlaceAs(context.Background(), filepath.Join(src, "Unlocked", "thesis.docx"), filepath.Join(src, "t2.zzip"), testPW, fast, true); err != nil {
		t.Fatal(err)
	}
	if liveCount(thesis) != 1 {
		t.Fatal("not recorded again")
	}
	// ExtractEntry (opening one file) withdraws it too
	if err := ExtractEntry(filepath.Join(src, "t2.zzip"), testPW, "thesis.docx", filepath.Join(src, "open.docx")); err != nil {
		t.Fatal(err)
	}
	if liveCount(thesis) != 0 {
		t.Fatal("opened file still fingerprinted")
	}
	// extracting something never fingerprinted writes nothing
	before, _ := os.Stat(filepath.Join(dir, "locked.idx"))
	if err := Extract(context.Background(), filepath.Join(src, "backup.zzip"), testPW, filepath.Join(src, "B"), nil); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(filepath.Join(dir, "locked.idx")); after.Size() != before.Size() {
		t.Fatal("tombstone for something never recorded")
	}
	if err := ForgetLockedIndex(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"locked.idx", "locked.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatal("not forgotten:", f)
		}
	}
}

func TestLockedIndexIntegrity(t *testing.T) {
	freshIndex(t)
	k := lockMACKey()
	if k == nil {
		t.Fatal("no key")
	}
	m := [32]byte{7}
	RecordLocked(5000, m)
	// torn write (crash / disk full mid-record), then another record: both survive
	f, _ := os.OpenFile(lockedIdxPath(), os.O_APPEND|os.O_WRONLY, 0o600)
	f.Write([]byte{1, 2, 3})
	f.Close()
	RecordLocked(6000, [32]byte{8})
	idx := loadLockedIndex()
	if len(idx.candidates(5000)) != 1 || len(idx.candidates(6000)) != 1 {
		t.Fatal("record lost after a torn write")
	}
	// a damaged record is ignored, the others still count
	b, _ := os.ReadFile(lockedIdxPath())
	b[10] ^= 0xFF
	os.WriteFile(lockedIdxPath(), b, 0o600)
	resetFP()
	idx = loadLockedIndex()
	if len(idx.candidates(5000)) != 0 || len(idx.candidates(6000)) != 1 {
		t.Fatal("damaged record accepted or good one lost")
	}
	// files under 4 KiB are never recorded
	RecordLocked(100, [32]byte{9})
	if len(loadLockedIndex().candidates(100)) != 0 {
		t.Fatal("small file recorded")
	}
	// the cap drops the oldest
	defer func(n int) { lockedMax = n }(lockedMax)
	lockedMax = 20
	for i := 0; i < 30; i++ {
		RecordLocked(int64(10000+i), [32]byte{byte(i)})
	}
	idx = loadLockedIndex()
	if len(idx.candidates(10000)) != 0 || len(idx.candidates(10029)) != 1 {
		t.Fatal("cap")
	}
	if st, _ := os.Stat(lockedIdxPath()); st.Size() > int64(lockedMax+lockedMax/10)*lockedRecSize {
		t.Fatal("not compacted", st.Size())
	}
}

func TestLockedKeyReset(t *testing.T) {
	dir := freshIndex(t)
	lockMACKey()
	RecordLocked(5000, [32]byte{1})
	if LockedIndexReset() {
		t.Fatal("reset reported for a new key")
	}
	// a key this user can never open again: replaced, old index destroyed, reported once
	os.WriteFile(filepath.Join(dir, "locked.key"), []byte("garbage"), 0o600)
	resetFP()
	if lockMACKey() == nil {
		t.Fatal("no new key")
	}
	if !LockedIndexReset() || LockedIndexReset() {
		t.Fatal("reset not reported exactly once")
	}
	if len(loadLockedIndex().candidates(5000)) != 0 {
		t.Fatal("old index kept")
	}
	// an index without its key: also a reset
	RecordLocked(5000, [32]byte{1})
	os.Remove(filepath.Join(dir, "locked.key"))
	resetFP()
	lockMACKey()
	if !LockedIndexReset() {
		t.Fatal("lost key not reported")
	}
	// scanning (no key creation) never replaces anything
	os.WriteFile(filepath.Join(dir, "locked.key"), []byte("garbage"), 0o600)
	resetFP()
	loadLockedIndex()
	if b, _ := os.ReadFile(filepath.Join(dir, "locked.key")); string(b) != "garbage" {
		t.Fatal("scan replaced the key")
	}
}

// iFile builds a Recycle Bin $I file (version 2).
func iFile(orig string) []byte {
	u := utf16.Encode([]rune(orig + "\x00"))
	b := make([]byte, 28+2*len(u))
	binary.LittleEndian.PutUint64(b, 2)
	binary.LittleEndian.PutUint32(b[24:], uint32(len(u)))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[28+2*i:], c)
	}
	return b
}

// mkLnk builds a minimal .lnk whose LinkInfo LocalBasePath (Unicode) is target.
func mkLnk(target string) []byte {
	u := utf16.Encode([]rune(target + "\x00"))
	li := make([]byte, 0x24+2*len(u)+2)
	binary.LittleEndian.PutUint32(li[0:], uint32(len(li)))
	binary.LittleEndian.PutUint32(li[4:], 0x24)
	binary.LittleEndian.PutUint32(li[8:], 1)
	binary.LittleEndian.PutUint32(li[0x1C:], 0x24)
	binary.LittleEndian.PutUint32(li[0x20:], uint32(0x24+2*len(u)))
	for i, c := range u {
		binary.LittleEndian.PutUint16(li[0x24+2*i:], c)
	}
	h := make([]byte, 0x4C)
	binary.LittleEndian.PutUint32(h, 0x4C)
	binary.LittleEndian.PutUint32(h[0x14:], 2) // HasLinkInfo
	return append(h, li...)
}

type leftFx struct {
	base, root, docs, outside, rb, recent, word string
	secret                                      []byte
}

// winPath maps a test path to the "C:\…" form a $I file holds.
func (fx leftFx) winPath(p string) string {
	r, _ := filepath.Rel(fx.base, p)
	return `C:\` + strings.ReplaceAll(r, "/", `\`)
}

func setupLeftovers(t *testing.T) leftFx {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses symlinks and Unix paths")
	}
	freshIndex(t)
	b := t.TempDir()
	fx := leftFx{base: b, root: filepath.Join(b, "home"), outside: filepath.Join(b, "outside"),
		rb: filepath.Join(b, "Recycle", "S-1-5-21-1"), recent: filepath.Join(b, "Recent"), word: filepath.Join(b, "Word")}
	fx.docs = filepath.Join(fx.root, "Documents")
	fx.secret = bigText("ΑΠΟΡΡΗΤΟ: μισθοί 2027. ")
	w := func(p string, data []byte) {
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	orig := filepath.Join(fx.docs, "salaries.docx")
	w(orig, fx.secret)
	if _, err := EncryptFileInPlaceAs(context.Background(), orig, "", testPW, fast, true); err != nil {
		t.Fatal(err)
	}
	modified := append([]byte(nil), fx.secret...)
	modified[100] ^= 1
	w(filepath.Join(fx.root, "Backup", "copy of salaries (2).docx"), fx.secret) // renamed copy
	w(filepath.Join(fx.root, "Backup", "deep", "x", "s.bin"), fx.secret)
	w(filepath.Join(fx.root, "Backup", "salaries-edited.docx"), modified) // not the same content
	w(filepath.Join(fx.root, "Backup", "unrelated.docx"), []byte("hello"))
	w(filepath.Join(b, "USB", "on-stick.docx"), fx.secret)   // removable: not pre-checked
	w(filepath.Join(b, "Data", "elsewhere.docx"), fx.secret) // outside the profile: not pre-checked
	// exact Office/editor leftovers of salaries.docx
	for _, n := range []string{"~$salaries.docx", "~$laries.docx", "salaries.docx~", ".~lock.salaries.docx#", "Backup of salaries.wbk"} {
		w(filepath.Join(fx.docs, n), []byte("x"))
	}
	// look alike, but not exactly: kept
	for _, n := range []string{"~WRL0003.tmp", "salaries.bak", "salaries.tmp", "salaries2.asd", "other.docx", "salaries-2026.xlsx", "~$other.docx"} {
		w(filepath.Join(fx.docs, n), []byte("keep me"))
	}
	w(filepath.Join(fx.word, "AutoRecovery save of salaries.asd"), []byte("asd"))
	w(filepath.Join(fx.word, "AutoRecovery save of salaries draft.asd"), []byte("keep"))
	w(filepath.Join(fx.word, "AutoRecovery save of notes.asd"), []byte("keep"))
	// shortcuts: to the locked file, to another file of the same name, unreadable
	w(filepath.Join(fx.docs, "report.docx.zzip"), []byte("x"))
	w(filepath.Join(fx.docs, "budget.xlsx.zzip"), []byte("x"))
	w(filepath.Join(fx.recent, "salaries.docx.lnk"), mkLnk(orig))
	w(filepath.Join(fx.recent, "report.docx.lnk"), mkLnk(filepath.Join(fx.outside, "report.docx")))
	w(filepath.Join(fx.recent, "budget.xlsx.lnk"), []byte("not a shortcut"))
	w(filepath.Join(fx.recent, "other.docx.lnk"), mkLnk(filepath.Join(fx.docs, "other.docx")))
	// Recycle Bin
	w(filepath.Join(fx.rb, "$IA1.docx"), iFile(fx.winPath(orig))) // same name as the locked file
	w(filepath.Join(fx.rb, "$RA1.docx"), []byte("older version"))
	w(filepath.Join(fx.rb, "$IB2.docx"), iFile(`C:\elsewhere\x.docx`)) // a deleted copy
	w(filepath.Join(fx.rb, "$RB2.docx"), fx.secret)
	w(filepath.Join(fx.rb, "$IC3.txt"), iFile(`C:\elsewhere\y.txt`)) // unrelated
	w(filepath.Join(fx.rb, "$RC3.txt"), []byte("keep"))
	w(filepath.Join(fx.rb, "$ID4"), iFile(`C:\elsewhere\folder`)) // a deleted folder with a copy inside
	w(filepath.Join(fx.rb, "$RD4", "inner.docx"), fx.secret)
	w(filepath.Join(fx.rb, "$IE5.docx"), iFile(`\\attacker.example\share\home\Documents\salaries.docx`))
	w(filepath.Join(fx.rb, "$RE5.docx"), []byte("keep"))
	// never reported: outside the roots (reached only through links), Zzip's own, archives
	w(filepath.Join(fx.outside, "secret.docx"), fx.secret)
	os.Symlink(filepath.Join(fx.outside, "secret.docx"), filepath.Join(fx.root, "Backup", "link.docx"))
	os.Symlink(fx.outside, filepath.Join(fx.root, "Backup", "dirlink"))
	w(filepath.Join(fx.root, "Zzip", "inbox", "s.docx"), fx.secret)
	w(filepath.Join(fx.root, "AppData", "Local", "s.docx"), fx.secret)
	w(filepath.Join(fx.root, "s.docx.zzip"), fx.secret)

	oldP, oldProf, oldRem, oldRL := leftoverPlacesFn, leftoverProfileFn, leftoverRemovableFn, recycleLocalFn
	leftoverPlacesFn = func() leftoverPlaces {
		return leftoverPlaces{recycle: []string{fx.rb}, recent: fx.recent, autoRec: []string{fx.word}}
	}
	leftoverProfileFn = func() string { return fx.root }
	leftoverRemovableFn = func(p string) bool {
		return strings.Contains(p, string(filepath.Separator)+"USB"+string(filepath.Separator))
	}
	recycleLocalFn = func(orig string) (string, bool) {
		if !validRecyclePath(orig) {
			return "", false
		}
		return filepath.Join(fx.base, strings.ReplaceAll(orig[3:], `\`, "/")), true
	}
	traceProtected = []string{filepath.Join(fx.root, "Zzip")}
	t.Cleanup(func() {
		leftoverPlacesFn, leftoverProfileFn, leftoverRemovableFn, recycleLocalFn = oldP, oldProf, oldRem, oldRL
		traceProtected = nil
	})
	return fx
}

func leftoverSet(fx leftFx, items []Leftover) []string {
	var out []string
	for _, it := range items {
		r, _ := filepath.Rel(fx.base, it.Path)
		d := "-"
		if it.Default {
			d = "+"
		}
		out = append(out, d+it.Kind+" "+r)
	}
	sort.Strings(out)
	return out
}

func TestScanAndCleanLeftovers(t *testing.T) {
	fx := setupLeftovers(t)
	roots := []string{fx.root, fx.docs, filepath.Join(fx.base, "USB"), filepath.Join(fx.base, "Data")}
	var visited int64
	items, err := ScanLeftovers(context.Background(), roots, func(d, _ int64) { visited = d })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"+copy home/Backup/copy of salaries (2).docx",
		"+copy home/Backup/deep/x/s.bin",
		"-copy USB/on-stick.docx",
		"-copy Data/elsewhere.docx",
		"+link Recent/salaries.docx.lnk",
		"-link Recent/budget.xlsx.lnk",
		"-office Word/AutoRecovery save of salaries.asd",
		"-office home/Documents/.~lock.salaries.docx#",
		"-office home/Documents/Backup of salaries.wbk",
		"-office home/Documents/salaries.docx~",
		"-office home/Documents/~$laries.docx",
		"-office home/Documents/~$salaries.docx",
		"-recycle-name Recycle/S-1-5-21-1/$RA1.docx",
		"+recycle Recycle/S-1-5-21-1/$RB2.docx",
		"+recycle Recycle/S-1-5-21-1/$RD4/inner.docx",
	}
	sort.Strings(want)
	if got := leftoverSet(fx, items); !equalStrings(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if visited == 0 {
		t.Fatal("no progress")
	}
	res, err := CleanLeftovers(context.Background(), items, nil)
	if err != nil || res.Cleaned != len(items) || len(res.Skipped) != 0 {
		t.Fatal(res, err)
	}
	for _, it := range items {
		if _, err := os.Lstat(it.Path); !os.IsNotExist(err) {
			t.Fatal("not destroyed:", it.Path)
		}
	}
	for _, p := range []string{"$IA1.docx", "$IB2.docx"} {
		if _, err := os.Lstat(filepath.Join(fx.rb, p)); !os.IsNotExist(err) {
			t.Fatal("$I entry kept:", p)
		}
	}
	keep := []string{"home/Backup/salaries-edited.docx", "home/Backup/unrelated.docx", "home/Documents/other.docx",
		"home/Documents/salaries-2026.xlsx", "home/Documents/~WRL0003.tmp", "home/Documents/salaries.bak",
		"home/Documents/salaries.tmp", "home/Documents/salaries2.asd", "home/Documents/~$other.docx",
		"Word/AutoRecovery save of salaries draft.asd", "Word/AutoRecovery save of notes.asd",
		"Recent/other.docx.lnk", "Recent/report.docx.lnk",
		"Recycle/S-1-5-21-1/$RC3.txt", "Recycle/S-1-5-21-1/$IC3.txt", "Recycle/S-1-5-21-1/$RE5.docx",
		"outside/secret.docx", "home/Zzip/inbox/s.docx", "home/AppData/Local/s.docx", "home/s.docx.zzip",
		"home/Documents/salaries.docx.zzip"}
	for _, k := range keep {
		if _, err := os.Stat(filepath.Join(fx.base, k)); err != nil {
			t.Fatal("touched:", k)
		}
	}
	for _, l := range []string{"link.docx", "dirlink"} {
		if fi, err := os.Lstat(filepath.Join(fx.root, "Backup", l)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatal("link removed:", l)
		}
	}
	if res, _ := CleanLeftovers(context.Background(), items, nil); res.Cleaned+len(res.Skipped) != 0 {
		t.Fatal("vanished files counted", res)
	}
}

func TestCleanLeftoversRechecks(t *testing.T) {
	fx := setupLeftovers(t)
	items, err := ScanLeftovers(context.Background(), []string{fx.root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Leftover{}
	for _, it := range items {
		by[filepath.Base(it.Path)] = it
	}
	cp := by["copy of salaries (2).docx"]
	os.WriteFile(cp.Path, bigText("the user's new work "), 0o644) // changed after the scan
	ol := by["salaries.docx~"]
	os.Remove(ol.Path)
	os.Symlink(filepath.Join(fx.outside, "secret.docx"), ol.Path) // swapped for a link
	lk := by["salaries.docx.lnk"]
	os.WriteFile(lk.Path, mkLnk(filepath.Join(fx.outside, "x")), 0o644) // now points elsewhere
	forged := []Leftover{
		{Path: filepath.Join(fx.root, "Backup", "unrelated.docx"), Kind: "copy", Size: 5},
		{Path: filepath.Join(fx.outside, "secret.docx"), Kind: "copy", Size: int64(len(fx.secret))},
		{Path: filepath.Join(fx.docs, "~$other.docx"), Kind: "office"}, // no locked file behind it
		{Path: filepath.Join(fx.docs, "salaries.bak"), Kind: "office", x: filepath.Join(fx.docs, "salaries.docx")},
		{Path: filepath.Join(fx.docs, "salaries.docx.zzip"), Kind: "office"},
		{Path: filepath.Join(fx.docs, "other.docx"), Kind: "link"},
		{Path: filepath.Join(fx.docs, "other.docx"), Kind: "whatever"},
		{Path: filepath.Join(fx.rb, "$RC3.txt"), Kind: "recycle-name", x: filepath.Join(fx.docs, "salaries.docx")},
		{Path: filepath.Join(fx.rb, "$RC3.txt"), Kind: "recycle"},
		{Path: filepath.Join(fx.docs, "..", "Documents", "other.docx"), Kind: "copy"},
		{Path: "relative.docx", Kind: "copy"},
	}
	res, err := CleanLeftovers(context.Background(), append([]Leftover{cp, ol, lk}, forged...), nil)
	if err != nil || res.Cleaned != 0 || len(res.Skipped) != 3+len(forged) {
		t.Fatal(res, err)
	}
	if b, _ := os.ReadFile(cp.Path); !bytes.HasPrefix(b, []byte("the user's new work")) {
		t.Fatal("changed file destroyed")
	}
	if b, _ := os.ReadFile(filepath.Join(fx.outside, "secret.docx")); !bytes.Equal(b, fx.secret) {
		t.Fatal("file outside destroyed")
	}
	for _, f := range forged[:9] {
		if _, err := os.Stat(f.Path); err != nil {
			t.Fatal("forged item destroyed:", f.Path)
		}
	}
	// the locked file was unlocked meanwhile: its leftovers are no longer certain
	os.Rename(filepath.Join(fx.docs, "salaries.docx.zzip"), filepath.Join(fx.base, "moved.zzip"))
	o2 := by["~$salaries.docx"]
	if res, _ := CleanLeftovers(context.Background(), []Leftover{o2, by["$RA1.docx"]}, nil); res.Cleaned != 0 {
		t.Fatal("leftover destroyed although its .zzip is gone")
	}
	// forgetting the index: copies are no longer recognised (or destroyed)
	if err := ForgetLockedIndex(); err != nil {
		t.Fatal(err)
	}
	if res, _ := CleanLeftovers(context.Background(), []Leftover{by["s.bin"]}, nil); res.Cleaned != 0 {
		t.Fatal("copy destroyed without its fingerprint")
	}
}

func TestScanLeftoversCancel(t *testing.T) {
	fx := setupLeftovers(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ScanLeftovers(ctx, []string{fx.root}, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	items, _ := ScanLeftovers(context.Background(), []string{fx.root}, nil)
	ctx, cancel = context.WithCancel(context.Background())
	n := 0
	res, err := CleanLeftovers(ctx, items, func(d, tt int64) {
		if n++; n == 3 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || res.Cleaned != 3 {
		t.Fatal(res, err)
	}
}

func TestLeftoverParsers(t *testing.T) {
	if got, ok := lnkTarget(mkLnk(`C:\Users\me\Έγγραφα\a.docx`)); !ok || got != `C:\Users\me\Έγγραφα\a.docx` {
		t.Fatal(got, ok)
	}
	for _, bad := range [][]byte{nil, []byte("x"), mkLnk("")[:0x50], bytes.Repeat([]byte{0xFF}, 200)} {
		if _, ok := lnkTarget(bad); ok {
			t.Fatal("garbage parsed")
		}
	}
	// truncated anywhere: never panics
	l := mkLnk(`C:\a\b.docx`)
	for i := range l {
		lnkTarget(l[:i])
	}
	if recycleOriginal(iFile(`C:\Users\me\a.docx`)) != `C:\Users\me\a.docx` {
		t.Fatal("v2")
	}
	v1 := make([]byte, 24+520)
	binary.LittleEndian.PutUint64(v1, 1)
	for i, c := range utf16.Encode([]rune(`D:\b.txt`)) {
		binary.LittleEndian.PutUint16(v1[24+2*i:], c)
	}
	if recycleOriginal(v1) != `D:\b.txt` || recycleOriginal([]byte{1, 2}) != "" {
		t.Fatal("v1")
	}
	if !coveredBy("/d", "/d/Users/me") || coveredBy("/u/me", "/u/me/AppData/Local/Temp") || coveredBy("/d", "/d/Windows/x") {
		t.Fatal("coveredBy")
	}
	if !autoRecLeftover("Report.docx", "AutoRecovery save of report.asd") || autoRecLeftover("Report.docx", "AutoRecovery save of report2.asd") ||
		autoRecLeftover("Report", "AutoRecovery save of Report.asd") {
		t.Fatal("autoRecLeftover")
	}
}

// ---- the security review's proofs of concept (sec18), ported ----

func secPlaces(t *testing.T, word string) {
	old := leftoverPlacesFn
	leftoverPlacesFn = func() leftoverPlaces { return leftoverPlaces{autoRec: []string{word}} }
	traceProtected = []string{"/nonexistent-zzip"}
	t.Cleanup(func() { leftoverPlacesFn, traceProtected = old, nil })
}

// 1) Archive made WITHOUT shredding originals: originals must never be "copies".
func TestPoCKeptOriginalDestroyed(t *testing.T) {
	freshIndex(t)
	home := t.TempDir()
	secPlaces(t, filepath.Join(home, "nowordhere"))
	doc := filepath.Join(home, "Documents", "thesis.docx")
	os.MkdirAll(filepath.Dir(doc), 0o755)
	os.WriteFile(doc, bigText("my only thesis, never locked in place, just backed up. "), 0o644)
	if _, err := Create(context.Background(), filepath.Join(home, "backup.zzip"), []string{doc}, testPW, fast, nil); err != nil {
		t.Fatal(err)
	}
	id := mustIdentity(t)
	if _, err := CreateShared(context.Background(), filepath.Join(home, "shared.zzip"), []string{doc}, [][]byte{id.Public()}, id, nil); err != nil {
		t.Fatal(err)
	}
	items, _ := ScanLeftovers(context.Background(), []string{home}, nil)
	res, _ := CleanLeftovers(context.Background(), items, nil)
	if _, err := os.Stat(doc); os.IsNotExist(err) || len(items) != 0 {
		t.Errorf("REAL DOCUMENT DESTROYED (cleaned=%d, found %+v)", res.Cleaned, items)
	}
}

// 2) Unlock (extract) after locking: the restored file must not be a "copy".
func TestPoCUnlockedDestroyed(t *testing.T) {
	freshIndex(t)
	home := t.TempDir()
	secPlaces(t, filepath.Join(home, "nowordhere"))
	doc := filepath.Join(home, "a.txt")
	os.WriteFile(doc, bigText("contract text contract text "), 0o644)
	out, err := EncryptFileInPlaceAs(context.Background(), doc, "", testPW, fast, true)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(home, "Unlocked")
	if err := Extract(context.Background(), out, testPW, dest, nil); err != nil {
		t.Fatal(err)
	}
	items, _ := ScanLeftovers(context.Background(), []string{home}, nil)
	CleanLeftovers(context.Background(), items, nil)
	if _, err := os.Stat(filepath.Join(dest, "a.txt")); os.IsNotExist(err) {
		t.Errorf("UNLOCKED WORKING FILE DESTROYED")
	}
}

// 3) Name rules: only exact forms; folder archives give no office leftovers.
func TestPoCOfficeRulesBroad(t *testing.T) {
	cases := [][2]string{
		{"data.xlsx", "data.bak"},
		{"data.xlsx", "data.tmp"},
		{"report.docx", "report2027-final.asd"},
		{"report.docx", "~WRL0001.tmp"},
		{"Photos", "Photos.tmp"},
		{"Photos", "~$Photos"},
		{"a.txt", "~$anything.docx"},
		{"a.txt", "another.asd"},
	}
	for _, c := range cases {
		if officeLeftover(c[0], c[1]) {
			t.Errorf("officeLeftover(%q,%q) = true", c[0], c[1])
		}
	}
	freshIndex(t)
	home := t.TempDir()
	word := filepath.Join(home, "Word")
	os.MkdirAll(word, 0o755)
	os.WriteFile(filepath.Join(word, "AutoRecovery save of Unsaved novel.asd"), []byte("hours of unsaved work"), 0o644)
	secPlaces(t, word)
	os.WriteFile(filepath.Join(home, "save.txt.zzip"), []byte("x"), 0o644)
	items, _ := ScanLeftovers(context.Background(), []string{home}, nil)
	CleanLeftovers(context.Background(), items, nil)
	if _, err := os.Stat(filepath.Join(word, "AutoRecovery save of Unsaved novel.asd")); os.IsNotExist(err) {
		t.Errorf("UNRELATED AUTORECOVER DESTROYED")
	}
}

// 4) A torn record must not shift later records.
func TestPoCTornIndex(t *testing.T) {
	freshIndex(t)
	lockMACKey()
	RecordLocked(10000, [32]byte{1})
	f, _ := os.OpenFile(lockedIdxPath(), os.O_APPEND|os.O_WRONLY, 0o600)
	f.Write([]byte{1, 2, 3}) // crash / disk full mid-write
	f.Close()
	RecordLocked(20000, [32]byte{2})
	idx := loadLockedIndex()
	if len(idx.candidates(20000)) == 0 || len(idx.candidates(10000)) == 0 {
		t.Errorf("record lost after a torn write")
	}
}

// 5) $I paths other than plain "C:\…" are never used.
func TestPoCRecycleUNC(t *testing.T) {
	for _, p := range []string{`\\attacker.example\share\x`, `\\?\C:\x`, `\\.\PhysicalDrive0`, `C:\a\..\..\x`,
		`C:\a\.\x`, `C:x`, `C:/x`, `1:\x`, "C:\\a\x00b", `C:\`, ``, `\x`, `C:\a\\b`} {
		if validRecyclePath(p) {
			t.Errorf("accepted %q", p)
		}
		if _, ok := defaultRecycleLocal(p); ok {
			t.Errorf("defaultRecycleLocal accepted %q", p)
		}
	}
	for _, p := range []string{`C:\Users\me\a.docx`, `d:\Έγγραφα\x y.txt`} {
		if !validRecyclePath(p) {
			t.Errorf("rejected %q", p)
		}
	}
}

func mustIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity("Test")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// ---- free space: MFT step and stale fillers ----

func TestWipeFreeSpaceMFT(t *testing.T) {
	dir := t.TempDir()
	defer func(l int64, f bool, mx, ms, md int, b time.Duration, sv func(string) bool) {
		freeSpaceLimit, freeSpaceLimitFull, mftMaxFiles, mftMaxFilesSys, mftDirFiles, mftBudget, systemVolumeFn = l, f, mx, ms, md, b, sv
	}(freeSpaceLimit, freeSpaceLimitFull, mftMaxFiles, mftMaxFilesSys, mftDirFiles, mftBudget, systemVolumeFn)
	freeSpaceLimit, mftMaxFiles, mftDirFiles = 2<<20+5, 45, 20
	p := int64(len(Method.Passes()))
	ts := int64(tinySizeFor(mftRecordSize(dir)))
	var last, total int64
	maxTiny := 0
	r, err := WipeFreeSpaceOpts(context.Background(), dir, func(d, tt int64) {
		last, total = d, tt
		maxTiny = max(maxTiny, countTiny(dir))
	}, FreeSpaceOptions{MFT: true})
	if err != nil || r.Bytes != freeSpaceLimit || r.MFTFiles != 45 || !r.MFTPartial {
		t.Fatal(r, err)
	}
	if total != freeSpaceLimit*p+45*ts*p || last != total || maxTiny != 45 {
		t.Fatal("progress", last, total, maxTiny)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("left behind", ents)
	}
	// on the Windows drive: tighter caps, the whole reserve given back before the step
	systemVolumeFn = func(string) bool { return true }
	mftMaxFilesSys = 12
	freeSpaceLimit, freeSpaceLimitFull = freeReserve+4<<20, true
	var calls []int64
	r, err = WipeFreeSpaceOpts(context.Background(), dir, func(d, tt int64) { calls = append(calls, d) }, FreeSpaceOptions{MFT: true})
	if err != nil || r.MFTFiles != 12 || !r.MFTPartial {
		t.Fatal(r, err)
	}
	if want := freeSpaceLimit + 12*ts*p + (freeSpaceLimit-freeReserve)*(p-1); calls[len(calls)-2] != want {
		t.Fatal("reserve", calls[len(calls)-2], want)
	}
	// elsewhere: 16 MiB slack before the step, then the reserve
	systemVolumeFn = func(string) bool { return false }
	freeSpaceLimit = freeReserve + mftSlack + 4<<20
	calls = nil
	r, err = WipeFreeSpaceOpts(context.Background(), dir, func(d, tt int64) { calls = append(calls, d) }, FreeSpaceOptions{MFT: true})
	if want := freeSpaceLimit + 45*ts*p + (freeSpaceLimit-freeReserve-mftSlack)*(p-1); err != nil || calls[len(calls)-2] != want {
		t.Fatal("slack", err, calls[len(calls)-2], want)
	}
	freeSpaceLimitFull = false
	freeSpaceLimit = 2<<20 + 5
	// cancelled in the middle of the MFT step: everything is removed
	ctx, cancel := context.WithCancel(context.Background())
	_, err = WipeFreeSpaceOpts(ctx, dir, func(d, tt int64) {
		if countTiny(dir) >= 10 {
			cancel()
		}
	}, FreeSpaceOptions{MFT: true})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("left behind after cancel", ents)
	}
	if isNTFS(dir) {
		t.Fatal("isNTFS on a non-Windows system")
	}
}

// countTiny counts the MFT-step files in the filler folder under dir.
func countTiny(dir string) int {
	n := 0
	ws, _ := filepath.Glob(filepath.Join(dir, fillerPrefix+"*", "m*", "*"))
	for _, w := range ws {
		if fi, err := os.Stat(w); err == nil && fi.Size() < 4096 {
			n++
		}
	}
	return n
}

func TestCleanupStaleWipeFillers(t *testing.T) {
	parent := t.TempDir()
	mk := func(rel string, data string) {
		p := filepath.Join(parent, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(data), 0o600)
	}
	stale := fillerPrefix + "0123456789abcdef"
	mk(stale+"/aaaaaaaaaaaaaaaa", "random")
	mk(stale+"/m00000/bbbbbbbbbbbbbbbb", "random")
	mk(stale+"/m00001/cccccccccccccccc", "random")
	userish := fillerPrefix + "fedcba9876543210"
	mk(userish+"/aaaaaaaaaaaaaaaa", "random")
	mk(userish+"/notes.txt", "the user's notes") // not a filler name: kept whole
	badName := fillerPrefix + "xyz"
	mk(badName+"/aaaaaaaaaaaaaaaa", "random")
	nested := fillerPrefix + "1111111111111111"
	mk(nested+"/m00000/m00001/aaaaaaaaaaaaaaaa", "random")
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "keep"), []byte("keep"), 0o600)
	linked := fillerPrefix + "2222222222222222"
	os.Symlink(outside, filepath.Join(parent, linked))
	inner := fillerPrefix + "3333333333333333"
	mk(inner+"/aaaaaaaaaaaaaaaa", "random")
	os.Symlink(filepath.Join(outside, "keep"), filepath.Join(parent, inner, "bbbbbbbbbbbbbbbb"))

	old := fillerParentFn
	fillerParentFn = func() []string { return []string{parent} }
	defer func() { fillerParentFn = old }()
	CleanupStaleWipeFillers()
	if _, err := os.Stat(filepath.Join(parent, stale)); !os.IsNotExist(err) {
		t.Fatal("stale filler kept")
	}
	for _, k := range []string{userish + "/notes.txt", badName, nested, linked, inner} {
		if _, err := os.Lstat(filepath.Join(parent, k)); err != nil {
			t.Fatal("removed:", k)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatal("followed a link")
	}
	// a wipe also cleans up first
	mk(stale+"/aaaaaaaaaaaaaaaa", "random")
	defer func(l int64) { freeSpaceLimit = l }(freeSpaceLimit)
	freeSpaceLimit = 1 << 20
	if _, err := WipeFreeSpace(context.Background(), parent, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(parent, stale)); !os.IsNotExist(err) {
		t.Fatal("stale filler kept by a wipe")
	}
}
