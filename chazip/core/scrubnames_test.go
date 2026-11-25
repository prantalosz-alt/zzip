package core

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type scrubLog struct {
	mu   sync.Mutex
	runs map[string][][]string // folder -> each scrub's dummy names
}

func watchScrubs(t *testing.T) *scrubLog {
	l := &scrubLog{runs: map[string][][]string{}}
	scrubHook = func(d string, names []string) {
		l.mu.Lock()
		l.runs[filepath.Clean(d)] = append(l.runs[filepath.Clean(d)], append([]string{}, names...))
		l.mu.Unlock()
	}
	t.Cleanup(func() { scrubHook = nil; FlushPendingScrubs() })
	return l
}

func (l *scrubLog) get(d string) [][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.runs[filepath.Clean(d)]
}

// S9: a folder that keeps few entries after many deletions gets a scrub sized by the
// deletions, with one dummy as long as each deleted name.
func TestScrubSizedByDeletions(t *testing.T) {
	l := watchScrubs(t)
	dir := t.TempDir()
	long := strings.Repeat("ω", 100) + ".txt"
	var paths []string
	for i := 0; i < 60; i++ {
		n := "zznameS9f" + randomName() + ".txt"
		if i == 0 {
			n = long
		}
		p := filepath.Join(dir, n)
		os.WriteFile(p, []byte("x"), 0o600)
		paths = append(paths, p)
	}
	if _, err := ShredPaths(t.Context(), paths, nil); err != nil {
		t.Fatal(err)
	}
	runs := l.get(dir)
	if len(runs) != 1 {
		t.Fatal("scrubs:", len(runs))
	}
	if n := len(runs[0]); n < 60*2+scrubMargin-1 { // each file: its name and its random rename
		t.Fatal("too few dummies for 60 deletions:", n)
	}
	lens := map[int]bool{}
	for _, p := range runs[0] {
		lens[runeLen(filepath.Base(p))] = true
	}
	if !lens[runeLen(long)] || !lens[nameLen(filepath.Join(dir, long))] {
		t.Fatal("no dummy as long as the long deleted name (or its rename)")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("left", ents)
	}
}

// S9/S12: removed folders are scrubbed while they still exist, and their parent once.
func TestRemoveEmptyDirScrubsParentOnce(t *testing.T) {
	l := watchScrubs(t)
	base := t.TempDir()
	root := filepath.Join(base, "zznameS9dir")
	var dirs []string
	for i := 0; i < 5; i++ {
		d := filepath.Join(root, "zznameS9sub"+string(rune('a'+i)))
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "f.txt"), []byte("x"), 0o600)
		dirs = append(dirs, d)
	}
	for _, d := range dirs {
		if _, err := shredNoScrub(filepath.Join(d, "f.txt")); err != nil {
			t.Fatal(err)
		}
		if !RemoveEmptyDir(d) {
			t.Fatal("not removed", d)
		}
		if len(l.get(d)) != 1 { // its own scrub, before it went
			t.Fatal("folder not scrubbed before removal", d)
		}
	}
	if len(l.get(root)) != 0 {
		t.Fatal("parent scrubbed once per child")
	}
	if !RemoveEmptyDir(root) { // the root: scrubbed once, for all 5 children, then removed
		t.Fatal("root not removed")
	}
	if r := l.get(root); len(r) != 1 || len(r[0]) < 10+scrubMargin {
		t.Fatal("root scrub", len(r))
	}
	FlushPendingScrubs() // the base, for the root's name
	if len(l.get(base)) != 1 {
		t.Fatal("base not scrubbed")
	}
	// a folder that cannot be removed keeps its name
	keep := filepath.Join(base, "full")
	os.MkdirAll(keep, 0o700)
	os.WriteFile(filepath.Join(keep, "x"), nil, 0o600)
	if RemoveEmptyDir(keep) {
		t.Fatal("removed a non-empty folder")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal(err)
	}
}

// The parent of folders removed one by one (the app's folder shredding) is scrubbed by
// itself shortly after, once.
func TestPendingScrubTimer(t *testing.T) {
	l := watchScrubs(t)
	defer func(d time.Duration) { scrubDelay = d }(scrubDelay)
	scrubDelay = 50 * time.Millisecond
	base := t.TempDir()
	for i := 0; i < 3; i++ {
		d := filepath.Join(base, "sub"+randomName())
		os.Mkdir(d, 0o700)
		RemoveEmptyDir(d)
	}
	time.Sleep(400 * time.Millisecond)
	if len(l.get(base)) != 1 {
		t.Fatal("parent scrubs:", len(l.get(base)))
	}
}

// S12: a failed extraction's tree is scrubbed folder by folder before removal, then the parent.
func TestShredTreeScrubsBeforeRemoval(t *testing.T) {
	l := watchScrubs(t)
	base := t.TempDir()
	root := filepath.Join(base, ".zznameS12out.partial")
	sub := filepath.Join(root, "zznameS12tree")
	os.MkdirAll(sub, 0o700)
	for i := 0; i < 6; i++ {
		os.WriteFile(filepath.Join(sub, "zznameS12big"+string(rune('0'+i))+".bin"), []byte("data"), 0o600)
	}
	shredTree(root)
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("tree left")
	}
	if len(l.get(sub)) != 1 || len(l.get(root)) != 1 || len(l.get(base)) != 1 {
		t.Fatal("scrubs:", len(l.get(sub)), len(l.get(root)), len(l.get(base)))
	}
	if n := len(l.get(sub)[0]); n < 12+scrubMargin {
		t.Fatal("sub scrub too small:", n)
	}
}

// exFAT (libexfat) S9: the folder's last entry stays live (a pin) until the scrub has
// run, so trailing clusters with old names are not freed first; the pin is then removed.
func TestShredPathsPinsFolderEnd(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	for i := 0; i < 20; i++ {
		p := filepath.Join(dir, "zznameS9f"+randomName()+".txt")
		os.WriteFile(p, []byte("x"), 0o600)
		paths = append(paths, p)
	}
	extra := -1
	scrubHook = func(d string, names []string) {
		ents, _ := os.ReadDir(d)
		extra = len(ents) - len(names)
	}
	t.Cleanup(func() { scrubHook = nil })
	if _, err := ShredPaths(t.Context(), paths, nil); err != nil {
		t.Fatal(err)
	}
	if extra != 1 {
		t.Fatal("entries besides the dummies during the scrub (want the pin):", extra)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("left behind:", ents)
	}
}

// NTFS S9: dummy names spread over the sort order, not only before and after real names.
func TestScrubNamesSpread(t *testing.T) {
	mid := 0
	for i := 0; i < 400; i++ {
		n := scrubNameLen(i, 30)
		if runeLen(n) != 30 {
			t.Fatal("length", n)
		}
		if n[0] != '!' && n[0] != '~' {
			mid++
		}
	}
	if mid < 150 {
		t.Fatal("too few names in the middle of the sort order:", mid)
	}
}
