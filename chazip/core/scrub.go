package core

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Name scrubbing: deleting a file only marks its entry in the folder index as free; the
// old name stays there (NTFS $I30 slack, FAT/exFAT deleted entries, ext4 directory
// blocks) until something overwrites it. ScrubDirNames fills those places with long
// random names and deletes them again.

var (
	scrubMin = 24   // dummy names at least
	scrubMax = 4096 // and at most, per folder
)

// scrubName: a random name ending in .tmp (cloud sync clients skip these short-lived
// files). Two things vary from one name to the next:
//   - the order: scrubName alternates between names sorting before every real name
//     ("!…") and after every real name ("~$…"); ScrubDirNames keeps one in four of
//     each, so a sorted index (NTFS B-tree) is rewritten both in front of and behind
//     the slot of the deleted entry (random names alone left the old name behind in
//     tests), and gives the rest a random first letter or digit, so the nodes in
//     between are rewritten too (without them, names from the middle of a big folder
//     stayed in tests);
//   - the length: 15, 30, … 255 characters, i.e. every size of exFAT entry set (and of
//     FAT long-name sets), because a deleted entry's hole is only reused by a set that
//     fits it (only long names left a deleted exFAT entry untouched in tests).
func scrubName(i int) string {
	n := 15 * (1 + i%17) // 15 … 255
	if i%2 == 0 {
		return "!" + randomNameLen(n-1-len(scrubMark)) + scrubMark
	}
	return "~$" + randomNameLen(n-2-len(scrubMark)) + scrubMark
}

// scrubMark ends every dummy name (random hex never contains '~'), so dummies left by a
// process that was killed during a scrub are recognised and removed (IsScrubDummy,
// CleanScrubDummies). A suffix, not a prefix: the first character must vary to spread
// the dummies over the whole sorted index.
const scrubMark = "~z.tmp"

// IsScrubDummy reports whether name is one of the dummy names of a scrub: "!", "~$" or
// one letter/digit, then only lower-case hex, then scrubMark.
func IsScrubDummy(name string) bool {
	if !strings.HasSuffix(name, scrubMark) || len(name) <= len(scrubMark) {
		return false
	}
	mid := strings.TrimSuffix(name, scrubMark)
	switch {
	case strings.HasPrefix(mid, "~$"):
		mid = mid[2:]
	case mid[0] == '!' || mid[0] >= '0' && mid[0] <= '9' || mid[0] >= 'a' && mid[0] <= 'z':
		mid = mid[1:]
	default:
		return false
	}
	for i := 0; i < len(mid); i++ {
		if c := mid[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// CleanScrubDummies removes the empty dummy files of interrupted scrubs in dir (and
// below it, if deep), never following links and never going into skip (e.g. a vault).
// Only empty regular files with a dummy name are removed. It returns how many.
func CleanScrubDummies(dir string, deep bool, skip func(path string) bool) int {
	n := 0
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() && p != dir {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != dir && (!deep || (skip != nil && skip(p)) || d.Type()&fs.ModeSymlink != 0) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !IsScrubDummy(d.Name()) {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.Size() == 0 && os.Remove(p) == nil {
			n++
		}
		return nil
	})
	return n
}

// Names deleted by this process, per folder, until the folder is scrubbed: their count
// sizes the scrub and their lengths shape it (exFAT/FAT reuse a deleted entry's hole only
// for a name needing the same number of directory entries). A folder nobody scrubs
// explicitly (e.g. the parent of folders removed one by one) is scrubbed once, about a
// second after its last deletion (FlushPendingScrubs).
var (
	scrubMu      sync.Mutex
	scrubPending = map[string][]int{} // folder -> lengths of the names deleted there
	scrubTimer   *time.Timer
	scrubDelay   = time.Second
	scrubMargin  = 8
	scrubHook    func(dir string, names []string) // tests: the dummy names of each scrub
)

func scrubKey(dir string) string {
	d := filepath.Clean(dir)
	if runtime.GOOS == "windows" {
		d = strings.ToLower(d)
	}
	return d
}

// noteDeleted records names (their lengths in characters) deleted in dir.
func noteDeleted(dir string, lens ...int) {
	scrubMu.Lock()
	defer scrubMu.Unlock()
	k := scrubKey(dir)
	if l := scrubPending[k]; len(l) < scrubMax {
		scrubPending[k] = append(l, lens...)
	}
	if scrubTimer == nil {
		scrubTimer = time.AfterFunc(scrubDelay, FlushPendingScrubs)
	} else {
		scrubTimer.Reset(scrubDelay)
	}
}

func takeDeleted(dir string) ([]int, bool) {
	scrubMu.Lock()
	defer scrubMu.Unlock()
	k := scrubKey(dir)
	l, ok := scrubPending[k]
	delete(scrubPending, k)
	return l, ok
}

// FlushPendingScrubs scrubs, now, every folder with names deleted by this process that
// was not scrubbed yet (normally done by a timer about a second after the last deletion;
// call it before the process ends).
func FlushPendingScrubs() {
	scrubMu.Lock()
	dirs := make([]string, 0, len(scrubPending))
	for d := range scrubPending {
		dirs = append(dirs, d)
	}
	scrubMu.Unlock()
	ScrubDirNames(dirs)
}

// runeLen: a name's length in characters.
func runeLen(name string) int { return len([]rune(name)) }

// scrubNameLen: like scrubName, but exactly n characters long (at least 8).
func scrubNameLen(i, n int) string {
	n = min(max(n, 8), 255)
	switch i % 4 {
	case 0:
		return "!" + randomNameLen(n-1-len(scrubMark)) + scrubMark
	case 1:
		return "~$" + randomNameLen(n-2-len(scrubMark)) + scrubMark
	}
	// spread over the whole sorted index: NTFS keeps stale entries in the free part of
	// each B-tree node, rewritten only by names that sort into that node
	const first = "0123456789abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 1)
	rand.Read(b)
	return string(first[int(b[0])%len(first)]) + randomNameLen(n-1-len(scrubMark)) + scrubMark
}

// ScrubDirNames overwrites the leftover names in each folder's index: it creates empty
// files with random names, flushes the folder, and deletes them. How many: the names
// deleted there by this process plus a margin, at least 2 × the folder's entries, one per
// 64 bytes of the folder's own allocated size, and at least 24 (at most 4096). Their lengths: first one exactly as long as each deleted name
// (so it fits that name's hole, see noteDeleted), then every length up to 255 characters
// (see scrubName). Best effort; links and missing folders are skipped, each folder only
// once. (A folder that no longer exists is skipped: scrub before removing, see
// RemoveEmptyDir.)
func ScrubDirNames(dirs []string) {
	done := map[string]bool{}
	for _, d := range dirs {
		d = filepath.Clean(d)
		if d == "" || done[scrubKey(d)] {
			continue
		}
		done[scrubKey(d)] = true
		deleted, _ := takeDeleted(d)
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || linkLike(fi) {
			continue
		}
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		// the folder's own size counts too: a folder about to be removed frees its whole
		// index (NTFS index blocks, exFAT/FAT/ext4 directory clusters) with every old
		// entry in it, so all of it must be rewritten first (~1 dummy per 64 bytes)
		dirBytes := dirIndexBytes(d, fi)
		n := min(max(scrubMin, 2*len(ents), len(deleted)+scrubMargin, int(min(dirBytes/64, int64(scrubMax)))), scrubMax)
		var made []string
		var release []func()
		for i := 0; i < n; i++ {
			name := scrubName(i)
			switch {
			case i < len(deleted):
				name = scrubNameLen(i, deleted[i])
			case i%4 >= 2:
				name = scrubNameLen(i, runeLen(name)) // same length, middle of the order
			}
			p := filepath.Join(d, name)
			rel, err := scrubCreate(p) // Windows: delete-on-close, gone even if Zzip is killed
			if errors.Is(err, fs.ErrExist) {
				continue // a short random name taken by chance
			}
			if err != nil {
				break // full, read-only, or names that long are not allowed here
			}
			made = append(made, p)
			release = append(release, rel)
		}
		syncDir(d)
		if scrubHook != nil {
			scrubHook(d, made)
		}
		for _, rel := range release {
			rel()
		}
		syncDir(d)
	}
}

// dirIndexBytes is the size of a folder's index: its reported size or the space
// allocated to it, whichever is larger.
func dirIndexBytes(d string, fi fs.FileInfo) int64 {
	n := fi.Size()
	if f, err := os.Open(d); err == nil {
		if st, err := f.Stat(); err == nil {
			n = max(n, allocSize(f, st))
		}
		f.Close()
	}
	return n
}

// pinDirEnd keeps an empty dummy file at the end of dir's index until the returned func
// is called. It fills the free entries with dummies (one per 64 bytes of index is more
// than the free entries can hold, so the last one lands past them) and keeps only the
// last. exFAT under FUSE (libexfat) frees a folder's trailing clusters as soon as they
// hold only deleted entries, old names included, where no scrub can reach them; with
// the pin the last cluster stays in the folder until the scrub has overwritten it.
func pinDirEnd(dir string) func() {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || linkLike(fi) {
		return func() {}
	}
	n := min(int(dirIndexBytes(dir, fi)/64)+1, scrubMax)
	var release []func()
	for i := 0; i < n; i++ {
		rel, err := scrubCreate(filepath.Join(dir, scrubNameLen(i, 12)))
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			break
		}
		release = append(release, rel)
	}
	if len(release) == 0 {
		return func() {}
	}
	last := release[len(release)-1]
	for _, rel := range release[:len(release)-1] {
		rel()
	}
	return func() {
		last()
		syncDir(dir)
	}
}
