package core

// One writer at a time per archive, and a memory of Zzip's own rewrites.
//
// Every rewrite of an existing .zzip (viewer saves, LibreOffice write-back, the session's
// relock write-back, temporary copies locked back) holds the archive's lock from the
// moment it opens and checks the archive until the new file has replaced it. Two saves
// of one archive can no longer both pass the HeaderID check and the last rename win.
//
// The lineage remembers, for each archive version Zzip itself wrote in this run, the
// version it replaced and the entries it changed. A save that started from an older
// version is accepted only when every version since then was written by Zzip and changed
// OTHER entries: a second window of the same entry is refused (ErrEntrySavedElsewhere),
// and any version Zzip did not write itself (a swapped archive) still is ErrArchiveSwapped.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// ArchiveKey names an archive for the per-archive lock: the cleaned absolute path,
// case-insensitive on Windows (where C:\A.zzip and c:\a.ZZIP are the same file).
func ArchiveKey(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

var (
	archLocksMu sync.Mutex
	archLocks   = map[string]*archLock{}
)

type archLock struct {
	mu   sync.Mutex
	refs int
}

// lockArchive takes the archive's writer lock; the returned func releases it.
func lockArchive(p string) func() {
	k := ArchiveKey(p)
	archLocksMu.Lock()
	l := archLocks[k]
	if l == nil {
		l = &archLock{}
		archLocks[k] = l
	}
	l.refs++
	archLocksMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		archLocksMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(archLocks, k)
		}
		archLocksMu.Unlock()
	}
}

// ErrEntrySavedElsewhere: the same entry was saved meanwhile from another window of Zzip.
// It is an ErrArchiveSwapped (errors.Is), so every caller that keeps the text open for
// a swapped archive does so here too.
type ErrEntrySavedElsewhere struct{ Name string }

func (e *ErrEntrySavedElsewhere) Error() string {
	return msgf("το «%s» αποθηκεύτηκε στο μεταξύ από άλλο παράθυρο του Zzip· οι αλλαγές αυτού του παραθύρου ΔΕΝ γράφτηκαν, για να μη σβηστούν εκείνες. "+
		"Το κείμενο μένει ανοιχτό: αντίγραψέ το και πρόσθεσέ το στο άλλο παράθυρο", filepath.Base(e.Name))
}

func (e *ErrEntrySavedElsewhere) Is(target error) bool { return target == ErrArchiveSwapped }

// lineage: archive key → new HeaderID (hex) → the step that wrote it.
type idStep struct {
	prev    []byte
	entries map[[32]byte]bool // hashes of the entry names (entryTag); nil: every entry
}

// entryTag: the lineage keeps a hash of each entry name, never the name itself.
func entryTag(e string) [32]byte { return sha256.Sum256([]byte(strings.TrimSuffix(e, "/"))) }

const maxLineage = 512 // per archive; the oldest steps are forgotten first

var (
	lineageMu sync.Mutex
	lineage   = map[string]map[string]idStep{}
	lineageQ  = map[string][]string{} // insertion order, for the bound
)

// noteRewrite records that Zzip replaced version prev of archive with version next,
// changing entries (nil: unknown, treated as every entry). Called under lockArchive.
func noteRewrite(archive string, prev, next []byte, entries []string) {
	if len(prev) == 0 || len(next) == 0 {
		return
	}
	var m map[[32]byte]bool
	if entries != nil {
		m = map[[32]byte]bool{}
		for _, e := range entries {
			m[entryTag(e)] = true
		}
	}
	k := ArchiveKey(archive)
	lineageMu.Lock()
	defer lineageMu.Unlock()
	if lineage[k] == nil {
		lineage[k] = map[string]idStep{}
	}
	h := hex.EncodeToString(next)
	lineage[k][h] = idStep{prev: append([]byte{}, prev...), entries: m}
	q := append(lineageQ[k], h)
	for len(q) > maxLineage {
		delete(lineage[k], q[0])
		q = q[1:]
	}
	lineageQ[k] = q
}

// checkLineage: may a save of entries that started from version want go into the
// archive whose version is now cur? nil want: no check (Replace). Called under lockArchive.
func checkLineage(archive string, cur, want []byte, entries []string) error {
	if want == nil || bytes.Equal(cur, want) {
		return nil
	}
	k := ArchiveKey(archive)
	lineageMu.Lock()
	defer lineageMu.Unlock()
	id := cur
	for i := 0; i <= maxLineage; i++ {
		st, ok := lineage[k][hex.EncodeToString(id)]
		if !ok {
			return ErrArchiveSwapped // a version Zzip did not write in this run
		}
		for _, e := range entries {
			if st.entries == nil || st.entries[entryTag(e)] {
				return &ErrEntrySavedElsewhere{Name: e}
			}
		}
		if bytes.Equal(st.prev, want) {
			return nil
		}
		id = st.prev
	}
	return ErrArchiveSwapped
}

// fileHeaderID is the HeaderID of the archive file at path (the temporary new archive,
// before it replaces the old one).
func fileHeaderID(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h, err := readHeader(bufio.NewReader(f))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(h.raw)
	return sum[:], nil
}
