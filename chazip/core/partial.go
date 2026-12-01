package core

// The pending-wipe list of half-written extraction folders.
//
// «Ξεκλείδωμα σε φάκελο» writes into a hidden «.<dest>.partial-<random>» folder and moves
// it into place only when the whole archive was verified; a failed or cancelled run
// shreds it. If Zzip is stopped in the middle (Windows shutting down, a crash, a power
// cut) that folder holds plaintext nobody tracks. Each one is therefore recorded in this
// DPAPI-sealed list BEFORE anything is written into it and removed only after it was
// moved into place or shredded. At the next start every folder still listed (and only
// those: nothing is ever matched by name alone) is shredded, with a notice.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

// PartialDir is one recorded extraction folder.
type PartialDir struct {
	Path  string    `json:"path"`
	Added time.Time `json:"added"`
}

// PartialList is the sealed list of extraction folders being written.
type PartialList struct {
	mu   sync.Mutex
	path string
	prot JournalProtector
	dirs []PartialDir
}

type partialFile struct {
	Version int          `json:"version"`
	Dirs    []PartialDir `json:"dirs"`
}

// OpenPartialList loads the list at path (missing: empty). A list that cannot be read
// is reported and left as it is (nothing is shredded because of it).
func OpenPartialList(path string, prot JournalProtector) (*PartialList, error) {
	l := &PartialList{path: path, prot: prot}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	plain, err := prot.Unprotect(b)
	if err != nil {
		return l, fmt.Errorf("%s: %w", msg("η λίστα μισοτελειωμένων εξαγωγών δεν διαβάζεται"), err)
	}
	defer clear(plain)
	var j partialFile
	if err := json.Unmarshal(plain, &j); err != nil || j.Version != 1 {
		return l, errors.New("η λίστα μισοτελειωμένων εξαγωγών είναι κατεστραμμένη")
	}
	l.dirs = j.Dirs
	return l, nil
}

// save writes the list atomically (removes it when empty). Caller holds mu.
func (l *PartialList) save() error {
	if len(l.dirs) == 0 {
		if err := os.Remove(l.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	plain, err := json.Marshal(partialFile{Version: 1, Dirs: l.dirs})
	if err != nil {
		return err
	}
	sealed, err := l.prot.Protect(plain)
	clear(plain)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(l.path), ".partial-list-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(sealed)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, l.path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func (l *PartialList) add(p string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dirs = append(l.dirs, PartialDir{Path: p, Added: time.Now()})
	if err := l.save(); err != nil {
		l.dirs = l.dirs[:len(l.dirs)-1]
		return err
	}
	return nil
}

// remove forgets p. When the list cannot be written (a full disk, the folder gone), the
// entry is put BACK in memory: what is in memory is then still what is on the disk, so
// the next run tries again. Dropping it from memory alone left the entry on the disk
// with nothing to ever clear it, and the file only grew.
func (l *PartialList) remove(p string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := make([]PartialDir, 0, len(l.dirs))
	for _, d := range l.dirs {
		if !samePath(d.Path, p) {
			keep = append(keep, d)
		}
	}
	if len(keep) == len(l.dirs) {
		return nil
	}
	old := l.dirs
	l.dirs = keep
	if err := l.save(); err != nil {
		l.dirs = old
		return fmt.Errorf("%s: %w", msg("η λίστα μισοτελειωμένων εξαγωγών δεν ενημερώθηκε"), err)
	}
	return nil
}

// Pending: the recorded folders.
func (l *PartialList) Pending() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, d := range l.dirs {
		out = append(out, d.Path)
	}
	return out
}

// partialName: the hidden name Extract gives its folder: «.<name>.partial-<random>».
var partialName = regexp.MustCompile(`^\..+\.partial-[0-9a-f]+$`)

// isPartialDir: p is still one of our folders: the name Extract gives it, a real folder
// (never a link or junction: shredding follows nothing).
func isPartialDir(p string) (exists, ours bool) {
	st, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false
	}
	if err != nil {
		return true, false
	}
	return true, st.Mode().Type() == fs.ModeDir && partialName.MatchString(filepath.Base(p))
}

// WipeLeftovers shreds every listed folder that is still there: wiped are those
// destroyed, kept those left (not one of our folders any more, or the shredding did not
// finish: retried at the next start). Folders already gone are just forgotten. err: the
// list itself could not be written (a full disk); the folders were still shredded and
// the entries stay listed for the next start.
func (l *PartialList) WipeLeftovers() (wiped, kept []string, err error) {
	var errs []error
	forget := func(p string) {
		if e := l.remove(p); e != nil {
			errs = append(errs, e)
		}
	}
	for _, p := range l.Pending() {
		exists, ours := isPartialDir(p)
		switch {
		case !exists:
			forget(p)
		case !ours:
			forget(p) // never touched: a listed path that is not our folder any more
			kept = append(kept, p)
		default:
			shredTree(p)
			if ex, _ := isPartialDir(p); ex {
				kept = append(kept, p)
				continue
			}
			forget(p)
			wiped = append(wiped, p)
		}
	}
	return wiped, kept, errors.Join(errs...)
}

// PlainDirPattern is the os.MkdirTemp pattern for a folder Zzip is about to fill with
// plaintext of its own (the printable key backup: the identity key as text and as a QR
// picture). It gives the folder the same name Extract gives its half-written ones, which
// is what NotePlainDir and the start-up cleanup accept.
func PlainDirPattern(name string) string { return "." + name + ".partial-" }

// NotePlainDir records such a folder in the same sealed list as the half-written
// extraction folders, so the next start shreds it if Zzip is stopped (a crash, a power
// cut, Windows shutting down) before its own cleanup runs. Only a folder with the name
// PlainDirPattern gives is accepted: the cleanup shreds nothing else.
func NotePlainDir(p string) error {
	if !partialName.MatchString(filepath.Base(p)) {
		return errors.New(msgf("%s: δεν έχει όνομα προσωρινού φακέλου του Zzip", filepath.Base(p)))
	}
	l := partials.Load()
	if l == nil {
		return nil // no list (tests): nothing to record in
	}
	return l.add(p)
}

// ForgetPlainDir forgets a folder recorded with NotePlainDir. A folder still on the disk
// stays listed (the next start shreds it).
func ForgetPlainDir(p string) error { return donePartial(p) }

var partials atomic.Pointer[PartialList]

// SetPartialList makes Extract record its folders in l (nil: not recorded, tests).
func SetPartialList(l *PartialList) { partials.Store(l) }

// notePartial records an extraction folder before anything is written into it.
func notePartial(p string) error {
	if l := partials.Load(); l != nil {
		if err := l.add(p); err != nil {
			return fmt.Errorf("%s (%w)%s", msg("δεν καταγράφηκε ο προσωρινός φάκελος εξαγωγής"), err, msg("· η εξαγωγή δεν έγινε"))
		}
	}
	return nil
}

// donePartial forgets an extraction folder once it was moved into place or destroyed.
// A folder still there (the shredding failed) stays listed for the next start. The error
// (the list could not be written) only means the entry is still listed: the next start
// sees the folder is gone and forgets it then.
func donePartial(p string) error {
	l := partials.Load()
	if l == nil {
		return nil
	}
	if ex, ours := isPartialDir(p); ex && ours {
		return nil
	}
	return l.remove(p)
}
