package core

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// A folder walk and the shredding of what it found are apart in time (the wipe asks
// first, then works in batches), and the folders on the way may be writable by others
// (a shared folder). Opening a file "without following links" protects only its own
// name: a folder above it, swapped for a link or junction after the walk, would send the
// overwrite to another file with the same name somewhere else. So the walk records each
// file's identity (ShredTarget: volume serial + file index on Windows, device + inode
// elsewhere, and the path the system resolves it to), and the shred destroys only that
// exact file: it refuses when a folder between the walked folder and the file is now a
// link or junction, and when the file it opened exclusively is not the recorded one
// (other identity, or another real path, compared case-insensitively on Windows).

// errShredSwapped: the file, or a folder on its way, is not what the walk found. It is
// reported only when nothing at all was written to the file (see errShredNameKept).
var errShredSwapped = errors.New("το αρχείο ή ένας φάκελος στη διαδρομή του άλλαξε μετά τον έλεγχο (π.χ. έγινε σύνδεσμος ή junction): δεν πειράχτηκε")

// ErrShredSwapped is errShredSwapped, for callers that report it apart.
var ErrShredSwapped = errShredSwapped

// errShredNameKept: the file was already worked on (overwritten, or only its times
// changed when it could not be overwritten: see ShredInfo.Overwritten) when a folder on
// its way changed, so its name was left in place rather than removed through the
// changed path.
var errShredNameKept = errors.New("ένας φάκελος στη διαδρομή του άλλαξε την ώρα της διαγραφής (π.χ. έγινε σύνδεσμος ή junction): το αρχείο επεξεργάστηκε, αλλά το όνομά του δεν σβήστηκε")

// ErrShredNameKept is errShredNameKept, for callers that report it apart.
var ErrShredNameKept = errShredNameKept

// errNoIdentity: the file system does not tell which file this exactly is, so it cannot
// be checked right before it is destroyed: it is not touched at all.
var errNoIdentity = errors.New("ο δίσκος δεν δίνει την ταυτότητα του αρχείου (ποιο ακριβώς είναι και πού βρίσκεται), οπότε δεν μπορεί να ελεγχθεί πριν σβηστεί: για ασφάλεια δεν πειράχτηκε")

// ErrShredNoIdentity is errNoIdentity, for callers that report it apart.
var ErrShredNoIdentity = errNoIdentity

// ShredTarget is a file found by a walk, as it was found.
type ShredTarget struct {
	Path  string
	Root  string   // the walked folder: it and every folder below it on the way must still be real folders ("" = none checked)
	ID    string   // volume serial + file index (Windows) / device + inode
	Final string   // the path the system resolved it to at the walk
	err   error    // why it could not be recorded (ShredPaths): reported, never touched
	real  realRoot // Root's real path when the file was recorded
}

// realRoot is the real path of a walked folder (realDir): dos is the usual form
// (C:\x on Windows, /x elsewhere), nt the NT form (\Device\...) on Windows; "" for a
// form that could not be read.
type realRoot struct{ dos, nt string }

// holds: final, a file's real path (fileIdentity), is exactly the folder's real path
// joined with rel, the file's path relative to the walked folder. NT paths are compared
// with NT paths only.
func (r realRoot) holds(final, rel string) bool {
	base := r.dos
	if isNTPath(final) {
		base = r.nt
	}
	return base != "" && samePath(filepath.Clean(final), filepath.Join(base, rel))
}

// ShredRoot is a folder about to be walked, with its real path taken once, before the
// walk: every file the walk records (Target) must really be below that real folder, at
// the same relative path. A folder on the way that is a link or junction when the file
// is recorded (also one swapped in during the walk) makes the real path differ, and
// the file is refused (errShredSwapped).
type ShredRoot struct {
	root string
	real realRoot
	err  error
}

// NewShredRoot takes the real path of root ("" for files picked by themselves: no
// folder is checked).
func NewShredRoot(root string) *ShredRoot {
	if root == "" {
		return &ShredRoot{}
	}
	r := &ShredRoot{root: filepath.Clean(root)}
	r.real, r.err = realDir(r.root)
	return r
}

// Target records the identity of path, found by the walk of r. A link is identified as
// itself, never its target.
func (r *ShredRoot) Target(path string) (ShredTarget, error) {
	id, final, err := identifyPath(path)
	if err != nil {
		return ShredTarget{}, err
	}
	if r.root != "" {
		if r.err != nil {
			return ShredTarget{}, r.err
		}
		rel, err := filepath.Rel(r.root, filepath.Clean(path))
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return ShredTarget{}, errShredSwapped // not below the walked folder
		}
		if !r.real.holds(final, rel) {
			return ShredTarget{}, errShredSwapped
		}
	}
	return ShredTarget{Path: path, Root: r.root, ID: id, Final: final, real: r.real}, nil
}

// Record is Target for a list given to ShredTargets as it is: a file that cannot be
// recorded is kept in the list with its error, reported in its place by ShredTargets
// and never touched.
func (r *ShredRoot) Record(path string) ShredTarget {
	t, err := r.Target(path)
	if err != nil {
		return ShredTarget{Path: path, Root: r.root, err: err}
	}
	return t
}

// RecordInFolders records files listed from their own folders (a folder's listing, or
// files picked one by one): each with Root its own folder, whose real path is taken once
// per folder. A file reached through a link or junction higher up (a profile moved to
// another disk, C:\Users\X → D:\Users\X) is fine; one whose own folder is a link, or
// changes into one later, is refused.
func RecordInFolders(paths []string) []ShredTarget {
	roots := map[string]*ShredRoot{}
	out := make([]ShredTarget, 0, len(paths))
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			out = append(out, NewShredRoot("").Record(p))
			continue
		}
		d := filepath.Dir(filepath.Clean(p))
		r := roots[d]
		if r == nil {
			r = NewShredRoot(d)
			roots[d] = r
		}
		out = append(out, r.Record(p))
	}
	return out
}

// NewShredTarget records the identity of path, found by a walk of root ("" for a file
// picked by itself): NewShredRoot(root).Target(path). A walk of many files takes the
// root's real path once (NewShredRoot) instead.
func NewShredTarget(root, path string) (ShredTarget, error) {
	return NewShredRoot(root).Target(path)
}

// parentsOK: every folder from the file's own up to Root is still there, a real folder
// and not a link, junction or mount point. Root itself may be one if it still leads to
// the real folder recorded by the walk. On Windows every name-surrogate reparse point
// is reported as not a folder; other reparse points, such as cloud folders, are skipped
// by the walks and caught by the real-path check.
func (t ShredTarget) parentsOK() bool {
	if t.Root == "" {
		return true
	}
	d := filepath.Dir(filepath.Clean(t.Path))
	if !samePath(d, t.Root) && !under(t.Root, d) {
		return false
	}
	for {
		fi, err := os.Lstat(d)
		if err != nil {
			return false
		}
		if samePath(d, t.Root) {
			// the walked folder itself may be a link or junction (a Downloads folder moved
			// to another disk), as long as it still leads to the real folder the walk saw
			return fi.IsDir() && fi.Mode()&fs.ModeSymlink == 0 || t.real != (realRoot{}) && t.rootStill()
		}
		if !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
			return false
		}
		up := filepath.Dir(d)
		if up == d {
			return false
		}
		d = up
	}
}

// rootStill: Root still resolves to the real path recorded with the file.
func (t ShredTarget) rootStill() bool {
	r, err := realDir(t.Root)
	return err == nil && (r.dos != "" && samePath(r.dos, t.real.dos) || r.nt != "" && samePath(r.nt, t.real.nt))
}

// is: the open file f is exactly the recorded one (same identity, same real path).
func (t ShredTarget) is(f *os.File) bool {
	id, final, err := fileIdentity(f)
	return err == nil && t.ID != "" && id == t.ID && samePath(filepath.Clean(final), filepath.Clean(t.Final))
}

// shredTargetNoScrub is shredNoScrub for a recorded file: nothing is touched (not even
// its read-only attribute) unless it is still the file the walk found.
func shredTargetNoScrub(t ShredTarget) (ShredInfo, error) {
	if !t.parentsOK() {
		return ShredInfo{}, errShredSwapped
	}
	st, err := os.Lstat(t.Path)
	if err != nil {
		return ShredInfo{}, err
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return ShredInfo{}, deleteTarget(t) // the link itself, checked by its handle
	}
	if st.IsDir() {
		return ShredInfo{}, errors.New("είναι φάκελος")
	}
	f, err := openExclusive(t.Path)
	if err != nil && clearReadOnly(t) == nil { // read-only: cleared through a checked handle
		f, err = openExclusive(t.Path)
	}
	if err != nil {
		return ShredInfo{}, err // usually: the file is open in another program
	}
	if !t.is(f) {
		f.Close()
		return ShredInfo{}, errShredSwapped
	}
	return shredOpenEx(f, t.Path)
}

// ShredTargets is ShredPaths for files recorded by a walk (NewShredTarget): each is
// destroyed only if it is still exactly the recorded file (see ShredTarget).
func ShredTargets(ctx context.Context, targets []ShredTarget, prog Progress) ([]ShredOutcome, error) {
	var total, done int64
	for _, t := range targets {
		if fi, err := os.Lstat(t.Path); err == nil {
			total += fi.Size()
		}
	}
	var out []ShredOutcome
	var dirs []string
	pins := map[string]func(){} // per folder, removed after its scrub (see pinDirEnd)
	defer func() {
		ScrubDirNames(dirs)
		for _, unpin := range pins {
			unpin()
		}
	}()
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		var size int64
		if fi, err := os.Lstat(t.Path); err == nil {
			size = fi.Size()
		}
		var info ShredInfo
		err := errShredSwapped
		switch {
		case t.err != nil:
			err = t.err // never identified: never touched
		case t.parentsOK(): // never pins (creates files in) a folder reached through a link
			if d := filepath.Dir(t.Path); pins[scrubKey(d)] == nil {
				pins[scrubKey(d)] = pinDirEnd(d)
			}
			info, err = shredTargetNoScrub(t)
		}
		out = append(out, ShredOutcome{Path: t.Path, ShredInfo: info, Err: err})
		if err == nil {
			dirs = append(dirs, filepath.Dir(t.Path))
		}
		done += size
		if prog != nil {
			prog(done, total)
		}
	}
	return out, nil
}

// RemoveWalkedDir is RemoveEmptyDir for a folder found by a walk of root: refused when
// it, or a folder between it and root, is now a link or junction.
func RemoveWalkedDir(root, dir string) bool {
	if !(ShredTarget{Path: filepath.Join(dir, "x"), Root: root}).parentsOK() {
		return false
	}
	return RemoveEmptyDir(dir)
}
