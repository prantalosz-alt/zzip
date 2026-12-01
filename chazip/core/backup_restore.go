package core

// Restore from a snapshot: everything, folders or files, to the original place or to a
// chosen folder, never overwriting silently; every file's hash is checked before it
// takes its place. And reading one file into memory (the viewers), never to the disk.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// What a restore does when the file is already there.
const (
	RestoreSkip     = iota // «Παράλειψη»
	RestoreReplace         // «Αντικατάσταση»
	RestoreKeepBoth        // «Κράτα και τα δύο (2)»
)

// BackupSel selects a source (Path "") or a file / folder in it.
type BackupSel struct {
	Root int
	Path string
}

// BackupRestoreOptions are the inputs of a restore.
type BackupRestoreOptions struct {
	Select   []BackupSel // empty: everything
	ToDir    string      // "": the original place; else <ToDir>\<source label>\…
	Conflict int
}

// BackupRestoreFailure is a file that was not restored.
type BackupRestoreFailure struct {
	Path string // where it should have gone
	Err  error
}

// BackupRestoreReport is the result.
type BackupRestoreReport struct {
	Files, Dirs        int
	Bytes              int64
	Skipped, Replaced  int
	Renamed            int // «Κράτα και τα δύο»
	Failed             []BackupRestoreFailure
	Verified           int // files whose hash matched
	FirstRenamedTarget string
}

// Selected: e is inside the selection.
func (o *BackupRestoreOptions) selected(e *BackupEntry) bool {
	if len(o.Select) == 0 {
		return true
	}
	for _, s := range o.Select {
		if s.Root != e.Root {
			continue
		}
		if s.Path == "" || s.Path == e.Path || strings.HasPrefix(e.Path, s.Path+"/") {
			return true
		}
	}
	return false
}

// bkSafeName: one path element that is safe on Windows: no drive, stream or bad
// character, no trailing dot or space, and no device name (isReservedWin: CON, CONIN$,
// CONOUT$, COM1-9/COM¹²³, LPT…, also with an extension or with spaces before it).
func bkSafeName(s string) bool {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `<>:"|?*\/`) || strings.TrimRight(s, ". ") != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 {
			return false
		}
	}
	return !isReservedWin(s)
}

// labelDir: a source label as a folder name.
func labelDir(l string) string {
	var b strings.Builder
	for _, r := range l {
		if strings.ContainsRune(`<>:"|?*\/`, r) || r < 0x20 {
			r = '_'
		}
		b.WriteRune(r)
	}
	s := strings.TrimRight(strings.TrimSpace(b.String()), ". ")
	if !bkSafeName(s) {
		s = "Αντίγραφο"
	}
	return s
}

// restoreLabels: the folder of each source under a chosen folder: its label, and two
// sources with the same label (two folders named «Projects») get «Projects (2)», … so
// they never merge.
func restoreLabels(s *BackupSnapshot) []string {
	out := make([]string, len(s.Roots))
	used := map[string]bool{}
	for i, rt := range s.Roots {
		base := labelDir(rt.Label)
		name := base
		for n := 2; used[strings.ToLower(name)]; n++ {
			name = fmt.Sprintf("%s (%d)", base, n)
		}
		used[strings.ToLower(name)] = true
		out[i] = name
	}
	return out
}

// restorePlace: the folder a restore writes under (never checked: the source folder
// or the folder the user chose) and the path elements below it, every one of which
// must be a real folder, not a link, when it is written into.
func restorePlace(s *BackupSnapshot, e *BackupEntry, toDir string) (string, []string, error) {
	if e.Root < 0 || e.Root >= len(s.Roots) || !bkValidRel(e.Path) {
		return "", nil, errBKIndex
	}
	parts := strings.Split(e.Path, "/")
	for _, part := range parts {
		if runtime.GOOS == "windows" && !bkSafeName(part) {
			return "", nil, errors.New(msgf("μη έγκυρο όνομα «%s»", part))
		}
	}
	base := s.Roots[e.Root].Path
	if toDir != "" {
		base = toDir
		parts = append([]string{restoreLabels(s)[e.Root]}, parts...)
	}
	if !filepath.IsAbs(base) {
		return "", nil, errors.New("ο φάκελος προορισμού δεν είναι πλήρης διαδρομή")
	}
	return filepath.Clean(base), parts, nil
}

var (
	errBKLinkInPath = errors.New("στη διαδρομή υπάρχει σύνδεσμος (junction/symlink)· για ασφάλεια δεν γράφτηκε τίποτα εκεί")
	errBKFileInPath = errors.New("υπάρχει αρχείο με το όνομα του φακέλου")
	errBKParentFail = errors.New("ο φάκελος που το περιέχει δεν επανήλθε")
	errBKAppeared   = errors.New("εμφανίστηκε αρχείο με το ίδιο όνομα στο μεταξύ· δεν αντικαταστάθηκε")
)

// bkSafeDirs walks base\parts[0]\…\parts[n-1] one folder at a time: each one that
// exists must be a real folder (Lstat: a symlink, junction or mount point is refused,
// bkIsLink); with create, a missing one is made (Mkdir, never MkdirAll, which would
// follow a link) and checked again after it was made.
func bkSafeDirs(base string, parts []string, create bool) error {
	if create {
		if err := os.MkdirAll(base, 0o700); err != nil {
			return err
		}
	}
	p := base
	for _, part := range parts {
		p = filepath.Join(p, part)
		info, err := os.Lstat(p)
		if os.IsNotExist(err) && create {
			if err := os.Mkdir(p, 0o700); err != nil && !os.IsExist(err) {
				return err
			}
			info, err = os.Lstat(p)
		}
		if err != nil {
			return err
		}
		if bkIsLink(p, info) {
			return errBKLinkInPath
		}
		if !info.IsDir() {
			return errBKFileInPath
		}
	}
	return nil
}

// bkBeforeRename is a test hook: called right before a restored file takes its place.
var bkBeforeRename func(target string)

// bkAfterCheck is a test hook: called after the last check, right before the rename
// (the window that remains; the check after the rename catches a swap in it).
var bkAfterCheck func(target string)

// heldDir is a folder opened and identified once, so that later a path can be checked
// to still lead to that very folder (same identity, and the folder itself not moved).
// On Windows the handle is open without FILE_SHARE_DELETE, so while it is held the
// folder itself cannot be renamed or deleted (a swap needs a rename first).
type heldDir struct {
	path  string
	f     *os.File
	st    fs.FileInfo
	final string // where the handle is, every link resolved
}

// holdDir opens dir after checking with Lstat that it is a real folder (no link,
// junction or other reparse point) and that the handle is that same folder.
func holdDir(dir string) (*heldDir, error) {
	lst, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !lst.IsDir() || bkIsLink(dir, lst) || linkLike(lst) {
		return nil, errBKLinkInPath
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.IsDir() || !os.SameFile(lst, st) {
		f.Close()
		return nil, errBKLinkInPath
	}
	_, final, err := fileIdentity(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &heldDir{path: dir, f: f, st: st, final: final}, nil
}

func (d *heldDir) Close() { d.f.Close() }

// same: the path still names the held folder (no link there now, same identity) and
// the folder has not been moved (its handle resolves where it did).
func (d *heldDir) same() bool {
	lst, err := os.Lstat(d.path)
	if err != nil || !lst.IsDir() || bkIsLink(d.path, lst) || linkLike(lst) || !os.SameFile(lst, d.st) {
		return false
	}
	_, final, err := fileIdentity(d.f)
	return err == nil && strings.EqualFold(final, d.final)
}

// holds: name (a direct child of the folder) is, by Lstat, the very item want.
func (d *heldDir) holds(name string, want fs.FileInfo) bool {
	st, err := os.Lstat(filepath.Join(d.path, name))
	return err == nil && os.SameFile(st, want)
}

// keepBothName: «name (2).ext», «name (3).ext», … that does not exist yet.
func keepBothName(p string) string {
	dir, file := filepath.Split(p)
	ext := filepath.Ext(file)
	stem := strings.TrimSuffix(file, ext)
	if ext == file { // ".bashrc"
		stem, ext = file, ""
	}
	for i := 2; i < 10000; i++ {
		q := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Lstat(q); os.IsNotExist(err) {
			return q
		}
	}
	return ""
}

// Restore writes the selected entries of s. It holds the repository's readers lock, so
// a prune cannot delete chunks under it. A folder that cannot be restored (or is a link
// on the disk now) takes everything inside it with it: nothing is written through a link.
func (r *BackupRepo) Restore(ctx context.Context, s *BackupSnapshot, opt BackupRestoreOptions, prog Progress) (BackupRestoreReport, error) {
	var rep BackupRestoreReport
	if _, _, _, _, err := r.keys(); err != nil {
		return rep, err
	}
	release, err := r.readLock()
	if err != nil {
		return rep, err
	}
	defer release()
	if s.ID != "" && bkSnapName(s.ID) {
		if _, err := os.Lstat(filepath.Join(r.Dir, bkSnapDir, s.ID+bkSnapExt)); os.IsNotExist(err) {
			return rep, errors.New("Αυτό το αντίγραφο σβήστηκε στο μεταξύ (καθαρισμός παλιών)· άνοιξε ξανά την «Επαναφορά…» και διάλεξε άλλη ημερομηνία")
		}
	}
	if prog == nil {
		prog = func(int64, int64) {}
	}
	var sel []*BackupEntry
	var total int64
	for i := range s.Entries {
		e := &s.Entries[i]
		if opt.selected(e) {
			sel = append(sel, e)
			total += e.Size
		}
	}
	var done int64
	type dirTime struct {
		p string
		e *BackupEntry
	}
	var dirs []dirTime
	failedDirs := map[string]bool{} // root + "\x00" + path of folders that did not come back
	underFailed := func(e *BackupEntry) bool {
		for p := e.Path; ; {
			i := strings.LastIndexByte(p, '/')
			if i < 0 {
				return false
			}
			p = p[:i]
			if failedDirs[fmt.Sprint(e.Root)+"\x00"+p] {
				return true
			}
		}
	}
	fail := func(e *BackupEntry, path string, err error) {
		rep.Failed = append(rep.Failed, BackupRestoreFailure{Path: path, Err: err})
		if e.IsDir() {
			failedDirs[fmt.Sprint(e.Root)+"\x00"+e.Path] = true
		}
	}
	for _, e := range sel {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		base, parts, err := restorePlace(s, e, opt.ToDir)
		if err != nil {
			fail(e, e.Path, err)
			continue
		}
		target := filepath.Join(append([]string{base}, parts...)...)
		if underFailed(e) {
			fail(e, target, errBKParentFail)
			done += e.Size
			continue
		}
		if e.IsDir() {
			if err := bkSafeDirs(base, parts, true); err != nil {
				fail(e, target, err)
				continue
			}
			rep.Dirs++
			dirs = append(dirs, dirTime{target, e})
			continue
		}
		parent := parts[:len(parts)-1]
		if err := bkSafeDirs(base, parent, true); err != nil {
			fail(e, target, err)
			done += e.Size
			continue
		}
		final := target
		replace := false
		if info, err := os.Lstat(target); err == nil {
			switch {
			case opt.Conflict == RestoreKeepBoth:
				if final = keepBothName(target); final == "" {
					fail(e, target, errors.New("δεν βρέθηκε ελεύθερο όνομα"))
					continue
				}
			case opt.Conflict == RestoreReplace && info.Mode().IsRegular() && !bkIsLink(target, info):
				replace = true
			case opt.Conflict == RestoreReplace:
				fail(e, target, errors.New("στη θέση του υπάρχει φάκελος ή σύνδεσμος· δεν αντικαταστάθηκε"))
				continue
			default:
				rep.Skipped++
				done += e.Size
				prog(done, total)
				continue
			}
		}
		recheck := func() error { return bkSafeDirs(base, parent, false) }
		start := done
		err = r.restoreFile(ctx, e, final, replace, recheck, func(n int64) { prog(start+n, total) })
		done = start + e.Size
		prog(done, total)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return rep, err
			}
			fail(e, final, err)
			continue
		}
		rep.Files++
		rep.Verified++
		rep.Bytes += e.Size
		if replace {
			rep.Replaced++
		}
		if final != target {
			rep.Renamed++
			if rep.FirstRenamedTarget == "" {
				rep.FirstRenamedTarget = final
			}
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i].p) > len(dirs[j].p) }) // deepest first
	for _, d := range dirs {
		bkApplyMeta(d.p, d.e)
	}
	return rep, nil
}

// restoreFile writes e to a temp file next to target, checks its hash, checks the folders
// again (recheck: no link swapped in meanwhile), then renames it into place: replacing
// target only if replace, else with a rename that fails if a file appeared meanwhile.
// The folder is opened and identified before the temp file is made in it (heldDir), and
// checked again right before the rename (still that folder, not moved, temp file still
// there) and right after it (the restored file is in that folder under its name). If the
// check after the rename fails, the file is taken back out of wherever it went.
func (r *BackupRepo) restoreFile(ctx context.Context, e *BackupEntry, target string, replace bool, recheck func() error, step func(int64)) error {
	idKey, _, _, _, err := r.keys()
	if err != nil {
		return err
	}
	hd, err := holdDir(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer hd.Close()
	if err := recheck(); err != nil { // the folders above, now that this one is held
		return err
	}
	f, err := os.CreateTemp(hd.path, bkTmpPrefix+"r*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	tst, err := f.Stat()
	if err != nil || !hd.holds(filepath.Base(tmp), tst) || !hd.same() {
		return fail(errBKLinkInPath) // made somewhere else than the folder held
	}
	mac := hmac.New(sha256.New, idKey)
	var n int64
	for _, id := range e.Chunks {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		b, err := r.readChunk(id)
		if err != nil {
			return fail(err)
		}
		mac.Write(b)
		if _, err := f.Write(b); err != nil {
			return fail(err)
		}
		n += int64(len(b))
		step(n)
	}
	if n != e.Size || !hmac.Equal(mac.Sum(nil), e.Hash[:]) {
		return fail(errors.New("ο έλεγχος του αρχείου απέτυχε (δεν είναι ίδιο με αυτό που αποθηκεύτηκε)"))
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if bkBeforeRename != nil {
		bkBeforeRename(target)
	}
	removeTmp := func() {
		if hd.holds(filepath.Base(tmp), tst) { // never a file of the same name elsewhere
			os.Remove(tmp)
		}
	}
	if err := recheck(); err != nil {
		removeTmp() // best effort: a folder swapped for a link keeps the temp file where it was made
		return err
	}
	if !hd.same() || !hd.holds(filepath.Base(tmp), tst) {
		removeTmp()
		return errBKLinkInPath
	}
	if replace {
		if info, err := os.Lstat(target); err == nil && (bkIsLink(target, info) || !info.Mode().IsRegular()) {
			removeTmp()
			return errors.New("στη θέση του υπάρχει πλέον φάκελος ή σύνδεσμος· δεν αντικαταστάθηκε")
		}
		if runtime.GOOS == "windows" { // only Windows refuses to replace a read-only file
			bkMakeWritable(target)
		}
	}
	if bkAfterCheck != nil {
		bkAfterCheck(target)
	}
	if replace {
		err = os.Rename(tmp, target)
	} else {
		err = bkRenameNoReplace(tmp, target)
	}
	if err != nil {
		removeTmp()
		return err
	}
	// After the rename: the file must be in the held folder, under its name, and the way
	// there still free of links. Otherwise the folder (or one above it) was swapped in the
	// instant between the check and the rename: the file is taken back out.
	if recheck() != nil || !hd.same() || !hd.holds(filepath.Base(target), tst) {
		if st, err := os.Lstat(target); err == nil && os.SameFile(st, tst) {
			os.Remove(target) // it went through the link: out of there
		}
		return errBKLinkInPath
	}
	bkApplyMeta(target, e)
	return nil
}

// ErrBKTooBig: the file is too big to view in memory.
var ErrBKTooBig = errors.New("Το αρχείο είναι πολύ μεγάλο για προβολή· επανάφερέ το σε φάκελο")

// ReadEntry reads a file of a snapshot into memory (at most max bytes), verified, under
// the readers lock (no prune meanwhile).
func (r *BackupRepo) ReadEntry(ctx context.Context, e *BackupEntry, max int64) ([]byte, error) {
	if e.IsDir() {
		return nil, errors.New("είναι φάκελος")
	}
	if e.Size > max {
		return nil, ErrBKTooBig
	}
	idKey, _, _, _, err := r.keys()
	if err != nil {
		return nil, err
	}
	release, err := r.readLock()
	if err != nil {
		return nil, err
	}
	defer release()
	out := make([]byte, 0, e.Size)
	mac := hmac.New(sha256.New, idKey)
	for _, id := range e.Chunks {
		if err := ctx.Err(); err != nil {
			clear(out)
			return nil, err
		}
		b, err := r.readChunk(id)
		if err != nil {
			clear(out)
			return nil, err
		}
		if int64(len(out)+len(b)) > max {
			clear(out)
			return nil, ErrBKTooBig
		}
		mac.Write(b)
		out = append(out, b...)
		clear(b)
	}
	if int64(len(out)) != e.Size || !hmac.Equal(mac.Sum(nil), e.Hash[:]) {
		clear(out)
		return nil, errors.New("ο έλεγχος του αρχείου απέτυχε")
	}
	return out, nil
}
