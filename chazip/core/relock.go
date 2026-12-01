package core

// The relock tracker: every file Zzip writes to the disk unlocked during a session
// («Ξεκλείδωμα σε φάκελο», «Εξαγωγή» from the cloud vault) is remembered with where it
// came from and a SHA-256 of what was written. When the session ends each one that is
// still there is shredded if unchanged, written back into its archive (and verified)
// if changed, or locked into a new .zzip next to it if its archive is gone. The list is
// kept in a DPAPI-protected journal so a crash or power cut does not lose it.
// Other plaintext files on the disk are never touched.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
)

// TrackedFile is one file Zzip unlocked onto the disk.
type TrackedFile struct {
	Path      string    `json:"path"`
	Archive   string    `json:"archive"` // the .zzip, or the cloud vault folder
	Entry     string    `json:"entry"`   // its name inside the archive / vault
	Cloud     bool      `json:"cloud,omitempty"`
	ArchiveID []byte    `json:"archiveId,omitempty"` // HeaderID of the archive version it came from
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Added     time.Time `json:"added"`
	// Root is the folder the user chose for the extraction: only files inside it are
	// ever relocked or shredded.
	Root string `json:"root"`
	// FileID (volume + file id) and Final (the path the open file resolved to) are taken
	// when the file is tracked: at relock time the file must still be that same file at
	// that same place (no link swapped into a parent folder meanwhile).
	FileID string `json:"fileId"`
	Final  string `json:"final"`
}

// JournalProtector seals the journal (DPAPI, current user, on Windows).
type JournalProtector interface {
	Protect([]byte) ([]byte, error)
	Unprotect([]byte) ([]byte, error)
}

type dpapiProtector struct{}

func (dpapiProtector) Protect(b []byte) ([]byte, error)   { return protectBlob(b) }
func (dpapiProtector) Unprotect(b []byte) ([]byte, error) { return unprotectBlob(b) }

// DPAPIJournal is the protector Zzip uses (on other systems: no protection, tests only).
var DPAPIJournal JournalProtector = dpapiProtector{}

// Tracker is the list of tracked files and its journal.
type Tracker struct {
	mu    sync.Mutex
	path  string
	prot  JournalProtector
	files []TrackedFile
	// index: pathKey(files[i].Path) -> i. Without it Track compared every new file with
	// every tracked one (EqualFold on Windows): a 50,000-entry archive meant ~1.25
	// billion comparisons.
	index map[string]int
	// confirmed: tracked in this run, or confirmed by the user after a restart. A
	// journal entry from an earlier run is never acted on unconfirmed (a forged journal
	// must not make Zzip shred anything silently).
	confirmed map[string]bool
}

// reindexLocked rebuilds index from files. Caller holds mu.
func (t *Tracker) reindexLocked() {
	t.index = make(map[string]int, len(t.files))
	for i := range t.files {
		t.index[pathKey(t.files[i].Path)] = i
	}
}

// at: the position of the entry for path in files (-1: none). Caller holds mu.
func (t *Tracker) at(path string) int {
	if t.index == nil {
		t.reindexLocked()
	}
	if i, ok := t.index[pathKey(path)]; ok && i < len(t.files) {
		return i
	}
	return -1
}

type journalFile struct {
	Version int           `json:"version"`
	Files   []TrackedFile `json:"files"`
}

// OpenTracker loads the journal at path (missing: empty). A journal that cannot be
// read (another user, damaged) is reported and kept untouched.
func OpenTracker(path string, prot JournalProtector) (*Tracker, error) {
	t := &Tracker{path: path, prot: prot, confirmed: map[string]bool{}, index: map[string]int{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	plain, err := prot.Unprotect(b)
	if err != nil {
		return t, fmt.Errorf("%s: %w", msg("το ημερολόγιο ξανακλειδώματος δεν διαβάζεται"), err)
	}
	defer clear(plain)
	var j journalFile
	if err := json.Unmarshal(plain, &j); err != nil || j.Version != 1 {
		return t, errors.New("το ημερολόγιο ξανακλειδώματος είναι κατεστραμμένο")
	}
	t.files = j.Files
	t.reindexLocked() // no other goroutine has t yet
	return t, nil
}

// save writes the journal atomically (or removes it when empty). Caller holds mu.
func (t *Tracker) save() error {
	if len(t.files) == 0 {
		if err := os.Remove(t.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	plain, err := json.Marshal(journalFile{Version: 1, Files: t.files})
	if err != nil {
		return err
	}
	sealed, err := t.prot.Protect(plain)
	clear(plain)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(t.path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(t.path), ".relock-*.tmp")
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
		err = os.Rename(tmp, t.path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Track adds files (a path already tracked is replaced by the new record). Each file is
// opened (without following a link at its name) to record its identity and final path;
// files outside their Root are refused. ctx stops it: extracting a 50,000-entry archive
// opens 50,000 files, and the user cancelling the extraction (or the session ending)
// must not have to wait for all of them. The journal on the disk is written once, at the
// end, exactly as before; a cancelled Track writes nothing and tracks nothing.
func (t *Tracker) Track(ctx context.Context, files ...TrackedFile) error {
	for i := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := identify(&files[i]); err != nil {
			return err
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.index == nil {
		t.reindexLocked()
	}
	for _, nf := range files {
		key := pathKey(nf.Path)
		t.confirmed[key] = true
		if i := t.at(nf.Path); i >= 0 {
			t.files[i] = nf
			continue
		}
		t.files = append(t.files, nf)
		t.index[key] = len(t.files) - 1
	}
	return t.save()
}

// identify records the file's identity and final path.
func identify(f *TrackedFile) error {
	if f.Root == "" || !under(filepath.Clean(f.Root), filepath.Clean(f.Path)) {
		return errors.New(msgf("%s: έξω από τον φάκελο εξαγωγής", f.Path))
	}
	h, err := openNoFollow(f.Path)
	if err != nil {
		return err
	}
	defer h.Close()
	f.FileID, f.Final, err = fileIdentity(h)
	return err
}

// Unconfirmed is how many journal entries are from an earlier run and not yet
// confirmed by the user (see ConfirmAll).
func (t *Tracker) Unconfirmed() []TrackedFile {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []TrackedFile
	for _, f := range t.files {
		if !t.confirmed[pathKey(f.Path)] {
			out = append(out, f)
		}
	}
	return out
}

// update replaces the records of these paths and saves the journal at once.
func (t *Tracker) update(us ...TrackedFile) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, u := range us {
		if i := t.at(u.Path); i >= 0 { // the key does not change: the index still holds
			t.files[i] = u
		}
	}
	return t.save()
}

// move: the record of old now describes nf (the same file, renamed); saved at once.
func (t *Tracker) move(old string, nf TrackedFile) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if i := t.at(old); i >= 0 {
		t.files[i] = nf
		t.reindexLocked() // the entry's key changed
	}
	delete(t.confirmed, pathKey(old))
	t.confirmed[pathKey(nf.Path)] = true
	return t.save()
}

// maxMoveSearch bounds the search for a renamed file (entries looked at in its root).
const maxMoveSearch = 20000

// findMoved looks inside f.Root for the file with f's recorded file ID (the user renamed
// or moved it inside the extraction folder). Links are not followed.
func findMoved(f TrackedFile) (TrackedFile, bool) {
	if f.FileID == "" || f.Root == "" {
		return f, false
	}
	var found TrackedFile
	ok, seen := false, 0
	root := filepath.Clean(f.Root)
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if seen++; seen > maxMoveSearch {
			return filepath.SkipAll
		}
		if !d.Type().IsRegular() || !under(root, filepath.Clean(p)) {
			return nil // directories are walked; links and others are never followed
		}
		h, err := openNoFollow(p)
		if err != nil {
			return nil
		}
		id, final, err := fileIdentity(h)
		h.Close()
		if err == nil && id == f.FileID {
			found, ok = f, true
			found.Path, found.Final = p, final
			return filepath.SkipAll
		}
		return nil
	})
	return found, ok
}

// Confirmed is the entries Relock acts on (tracked in this run or confirmed).
func (t *Tracker) Confirmed() []TrackedFile {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []TrackedFile
	for _, f := range t.files {
		if t.confirmed[pathKey(f.Path)] {
			out = append(out, f)
		}
	}
	return out
}

// ConfirmAll: the user agreed to relock the entries left by an earlier run.
func (t *Tracker) ConfirmAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range t.files {
		t.confirmed[pathKey(f.Path)] = true
	}
}

// Pending is a copy of the tracked files.
func (t *Tracker) Pending() []TrackedFile {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]TrackedFile(nil), t.files...)
}

// Len is the number of tracked files.
func (t *Tracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.files)
}

// finish removes the finished files from the journal.
func (t *Tracker) finish(done map[string]bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var keep []TrackedFile
	for _, f := range t.files {
		if done[pathKey(f.Path)] {
			continue
		}
		keep = append(keep, f)
	}
	t.files = keep
	t.reindexLocked()
	return t.save()
}

// pathKey compares paths the way samePath does (case-insensitive on Windows).
func pathKey(p string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(filepath.Clean(p))
	}
	return filepath.Clean(p)
}

// hashFile returns the SHA-256 (hex) and size of a regular file.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// TrackedFromExtract describes the files ExtractList wrote into root from archive (whose
// HeaderID was id): exactly those, with the hash of what was written.
func TrackedFromExtract(files []ExtractedFile, archive, root string, id []byte) []TrackedFile {
	now := time.Now()
	out := make([]TrackedFile, 0, len(files))
	for _, f := range files {
		out = append(out, TrackedFile{Path: f.Path, Archive: archive, Entry: f.Entry, ArchiveID: id, Size: f.Size, SHA256: f.SHA256, Added: now, Root: root})
	}
	return out
}

// TrackedFromFiles describes files just exported from the cloud vault in vaultDir into
// root; entries[i] is the vault path of paths[i].
func TrackedFromFiles(paths, entries []string, vaultDir, root string) ([]TrackedFile, error) {
	var out []TrackedFile
	now := time.Now()
	for i, p := range paths {
		sum, n, err := hashFile(p)
		if err != nil {
			return out, err
		}
		e := ""
		if i < len(entries) {
			e = entries[i]
		}
		out = append(out, TrackedFile{Path: p, Archive: vaultDir, Entry: e, Cloud: true, Size: n, SHA256: sum, Added: now, Root: root})
	}
	return out, nil
}

// RelockEnv is what Relock needs from the app.
type RelockEnv struct {
	// WithPassword calls try with each session password until try returns nil or an
	// error other than ErrWrongPassword; it returns the last error.
	WithPassword func(try func(pw string) error) error
	// WithMainPassword calls f with the session password used for new archives.
	WithMainPassword func(f func(pw string) error) error
	Params           Params
	// InUse: another program has the file open (checked before Zzip opens it). CloseUsers
	// asks those programs to close the files (and waits a little). Both may be nil.
	InUse      func(path string) bool
	CloseUsers func(paths []string)
	// OnShred is told just before a file is shredded (tests; may be nil).
	OnShred func(path string)
	// Progress is told how many of total files are done (may be nil).
	Progress func(done, total int)
}

// KeptFile is a file that could not be relocked now; it stays in the journal.
type KeptFile struct {
	Path, Reason string
}

// RelockReport says what happened to each tracked file.
type RelockReport struct {
	Shredded    []string // unchanged: shredded
	WrittenBack []string // changed: written back into their archive, verified, shredded
	NewArchives []string // changed, archive gone/cloud: the new .zzip made next to them
	Gone        []string // no longer on the disk (moved or deleted by the user)
	Kept        []KeptFile
	Waiting     int      // entries of an earlier run, not confirmed by the user: not touched
	Moved       []string // found renamed/moved inside their extraction folder (new paths)
	// NewFiles: «νέα αρχεία στον φάκελο εξαγωγής», untracked regular files newer than the
	// extraction (e.g. «Αποθήκευση ως» under a new name). NEVER touched: the UI offers
	// LockNewFiles / ShredNewFiles. NewFilesMore: the list was cut short.
	NewFiles     []NewFile
	NewFilesMore bool
}

// ErrWeakSessionPassword: the session password is too weak to lock a new archive.
var ErrWeakSessionPassword = errors.New("ο κωδικός της συνεδρίας είναι πολύ αδύναμος για νέο .zzip· κλείδωσέ το με δικό σου ισχυρό κωδικό")

const (
	reasonInUse   = "είναι ανοιχτό σε άλλο πρόγραμμα"
	reasonSwapped = "δεν είναι πια το ίδιο αρχείο στην ίδια θέση (μετακινήθηκε ή ένας φάκελος έγινε σύνδεσμος)· δεν το άγγιξα"
)

// held is a tracked file opened exclusively and checked to be the very file tracked.
type held struct {
	TrackedFile
	f   *os.File
	sum string
	n   int64
}

// Relock relocks every confirmed tracked file. Each one is opened ONCE, exclusively and
// without following a link at its name, and must be the same file (identity) at the same
// final path as when it was tracked; it is hashed, read and shredded through that handle.
// Unchanged files are shredded first (fast, no password), then changed ones are written
// back archive by archive. Files that fail stay tracked (and in the journal) for the next
// attempt; their contents are never lost.
func (t *Tracker) Relock(ctx context.Context, env RelockEnv) (rep RelockReport) {
	var files []TrackedFile
	for _, f := range t.Pending() {
		t.mu.Lock()
		ok := t.confirmed[pathKey(f.Path)]
		t.mu.Unlock()
		if ok {
			files = append(files, f)
		} else {
			rep.Waiting++
		}
	}
	roots := extractRoots(files) // before anything is finished and leaves the journal
	total, done := len(files), 0
	step := func() {
		done++
		if env.Progress != nil {
			env.Progress(done, total)
		}
	}
	finished := map[string]bool{}
	kept := func(f TrackedFile, why string) {
		rep.Kept = append(rep.Kept, KeptFile{f.Path, why})
		step()
	}
	var changed []held
	var busy []TrackedFile
	classify := func(list []TrackedFile, last bool) {
		for _, f := range list {
			if f.Root == "" || !under(filepath.Clean(f.Root), filepath.Clean(f.Path)) {
				kept(f, msg("έξω από τον φάκελο εξαγωγής· δεν το άγγιξα"))
				continue
			}
			if _, err := os.Lstat(f.Path); errors.Is(err, fs.ErrNotExist) {
				// renamed or moved inside the extraction folder? found by its file ID
				nf, ok := findMoved(f)
				if !ok || t.move(f.Path, nf) != nil {
					rep.Gone = append(rep.Gone, f.Path)
					finished[pathKey(f.Path)] = true
					step()
					continue
				}
				rep.Moved = append(rep.Moved, nf.Path)
				f = nf
			}
			inUse := env.InUse != nil && env.InUse(f.Path)
			var fh *os.File
			var err error
			if !inUse {
				fh, err = openExclusive(f.Path)
				inUse = err != nil && isSharingViolation(err)
			}
			if inUse {
				if last {
					kept(f, reasonInUse)
				} else {
					busy = append(busy, f)
				}
				continue
			}
			if err != nil {
				kept(f, msgf("δεν ανοίγει: %s", err.Error()))
				continue
			}
			id, final, err := fileIdentity(fh)
			if err != nil || f.FileID == "" || id != f.FileID || pathKey(final) != pathKey(f.Final) {
				fh.Close()
				kept(f, reasonSwapped)
				continue
			}
			hsh := sha256.New()
			n, err := io.Copy(hsh, fh)
			if err != nil {
				fh.Close()
				kept(f, msgf("δεν διαβάζεται: %s", err.Error()))
				continue
			}
			sum := hex.EncodeToString(hsh.Sum(nil))
			if n == f.Size && sum == f.SHA256 {
				if env.OnShred != nil {
					env.OnShred(f.Path)
				}
				if err := shredHandle(fh, f.Path); err != nil {
					kept(f, msgf("δεν σβήστηκε: %s", err.Error()))
				} else {
					rep.Shredded = append(rep.Shredded, f.Path)
					finished[pathKey(f.Path)] = true
					step()
				}
				continue
			}
			changed = append(changed, held{f, fh, sum, n})
		}
	}
	classify(files, false)
	if len(busy) > 0 {
		if env.CloseUsers != nil {
			paths := make([]string, len(busy))
			for i, f := range busy {
				paths[i] = f.Path
			}
			env.CloseUsers(paths)
		}
		again := busy
		busy = nil
		classify(again, true)
	}
	// changed files: ONE rewrite per archive for all its edited entries (the key comes
	// from the session cache and the salt is kept: seconds, not one Argon2 per file).
	// After each verified write-back the journal is saved with the new version BEFORE
	// anything is shredded, so a crash in between never makes a duplicate on replay.
	if len(finished) > 0 {
		t.finish(finished) // the unchanged ones are gone: a crash from here on never lists them
	}
	groups := map[string][]held{}
	var order []string
	for _, h := range changed {
		k := pathKey(h.Archive)
		if h.Cloud {
			k = "\x00cloud" // never written into a vault: each one beside itself
		}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], h)
	}
	shredAfter := func(h held) {
		if env.OnShred != nil {
			env.OnShred(h.Path)
		}
		if serr := shredHandle(h.f, h.Path); serr != nil {
			kept(h.TrackedFile, msgf("κλειδώθηκε, αλλά το ξεκλείδωτο δεν σβήστηκε: %s", serr.Error()))
			return
		}
		finished[pathKey(h.Path)] = true
		step()
	}
	for _, k := range order {
		g := groups[k]
		if ctx.Err() != nil {
			for _, h := range g {
				h.f.Close()
				kept(h.TrackedFile, msg("ακυρώθηκε"))
			}
			continue
		}
		if want, ok := archiveIntact(g[0].TrackedFile, nil); !g[0].Cloud && ok {
			err := writeBackAll(ctx, env, g, want)
			if err == nil {
				id, _ := HeaderID(g[0].Archive)
				var us []TrackedFile
				for _, h := range g {
					u := h.TrackedFile
					u.SHA256, u.Size, u.ArchiveID = h.sum, h.n, id
					us = append(us, u)
				}
				if err = t.update(us...); err != nil { // now an unchanged copy of the new version
					err = errors.New(msgf("γράφτηκε στο .zzip, αλλά το ημερολόγιο όχι (%v)· το ξεκλείδωτο κρατήθηκε", err))
				}
			}
			for _, h := range g {
				if err != nil {
					h.f.Close()
					kept(h.TrackedFile, err.Error())
					continue
				}
				rep.WrittenBack = append(rep.WrittenBack, h.Path)
				shredAfter(h)
			}
			continue
		}
		for _, h := range g { // archive gone, swapped, or from the cloud folder
			into, err := lockBeside(ctx, env, h)
			if err == nil {
				id, _ := HeaderID(into)
				u := h.TrackedFile
				u.SHA256, u.Size, u.ArchiveID, u.Cloud, u.Archive, u.Entry = h.sum, h.n, id, false, into, filepath.Base(h.Path)
				if err = t.update(u); err != nil {
					err = errors.New(msgf("κλειδώθηκε στο %s, αλλά το ημερολόγιο δεν γράφτηκε (%v)· το ξεκλείδωτο κρατήθηκε", into, err))
				}
				rep.NewArchives = append(rep.NewArchives, into)
			}
			if err != nil {
				h.f.Close()
				kept(h.TrackedFile, err.Error())
				continue
			}
			shredAfter(h)
		}
	}
	if err := t.finish(finished); err != nil {
		rep.Kept = append(rep.Kept, KeptFile{t.path, msgf("το ημερολόγιο δεν γράφτηκε: %s", err.Error())})
	}
	// untracked files left in the extraction folders: reported, never touched
	skip := map[string]bool{pathKey(t.path): true}
	for _, f := range t.Pending() {
		skip[pathKey(f.Path)] = true
	}
	for _, p := range rep.NewArchives {
		skip[pathKey(p)] = true
	}
	rep.NewFiles, rep.NewFilesMore = scanNewFiles(roots, skip)
	return rep
}

// shredHandle overwrites and deletes the file through the handle it was checked with.
func shredHandle(f *os.File, path string) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	_, err := shredOpenEx(f, path) // closes f
	return err
}

// archiveIntact: the archive is still there and is the version the file came from (or
// the version our own write-back just made). It returns that version's HeaderID.
func archiveIntact(f TrackedFile, ours []byte) ([]byte, bool) {
	id, err := HeaderID(f.Archive)
	if err != nil {
		return nil, false
	}
	want := f.ArchiveID
	if ours != nil {
		want = ours
	}
	return id, want == nil || bytes.Equal(id, want)
}

// entriesSHA256 decrypts the whole archive once (authenticating it) and returns the
// SHA-256 of each named entry.
func entriesSHA256(archive, password string, names map[string]bool) (map[string]string, error) {
	tr, finish, closeFn, err := openTar(archive, password, nil)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	sums := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, wrapErr(err)
		}
		name := strings.TrimSuffix(h.Name, "/")
		if h.Typeflag == tar.TypeReg && names[name] {
			if sums[name] != "" {
				return nil, ErrDuplicateEntry
			}
			d := sha256.New()
			if _, err := copyWipe(d, tr); err != nil {
				return nil, wrapErr(err)
			}
			sums[name] = hex.EncodeToString(d.Sum(nil))
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	for n := range names {
		if sums[n] == "" {
			return nil, errors.New(msgf("Δεν βρέθηκε το %q μέσα στο αρχείο", n))
		}
	}
	return sums, nil
}

func entrySHA256(archive, password, name string) (string, error) {
	m, err := entriesSHA256(archive, password, map[string]bool{name: true})
	return m[name], err
}

// writeBackAll writes every edited file of one archive back in ONE rewrite, each read
// through its checked handle, and checks them all by decrypting the result once.
// Session passwords are tried only on archives with real key settings (SessionKDFFloor).
func writeBackAll(ctx context.Context, env RelockEnv, g []held, want []byte) error {
	if env.WithPassword == nil {
		return errors.New("δεν υπάρχει κωδικός στη συνεδρία")
	}
	arc := g[0].Archive
	if err := ArchiveKDFOK(arc); err != nil {
		return err
	}
	srcs := map[string]entrySource{}
	names := map[string]bool{}
	for _, h := range g {
		if names[h.Entry] {
			return errors.New(msgf("δύο αρχεία για το ίδιο %q", h.Entry))
		}
		srcs[h.Entry], names[h.Entry] = handleSource(h.f), true
	}
	return env.WithPassword(func(pw string) error {
		if err := replaceEntriesFrom(ctx, arc, pw, srcs, env.Params, want, true); err != nil {
			return err
		}
		sums, err := entriesSHA256(arc, pw, names)
		if err != nil {
			return err
		}
		for _, h := range g {
			if sums[h.Entry] != h.sum {
				return errors.New("η επαλήθευση μέσα στο .zzip απέτυχε")
			}
		}
		return nil
	})
}

// lockBeside locks the file (read through its checked handle) into a new .zzip next to
// it with the main session password, if that password is strong enough, and verifies it.
func lockBeside(ctx context.Context, env RelockEnv, h held) (string, error) {
	if env.WithMainPassword == nil {
		return "", errors.New("δεν υπάρχει κωδικός στη συνεδρία")
	}
	out := h.Path + ".zzip"
	for i := 2; ; i++ {
		if _, err := os.Lstat(out); errors.Is(err, fs.ErrNotExist) {
			break
		}
		out = fmt.Sprintf("%s (%d).zzip", h.Path, i)
	}
	name := filepath.Base(h.Path)
	made := false
	err := env.WithMainPassword(func(pw string) error {
		if PasswordLen(pw) < MinPasswordLen || StrengthBits(pw) < MinStrengthBits {
			return ErrWeakSessionPassword
		}
		if err := createOneFrom(ctx, out, name, h.f, pw, env.Params); err != nil {
			return err
		}
		made = true
		got, err := entrySHA256(out, pw, name)
		if err == nil && got != h.sum {
			err = errors.New("η επαλήθευση του νέου .zzip απέτυχε")
		}
		return err
	})
	if err != nil {
		if made {
			os.Remove(out) // not verified: the plaintext stays, tracked, and is tried again
		}
		return "", err
	}
	return out, nil
}

// createOneFrom writes a new archive at out (which must not exist) holding one file,
// read from f. Always the plain format (a deniable archive needs its parts as files).
func createOneFrom(ctx context.Context, out, name string, f *os.File, password string, p Params) (err error) {
	p.Deniable = false
	st, err := f.Stat()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmp != nil {
			tmp.Close()
		}
		if err != nil {
			os.Remove(tmpName)
		}
	}()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	enc, err := NewEncryptWriter(bw, password, p)
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(enc, zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithEncoderConcurrency(runtime.NumCPU()), zstd.WithWindowSize(8<<20))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: st.Size(), ModTime: st.ModTime(), Format: tar.FormatPAX}); err != nil {
		return err
	}
	cc := &ctxCopy{ctx: ctx}
	if err := cc.copy(tw, io.NewSectionReader(f, 0, st.Size())); err != nil {
		return err
	}
	for _, c := range []io.Closer{tw, zw, enc} {
		if err := c.Close(); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	cerr := tmp.Close()
	tmp = nil
	if cerr != nil {
		return cerr
	}
	if _, err := os.Lstat(out); err == nil {
		return errors.New(msgf("Υπάρχει ήδη: %s", out))
	}
	return os.Rename(tmpName, out)
}
