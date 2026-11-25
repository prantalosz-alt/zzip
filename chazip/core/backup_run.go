package core

// The backup run: walk the sources, read only what changed, store only new chunks,
// write a checkpoint now and then and the complete snapshot at the end.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// BackupSource is a folder to back up.
type BackupSource struct {
	Label string
	Path  string
}

// BackupOptions are the inputs of a run.
type BackupOptions struct {
	Sources      []BackupSource
	Exclude      []string // the user's name patterns ("*.iso", "Παλιά")
	ExcludePaths []string // absolute folders never read (Zzip's own, the backup folder)
	Host         string

	// What this PC remembers writing (rollback): the highest sequence number and the id
	// of its newest complete snapshot. The new snapshot is numbered above both the disk
	// and KnownSeq, and BackupReport.RolledBack says when the disk went back in time.
	KnownSeq  uint64
	KnownSnap string

	Checkpoint      time.Duration // a partial snapshot this often (0: 5 minutes)
	CheckpointBytes int64         // or after this much new data (0: 2 GiB)

	now func() time.Time
}

// Phases of a run.
const (
	BackupScanning = iota
	BackupCopying
	BackupFinishing
)

// BackupProgress is what the page shows while a run goes on.
type BackupProgress struct {
	Phase             int
	Files, FilesTotal int
	Bytes, BytesTotal int64 // processed / all files (unchanged ones count at once)
	Read, ReadTotal   int64 // read from the sources / to be read
	NewBytes          int64 // written to the backup disk
	Elapsed           time.Duration
	Speed             float64       // bytes read per second
	ETA               time.Duration // -1: not known yet
}

// BackupReport is the result of a run.
type BackupReport struct {
	Snapshot    BackupSnapInfo
	LockedNames []string // a few locked files, for the result window only (never stored)
	Errors      []string // up to 5, without file names (SafeErrText)
	Cancelled   bool
	RolledBack  bool // the disk has older snapshots than this PC wrote (BackupRolledBack)
	Vanished    int  // files deleted between the scan and their reading (not an error)
}

// Errors of a run.
var (
	// ErrBKDiskFull: the backup disk has no room left; the run stops without a snapshot.
	ErrBKDiskFull    = errors.New("Ο δίσκος αντιγράφων γέμισε: το αντίγραφο ΔΕΝ ολοκληρώθηκε. Πάτα «Καθαρισμός παλιών», κράτα λιγότερα αντίγραφα ή χρησιμοποίησε μεγαλύτερο δίσκο")
	errBKPathTooLong = errors.New("μια διαδρομή είναι πολύ μεγάλη για το αντίγραφο και παραλείφθηκε")
)

// bkDestError: writing to the backup disk failed. Unlike a source file that cannot be
// read (skipped, the previous version kept), this stops the run: no snapshot, no prune.
type bkDestError struct{ err error }

func (e *bkDestError) Error() string {
	return "Δεν γράφτηκε στον δίσκο αντιγράφων (" + SafeErrText(e.err) + "): το αντίγραφο ΔΕΝ ολοκληρώθηκε"
}

func (e *bkDestError) Unwrap() error { return e.err }

// bkDest marks err as an error of the backup disk (ErrBKDiskFull when it is full).
func bkDest(err error) error {
	switch {
	case err == nil:
		return nil
	case bkDiskFull(err):
		return ErrBKDiskFull
	case bkIsDest(err), errors.Is(err, context.Canceled):
		return err
	}
	return &bkDestError{err}
}

func bkIsDest(err error) bool {
	var d *bkDestError
	return errors.Is(err, ErrBKDiskFull) || errors.As(err, &d)
}

// bkETA: the time left at speed for left bytes (-1 while unknown).
func bkETA(elapsed time.Duration, read, left int64) (speed float64, eta time.Duration) {
	if elapsed < 2*time.Second || read <= 0 {
		return 0, -1
	}
	speed = float64(read) / elapsed.Seconds()
	if left <= 0 {
		return speed, 0
	}
	return speed, time.Duration(float64(left) / speed * float64(time.Second))
}

// ---- exclusions ----

var bkSkipDirs = map[string]bool{"temp": true, "tmp": true, "cache": true, "caches": true, "node_modules": true, "__pycache__": true,
	"$recycle.bin": true, "system volume information": true, ".zzip-open": true, "inetcache": true, "temporary internet files": true,
	strings.ToLower(BackupDirName): true}

var bkSkipFiles = map[string]bool{"thumbs.db": true, "ehthumbs.db": true, "ehthumbs_vista.db": true, "pagefile.sys": true, "hiberfil.sys": true, "swapfile.sys": true}

// BackupExcluded: the names a backup never reads (temp files, caches, Office lock files,
// Zzip's working folders and wipe fillers) plus the user's patterns.
func BackupExcluded(name string, dir bool, patterns []string) bool {
	l := strings.ToLower(name)
	if dir {
		if bkSkipDirs[l] || strings.HasPrefix(l, "zzipwipe-") || strings.HasPrefix(l, "zzipfreespacewipe-") {
			return true
		}
	} else if bkSkipFiles[l] || strings.HasSuffix(l, ".tmp") || strings.HasPrefix(l, "~$") || strings.HasPrefix(l, bkTmpPrefix) {
		return true
	}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if ok, _ := filepath.Match(p, l); ok {
			return true
		}
	}
	return false
}

func bkUnderAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		d = filepath.Clean(d)
		if pathEq(p, d) || (len(p) > len(d) && pathEq(p[:len(d)], d) && os.IsPathSeparator(p[len(d)])) {
			return true
		}
	}
	return false
}

func pathEq(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// ---- the walk ----

type bkCand struct {
	root  int
	rel   string
	full  string
	dir   bool
	size  int64
	mtime int64
	ctime int64
	attrs uint32
	same  *BackupEntry // unchanged since the parent
	prev  *BackupEntry // the parent's version, changed or not
}

func (r *BackupRepo) walkSource(ctx context.Context, root int, base string, opt *BackupOptions, st *BackupStats, out *[]bkCand, errs *[]string) error {
	var walk func(dir, rel string) error
	walk = func(dir, rel string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		list, err := os.ReadDir(dir)
		if err != nil {
			st.Unreadable++
			bkNote(errs, err)
			return nil
		}
		for _, d := range list {
			name := d.Name()
			full := filepath.Join(dir, name)
			r2 := name
			if rel != "" {
				r2 = rel + "/" + name
			}
			isDir := d.IsDir()
			if len(r2) > bkMaxStr { // the index cannot hold it (and nothing below it)
				st.Unreadable++
				bkNote(errs, errBKPathTooLong)
				continue
			}
			if BackupExcluded(name, isDir, opt.Exclude) || bkUnderAny(full, opt.ExcludePaths) {
				st.Excluded++
				continue
			}
			link, placeholder := ClassifyEntry(full, d)
			switch {
			case link:
				st.Links++
				continue
			case placeholder:
				st.Placeholders++
				continue
			}
			info, err := d.Info()
			if err != nil {
				st.Unreadable++
				bkNote(errs, err)
				continue
			}
			if !isDir && !info.Mode().IsRegular() {
				st.Links++ // devices, sockets: not data
				continue
			}
			attrs, ctime := bkMeta(info)
			c := bkCand{root: root, rel: r2, full: full, dir: isDir, mtime: info.ModTime().UnixNano(), ctime: ctime, attrs: attrs}
			if !isDir {
				c.size = info.Size()
			}
			*out = append(*out, c)
			if isDir {
				if err := walk(full, r2); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(base, "")
}

func bkNote(errs *[]string, err error) {
	if len(*errs) < 5 {
		s := SafeErrText(err)
		for _, e := range *errs {
			if e == s {
				return
			}
		}
		*errs = append(*errs, s)
	}
}

// parents: the newest complete snapshot and the partial ones after it (a run that was
// interrupted), as a lookup by source path + relative path.
func (r *BackupRepo) parents(snaps []BackupSnapInfo) (map[string]*BackupEntry, string, error) {
	var use []BackupSnapInfo
	for _, s := range snaps { // newest first
		use = append(use, s)
		if !s.Partial {
			break
		}
	}
	m := map[string]*BackupEntry{}
	parent := ""
	for i := len(use) - 1; i >= 0; i-- { // oldest first: newer ones override
		s, err := r.LoadSnapshot(use[i].ID)
		if err != nil {
			continue // a damaged snapshot is not a parent (the check reports it)
		}
		parent = s.ID
		for j := range s.Entries {
			e := &s.Entries[j]
			if e.Root < len(s.Roots) {
				m[bkKey(s.Roots[e.Root].Path, e.Path)] = e
			}
		}
	}
	return m, parent, nil
}

func bkKey(root, rel string) string {
	if runtime.GOOS == "windows" {
		root = strings.ToLower(root)
	}
	return filepath.Clean(root) + "\x00" + rel
}

// lockRepo takes the repository's lock.
func (r *BackupRepo) lockRepo() (func(), error) { return bkRepoLock(filepath.Join(r.Dir, bkLockName)) }

// readLock: the readers lock, shared (restore, view). A prune holds it exclusively, so
// it never deletes chunks while a restore or a viewer reads them, and skips (ErrBKReading)
// while one does.
func (r *BackupRepo) readLock() (func(), error) {
	return bkRepoLockShared(filepath.Join(r.Dir, bkReadLockName))
}

// Backup runs one backup of opt.Sources into the repository.
func (r *BackupRepo) Backup(ctx context.Context, opt BackupOptions, prog func(BackupProgress)) (BackupReport, error) {
	var rep BackupReport
	if _, _, _, _, err := r.keys(); err != nil {
		return rep, err
	}
	if len(opt.Sources) == 0 {
		return rep, errors.New("Δεν διάλεξες τι θα μπει στο αντίγραφο")
	}
	if len(opt.Sources) > bkMaxRoots {
		return rep, errors.New("πάρα πολλοί φάκελοι")
	}
	now := time.Now
	if opt.now != nil {
		now = opt.now
	}
	if opt.Checkpoint <= 0 {
		opt.Checkpoint = 5 * time.Minute
	}
	if opt.CheckpointBytes <= 0 {
		opt.CheckpointBytes = 2 << 30
	}
	if prog == nil {
		prog = func(BackupProgress) {}
	}
	release, err := r.lockRepo()
	if err != nil {
		return rep, err
	}
	defer release()
	start := now()
	opt.ExcludePaths = append(opt.ExcludePaths, r.Dir)

	snaps, _, err := r.Snapshots()
	if err != nil {
		return rep, err
	}
	rep.RolledBack = BackupRolledBack(snaps, opt.KnownSeq, opt.KnownSnap)
	seq := opt.KnownSeq // the next number is above the disk's and above what this PC wrote
	for _, s := range snaps {
		seq = max(seq, s.Seq)
	}
	prevMap, parent, err := r.parents(snaps)
	if err != nil {
		return rep, err
	}
	have, _, err := r.listChunks(ctx)
	if err != nil {
		rep.Cancelled = ctx.Err() != nil
		return rep, err
	}

	snap := &BackupSnapshot{}
	snap.Host, snap.Parent = opt.Host, parent
	st := &snap.Stats
	prog(BackupProgress{Phase: BackupScanning, ETA: -1})
	var cands []bkCand
	for i, src := range opt.Sources {
		p := filepath.Clean(src.Path)
		snap.Roots = append(snap.Roots, BackupRoot{Label: src.Label, Path: p})
		info, err := os.Stat(p)
		if len(p) > bkMaxStr || len(src.Label) > bkMaxStr {
			snap.Roots[i].Path, snap.Roots[i].Label = "", "?"
			st.Unreadable++
			rep.Errors = append(rep.Errors, errBKPathTooLong.Error())
			continue
		}
		if err != nil || !info.IsDir() {
			st.Unreadable++
			rep.Errors = append(rep.Errors, fmt.Sprintf("δεν βρέθηκε ο φάκελος «%s»", src.Label))
			continue
		}
		if err := r.walkSource(ctx, i, p, &opt, st, &cands, &rep.Errors); err != nil {
			rep.Cancelled = ctx.Err() != nil // «Διακοπή» while scanning: nothing was written
			return rep, err
		}
	}

	pg := BackupProgress{Phase: BackupCopying, ETA: -1}
	for i := range cands {
		c := &cands[i]
		if c.dir {
			continue
		}
		pg.FilesTotal++
		pg.BytesTotal += c.size
		c.prev = prevMap[bkKey(snap.Roots[c.root].Path, c.rel)]
		if p := c.prev; p != nil && !p.IsDir() && p.Flags&BackupEntryStale == 0 && p.Size == c.size && p.MTime == c.mtime && p.Attrs == c.attrs && bkAllHave(p.Chunks, have) {
			c.same = p
		} else {
			pg.ReadTotal += c.size
		}
	}
	idKey, _, _, gear, err := r.keys()
	if err != nil {
		return rep, err
	}
	lastCP, cpNew := now(), int64(0)
	cpID := ""
	report := func() {
		pg.Elapsed = now().Sub(start)
		pg.Speed, pg.ETA = bkETA(pg.Elapsed, pg.Read, pg.ReadTotal-pg.Read)
		pg.NewBytes = st.NewBytes
		prog(pg)
	}
	checkpoint := func() error {
		seq++
		cp := &BackupSnapshot{BackupSnapInfo: snap.BackupSnapInfo}
		cp.Time, cp.Seq, cp.Partial = now(), seq, true
		cp.Stats.Partial = true
		cp.Stats.DurationSec = int64(now().Sub(start) / time.Second)
		cp.Entries = append([]BackupEntry(nil), snap.Entries...)
		if err := r.writeSnapshot(cp); err != nil {
			return bkDest(err)
		}
		if cpID != "" {
			r.removeSnapshot(cpID)
		}
		cpID = cp.ID
		lastCP, cpNew = now(), 0
		return nil
	}
	var runErr error
	for i := range cands {
		c := &cands[i]
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
		e := BackupEntry{Root: c.root, Path: c.rel, Size: c.size, MTime: c.mtime, CTime: c.ctime, Attrs: c.attrs}
		if c.dir {
			e.Flags = BackupEntryDir
			e.Size = 0
			st.Dirs++
			snap.Entries = append(snap.Entries, e)
			continue
		}
		if c.same != nil {
			e.Hash, e.Chunks = c.same.Hash, c.same.Chunks
			st.Unchanged++
		} else {
			before := st.NewBytes
			fe, err := r.storeFile(ctx, c, idKey, gear, have, st, func(n int64) { pg.Read += n; pg.Bytes += n; report() })
			cpNew += st.NewBytes - before
			switch {
			case err == nil:
				e = fe
			case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
				runErr = err
			case bkIsDest(err): // the backup disk, not the source: the run fails (no snapshot, no prune)
				return rep, err
			case errors.Is(err, fs.ErrNotExist): // deleted since the scan
				rep.Vanished++
				e.Path = ""
			case bkLockedErr(err):
				st.Locked++
				if len(rep.LockedNames) < 20 {
					rep.LockedNames = append(rep.LockedNames, c.full)
				}
				if p := c.prev; p != nil && !p.IsDir() && bkAllHave(p.Chunks, have) { // keep the version we have
					e = *p
					e.Root, e.Flags = c.root, p.Flags|BackupEntryStale
				} else {
					e.Path = ""
				}
			default:
				st.Unreadable++
				bkNote(&rep.Errors, err)
				e.Path = ""
			}
			if runErr != nil {
				break
			}
			if e.Path == "" {
				pg.Files++
				continue
			}
			pg.Bytes += c.size - min(c.size, e.Size) // a file that shrank while it was read
		}
		if c.same != nil {
			pg.Bytes += c.size
		}
		st.Files++
		st.Bytes += e.Size
		pg.Files++
		snap.Entries = append(snap.Entries, e)
		report()
		if now().Sub(lastCP) >= opt.Checkpoint || cpNew >= opt.CheckpointBytes {
			if err := checkpoint(); err != nil {
				return rep, err
			}
		}
	}
	if runErr != nil { // cancelled: what is done is kept as a checkpoint, the next run goes on from it
		rep.Cancelled = true
		if len(snap.Entries) > 0 {
			if err := checkpoint(); bkIsDest(err) {
				return rep, err
			}
		}
		rep.Snapshot = snap.BackupSnapInfo
		return rep, runErr
	}
	pg.Phase = BackupFinishing
	report()
	seq++
	snap.Time, snap.Seq = now(), seq
	st.DurationSec = int64(now().Sub(start) / time.Second)
	if err := r.writeSnapshot(snap); err != nil {
		return rep, bkDest(err)
	}
	for _, s := range snaps { // the checkpoints this run replaces
		if s.Partial && s.Seq < snap.Seq {
			r.removeSnapshot(s.ID)
		}
	}
	if cpID != "" {
		r.removeSnapshot(cpID)
	}
	rep.Snapshot = snap.BackupSnapInfo
	return rep, nil
}

func bkAllHave(ids []bkID, have map[bkID]int64) bool {
	for _, id := range ids {
		if _, ok := have[id]; !ok {
			return false
		}
	}
	return true
}

// storeFile reads one file, stores its new chunks and returns its entry. A file that
// changed while it was read is read once more; if it changed again, the second reading
// is kept as it is and marked stale, so the next run reads it again (even if it then
// has the same size and time).
func (r *BackupRepo) storeFile(ctx context.Context, c *bkCand, idKey []byte, gear *[256]uint64, have map[bkID]int64, st *BackupStats, step func(int64)) (BackupEntry, error) {
	for try := 0; ; try++ {
		e, changed, err := r.readFileOnce(ctx, c, idKey, gear, have, st, step)
		if err != nil || !changed || try == 1 {
			if changed && err == nil {
				st.ChangedWhileRead++
				e.Flags |= BackupEntryStale
			}
			return e, err
		}
	}
}

func (r *BackupRepo) readFileOnce(ctx context.Context, c *bkCand, idKey []byte, gear *[256]uint64, have map[bkID]int64, st *BackupStats, step func(int64)) (BackupEntry, bool, error) {
	e := BackupEntry{Root: c.root, Path: c.rel, MTime: c.mtime, CTime: c.ctime, Attrs: c.attrs}
	f, err := bkOpenSource(c.full)
	if err != nil {
		return e, false, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return e, false, err
	}
	fileMAC := hmac.New(sha256.New, idKey)
	ch := newChunker(f, gear)
	for {
		if err := ctx.Err(); err != nil {
			return e, false, err
		}
		b, err := ch.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return e, false, err
		}
		fileMAC.Write(b)
		m := hmac.New(sha256.New, idKey)
		m.Write(b)
		var id bkID
		copy(id[:], m.Sum(nil))
		if _, ok := have[id]; !ok {
			n, err := r.writeChunk(id, b)
			if err != nil {
				return e, false, bkDest(err)
			}
			have[id] = n
			st.NewBytes += n
			st.NewChunks++
		}
		e.Chunks = append(e.Chunks, id)
		st.BytesRead += int64(len(b))
		step(int64(len(b)))
	}
	copy(e.Hash[:], fileMAC.Sum(nil))
	e.Size = ch.read
	after, err := f.Stat()
	changed := err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || ch.read != before.Size()
	e.MTime = before.ModTime().UnixNano()
	if after != nil {
		e.MTime = after.ModTime().UnixNano()
	}
	return e, changed, nil
}
