package core

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// ErrNotVerified means the archive could not be fully verified, so no original was touched.
var ErrNotVerified = errors.New("το .zzip δεν επαληθεύτηκε, τα αρχικά ΔΕΝ σβήστηκαν")

var afterPassHook func(pass int, f *os.File) // tests only

var afterTreeWalkHook func() // tests only: between shredTree's walk and its shredding

// shredDenyFirstOpen (tests only): openForShred treats its first open as refused, as
// for a read-only file when not running as root.
var shredDenyFirstOpen bool

func randomName() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Shred destroys a file so it cannot be undeleted (see ShredFileEx).
func Shred(path string) error {
	_, err := ShredFileEx(path)
	return err
}

// ShredFile is ShredFileEx reporting only whether the data was overwritten in place.
func ShredFile(path string) (overwritten bool, err error) {
	i, err := ShredFileEx(path)
	return i.Overwritten, err
}

// ShredInfo says what ShredFileEx did.
type ShredInfo struct {
	Overwritten bool     // the data (and its named streams) were overwritten in place
	OtherLinks  []string // other names (hard links) of the same data: still readable through them
	Reason      string   // why it was not (or not fully) overwritten in place; "" if it was
}

// Reasons in ShredInfo.
const (
	reasonHardLinks  = "το αρχείο έχει κι άλλα ονόματα (hard links): τα δεδομένα του μένουν διαθέσιμα από εκεί, δεν αντικαταστάθηκαν"
	reasonNotInPlace = "συμπιεσμένο, αραιό ή αρχείο cloud: οι εγγραφές πάνε σε άλλη θέση, οπότε δεν αντικαταστάθηκε στη θέση του"
	reasonWasPacked  = "ήταν συμπιεσμένο ή αραιό: αποσυμπιέστηκε και αντικαταστάθηκε, αλλά το παλιό συμπιεσμένο αντίγραφο μένει στον ελεύθερο χώρο (χρειάζεται «Καθαρισμός ελεύθερου χώρου»)"
)

// ShredFileEx destroys a file so it cannot be undeleted: it is opened exclusively
// (nobody else can touch it meanwhile, links are not followed); a compressed or sparse
// file is made plain first; its named streams (Windows) or extended attributes (Linux)
// are overwritten and removed; its contents are overwritten in place with the passes
// of Method up to the whole space allocated to it (slack and preallocation included),
// read back and checked; it is truncated, its times are set to 2000-01-01, it is
// renamed to a random name at least as long as its own and deleted through the same
// handle; finally its folder's index is scrubbed (ScrubDirNames) so the old name does
// not linger there. It never goes to the Recycle Bin. A link itself is removed, never
// its target. Hard links elsewhere are listed in OtherLinks (their data is kept).
// Linux-only limits (ext4), found by the recovery tests and not fixable without
// administrator rights:
//   - extended attributes too big for the inode live in a separate block that ext4
//     rewrites copy-on-write, so their old content stays in free space (Windows named
//     streams are overwritten in place);
//   - ext4 keeps ~2% of the volume (at most 4096 clusters, /sys/fs/ext4/<dev>/
//     reserved_clusters) that no file can be written to, even by root; data of files
//     deleted earlier that lies there survives WipeFreeSpace. An fsync to commit freed
//     blocks does not help (tested);
//   - a folder removed before ext4 has checkpointed its journal keeps, in its freed
//     blocks, the version last checkpointed (often with every name it ever held): the
//     scrubbed versions exist only in the journal (ChurnJournals) and are never written
//     home. WipeFreeSpace overwrites those blocks.
func ShredFileEx(path string) (ShredInfo, error) {
	unpin := func() {}
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		unpin = pinDirEnd(filepath.Dir(path))
	}
	defer unpin() // after the scrub
	i, err := shredNoScrub(path)
	if err == nil {
		ScrubDirNames([]string{filepath.Dir(path)})
	}
	return i, err
}

// shredNoScrub is ShredFileEx without the folder scrub (batches scrub once at the end).
// The file is identified now and destroyed only if the handle opened exclusively is
// still that file (shredTargetNoScrub); a file found by an earlier walk must go through
// ShredTargets with the identity recorded then.
func shredNoScrub(path string) (ShredInfo, error) {
	t, err := NewShredTarget("", path)
	if err != nil {
		return ShredInfo{}, err
	}
	return shredTargetNoScrub(t)
}

// ShredOutcome is the result of one path in ShredPaths.
type ShredOutcome struct {
	Path string
	ShredInfo
	Err error
}

// ShredPaths shreds many files like ShredFileEx, but scrubs each touched folder only
// once, at the end (much faster than calling ShredFileEx for each). prog gets bytes.
// On cancellation it returns what was done and an error (errors.Is(err, context.Canceled)).
// Each file is identified when its turn comes and destroyed only if no folder on its
// path, up to the root of its volume, is a link or junction (a list made earlier may be
// stale: a folder swapped for a link would send the overwrite elsewhere). A list from a
// walk should go through ShredTargets, with the identities recorded by the walk.
func ShredPaths(ctx context.Context, paths []string, prog Progress) ([]ShredOutcome, error) {
	targets := make([]ShredTarget, 0, len(paths))
	roots := map[string]*ShredRoot{} // each volume root's real path, taken once
	for _, p := range paths {
		root := "" // a relative path: its folders are not checked
		if filepath.IsAbs(p) {
			root = filepath.VolumeName(p) + string(filepath.Separator)
		}
		r := roots[root]
		if r == nil {
			r = NewShredRoot(root)
			roots[root] = r
		}
		targets = append(targets, r.Record(p)) // not identified (gone, swapped, no identity): reported in its place, never touched
	}
	return ShredTargets(ctx, targets, prog)
}

// shredOpen overwrites and deletes an already exclusively opened file (see shredOpenEx).
func shredOpen(f *os.File, path string) (overwritten bool, err error) {
	i, err := shredOpenEx(f, path)
	return i.Overwritten, err
}

// shredOpenEx overwrites and deletes an already exclusively opened file. Overwritten is
// false when the data could not be destroyed in place (hard links to the same data,
// cloud files whose writes go elsewhere): the name is deleted anyway.
func shredOpenEx(f *os.File, path string) (info ShredInfo, err error) {
	links, special := fileKind(f)
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return info, err
	}
	// compressed/sparse: made plain first so the overwrite lands in place (true if it
	// was). Never for a file with other names (its data is kept for them anyway), and
	// makePlain leaves a sparse file sparse when un-sparsing it would not fit on the disk.
	packed := false
	if links <= 1 && special {
		packed = makePlain(f, path, st)
		links, special = fileKind(f)
	}
	switch {
	case links > 1:
		info.Reason = reasonHardLinks
		info.OtherLinks = otherLinks(f, path)
	case special:
		info.Reason = reasonNotInPlace
	default:
		shredStreams(f, path) // named streams / extended attributes first
		// 1) exactly the file's size first: also covers small files kept inside the MFT
		// record; 2) then up to the end of all the space allocated to it (slack,
		// preallocation). Same passes as everywhere else (Method), each flushed to the
		// disk, then read back. Small files (<= 64 KiB) are synced once, after the last
		// pass: on Windows the file is opened write-through, so every pass still reaches
		// the disk; elsewhere the intermediate passes may coalesce in the cache (the
		// final content is random).
		size := st.Size()
		cs := clusterSize(path)
		end := max((size+cs-1)/cs*cs, allocSize(f, st))
		t := wipeTarget{w: f, r: f, sync: f.Sync, size: end, split: size}
		t.syncOnce = t.size <= verifyMin
		if afterPassHook != nil {
			t.afterPass = func(i int) { afterPassHook(i, f) }
		}
		if err := runPasses(context.Background(), t, Method.Passes(), nil); err != nil {
			f.Close()
			return info, err
		}
		f.Truncate(0)
		f.Sync()
		info.Overwritten = true
		if packed {
			info.Reason = reasonWasPacked
		}
	}
	neutralTimes(f) // $SI (and the $FN copied on rename) show nothing about the file
	tmp := randomNameLen(nameLen(path))
	noteDeleted(filepath.Dir(path), runeLen(filepath.Base(path)), len(tmp)) // for the folder's scrub
	err = renameDeleteHandle(f, filepath.Join(filepath.Dir(path), tmp))
	if errors.Is(err, errShredSwapped) {
		err = errShredNameKept // something was already written: never "δεν πειράχτηκε"
	}
	return info, err
}

// openForShred opens path exclusively for shredding (openExclusive). A read-only file
// (mode 0400, or the Windows read-only attribute) cannot be opened for writing, so it is
// made writable first, but never through a path that may lead elsewhere: Lstat must show
// a plain file (no link, no junction), a read handle that does not follow links must be
// that same file and pass check (the caller's identity check; nil: none), and only then
// is its mode changed, through that handle (f.Chmod). Windows cannot change the
// attribute through a read-only handle, so there it is changed by path right after these
// checks, and the file is checked again. The exclusive handle must then be the very same
// file; otherwise the old mode is put back and the file is not opened.
// keep puts the old mode back through the exclusive handle, for a file that the caller
// then decides to keep (a no-op when the mode was not changed).
func openForShred(path string, check func(*os.File) bool) (f *os.File, keep func(), err error) {
	noop := func() {}
	f, err = openExclusive(path)
	if err == nil && shredDenyFirstOpen {
		f.Close()
		f, err = nil, fs.ErrPermission
	}
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		return f, noop, err
	}
	denied := err
	lst, err := os.Lstat(path)
	if err != nil {
		return nil, noop, err
	}
	if !lst.Mode().IsRegular() {
		return nil, noop, &fs.PathError{Op: "open", Path: path, Err: errors.New("δεν είναι κανονικό αρχείο")}
	}
	ro, err := openNoFollow(path)
	if err != nil {
		return nil, noop, err
	}
	defer ro.Close()
	rst, err := ro.Stat()
	if err != nil || !rst.Mode().IsRegular() || !os.SameFile(lst, rst) || (check != nil && !check(ro)) {
		return nil, noop, errShredSwapped
	}
	old := rst.Mode().Perm()
	if old&0o200 != 0 { // already writable: the open failed for another reason
		return nil, noop, denied
	}
	if err := ro.Chmod(old | 0o600); err != nil {
		if runtime.GOOS != "windows" {
			return nil, noop, err
		}
		// Windows: the read handle has no FILE_WRITE_ATTRIBUTES. By path, right after the
		// checks above, and only if the name still is that same plain file.
		if l2, e := os.Lstat(path); e != nil || !l2.Mode().IsRegular() || !os.SameFile(l2, rst) {
			return nil, noop, errShredSwapped
		}
		if err := os.Chmod(path, 0o666); err != nil {
			return nil, noop, err
		}
	}
	undo := func() {
		if ro.Chmod(old) != nil && runtime.GOOS == "windows" {
			if l2, e := os.Lstat(path); e == nil && l2.Mode().IsRegular() && os.SameFile(l2, rst) {
				os.Chmod(path, old)
			}
		}
	}
	f, err = openExclusive(path)
	if err != nil {
		undo()
		return nil, noop, err
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(st, rst) || (check != nil && !check(f)) {
		f.Close()
		undo()
		return nil, noop, errShredSwapped
	}
	return f, func() { f.Chmod(old) }, nil
}

// nameLen: the length of the random name a file is renamed to before it is deleted:
// at least as long as its own name, and exactly as many 15-character exFAT name entries
// (rounded up to a multiple of 15), so exFAT rewrites the entry set in place instead of
// leaving the old one, with the old name, behind. At least 15 characters (60 random
// bits), at most 255.
func nameLen(path string) int {
	n := len([]rune(filepath.Base(path)))
	return min(max((n+14)/15*15, 15), 255)
}

// randomNameLen: n random hex characters.
func randomNameLen(n int) string {
	b := make([]byte, (n+1)/2)
	rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

// shredTree destroys every file under root (links are removed, never followed), then
// the folders bottom-up, each scrubbed before it is removed (RemoveEmptyDir), then
// scrubs root's parent (failed/cancelled extraction).
// Each file's identity is recorded during the walk and checked again by its open handle
// (ShredTarget): a folder swapped for a link meanwhile sends nothing elsewhere.
func shredTree(root string) {
	var files []ShredTarget
	var dirs []string
	sr := NewShredRoot(root)
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
		case d.IsDir():
			dirs = append(dirs, p)
		default:
			if t, err := sr.Target(p); err == nil {
				files = append(files, t)
			}
		}
		return nil
	})
	if afterTreeWalkHook != nil {
		afterTreeWalkHook()
	}
	for _, t := range files {
		if _, err := shredTargetNoScrub(t); err != nil && !errors.Is(err, errShredSwapped) && !errors.Is(err, errShredNameKept) {
			deleteTarget(t) // could not be overwritten: at least its name goes (checked too)
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		RemoveWalkedDir(root, d)
	}
	os.RemoveAll(root)
	ScrubDirNames([]string{filepath.Dir(root)})
}

// removeEmptyDir is RemoveEmptyDir.
func removeEmptyDir(dir string) bool { return RemoveEmptyDir(dir) }

// RemoveEmptyDir deletes a folder only if it is empty, so that its name and the names
// that were in it do not stay behind: its own named streams (Windows) / extended
// attributes are overwritten (ShredDirStreams); the names deleted in it by this process
// are scrubbed while it still exists (ScrubDirNames); it is renamed to a random name of
// the same length class and removed; its name is recorded for its parent's scrub (done
// once per parent: by the next scrub of the parent, by the parent's own removal, or a
// second later, FlushPendingScrubs). If it cannot be removed it gets its name back.
func RemoveEmptyDir(dir string) bool {
	if ents, err := os.ReadDir(dir); err != nil || len(ents) > 0 {
		return false
	}
	if l, ok := takeDeleted(dir); ok { // scrub it before it goes (its index is freed with it)
		noteDeleted(dir, l...)
		ScrubDirNames([]string{dir})
	}
	ShredDirStreams(dir)
	parent := filepath.Dir(dir)
	tmpName := randomNameLen(nameLen(dir))
	tmp := filepath.Join(parent, tmpName)
	if os.Rename(dir, tmp) != nil {
		if os.Remove(dir) != nil {
			return false
		}
		noteDeleted(parent, runeLen(filepath.Base(dir)))
		return true
	}
	if os.Remove(tmp) != nil {
		if os.Rename(tmp, dir) != nil {
			os.Remove(tmp) // last try for the leftover random name
		}
		return false
	}
	noteDeleted(parent, runeLen(filepath.Base(dir)), len(tmpName))
	return true
}

// ShredDirStreams overwrites with the passes of Method, empties and removes the named
// streams of a folder (Windows: "folder:name"; elsewhere its user extended attributes),
// like shredStreams does for a file. Links and junctions are left alone.
func ShredDirStreams(dir string) {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || linkLike(fi) {
		return
	}
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(st, fi) {
		return // swapped meanwhile
	}
	shredStreams(f, dir)
}

// unsparseFits: un-sparsing a file of logical size `size` that holds `alloc` bytes
// on disk would allocate the difference. It is refused when the file is much larger
// than what it holds and the disk does not have that much free space (plus a margin).
func unsparseFits(size, alloc int64, free uint64) bool {
	grow := size - alloc
	if grow <= 0 {
		return true
	}
	much := grow > 64<<20 && size > 2*alloc
	return !much || free > uint64(grow)+256<<20
}

// ShredResult says what happened to each original.
type ShredResult struct {
	Shredded    []string // overwritten and deleted
	DeletedOnly []string // deleted, but the data could not be overwritten in place (see shredOpen)
	Changed     []string // changed after locking (or replaced): KEPT, it is not what the archive holds
	Failed      []string // could not be opened (usually open in another program): KEPT
}

var afterVerifyHook func() // tests only

type verified struct {
	sum [32]byte
	fi  fs.FileInfo
}

// ShredVerified decrypts the whole archive and compares every file in it with the
// originals byte by byte, remembering a SHA-256 of each and its exact identity on disk.
// Only if the whole archive is authentic and matches are the originals destroyed, one by
// one: each is opened exclusively, checked again (same file, same SHA-256) and only then
// overwritten and deleted. A file that changed in between, or was swapped for another
// (e.g. through a junction), is kept. Folders are removed only if they end up empty.
// Use password "" for shared archives (they open with the unlocked identity).
func ShredVerified(ctx context.Context, archive, password string, inputs []string, prog Progress) (res ShredResult, err error) {
	uniq := make([]string, 0, len(inputs))
	seenIn := map[string]bool{}
	for _, in := range inputs {
		k := strings.ToLower(filepath.Clean(in))
		if !seenIn[k] {
			seenIn[k] = true
			uniq = append(uniq, in)
		}
	}
	inputs = uniq
	arcSt, err := os.Stat(archive)
	if err != nil {
		return res, err
	}
	items, _, _, err := collect(inputs, arcSt, nil)
	if err != nil {
		return res, err
	}
	expect := map[string]string{}
	var order []string
	var total int64
	for _, it := range items {
		if !it.info.IsDir() && readable(it.info.Mode()) {
			expect[it.name] = it.src
			order = append(order, it.src)
			total += it.info.Size()
		}
	}
	want, err := verifyHashes(archive, password, expect)
	if err != nil {
		return res, fmt.Errorf("%w (%v)", ErrNotVerified, err)
	}
	if afterVerifyHook != nil {
		afterVerifyHook()
	}
	var done int64
	for _, src := range order {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		w := want[src]
		// made writable (if read-only) only through a handle already checked to be the
		// verified file: never by path, which could lead through a link elsewhere
		f, keep, err := openForShred(src, func(h *os.File) bool {
			st, err := h.Stat()
			return err == nil && os.SameFile(st, w.fi)
		})
		if errors.Is(err, errShredSwapped) {
			res.Changed = append(res.Changed, src)
			continue
		}
		if err != nil {
			res.Failed = append(res.Failed, src)
			continue
		}
		st, err := f.Stat()
		if err != nil || !os.SameFile(st, w.fi) || st.Size() != w.fi.Size() {
			keep()
			f.Close()
			res.Changed = append(res.Changed, src)
			continue
		}
		// The fingerprint (see locked.go) is taken on this same read of exactly the file
		// about to be destroyed, and recorded only once it has been destroyed.
		fp := newFingerprinter(st.Size(), true)
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(h, fp.writer()), f); err != nil || [32]byte(h.Sum(nil)) != w.sum {
			keep()
			f.Close()
			res.Changed = append(res.Changed, src)
			continue
		}
		over, err := shredOpen(f, src)
		switch {
		case err != nil:
			res.Failed = append(res.Failed, src)
		case over:
			res.Shredded = append(res.Shredded, src)
			fp.commitAdd()
		default:
			res.DeletedOnly = append(res.DeletedOnly, src)
			fp.commitAdd()
		}
		done += st.Size()
		if prog != nil {
			prog(done, total)
		}
	}
	// Folders, deepest first, only when they ended up empty.
	var dirs []string
	for _, in := range inputs {
		if st, err := os.Lstat(in); err == nil && st.IsDir() {
			filepath.WalkDir(in, func(p string, d fs.DirEntry, err error) error {
				if err == nil && d.IsDir() {
					dirs = append(dirs, p)
				}
				return nil
			})
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		removeEmptyDir(d)
	}
	// the names of the destroyed originals (and folders) must not linger in the indexes
	scrub := append([]string(nil), dirs...)
	for _, p := range append(append([]string(nil), res.Shredded...), res.DeletedOnly...) {
		scrub = append(scrub, filepath.Dir(p))
	}
	for _, d := range dirs {
		scrub = append(scrub, filepath.Dir(d))
	}
	ScrubDirNames(scrub)
	return res, nil
}

// verifyHashes reads the whole archive (checking its authenticity to the last byte),
// compares each expected entry with the file on disk and returns their SHA-256 and the
// on-disk identity of each file as it was read.
func verifyHashes(archive, password string, expect map[string]string) (map[string]verified, error) {
	tr, finish, closeFn, err := openTar(archive, password, nil)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	out := map[string]verified{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, wrapErr(err)
		}
		name := strings.TrimSuffix(h.Name, "/")
		src, ok := expect[name]
		if !ok || h.Typeflag != tar.TypeReg {
			continue
		}
		if _, dup := out[src]; dup {
			return nil, errors.New("διπλό όνομα στο αρχείο")
		}
		f, err := os.Open(src)
		if err != nil {
			return nil, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		sum := sha256.New()
		same, err := sameContent(f, io.TeeReader(tr, sum))
		f.Close()
		if err != nil {
			return nil, err
		}
		if !same {
			return nil, errors.New("τα περιεχόμενα διαφέρουν")
		}
		out[src] = verified{[32]byte(sum.Sum(nil)), fi}
	}
	if len(out) != len(expect) {
		return nil, errors.New("λείπουν αρχεία")
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return out, nil
}
