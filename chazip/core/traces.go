package core

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// TraceCategory is one kind of trace Windows keeps of what the user did, as found by
// ScanTraces: nothing has been deleted yet.
type TraceCategory struct {
	ID, Name, Note string
	Default        bool     // pre-checked (false: risky, e.g. the Office file cache)
	Files          []string // files that would be destroyed (including those in use)
	Bytes          int64
	InUse          int      // of Files, open in another program: they will be skipped
	Registry       []string // registry keys/values that would be deleted
}

// TraceResult is what CleanTraces did.
type TraceResult struct {
	Cleaned     int      // files, registry entries and the clipboard removed
	DeletedOnly int      // of the files in Cleaned: deleted, but their data could not be overwritten in place
	Skipped     []string // kept: in use, changed, links, outside the category folder
}

var traceCats = []struct {
	id, name, note string
	off            bool // not pre-checked (Default false)
}{
	{"thumbs", "Εικόνες προεπισκόπησης", "Μικρογραφίες και εικονίδια που κρατά η Εξερεύνηση. Συνήθως είναι ανοιχτά από την Εξερεύνηση και παραλείπονται ως «σε χρήση» (δες «Επανεκκίνηση Εξερεύνησης»).", false},
	{"recent", "Πρόσφατα αρχεία", "Συντομεύσεις των πρόσφατων αρχείων, οι λίστες μετάβασης, το ιστορικό της Εκτέλεσης, της γραμμής διευθύνσεων, των διαλόγων «Άνοιγμα/Αποθήκευση» και των αναζητήσεων.", false},
	{"officemru", "Ιστορικό του Office", "Οι λίστες πρόσφατων εγγράφων και φακέλων του Word, του Excel και του PowerPoint, τα σημεία ανάγνωσης, τα «αξιόπιστα έγγραφα» και η αποκατάσταση εγγράφων.", false},
	{"temp", "Προσωρινά αρχεία", "Όλο το περιεχόμενο του φακέλου Temp, εκτός από ό,τι είναι σε χρήση και τους φακέλους του Zzip.", false},
	{"office", "Αντίγραφα του Office", "Μη αποθηκευμένα έγγραφα, αυτόματα αντίγραφα του Word, του Excel και του PowerPoint, και η προσωρινή μνήμη ιστού του Office.", false},
	{"officecache", "Προσωρινή μνήμη αρχείων του Office", "ΠΡΟΣΟΧΗ: εδώ το Office κρατά αρχεία του OneDrive/SharePoint, και ίσως κάποια δεν έχουν ανέβει ακόμη. Σβήσ' το μόνο αν όλα είναι συγχρονισμένα.", true},
	{"notepad", "Καρτέλες του Σημειωματαρίου", "ΠΡΟΣΟΧΗ: σβήνει ΟΡΙΣΤΙΚΑ και τις μη αποθηκευμένες καρτέλες του Σημειωματαρίου των Windows 11 (κείμενο που δεν αποθήκευσες ποτέ σε αρχείο χάνεται). Τσέκαρέ το μόνο αν δεν χρειάζεσαι τίποτα από αυτές. Μόνο όταν το Σημειωματάριο είναι κλειστό.", true},
	{"crash", "Αναφορές σφαλμάτων", "Αρχεία ένδειξης σφαλμάτων (crash dumps) και αναφορές σφαλμάτων των Windows, που μπορεί να περιέχουν κομμάτια από τη μνήμη των προγραμμάτων.", false},
	{"recycle", "Κάδος ανακύκλωσης", "Τα αρχεία του Κάδου σου σε κάθε τοπικό δίσκο, με αντικατάσταση πριν από τη διαγραφή.", false},
	{"clipboard", "Πρόχειρο", "Αδειάζει το πρόχειρο και, όπου γίνεται, και το ιστορικό του (Win+V).", false},
	{"pagefile", "Αρχείο σελιδοποίησης", "", false}, // note from pagefileNote()
}

// traceRoots maps a category ID to its sources, each "folder" + separator + "pattern"
// (a file-name pattern for the folder's own entries, e.g. `…\Recent\*.lnk`). Matching
// folders are emptied whole. nil = the real Windows locations (defaultTraceRoots).
// Tests point it at temporary folders.
var traceRoots map[string][]string

// traceProtected are folders never touched (nil = defaultTraceProtected).
var traceProtected []string

// traceGuard are folders no category folder may be or contain: the profile and the
// known folders (nil = defaultTraceGuard). A category whose folder resolves to one of
// them, or above one, is skipped whole.
var traceGuard []string

// traceInUse reports whether another program has the file open (tests replace it).
var traceInUse = fileInUse

// traceItem is one file found under a category root.
type traceItem struct {
	path, root string // root: the real (resolved) path of the category folder
	size       int64
}

type traceFound struct {
	items []traceItem
	dirs  []traceItem // folders inside the roots, emptied and removed after their files
}

func traceSources(id string) []string {
	if traceRoots != nil {
		return traceRoots[id]
	}
	return defaultTraceRoots()[id]
}

func protectedDirs() []string {
	dirs := traceProtected
	if dirs == nil {
		dirs = defaultTraceProtected()
	}
	var out []string
	for _, d := range dirs {
		if r, err := realPath(d); err == nil {
			out = append(out, r)
		}
		if filepath.IsAbs(d) {
			out = append(out, filepath.Clean(d))
		}
	}
	return out
}

// samePath / under compare paths the way the file system does (case-insensitive on Windows).
func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// under reports whether p is strictly inside folder root.
func under(root, p string) bool {
	root, p = filepath.Clean(root), filepath.Clean(p)
	if len(p) <= len(root) || !samePath(p[:len(root)], root) {
		return false
	}
	return os.IsPathSeparator(p[len(root)]) || os.IsPathSeparator(root[len(root)-1])
}

// traceExcluded: Zzip's own files and folders are never touched.
func traceExcluded(p string, protected []string) bool {
	for _, d := range protected {
		if samePath(filepath.Clean(p), d) || under(d, p) {
			return true
		}
	}
	for _, c := range strings.FieldsFunc(p, func(r rune) bool { return r < 128 && os.IsPathSeparator(byte(r)) }) {
		c = strings.ToLower(c)
		if c == "zzip" || strings.HasPrefix(c, "zzipwipe-") || strings.HasPrefix(c, "zzipfreespacewipe-") || strings.HasPrefix(c, ".zzip") {
			return true
		}
	}
	switch strings.ToLower(filepath.Ext(p)) {
	case ".zzip", ".zzid":
		return true
	}
	return false
}

// safeRoot refuses folders whose emptying could never be meant: relative paths and
// whole drives.
func safeRoot(root string) bool {
	return filepath.IsAbs(root) && filepath.Dir(filepath.Clean(root)) != filepath.Clean(root)
}

// tempRootOK: %TEMP% is emptied whole, so it is accepted only if it really is the
// user's temp folder: its last element is Temp or Tmp, it is inside %LOCALAPPDATA%, it is
// not %WINDIR%\Temp, and it neither is nor contains the profile or any known folder
// (a misconfigured TEMP must never empty the profile, Documents or a drive).
func tempRootOK(temp, local, windir string, known []string) bool {
	if !safeRoot(temp) || local == "" || !filepath.IsAbs(local) {
		return false
	}
	temp = filepath.Clean(temp)
	if b := strings.ToLower(filepath.Base(temp)); b != "temp" && b != "tmp" {
		return false
	}
	if !under(local, temp) || (windir != "" && samePath(temp, filepath.Join(windir, "Temp"))) {
		return false
	}
	for _, k := range append(known, local) {
		if k != "" && (samePath(filepath.Clean(k), temp) || under(temp, k)) {
			return false
		}
	}
	return true
}

// guarded: root is, or contains, one of the guard folders.
func guarded(root string, guard []string) bool {
	for _, g := range guard {
		if g != "" && (samePath(filepath.Clean(g), filepath.Clean(root)) || under(root, g)) {
			return true
		}
	}
	return false
}

func matchName(pat, name string) bool {
	if runtime.GOOS == "windows" {
		pat, name = strings.ToLower(pat), strings.ToLower(name)
	}
	ok, _ := filepath.Match(pat, name)
	return ok
}

// linkLike: symlinks, junctions and any other reparse point are never followed.
func linkLike(fi fs.FileInfo) bool {
	return fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 || isReparse(fi)
}

// scanTrace finds the files of one category without touching anything.
func scanTrace(ctx context.Context, id string, protected []string) (traceFound, error) {
	var out traceFound
	guard := traceGuard
	if guard == nil {
		guard = defaultTraceGuard()
	}
	seen := map[string]bool{}
	var walk func(root, p string, fi fs.FileInfo, depth int)
	walk = func(root, p string, fi fs.FileInfo, depth int) {
		if linkLike(fi) || traceExcluded(p, protected) || depth > 64 || ctx.Err() != nil {
			return
		}
		key := strings.ToLower(p)
		if seen[key] {
			return
		}
		seen[key] = true
		switch {
		case fi.IsDir():
			ents, err := os.ReadDir(p)
			if err != nil {
				return
			}
			for _, e := range ents {
				c := filepath.Join(p, e.Name())
				if cfi, err := os.Lstat(c); err == nil {
					walk(root, c, cfi, depth+1)
				}
			}
			out.dirs = append(out.dirs, traceItem{path: p, root: root})
		case fi.Mode().IsRegular():
			out.items = append(out.items, traceItem{path: p, root: root, size: fi.Size()})
		}
	}
	for _, src := range traceSources(id) {
		dir, pat := filepath.Dir(src), filepath.Base(src)
		if !safeRoot(dir) || traceExcluded(dir, protected) {
			continue
		}
		dfi, err := os.Lstat(dir)
		if err != nil || !dfi.IsDir() {
			continue
		}
		root, err := realPath(dir)
		if err != nil || !safeRoot(root) || traceExcluded(root, protected) || guarded(root, guard) {
			continue
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !matchName(pat, e.Name()) {
				continue
			}
			p := filepath.Join(dir, e.Name())
			if fi, err := os.Lstat(p); err == nil {
				walk(root, p, fi, 0)
			}
		}
	}
	return out, ctx.Err()
}

// DefaultTraces lists, in order and without scanning, the categories that are
// pre-checked (Default): what the deep clean's «Ίχνη των Windows» step cleans.
// "recycle" and "pagefile" have their own steps and are left out.
func DefaultTraces() []TraceCategory {
	var out []TraceCategory
	for _, c := range traceCats {
		if c.off || c.id == "recycle" || c.id == "pagefile" {
			continue
		}
		out = append(out, TraceCategory{ID: c.id, Name: c.name, Note: c.note, Default: true})
	}
	return out
}

// ScanTraces lists every category with what it would delete; nothing is deleted.
// On cancellation it returns the error (errors.Is(err, context.Canceled)).
func ScanTraces(ctx context.Context) ([]TraceCategory, error) {
	prot := protectedDirs()
	var out []TraceCategory
	for _, c := range traceCats {
		tc := TraceCategory{ID: c.id, Name: c.name, Note: c.note, Default: !c.off}
		if n := categoryNote(c.id); n != "" {
			tc.Note = n
		}
		if c.id == "pagefile" {
			tc.Note = pagefileNote()
		}
		found, err := scanTrace(ctx, c.id, prot)
		if err != nil {
			return nil, err
		}
		for _, it := range found.items {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			tc.Files = append(tc.Files, it.path)
			tc.Bytes += it.size
			if traceInUse(it.path) {
				tc.InUse++
			}
		}
		tc.Registry = scanRegistry(c.id)
		out = append(out, tc)
	}
	return out, nil
}

var (
	errTraceSkip = errors.New("skipped")
	errTraceGone = errors.New("gone") // vanished since the scan: counts as nothing
)

// shredTrace destroys one file only if it is still a plain file really inside its
// category folder, checked again on the open handle (so a folder swapped for a
// junction in the meantime cannot redirect it).
func shredTrace(it traceItem, protected []string) (overwritten bool, err error) {
	return shredTraceCheck(it, protected, nil)
}

// shredTraceCheck is shredTrace with an extra check made on the opened file itself
// (nil = none) before anything is overwritten.
func shredTraceCheck(it traceItem, protected []string, check func(f *os.File) bool) (overwritten bool, err error) {
	fi, err := os.Lstat(it.path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, errTraceGone
	}
	if err != nil || linkLike(fi) || !fi.Mode().IsRegular() || traceExcluded(it.path, protected) || traceInUse(it.path) {
		return false, errTraceSkip
	}
	if real, err := realPath(it.path); err != nil || !under(it.root, real) || traceExcluded(real, protected) {
		return false, errTraceSkip
	}
	os.SameFile(fi, fi) // load its identity now, before nobody else may open it
	f, err := openExclusive(it.path)
	if err != nil && fi.Mode().Perm()&0o200 == 0 {
		os.Chmod(it.path, 0o666) // read-only attribute
		f, err = openExclusive(it.path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, errTraceGone
	}
	if err != nil {
		return false, errTraceSkip // usually: open in another program
	}
	st, err := f.Stat()
	hp, herr := handlePath(f)
	if err != nil || herr != nil || !st.Mode().IsRegular() || isReparse(st) || !os.SameFile(st, fi) ||
		!under(it.root, hp) || traceExcluded(hp, protected) {
		f.Close()
		return false, errTraceSkip
	}
	if check != nil && !check(f) {
		f.Close()
		return false, errTraceSkip
	}
	return shredOpen(f, it.path)
}

// traceFileCost weighs each file in CleanTraces' progress (opening, renaming and
// deleting cost about as much as writing this many bytes).
const traceFileCost = 64 << 10

// CleanTraces destroys the categories ids (scanned again here, the earlier scan is not
// trusted) with the passes of Method. Files in use, links and anything outside the
// category folders are skipped; files that vanished since are ignored. On cancellation
// it returns what was done so far and the error (errors.Is(err, context.Canceled)).
func CleanTraces(ctx context.Context, ids []string, prog Progress) (res TraceResult, err error) {
	prot := protectedDirs()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var found []traceFound
	var total, done int64
	var touched []string // folders whose index is scrubbed at the end
	defer func() { ScrubDirNames(touched) }()
	for _, c := range traceCats {
		if want[c.id] {
			f, err := scanTrace(ctx, c.id, prot)
			if err != nil {
				return res, err
			}
			found = append(found, f)
			for _, it := range f.items {
				total += it.size + traceFileCost
			}
		}
	}
	for _, c := range traceCats {
		if want[c.id] {
			preCleanTrace(c.id) // e.g. clear Explorer's recent list before its files
		}
	}
	for _, f := range found {
		for _, it := range f.items {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			over, err := shredTrace(it, prot)
			switch {
			case err == nil:
				res.Cleaned++
				touched = append(touched, filepath.Dir(it.path))
				if !over {
					res.DeletedOnly++
				}
			case err != errTraceGone:
				res.Skipped = append(res.Skipped, it.path)
			}
			done += it.size + traceFileCost
			if prog != nil {
				prog(done, total)
			}
		}
		dirs := f.dirs
		sort.Slice(dirs, func(i, j int) bool { return len(dirs[i].path) > len(dirs[j].path) })
		for _, d := range dirs {
			fi, err := os.Lstat(d.path)
			if err != nil || linkLike(fi) || !fi.IsDir() {
				continue
			}
			if real, err := realPath(d.path); err == nil && under(d.root, real) && !traceExcluded(real, prot) {
				if removeEmptyDir(d.path) {
					touched = append(touched, filepath.Dir(d.path))
				}
			}
		}
	}
	for _, c := range traceCats {
		if !want[c.id] {
			continue
		}
		n, sk := cleanRegistry(c.id)
		res.Cleaned += n
		res.Skipped = append(res.Skipped, sk...)
		if c.id == "clipboard" && clearClipboard() {
			res.Cleaned++
		}
	}
	if prog != nil && total > 0 {
		prog(total, total)
	}
	return res, nil
}

// RestartExplorerForThumbs destroys the thumbnail and icon caches that Explorer keeps
// open: Explorer is closed through the Restart Manager, the caches are destroyed with
// the passes of Method, and Explorer is started again. Opt-in (the desktop and open
// Explorer windows disappear for a moment). Windows only.
func RestartExplorerForThumbs(ctx context.Context) (TraceResult, error) {
	var res TraceResult
	prot := protectedDirs()
	found, err := scanTrace(ctx, "thumbs", prot)
	if err != nil || len(found.items) == 0 {
		return res, err
	}
	paths := make([]string, len(found.items))
	for i, it := range found.items {
		paths[i] = it.path
	}
	err = withFilesReleased(paths, func() {
		for _, it := range found.items {
			over, err := shredTraceCheck(it, prot, nil)
			switch {
			case err == nil:
				res.Cleaned++
				if !over {
					res.DeletedOnly++
				}
			case err != errTraceGone:
				res.Skipped = append(res.Skipped, it.path)
			}
		}
	})
	return res, err
}
