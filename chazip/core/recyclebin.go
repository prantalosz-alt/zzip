package core

// «Κάδος (ασφαλής)»: the current user's Recycle Bin read straight from the disk, never
// through Explorer (no shell enumeration, thumbnails, Recent entries or temp copies).
// Each drive keeps the user's deleted items in X:\$Recycle.Bin\<SID>\: for every item a
// small "$I<id>" file (original path, size, deletion time) and the item itself,
// "$R<id>" (a file or a whole folder tree). Only the current user's SID folder is ever
// read: other users' bins are never opened. See docs/recyclebin-design.md.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/text/unicode/norm"
)

// CertRecycleBin is the certificate target of «Οριστικό άδειασμα» of the Recycle Bin.
const CertRecycleBin = "recyclebin"

func init() {
	// the certificate's Greek name (certTargetNames lives in wipecert_pdf.go)
	if _, ok := certTargetNames[CertRecycleBin]; !ok {
		certTargetNames[CertRecycleBin] = "Κάδος"
	}
}

// RecycleInfo is the content of a $I file.
type RecycleInfo struct {
	Version int       // 1 (Vista–8.1) or 2 (Windows 10 and later)
	Size    int64     // bytes of the item (for a folder: of everything in it)
	Deleted time.Time // UTC; zero if the file had none
	Path    string    // the original full path
}

// Limits of a $I file: version 1 is exactly 544 bytes (24 + 520), version 2 is 28
// bytes plus the path (at most 32767 characters and the NUL).
const (
	recycleV1Size    = 24 + 520
	recycleMaxPath   = 32768 // characters, NUL included
	recycleInfoLimit = 28 + 2*recycleMaxPath
)

// ErrRecycleInfo means a $I file is not a valid Recycle Bin record.
var ErrRecycleInfo = errors.New("δεν είναι έγκυρο αρχείο στοιχείων του Κάδου ($I)")

// ParseRecycleInfo reads a $I file. Anything malformed is refused (never a panic, never
// a guess): an unknown version, a short or oversized file, a length past the end, a
// path without its NUL, an empty path or a size that does not fit an int64.
func ParseRecycleInfo(b []byte) (RecycleInfo, error) {
	if len(b) < 24 || len(b) > recycleInfoLimit {
		return RecycleInfo{}, ErrRecycleInfo
	}
	ver := binary.LittleEndian.Uint64(b)
	size := binary.LittleEndian.Uint64(b[8:])
	if size > math.MaxInt64 {
		return RecycleInfo{}, ErrRecycleInfo
	}
	info := RecycleInfo{Size: int64(size), Deleted: filetimeUTC(binary.LittleEndian.Uint64(b[16:]))}
	var raw []byte
	switch ver {
	case 1:
		if len(b) < recycleV1Size {
			return RecycleInfo{}, ErrRecycleInfo
		}
		info.Version, raw = 1, b[24:recycleV1Size]
	case 2:
		if len(b) < 28 {
			return RecycleInfo{}, ErrRecycleInfo
		}
		n := binary.LittleEndian.Uint32(b[24:])
		if n == 0 || n > recycleMaxPath || uint64(len(b)-28) < 2*uint64(n) {
			return RecycleInfo{}, ErrRecycleInfo
		}
		info.Version, raw = 2, b[28:28+2*int(n)]
	default:
		return RecycleInfo{}, ErrRecycleInfo
	}
	u := make([]uint16, 0, len(raw)/2)
	end := false
	for i := 0; i+1 < len(raw); i += 2 {
		c := binary.LittleEndian.Uint16(raw[i:])
		if c == 0 {
			end = true
			break
		}
		u = append(u, c)
	}
	if !end || len(u) == 0 {
		return RecycleInfo{}, ErrRecycleInfo
	}
	info.Path = string(utf16.Decode(u)) // unpaired surrogates become U+FFFD
	return info, nil
}

// filetimeUTC converts a FILETIME (100 ns since 1601) to UTC; 0 and values past the
// year 9999 give the zero time.
func filetimeUTC(ft uint64) time.Time {
	const toUnix = 11644473600      // seconds from 1601 to 1970
	const max = 2650467743999999999 // 9999-12-31 23:59:59.9999999
	if ft == 0 || ft > max {
		return time.Time{}
	}
	return time.Unix(int64(ft/1e7)-toUnix, int64(ft%1e7)*100).UTC()
}

// RecycleItem is one deleted item of the current user's bin on one drive.
type RecycleItem struct {
	Bin     string // the bin folder: X:\$Recycle.Bin\<SID>
	ID      string // the name after "$I"/"$R" (e.g. "A1B2C3.txt")
	IPath   string // the $I file; "" when it is missing (orphan $R)
	RPath   string // the $R file or folder; "" when it is missing (orphan $I)
	Info    RecycleInfo
	InfoErr bool  // the $I file exists but is not valid
	IsDir   bool  // $R is a folder
	Files   int   // a folder: the files in it (links counted, never followed)
	Bytes   int64 // the bytes really there: the $R file, or every file in the $R folder
	Partial bool  // a folder too big or too deep to count fully
}

// Name is the original name (or the $R/$I name when the original is unknown).
func (it RecycleItem) Name() string {
	if it.Info.Path != "" {
		return winBase(it.Info.Path)
	}
	if it.RPath != "" {
		return filepath.Base(it.RPath)
	}
	return filepath.Base(it.IPath)
}

// OrigDir is the original folder ("" when unknown).
func (it RecycleItem) OrigDir() string {
	if it.Info.Path == "" {
		return ""
	}
	return winDir(it.Info.Path)
}

// Orphan: only one half of the pair exists (Explorer does not show these items, but
// the data, or the original name, is still on the disk).
func (it RecycleItem) Orphan() bool { return it.IPath == "" || it.RPath == "" }

// Restorable: there is something to restore and its original path is known and valid.
func (it RecycleItem) Restorable() bool {
	return it.RPath != "" && it.IPath != "" && !it.InfoErr && ValidRestorePath(it.Info.Path)
}

// Size is what the list shows: the bytes really there, or the $I size when the $R is gone.
func (it RecycleItem) Size() int64 {
	if it.RPath == "" {
		return it.Info.Size
	}
	return it.Bytes
}

// winBase / winDir split a Windows path ("\" separated) on any platform.
func winBase(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func winDir(p string) string {
	i := strings.LastIndexByte(p, '\\')
	switch {
	case i < 0:
		return ""
	case i == 2 && len(p) > 2 && p[1] == ':':
		return p[:3] // "C:\"
	}
	return p[:i]
}

// recycleDirsFn lists the current user's bin folder on every fixed and removable drive
// (tests point it at temporary folders).
var recycleDirsFn = defaultRecycleDirs

// RecycleBinDirs is the current user's bin folder on each local drive (existing or not).
func RecycleBinDirs() []string { return recycleDirsFn() }

// Limits of a folder count (a hostile or huge tree never hangs the list).
const (
	recycleCountMax = 200000
	recycleDepthMax = 64
)

// ScanRecycleBin lists every item of the current user's bin on every local drive,
// newest first. Nothing is opened but the $I files (read, at most 64 KiB each); $R
// folders are walked to count their files, without following links or junctions.
func ScanRecycleBin(ctx context.Context) ([]RecycleItem, error) {
	var out []RecycleItem
	for _, d := range recycleDirsFn() {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		out = append(out, scanRecycleDir(ctx, d, true)...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Info.Deleted.After(out[j].Info.Deleted) })
	return out, ctx.Err()
}

// recycleBinOK: dir is a real folder, not a link or junction (never followed).
func recycleBinOK(dir string) bool {
	fi, err := os.Lstat(dir)
	return err == nil && fi.IsDir() && !linkLike(fi)
}

// scanRecycleDir pairs the $I and $R entries of one bin folder (by the same ID, case
// insensitive). count walks $R folders (files and bytes).
func scanRecycleDir(ctx context.Context, dir string, count bool) []RecycleItem {
	if !recycleBinOK(dir) {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	byID := map[string]*RecycleItem{}
	var order []string
	get := func(id string) *RecycleItem {
		k := strings.ToUpper(id)
		if it := byID[k]; it != nil {
			return it
		}
		it := &RecycleItem{Bin: dir, ID: id}
		byID[k] = it
		order = append(order, k)
		return it
	}
	for _, e := range ents {
		name := e.Name()
		if len(name) < 3 || name[0] != '$' {
			continue // desktop.ini and anything else
		}
		id := name[2:]
		p := filepath.Join(dir, name)
		switch name[1] {
		case 'I', 'i':
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			it := get(id)
			it.IPath = p
			info, err := readRecycleInfo(p)
			it.Info, it.InfoErr = info, err != nil
		case 'R', 'r':
			fi, err := os.Lstat(p)
			if err != nil {
				continue
			}
			it := get(id)
			it.RPath = p
			it.IsDir = fi.IsDir() && !linkLike(fi)
			if !it.IsDir {
				it.Bytes = fi.Size()
			}
		}
	}
	out := make([]RecycleItem, 0, len(order))
	for _, k := range order {
		it := byID[k]
		if count && it.IsDir {
			it.Files, it.Bytes, it.Partial = countTree(ctx, it.RPath)
		}
		out = append(out, *it)
	}
	return out
}

// readRecycleInfo reads and parses one $I file (never more than recycleInfoLimit+1 bytes).
func readRecycleInfo(p string) (RecycleInfo, error) {
	f, err := os.Open(p)
	if err != nil {
		return RecycleInfo{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, recycleInfoLimit+1))
	if err != nil {
		return RecycleInfo{}, err
	}
	return ParseRecycleInfo(b)
}

// countTree counts the files (and their bytes) under root, never following links.
func countTree(ctx context.Context, root string) (files int, bytes int64, partial bool) {
	var walk func(p string, depth int)
	walk = func(p string, depth int) {
		if partial || ctx.Err() != nil {
			return
		}
		if depth > recycleDepthMax || files >= recycleCountMax {
			partial = true
			return
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			return
		}
		for _, e := range ents {
			c := filepath.Join(p, e.Name())
			fi, err := os.Lstat(c)
			if err != nil {
				continue
			}
			if fi.IsDir() && !linkLike(fi) {
				walk(c, depth+1)
				continue
			}
			files++
			if fi.Mode().IsRegular() {
				bytes += fi.Size()
			}
		}
	}
	walk(root, 0)
	return files, bytes, partial
}

// ErrRecycleTooBig: the item is larger than what may be read into memory.
var ErrRecycleTooBig = errors.New("πολύ μεγάλο για προεπισκόπηση μέσα στο Zzip")

// ReadRecycleFile reads a $R file straight into memory for a preview inside Zzip:
// never copied, never handed to Explorer or another program. It must be a plain file
// (not a link) of at most limit bytes, and the file opened must be the one checked.
func ReadRecycleFile(it RecycleItem, limit int64) ([]byte, error) {
	if it.RPath == "" || it.IsDir {
		return nil, errors.New("δεν είναι αρχείο")
	}
	if err := insideBin(it, it.RPath); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(it.RPath)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || linkLike(fi) {
		return nil, errors.New("δεν είναι κανονικό αρχείο")
	}
	if fi.Size() > limit {
		return nil, ErrRecycleTooBig
	}
	f, err := os.Open(it.RPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(st, fi) {
		return nil, errors.New("το αρχείο άλλαξε μόλις τώρα")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		Zero(b)
		return nil, err
	}
	if int64(len(b)) > limit {
		Zero(b)
		return nil, ErrRecycleTooBig
	}
	return b, nil
}

// insideBin: p is really (links and junctions resolved) inside the item's bin folder,
// and that folder is a real folder.
func insideBin(it RecycleItem, p string) error {
	if !recycleBinOK(it.Bin) {
		return errors.New("ο φάκελος του Κάδου δεν είναι κανονικός φάκελος")
	}
	if !under(it.Bin, p) {
		return errors.New("εκτός του Κάδου")
	}
	rb, err1 := realPath(it.Bin)
	rp, err2 := realPath(p)
	if err1 != nil || err2 != nil || !under(rb, rp) {
		return errors.New("στην πραγματικότητα βρίσκεται εκτός του Κάδου")
	}
	return nil
}

// ---------- Επαναφορά ----------

// ValidRestorePath accepts only a plain local path "X:\…" that Windows could have
// deleted: no UNC or device paths, no "."/".." or empty parts, no named streams
// (":" past the drive), no characters Windows forbids in names, no trailing dot or
// space, no reserved device names (CON, NUL, COM1…). Anything else from a $I file is
// never used to create or move anything.
func ValidRestorePath(p string) bool {
	if !validRecyclePath(p) || strings.ContainsRune(p, 0xFFFD) {
		return false
	}
	for _, part := range strings.Split(p[3:], `\`) {
		if strings.ContainsAny(part, `<>:"|?*`) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
		// the same reserved names Extract refuses (archive.go): CON, NUL, COM0-9 and
		// COM¹²³ / LPT¹²³ (Windows reserves the superscript digits too), also NFKC-folded
		if isReservedWin(part) || isReservedWin(norm.NFKC.String(part)) {
			return false
		}
	}
	return true
}

// ErrRestoreSystemFolder: the restore target is in a system folder or a Startup / Start
// menu folder (anything put there runs, or is offered to run, on its own).
var ErrRestoreSystemFolder = errors.New("η θέση επαναφοράς είναι μέσα σε φάκελο συστήματος ή εκκίνησης (Startup / μενού Έναρξη): για ασφάλεια η επαναφορά δεν γίνεται εκεί. Διάλεξε άλλη θέση")

// restoreSystemTop: folders at the root of a drive that belong to Windows or to programs.
var restoreSystemTop = map[string]bool{
	"windows": true, "winnt": true, "program files": true, "program files (x86)": true,
	"programdata": true, "$recycle.bin": true, "recycler": true, "system volume information": true,
	"recovery": true, "boot": true, "efi": true, "config.msi": true, "msocache": true,
	"$winreagent": true, "$windows.~bt": true, "$windows.~ws": true, "$sysreset": true,
	"$getcurrent": true, "documents and settings": true, "intel": true, "perflogs": true,
}

// restoreAutoStart: folder names, anywhere on the path, whose content runs (or is
// offered to run) by itself: the Start menu with its Startup folder, the Office startup
// folders, and the Windows/System folders under a user profile.
var restoreAutoStart = map[string]bool{"start menu": true, "startup": true, "xlstart": true}

// restoreSystemEnv: the system folders as this Windows has them (empty elsewhere).
var restoreSystemEnv = []string{"SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
	"ProgramData", "ALLUSERSPROFILE", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432"}

// restoreDenied refuses a restore target inside a system folder (Windows, Program Files,
// ProgramData, the bin itself, System Volume Information, …, at the root of a drive or
// where the environment puts them) or inside a Startup / Start menu folder, and any part
// that looks like an 8.3 short name ("PROGRA~1"), which could name one of them in
// disguise. Case-insensitive, both separators.
func restoreDenied(p string) error {
	clean := strings.ReplaceAll(p, "/", `\`)
	vol := ""
	if len(clean) >= 2 && clean[1] == ':' {
		vol, clean = clean[:2], clean[2:]
	}
	var parts []string
	for _, part := range strings.Split(clean, `\`) {
		if part != "" && part != "." {
			parts = append(parts, strings.ToLower(strings.TrimRight(part, ". ")))
		}
	}
	for i, part := range parts {
		if i == 0 && vol != "" && restoreSystemTop[part] {
			return ErrRestoreSystemFolder
		}
		if restoreAutoStart[part] || shortName83(part) {
			return ErrRestoreSystemFolder
		}
	}
	if vol != "" {
		for _, env := range restoreSystemEnv {
			d := os.Getenv(env)
			if len(d) < 3 || d[1] != ':' {
				continue
			}
			d = strings.TrimRight(strings.ReplaceAll(d, "/", `\`), `\`)
			full := vol + `\` + strings.Join(parts, `\`)
			if strings.EqualFold(full, d) || len(full) > len(d) && strings.EqualFold(full[:len(d)], d) && full[len(d)] == '\\' {
				return ErrRestoreSystemFolder
			}
		}
	}
	return nil
}

// shortName83: "PROGRA~1", "WINDOW~2.OLD": up to 6 characters, "~", digits, and an
// extension of up to 3.
func shortName83(s string) bool {
	stem, ext, _ := strings.Cut(s, ".")
	if len(ext) > 3 || strings.Contains(ext, ".") {
		return false
	}
	i := strings.LastIndexByte(stem, '~')
	if i < 1 || i > 6 || i == len(stem)-1 || len(stem) > 8 {
		return false
	}
	for _, c := range stem[i+1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// errLinkOnTheWay: a folder on the way to the restore target is a link or junction.
var errLinkOnTheWay = errors.New("ένας φάκελος στη διαδρομή προορισμού είναι σύνδεσμος (junction) ή δεν είναι φάκελος: η επαναφορά δεν γίνεται εκεί. Διάλεξε άλλη θέση")

// mkdirNoLinks makes sure dir exists as real folders all the way from the drive root:
// every folder on the way is checked with Lstat and refused if it is a link, junction
// (any reparse point) or not a folder; a missing one is created (one level at a time,
// then checked again). A junction anywhere above the target could otherwise move the
// restored item somewhere else entirely.
func mkdirNoLinks(dir string) error { return dirsNoLinks(dir, true) }

// rbAfterCheck is a test hook: called after the last check, right before the move.
var rbAfterCheck func(cand string)

// dirsNoLinks is mkdirNoLinks; with create false a missing folder is an error.
func dirsNoLinks(dir string, create bool) error {
	dir = filepath.Clean(dir)
	vol := filepath.VolumeName(dir)
	sep := string(filepath.Separator)
	cur := vol + sep
	for _, part := range strings.Split(strings.Trim(dir[len(vol):], sep), sep) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) && create {
			if err := os.Mkdir(cur, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			fi, err = os.Lstat(cur)
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() || linkLike(fi) {
			return errLinkOnTheWay
		}
	}
	return nil
}

// recycleLocalPath maps a Windows path from a $I file to a path of this system
// (identity on Windows; tests on other systems map it into a temporary folder).
var recycleLocalPath = func(p string) string { return p }

// ErrRestoreOtherDrive: a deleted item can only be moved back to the drive it is on.
var ErrRestoreOtherDrive = errors.New("η επαναφορά γίνεται μόνο στον ίδιο δίσκο με τον Κάδο του")

// RestoreRecycleItem moves the $R item back to target (its original path when target
// is "") and then shreds its $I file. The item is moved, never copied, so nothing of
// it is left behind in the bin; it must stay on the same drive. A name already taken
// is never replaced: «όνομα (2).ext», «(3)»… are tried instead (the move itself
// refuses to replace, so no race can overwrite a file). A missing folder on the way
// is created. Returns the final path.
func RestoreRecycleItem(it RecycleItem, target string) (string, error) {
	if it.RPath == "" {
		return "", errors.New("λείπει το περιεχόμενο ($R): δεν υπάρχει κάτι να επαναφερθεί")
	}
	if target == "" {
		if !it.Restorable() {
			return "", errors.New("η αρχική θέση δεν είναι γνωστή ή δεν είναι έγκυρη: διάλεξε πού να επαναφερθεί")
		}
		target = it.Info.Path
	}
	if !ValidRestorePath(target) {
		return "", errors.New("μη έγκυρη θέση επαναφοράς")
	}
	if drive := filepath.VolumeName(it.Bin); runtime.GOOS == "windows" && !strings.EqualFold(drive, target[:2]) {
		return "", ErrRestoreOtherDrive
	}
	if err := insideBin(it, it.RPath); err != nil {
		return "", err
	}
	if err := restoreDenied(target); err != nil { // as written in $I / chosen
		return "", err
	}
	local := recycleLocalPath(target)
	parent := filepath.Dir(local)
	if err := mkdirNoLinks(parent); err != nil { // every folder from the drive root down
		return "", err
	}
	// The folder is opened and identified (heldDir; on Windows it then cannot be renamed
	// while held), the item too, and both are checked again right before each move and
	// right after it: a folder swapped for a junction in between sends the item back.
	hd, err := holdDir(parent)
	if err != nil {
		return "", errLinkOnTheWay
	}
	defer hd.Close()
	if err := dirsNoLinks(parent, false); err != nil || !hd.same() {
		return "", errLinkOnTheWay
	}
	// and where it really is (8.3 short names, other spellings, a relocated Windows)
	if err := restoreDenied(filepath.Join(hd.final, filepath.Base(local))); err != nil {
		return "", err
	}
	rst, err := os.Lstat(it.RPath)
	if err != nil {
		return "", err
	}
	if err := insideBin(it, it.RPath); err != nil {
		return "", err
	}
	ext := filepath.Ext(local)
	if it.IsDir {
		ext = "" // «Φάκελος.v2» → «Φάκελος.v2 (2)»
	}
	stem := strings.TrimSuffix(local, ext)
	var final string
	for n := 1; n <= 1000; n++ {
		cand := local
		if n > 1 {
			cand = fmt.Sprintf("%s (%d)%s", stem, n, ext)
		}
		if dirsNoLinks(parent, false) != nil || !hd.same() {
			return "", errLinkOnTheWay
		}
		if st, err := os.Lstat(it.RPath); err != nil || !os.SameFile(st, rst) {
			return "", errors.New("το περιεχόμενο ($R) άλλαξε στο μεταξύ: δεν επαναφέρθηκε")
		}
		if rbAfterCheck != nil {
			rbAfterCheck(cand)
		}
		err := renameNoReplace(it.RPath, cand)
		if err == nil {
			if dirsNoLinks(parent, false) != nil || !hd.same() || !hd.holds(filepath.Base(cand), rst) {
				// moved in the instant after the check: wherever it went, back into the bin
				if st, e := os.Lstat(cand); e == nil && os.SameFile(st, rst) {
					renameNoReplace(cand, it.RPath)
				}
				return "", errLinkOnTheWay
			}
			final = cand
			break
		}
		if !os.IsExist(err) {
			return "", err
		}
	}
	if final == "" {
		return "", errors.New("δεν βρέθηκε ελεύθερο όνομα στον προορισμό")
	}
	if it.IPath != "" {
		ShredFileEx(it.IPath) // holds the original path: scrubbed, not just deleted
	}
	return final, nil
}

// ---------- Οριστική διαγραφή ----------

// methodBoost raises Method to Gutmann for the bin jobs that asked for it (never
// lowers it: other jobs running meanwhile only get more passes). Counted, so two bin
// jobs at once restore it only when both are done.
var methodBoost struct {
	sync.Mutex
	n     int
	saved WipeMethod
}

// RecycleMethod is the method a bin job really uses: Gutmann if the bin's method or
// the app's method (Method) is Gutmann, so the bin never gets fewer passes than the
// rest of the app.
func RecycleMethod(m WipeMethod) WipeMethod {
	if m == WipeGutmann35 || Method == WipeGutmann35 {
		return WipeGutmann35
	}
	return WipeDoD7
}

// boostMethod sets Method to m for the job when that means more passes; the returned
// function puts it back (the app re-reads its own setting after the job too).
func boostMethod(m WipeMethod) func() {
	methodBoost.Lock()
	defer methodBoost.Unlock()
	if m != WipeGutmann35 || (Method == WipeGutmann35 && methodBoost.n == 0) {
		return func() {}
	}
	if methodBoost.n == 0 {
		methodBoost.saved = Method
		Method = WipeGutmann35
	}
	methodBoost.n++
	return func() {
		methodBoost.Lock()
		defer methodBoost.Unlock()
		if methodBoost.n--; methodBoost.n == 0 {
			Method = methodBoost.saved
		}
	}
}

// RecycleShredResult says what ShredRecycleItems did.
type RecycleShredResult struct {
	Method      WipeMethod // the method really used (see RecycleMethod)
	Items       int        // items fully removed from the bin ($R and $I gone)
	Files       int        // files destroyed
	Overwritten int        // of Files, overwritten in place
	DeletedOnly int        // of Files, only deleted (compressed, sparse, cloud, hard links)
	Links       int        // links/junctions removed (their target untouched)
	Failed      []string   // "path: why"
	OtherLinks  []string   // other names of hard-linked data (still readable there)
	Bytes       int64
}

// recycleFileCost is the progress weight of a file besides its bytes.
const recycleFileCost = 4096

// ShredRecycleItems destroys bin items with the app's shred engine (ShredTargets: each
// file's identity recorded by the walk and checked again by its handle, opened
// exclusively, named streams, every pass of the method over all the allocated space,
// read back, times neutralised, random name, folder index scrubbed): every file of
// each $R (folders walked, links and junctions removed but never followed, every file
// checked to be really inside the bin), then the emptied folders (RemoveEmptyDir), and
// last its $I file, so an item cancelled halfway still shows in the bin. m is the
// method chosen for the bin; Method (the app's) is raised to it for the job if it has
// more passes. cert (may be nil) gets one line per file, by its original path.
// On cancellation it returns what was done and the error.
func ShredRecycleItems(ctx context.Context, items []RecycleItem, m WipeMethod, prog Progress, cert *WipeCertificate) (RecycleShredResult, error) {
	res := RecycleShredResult{Method: RecycleMethod(m)}
	defer boostMethod(res.Method)()
	record := func(name string, size int64, result, reason string) {
		if cert != nil {
			cert.Add(CertItem{Name: name, Size: size, Result: result, Reason: reason, IsPath: true})
		}
	}
	var plans []*rbPlan
	var total int64
	sizes := map[string]int64{}
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		p := &rbPlan{it: it, orig: map[string]string{}, ok: true}
		plans = append(plans, p)
		origName := it.Info.Path
		if origName == "" {
			origName = filepath.Base(it.RPath)
		}
		if it.RPath != "" {
			if err := insideBin(it, it.RPath); err != nil {
				if _, e := os.Lstat(it.RPath); e == nil { // vanished meanwhile is fine
					p.ok = false
					res.Failed = append(res.Failed, origName+": "+err.Error())
					record(origName, 0, ResSkipped, err.Error())
				}
				continue
			}
			p.collect(ctx, it.RPath, origName, &res, record)
		}
		if it.IPath != "" {
			p.files = append(p.files, it.IPath) // last
			p.orig[it.IPath] = ""
		}
		for _, f := range p.files {
			var n int64
			if fi, err := os.Lstat(f); err == nil {
				n = fi.Size()
			}
			sizes[f] = n
			total += n + recycleFileCost
		}
	}
	var done int64
	report := func(d int64) {
		if prog != nil {
			prog(d, total)
		}
	}
	for _, p := range plans {
		if !p.ok {
			continue
		}
		failed := false
		for _, l := range p.links { // a link or junction: only the link goes, by a checked handle
			if err := deleteTarget(p.ids[l]); err != nil {
				failed = true
				res.Failed = append(res.Failed, p.orig[l]+": "+err.Error())
				record(p.orig[l], 0, ResFailed, err.Error())
				continue
			}
			res.Links++
			record(p.orig[l], 0, ResDeletedOnly, msg("σύνδεσμος: αφαιρέθηκε μόνο ο ίδιος, ο προορισμός του δεν πειράχτηκε"))
		}
		// the $R files in batches (each checked again right before), the $I file last
		content := p.files
		var info []string
		if p.it.IPath != "" {
			content, info = p.files[:len(p.files)-1], p.files[len(p.files)-1:]
		}
		for i := 0; i < len(content); i += 32 {
			batch := content[i:min(i+32, len(content))]
			var targets []ShredTarget
			var bsize int64
			for _, f := range batch {
				bsize += sizes[f] + recycleFileCost
				if err := insideBin(p.it, f); err != nil {
					failed = true
					res.Failed = append(res.Failed, p.orig[f]+": "+err.Error())
					record(p.orig[f], sizes[f], ResSkipped, err.Error())
					continue
				}
				targets = append(targets, p.ids[f])
			}
			base := done
			outs, err := ShredTargets(ctx, targets, func(d, t int64) {
				if t > 0 {
					report(base + d*bsize/max(t, 1))
				}
			})
			done = base + bsize
			report(done)
			for _, o := range outs {
				switch {
				case o.Err != nil:
					failed = true
					res.Failed = append(res.Failed, p.orig[o.Path]+": "+o.Err.Error())
					record(p.orig[o.Path], sizes[o.Path], ResFailed, o.Err.Error())
				case o.Overwritten:
					res.Files++
					res.Overwritten++
					res.Bytes += sizes[o.Path]
					record(p.orig[o.Path], sizes[o.Path], ResOverwritten, o.Reason)
				default:
					res.Files++
					res.DeletedOnly++
					res.Bytes += sizes[o.Path]
					why := o.Reason
					if why == "" {
						why = msg("διαγράφηκε χωρίς αντικατάσταση")
					}
					record(p.orig[o.Path], sizes[o.Path], ResDeletedOnly, why)
				}
				res.OtherLinks = append(res.OtherLinks, o.OtherLinks...)
			}
			if err != nil {
				return res, err
			}
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
		sort.Slice(p.dirs, func(i, j int) bool { return len(p.dirs[i]) > len(p.dirs[j]) }) // deepest first
		for _, d := range p.dirs {
			if !RemoveWalkedDir(p.it.Bin, d) {
				if _, err := os.Lstat(d); err == nil {
					failed = true
				}
			}
		}
		if failed {
			continue // the $I stays: the item is still listed and can be tried again
		}
		for _, f := range info {
			done += sizes[f] + recycleFileCost
			if _, err := ShredFileEx(f); err != nil && !os.IsNotExist(err) {
				res.Failed = append(res.Failed, filepath.Base(f)+": "+err.Error())
				continue
			}
			res.Items++
		}
		if len(info) == 0 {
			res.Items++
		}
		report(done)
	}
	report(total)
	if cert != nil {
		cert.Notes = append(cert.Notes, msgf("Άδειασαν %d στοιχεία του Κάδου ανακύκλωσης του τρέχοντος χρήστη· τα αρχεία στοιχείων τους ($I, με το αρχικό όνομα και τη θέση) σβήστηκαν κι αυτά οριστικά.", res.Items))
		if res.Links > 0 {
			cert.Notes = append(cert.Notes, msgf("%d σύνδεσμοι (junctions/links) αφαιρέθηκαν χωρίς να ακολουθηθούν.", res.Links))
		}
	}
	return res, nil
}

// rbPlan is what ShredRecycleItems destroys for one item.
type rbPlan struct {
	it    RecycleItem
	files []string               // $R files, then the $I file last
	orig  map[string]string      // path -> original path shown in the certificate
	dirs  []string               // folders removed after their files
	links []string               // links and junctions: removed, never followed
	ids   map[string]ShredTarget // identity of each file and link, recorded by the walk
	ok    bool
}

// collect lists what to destroy under a $R entry, never following a link or junction
// (deeper than recycleDepthMax: not touched, the item is reported as failed).
func (p *rbPlan) collect(ctx context.Context, root, origName string, res *RecycleShredResult, record func(string, int64, string, string)) {
	sr := NewShredRoot(p.it.Bin) // the bin's real path, taken once for this walk
	var walk func(path, orig string, depth int)
	walk = func(path, orig string, depth int) {
		if ctx.Err() != nil {
			return
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return
		}
		p.orig[path] = orig
		if !fi.IsDir() || linkLike(fi) {
			t, err := sr.Target(path)
			if err != nil {
				p.ok = false
				res.Failed = append(res.Failed, orig+": "+err.Error())
				record(orig, 0, ResFailed, err.Error())
				return
			}
			if p.ids == nil {
				p.ids = map[string]ShredTarget{}
			}
			p.ids[path] = t
		}
		switch {
		case linkLike(fi):
			p.links = append(p.links, path)
		case fi.IsDir():
			if depth > recycleDepthMax {
				p.ok = false
				res.Failed = append(res.Failed, msgf("%s: πολύ βαθύς φάκελος", orig))
				record(orig, 0, ResSkipped, msg("πολύ βαθύς φάκελος"))
				return
			}
			p.dirs = append(p.dirs, path)
			ents, err := os.ReadDir(path)
			if err != nil {
				p.ok = false
				res.Failed = append(res.Failed, orig+": "+err.Error())
				record(orig, 0, ResFailed, err.Error())
				return
			}
			for _, e := range ents {
				walk(filepath.Join(path, e.Name()), orig+`\`+e.Name(), depth+1)
			}
		default:
			p.files = append(p.files, path)
		}
	}
	walk(root, origName, 0)
}

// RecycleOlderThan keeps the items deleted more than age ago (items without a deletion
// time are never picked automatically).
func RecycleOlderThan(items []RecycleItem, age time.Duration, now time.Time) []RecycleItem {
	var out []RecycleItem
	for _, it := range items {
		if !it.Info.Deleted.IsZero() && now.Sub(it.Info.Deleted) > age {
			out = append(out, it)
		}
	}
	return out
}

// RecycleStatus sums up the current user's bin (for the overview).
type RecycleStatus struct {
	Items  int       // items, orphans included
	Bytes  int64     // their size (folders: as recorded in $I)
	Oldest time.Time // the oldest deletion time (zero if none known)
}

// RecycleBinStatus is a quick look at the bin: the $I files are read, folders are not
// walked (their $I size is used).
func RecycleBinStatus() RecycleStatus {
	var st RecycleStatus
	for _, d := range recycleDirsFn() {
		for _, it := range scanRecycleDir(context.Background(), d, false) {
			st.Items++
			if it.IsDir && it.IPath != "" && !it.InfoErr {
				st.Bytes += it.Info.Size
			} else {
				st.Bytes += it.Size()
			}
			if t := it.Info.Deleted; !t.IsZero() && (st.Oldest.IsZero() || t.Before(st.Oldest)) {
				st.Oldest = t
			}
		}
	}
	return st
}
