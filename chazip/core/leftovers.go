package core

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
)

// Leftover is a recoverable leftover of a file the user locked with Zzip.
type Leftover struct {
	Path    string
	Kind    string // "copy", "recycle", "recycle-name", "office", "link"
	Size    int64
	Why     string // for the screen
	Default bool   // pre-checked in the list (only the surest finds)
	x       string // the locked file X (of X.zzip) that justifies office/link/recycle-name
}

// LeftoverLimits says honestly what ScanLeftovers/CleanLeftovers cannot reach.
const LeftoverLimits = "Τι δεν μπορεί να βρει αυτός ο έλεγχος:\n" +
	"• Αρχεία που έχουν ήδη σβηστεί: το περιεχόμενο και τα ονόματά τους μένουν στον ελεύθερο χώρο του δίσκου. " +
	"Τα αντικαθιστά ο «Καθαρισμός ελεύθερου χώρου» (μαζί με τις ελεύθερες εγγραφές MFT του NTFS, όπου κρατιούνται τα ονόματα και τα πολύ μικρά αρχεία). " +
	"Κατάλογο με το ΠΟΙΑ σβησμένα αρχεία ανακτώνται δεν δείχνουμε: θέλει ανάγνωση του δίσκου ως διαχειριστής.\n" +
	"• Οι «Προηγούμενες εκδόσεις» και τα σημεία επαναφοράς των Windows, και ο κάδος ανακύκλωσης του OneDrive στο web, δεν είναι προσβάσιμα από εδώ.\n" +
	"• Αντίγραφα αναγνωρίζονται μόνο για αρχεία που κλειδώθηκαν και σβήστηκαν από την έκδοση 1.9.0 και μετά, μόνο αν το περιεχόμενό τους είναι ακριβώς ίδιο, και μόνο από 4 KB και πάνω. " +
	"Όσα ξεκλειδώνεις ξανά δεν θεωρούνται πια υπολείμματα."

// leftoverPlaces are the fixed places searched besides the roots.
type leftoverPlaces struct {
	recycle []string // this user's folder in each Recycle Bin (X:\$Recycle.Bin\<SID>)
	recent  string   // %APPDATA%\Microsoft\Windows\Recent
	autoRec []string // %APPDATA%\Microsoft\Word, Excel, PowerPoint
}

var (
	leftoverPlacesFn    = defaultLeftoverPlaces  // tests replace these
	leftoverProfileFn   = defaultLeftoverProfile // "" = unknown: no copy is pre-checked
	leftoverRemovableFn = isRemovablePath
	recycleLocalFn      = defaultRecycleLocal // a $I original path -> a path that may be looked at
	leftoverMaxFiles    = 3_000_000           // files visited at most per scan
	leftoverMu          sync.Mutex
	leftoverLast        []string // roots of the last scan (allowed for CleanLeftovers)
)

// leftoverSkipTop: folders never entered at the top of a drive or profile.
var leftoverSkipTop = map[string]bool{
	"windows": true, "program files": true, "program files (x86)": true, "programdata": true,
	"recovery": true, "$winreagent": true, "config.msi": true, "perflogs": true, "msocache": true,
	"$windows.~bt": true, "$windows.~ws": true, "$sysreset": true, "$getcurrent": true,
}

// leftoverSkipAny: folders never entered anywhere (the Recycle Bin is searched apart).
var leftoverSkipAny = map[string]bool{
	"$recycle.bin": true, "system volume information": true, "appdata": true, "inetcache": true,
}

func splitName(name string) (stem, ext string) {
	ext = filepath.Ext(name)
	return strings.TrimSuffix(name, ext), ext
}

// officeLeftover: cand is, by its exact name, an Office/editor leftover of the locked
// single file name (X of X.zzip) in the same folder. X must have an extension.
func officeLeftover(name, cand string) bool {
	name, cand = strings.ToLower(name), strings.ToLower(cand)
	stem, ext := splitName(name)
	if stem == "" || ext == "" || cand == name {
		return false
	}
	switch cand {
	case "~$" + name, ".~lock." + name + "#", name + "~", "backup of " + stem + ".wbk":
		return true
	}
	r := []rune(stem) // Word drops the first 2 letters of long names: ~$port.docx
	return len(r) > 2 && cand == "~$"+string(r[2:])+ext
}

// autoRecLeftover: cand is Word/Excel's AutoRecover file of the locked file name.
func autoRecLeftover(name, cand string) bool {
	stem, ext := splitName(strings.ToLower(name))
	if stem == "" || ext == "" {
		return false
	}
	c := strings.ToLower(cand)
	return c == "autorecovery save of "+stem+".asd" || c == "autorecovery save of "+stem+".xar"
}

// recycleOriginal reads the original path from a Recycle Bin $I file (versions 1 and 2).
func recycleOriginal(b []byte) string {
	if len(b) < 24 {
		return ""
	}
	var u []uint16
	switch binary.LittleEndian.Uint64(b) {
	case 1:
		for i := 24; i+1 < len(b) && i < 24+520; i += 2 {
			u = append(u, binary.LittleEndian.Uint16(b[i:]))
		}
	case 2:
		if len(b) < 28 {
			return ""
		}
		n := int(binary.LittleEndian.Uint32(b[24:]))
		for i := 0; i < n && 28+2*i+1 < len(b); i++ {
			u = append(u, binary.LittleEndian.Uint16(b[28+2*i:]))
		}
	default:
		return ""
	}
	for i, c := range u {
		if c == 0 {
			u = u[:i]
			break
		}
	}
	return string(utf16.Decode(u))
}

// validRecyclePath accepts only plain local drive paths ("C:\…"): no UNC, \\?\, \\.\,
// "." or ".." elements, forward slashes or control characters. Anything else from a
// $I file is never used to touch the file system.
func validRecyclePath(p string) bool {
	if len(p) < 4 || len(p) > 32767 || p[1] != ':' || p[2] != '\\' {
		return false
	}
	if c := p[0] | 0x20; c < 'a' || c > 'z' {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == '/' || r == 0x7F {
			return false
		}
	}
	for _, part := range strings.Split(p[3:], `\`) {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// lnkTarget reads the target of a .lnk from its LinkInfo (LocalBasePath + suffix,
// Unicode when present, else ASCII-only). ok=false when it cannot be read.
func lnkTarget(b []byte) (string, bool) {
	le32 := func(b []byte, at int) (int, bool) {
		if at < 0 || at+4 > len(b) {
			return 0, false
		}
		return int(binary.LittleEndian.Uint32(b[at:])), true
	}
	if h, ok := le32(b, 0); !ok || h != 0x4C || len(b) < 0x4C {
		return "", false
	}
	flags, _ := le32(b, 0x14)
	off := 0x4C
	if flags&1 != 0 { // LinkTargetIDList
		if off+2 > len(b) {
			return "", false
		}
		off += 2 + int(binary.LittleEndian.Uint16(b[off:]))
	}
	if flags&2 == 0 || off >= len(b) { // no LinkInfo
		return "", false
	}
	li := b[off:]
	size, ok1 := le32(li, 0)
	hdr, ok2 := le32(li, 4)
	lflags, ok3 := le32(li, 8)
	if !ok1 || !ok2 || !ok3 || size > len(li) || hdr < 0x1C || hdr > size || lflags&1 == 0 {
		return "", false
	}
	li = li[:size]
	if hdr >= 0x24 {
		bo, _ := le32(li, 0x1C)
		so, _ := le32(li, 0x20)
		base, ok := utf16z(li, bo)
		suf, ok2 := utf16z(li, so)
		return base + suf, ok && ok2 && base != ""
	}
	bo, _ := le32(li, 0x10)
	so, _ := le32(li, 0x18)
	base, ok := asciiz(li, bo)
	suf, ok2 := asciiz(li, so)
	return base + suf, ok && ok2 && base != ""
}

func utf16z(b []byte, at int) (string, bool) {
	if at <= 0 || at >= len(b) {
		return "", at == 0
	}
	var u []uint16
	for i := at; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			return string(utf16.Decode(u)), true
		}
		u = append(u, c)
	}
	return "", false
}

func asciiz(b []byte, at int) (string, bool) {
	if at <= 0 || at >= len(b) {
		return "", at == 0
	}
	for i := at; i < len(b); i++ {
		switch {
		case b[i] == 0:
			return string(b[at:i]), true
		case b[i] >= 0x80:
			return "", false // code page unknown: unreadable
		}
	}
	return "", false
}

// coveredBy: the walk of root o reaches r (r is inside o, through no skipped folder).
func coveredBy(o, r string) bool {
	if !under(o, r) {
		return false
	}
	rel, err := filepath.Rel(o, r)
	if err != nil {
		return false
	}
	for i, part := range strings.Split(rel, string(filepath.Separator)) {
		low := strings.ToLower(part)
		if leftoverSkipAny[low] || (i == 0 && leftoverSkipTop[low]) {
			return false
		}
	}
	return true
}

// regularFile: a plain file (not a link or reparse point), its size.
func regularFile(p string) (int64, bool) {
	fi, err := os.Lstat(p)
	if err != nil || linkLike(fi) || !fi.Mode().IsRegular() {
		return 0, false
	}
	return fi.Size(), true
}

func zzipExists(x string) bool {
	_, ok := regularFile(x + ".zzip")
	return ok
}

// ScanLeftovers looks for recoverable leftovers of locked files under roots (nil = the
// default places: the profile, temp, other drives) and in the Recycle Bin, the recent
// items and Office's AutoRecover folders. Nothing is deleted. Links and junctions are
// never followed; .zzip/.zzid files and Zzip's folders are never reported. Default is
// set only for the surest finds: exact copies inside the profile (not on removable
// drives), copies in the Recycle Bin, and shortcuts whose target is the locked file.
// prog gets the number of files visited (total 0 = unknown). On cancellation it
// returns what it found so far and an error (errors.Is(err, context.Canceled)).
func ScanLeftovers(ctx context.Context, roots []string, prog Progress) ([]Leftover, error) {
	if roots == nil {
		roots = defaultLeftoverRoots()
	}
	var clean []string
	for _, r := range roots {
		if filepath.IsAbs(r) {
			clean = append(clean, filepath.Clean(r))
		}
	}
	// a root inside another one that its walk reaches anyway is not walked twice
	var walkRoots []string
	for i, r := range clean {
		dup := false
		for j, o := range clean {
			dup = dup || (i != j && coveredBy(o, r)) || (j < i && samePath(o, r))
		}
		if !dup {
			walkRoots = append(walkRoots, r)
		}
	}
	leftoverMu.Lock()
	leftoverLast = clean
	leftoverMu.Unlock()

	idx := loadLockedIndex()
	prot := protectedDirs()
	places := leftoverPlacesFn()
	profile := ""
	if p := leftoverProfileFn(); p != "" {
		profile, _ = realPath(p)
	}
	stop := func() bool { return ctx.Err() != nil }
	var out []Leftover
	seen := map[string]bool{}
	add := func(l Leftover) {
		k := strings.ToLower(l.Path)
		if !seen[k] && !traceExcluded(l.Path, prot) {
			seen[k] = true
			out = append(out, l)
		}
	}
	isCopy := func(p string, size int64) bool {
		if len(idx.candidates(size)) == 0 {
			return false
		}
		f, err := os.Open(p)
		if err != nil {
			return false
		}
		defer f.Close()
		return idx.has(f, size, stop)
	}
	copyDefault := func(p string) bool {
		r, err := realPath(p)
		return err == nil && profile != "" && under(profile, r) && !leftoverRemovableFn(p)
	}
	const whyCopy = "ίδιο περιεχόμενο με αρχείο που κλείδωσες και σβήστηκε"
	visited := 0
	tick := func() bool {
		visited++
		if prog != nil && visited%256 == 0 {
			prog(int64(visited), 0)
		}
		return visited <= leftoverMaxFiles && !stop()
	}
	zzips := map[string]string{} // lower X -> X, for every X.zzip found
	var walk func(dir string, depth int, inBin bool)
	walk = func(dir string, depth int, inBin bool) {
		ents, err := os.ReadDir(dir)
		if err != nil || depth > 64 {
			return
		}
		for _, e := range ents {
			if !tick() {
				return
			}
			p := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(p)
			if err != nil || linkLike(fi) {
				continue
			}
			low := strings.ToLower(e.Name())
			switch {
			case fi.IsDir():
				if leftoverSkipAny[low] || (depth == 0 && !inBin && leftoverSkipTop[low]) || traceExcluded(p, prot) {
					continue
				}
				walk(p, depth+1, inBin)
			case !fi.Mode().IsRegular():
			case strings.HasSuffix(low, ".zzip") && !inBin:
				x := strings.TrimSuffix(p, filepath.Ext(p))
				zzips[strings.ToLower(x)] = x
			case !isCopy(p, fi.Size()):
			case inBin:
				add(Leftover{Path: p, Kind: "recycle", Size: fi.Size(), Why: msgf("στον Κάδο: %s", whyCopy), Default: true})
			default:
				add(Leftover{Path: p, Kind: "copy", Size: fi.Size(), Why: msg(whyCopy), Default: copyDefault(p)})
			}
		}
	}
	for _, r := range walkRoots {
		if fi, err := os.Lstat(r); err == nil && fi.IsDir() && !linkLike(fi) && !traceExcluded(r, prot) {
			walk(r, 0, false)
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}

	xs := make([]string, 0, len(zzips))
	for _, x := range zzips {
		xs = append(xs, x)
	}
	sort.Strings(xs)

	// Office/editor leftovers of single locked files, by exact name only.
	listed := map[string][]os.DirEntry{}
	for _, x := range xs {
		dir, name := filepath.Dir(x), filepath.Base(x)
		if filepath.Ext(name) == "" {
			continue // a folder archive (or no extension): no editor leftovers to tell
		}
		ents, ok := listed[dir]
		if !ok {
			ents, _ = os.ReadDir(dir)
			listed[dir] = ents
		}
		for _, e := range ents {
			if officeLeftover(name, e.Name()) {
				p := filepath.Join(dir, e.Name())
				if size, ok := regularFile(p); ok {
					add(Leftover{Path: p, Kind: "office", Size: size, x: x,
						Why: msgf("προσωρινό ή αντίγραφο ασφαλείας του «%s» δίπλα στο κλειδωμένο", name)})
				}
			}
		}
		for _, d := range places.autoRec {
			ents, _ := os.ReadDir(d)
			for _, e := range ents {
				if autoRecLeftover(name, e.Name()) {
					p := filepath.Join(d, e.Name())
					if size, ok := regularFile(p); ok {
						add(Leftover{Path: p, Kind: "office", Size: size, x: x,
							Why: msgf("αυτόματη αποθήκευση του Office για το «%s»", name)})
					}
				}
			}
		}
	}

	// Recycle Bin: copies by content; the deleted original of a locked file by its name.
	for _, rb := range places.recycle {
		ents, _ := os.ReadDir(rb)
		for _, e := range ents {
			if stop() {
				return out, ctx.Err()
			}
			if !strings.HasPrefix(e.Name(), "$R") {
				continue
			}
			rp := filepath.Join(rb, e.Name())
			rfi, err := os.Lstat(rp)
			if err != nil || linkLike(rfi) {
				continue
			}
			if rfi.IsDir() {
				walk(rp, 1, true)
				continue
			}
			if !rfi.Mode().IsRegular() {
				continue
			}
			if isCopy(rp, rfi.Size()) {
				add(Leftover{Path: rp, Kind: "recycle", Size: rfi.Size(), Why: msgf("στον Κάδο: %s", whyCopy), Default: true})
				continue
			}
			if local, ok := recycleNameOf(rp); ok {
				_, inSet := zzips[strings.ToLower(local)]
				if inSet || zzipExists(local) {
					add(Leftover{Path: rp, Kind: "recycle-name", Size: rfi.Size(), x: local,
						Why: msgf("στον Κάδο, με το όνομα του κλειδωμένου «%s» (ίσως άλλη έκδοση)", filepath.Base(local))})
				}
			}
		}
	}

	// Recent items: shortcuts named after a locked file; their target must be it.
	if places.recent != "" {
		names := map[string]string{}
		for _, x := range xs {
			names[strings.ToLower(filepath.Base(x))+".lnk"] = x
		}
		ents, _ := os.ReadDir(places.recent)
		for _, e := range ents {
			x, ok := names[strings.ToLower(e.Name())]
			if !ok {
				continue
			}
			p := filepath.Join(places.recent, e.Name())
			size, ok := regularFile(p)
			if !ok || size > 1<<16 {
				continue
			}
			b, _ := os.ReadFile(p)
			target, parsed := lnkTarget(b)
			if parsed && !samePath(filepath.Clean(target), x) {
				continue // a shortcut to another file of the same name
			}
			add(Leftover{Path: p, Kind: "link", Size: size, x: x, Default: parsed,
				Why: msgf("συντόμευση «Πρόσφατα» προς το κλειδωμένο «%s»", filepath.Base(x))})
		}
	}
	if prog != nil {
		prog(int64(visited), 0)
	}
	return out, ctx.Err()
}

// recycleNameOf: the original path of a $R file, from its $I, as a path that may be
// looked at (only "C:\…" forms; see validRecyclePath).
func recycleNameOf(rp string) (string, bool) {
	ip := filepath.Join(filepath.Dir(rp), "$I"+filepath.Base(rp)[2:])
	size, ok := regularFile(ip)
	if !ok || size > 1<<16 {
		return "", false
	}
	b, err := os.ReadFile(ip)
	if err != nil {
		return "", false
	}
	return recycleLocalFn(recycleOriginal(b))
}

// leftoverRootFor returns the real path of the allowed folder holding real ("" = none).
func leftoverRootFor(real string, allowed []string) string {
	if real == "" {
		return ""
	}
	for _, a := range allowed {
		if ra, err := realPath(a); err == nil && under(ra, real) {
			return ra
		}
	}
	return ""
}

func inDir(p string, dirs ...string) bool {
	for _, d := range dirs {
		if d != "" && samePath(filepath.Dir(filepath.Clean(p)), filepath.Clean(d)) {
			return true
		}
	}
	return false
}

// inRecycle: p is inside a $R item of one of the Recycle Bin folders.
func inRecycle(p string, places leftoverPlaces) bool {
	for _, rb := range places.recycle {
		if rb == "" || !under(rb, p) {
			continue
		}
		if rel, err := filepath.Rel(rb, p); err == nil && strings.HasPrefix(strings.Split(rel, string(filepath.Separator))[0], "$R") {
			return true
		}
	}
	return false
}

// leftoverRuleOK checks again, by name and place, that it is what its kind says.
// "copy" and "recycle" are also checked by content on the opened file.
func leftoverRuleOK(it Leftover, places leftoverPlaces) bool {
	name := filepath.Base(it.Path)
	switch it.Kind {
	case "copy":
		return true
	case "recycle":
		return inRecycle(it.Path, places)
	case "recycle-name":
		local, ok := recycleNameOf(it.Path)
		return inDir(it.Path, places.recycle...) && strings.HasPrefix(name, "$R") && ok &&
			it.x != "" && samePath(local, it.x) && zzipExists(it.x)
	case "office":
		if it.x == "" || !zzipExists(it.x) {
			return false
		}
		if inDir(it.Path, places.autoRec...) {
			return autoRecLeftover(filepath.Base(it.x), name)
		}
		return samePath(filepath.Dir(it.Path), filepath.Dir(it.x)) && officeLeftover(filepath.Base(it.x), name)
	case "link":
		if it.x == "" || !zzipExists(it.x) || !inDir(it.Path, places.recent) ||
			!strings.EqualFold(name, filepath.Base(it.x)+".lnk") {
			return false
		}
		b, err := os.ReadFile(it.Path)
		if err != nil || len(b) > 1<<16 {
			return false
		}
		target, parsed := lnkTarget(b)
		return !parsed || samePath(filepath.Clean(target), it.x)
	}
	return false
}

// CleanLeftovers destroys items (from ScanLeftovers) with the passes of Method. Each is
// checked again right before: copies must still have the content of a destroyed
// original (checked on the opened file itself), the others must still match their
// exact name rule and their locked file must still exist; all must be plain files
// inside the scanned or default places, never links, never Zzip's own. Files that
// vanished since count as nothing. On cancellation it returns what was done so far
// and the error (errors.Is(err, context.Canceled)).
func CleanLeftovers(ctx context.Context, items []Leftover, prog Progress) (res TraceResult, err error) {
	prot := protectedDirs()
	places := leftoverPlacesFn()
	leftoverMu.Lock()
	allowed := append([]string(nil), leftoverLast...)
	leftoverMu.Unlock()
	allowed = append(allowed, defaultLeftoverRoots()...)
	allowed = append(allowed, places.recycle...)
	allowed = append(allowed, places.autoRec...)
	if places.recent != "" {
		allowed = append(allowed, places.recent)
	}
	idx := loadLockedIndex()
	var total, done int64
	for _, it := range items {
		total += max(it.Size, 0) + traceFileCost
	}
	var touched []string
	defer func() { ScrubDirNames(touched) }()
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		over, err := cleanLeftover(ctx, it, idx, places, allowed, prot)
		switch {
		case err == nil:
			res.Cleaned++
			touched = append(touched, filepath.Dir(it.Path))
			if !over {
				res.DeletedOnly++
			}
			if strings.HasPrefix(it.Kind, "recycle") && inDir(it.Path, places.recycle...) {
				// its $I entry (the original name and path) goes too
				ip := filepath.Join(filepath.Dir(it.Path), "$I"+filepath.Base(it.Path)[2:])
				if _, ok := regularFile(ip); ok {
					if r := leftoverRootFor(mustReal(ip), allowed); r != "" {
						shredTraceCheck(traceItem{path: ip, root: r}, prot, nil)
					}
				}
			}
		case err != errTraceGone:
			res.Skipped = append(res.Skipped, it.Path)
		}
		done += max(it.Size, 0) + traceFileCost
		if prog != nil {
			prog(done, total)
		}
	}
	return res, nil
}

func mustReal(p string) string {
	r, err := realPath(p)
	if err != nil {
		return ""
	}
	return r
}

func cleanLeftover(ctx context.Context, it Leftover, idx lockedIndex, places leftoverPlaces, allowed, prot []string) (bool, error) {
	if !filepath.IsAbs(it.Path) || filepath.Clean(it.Path) != it.Path {
		return false, errTraceSkip
	}
	fi, err := os.Lstat(it.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, errTraceGone
	}
	if err != nil || linkLike(fi) || !fi.Mode().IsRegular() || !leftoverRuleOK(it, places) {
		return false, errTraceSkip
	}
	root := leftoverRootFor(mustReal(it.Path), allowed)
	if root == "" {
		return false, errTraceSkip
	}
	var check func(f *os.File) bool
	if it.Kind == "copy" || it.Kind == "recycle" {
		check = func(f *os.File) bool {
			st, err := f.Stat()
			return err == nil && idx.has(io.NewSectionReader(f, 0, st.Size()), st.Size(), func() bool { return ctx.Err() != nil })
		}
	}
	return shredTraceCheck(traceItem{path: it.Path, root: root}, prot, check)
}
