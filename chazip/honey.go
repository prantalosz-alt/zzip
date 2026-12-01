package main

// «Παγίδες» (decoy files): in up to honeyMaxFolders folders the user picks, Zzip
// writes one or two decoy files with tempting names and harmless random bytes (no
// executable, no macro, no real Office or PDF structure). It records each one (path,
// size, SHA-256, modification time, file ID) and, while Zzip runs, compares that
// record with what is on disk. A change, rename, deletion or replacement is an event.
//
// Opening a decoy only to READ it is NOT detected: Windows records that only in the
// last-access time, which is often switched off or delayed. Nothing here claims it.
//
// This file is the platform-free part: the decision (honeyDecide, a pure function),
// planting, observing, removing and the stored form. honey_windows.go / honey_other.go
// hold the few OS calls (file IDs, reparse points, system folders).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	crand "crypto/rand"
)

const (
	honeyMaxFolders = 5
	honeyPerFolder  = 2
	honeyMinSize    = 3 * 1024
	honeyMaxSize    = 28 * 1024
	honeyMaxHash    = 4 << 20 // a decoy bigger than this is not ours any more: "changed"
	honeyMaxSibling = 64      // files of the same size looked at to recognise a rename

	honeyFoldersSetting = "HoneyFolders" // folders, one per line
	honeyFilesSetting   = "HoneyFiles"   // JSON of []honeyRecord
	honeyPanicSetting   = "HoneyPanic"   // "1"/"0": run the Panic on an event (default on)
	honeyLastSetting    = "HoneyLast"    // the last event, for the dialog
)

// honeyRecord is what Zzip wrote: the state every later observation is compared with.
type honeyRecord struct {
	Path    string `json:"p"`
	Size    int64  `json:"s"`
	SHA256  string `json:"h"`
	ModTime int64  `json:"m"`           // UnixNano
	FileID  string `json:"i,omitempty"` // volume + file index (Windows), dev:inode elsewhere
}

// honeyObs is one observation of a path on disk.
type honeyObs struct {
	Path    string
	Size    int64
	ModTime int64
	SHA256  string
	FileID  string
	Link    bool // symlink, junction or other reparse point
	Regular bool
	NoHash  bool // exists but could not be read (e.g. locked): compare the rest only
}

type honeyKind int

const (
	honeyOK honeyKind = iota
	honeyChanged
	honeyRenamed
	honeyDeleted
	honeyReplaced
)

// honeyKindText is the verb shown after the file's name.
func honeyKindText(k honeyKind) string {
	switch k {
	case honeyChanged:
		return T("άλλαξε περιεχόμενο")
	case honeyRenamed:
		return T("μετονομάστηκε")
	case honeyDeleted:
		return T("διαγράφηκε ή μετακινήθηκε")
	case honeyReplaced:
		return T("αντικαταστάθηκε με άλλο αρχείο")
	}
	return T("δεν άλλαξε")
}

type honeyEvent struct {
	Rec  honeyRecord
	Kind honeyKind
	Now  string // the new path, for a rename
}

// honeyDecide: did something happen to the decoy rec? cur is what is at rec.Path now
// (nil: nothing there); siblings are other files of the same folder (looked at only
// when cur is nil, to tell a rename from a deletion). Pure: no disk access.
func honeyDecide(rec honeyRecord, cur *honeyObs, siblings []honeyObs) (honeyKind, string) {
	if cur == nil {
		for _, s := range siblings {
			if s.Path == rec.Path || s.Link || !s.Regular {
				continue
			}
			if rec.FileID != "" && s.FileID == rec.FileID {
				return honeyRenamed, s.Path
			}
			if !s.NoHash && s.Size == rec.Size && s.SHA256 == rec.SHA256 {
				return honeyRenamed, s.Path
			}
		}
		return honeyDeleted, ""
	}
	if cur.Link || !cur.Regular {
		return honeyReplaced, ""
	}
	if rec.FileID != "" && cur.FileID != "" && cur.FileID != rec.FileID {
		return honeyReplaced, ""
	}
	if cur.Size != rec.Size || cur.ModTime != rec.ModTime {
		return honeyChanged, ""
	}
	if !cur.NoHash && cur.SHA256 != rec.SHA256 {
		return honeyChanged, ""
	}
	return honeyOK, ""
}

// honeyObserve looks at path without following a link. nil, nil: nothing is there.
func honeyObserve(path string) (*honeyObs, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o := &honeyObs{
		Path:    path,
		Size:    fi.Size(),
		ModTime: fi.ModTime().UnixNano(),
		Link:    fi.Mode()&os.ModeSymlink != 0 || honeyIsReparse(fi),
		Regular: fi.Mode().IsRegular(),
	}
	if o.Link || !o.Regular {
		return o, nil
	}
	f, err := honeyOpen(path)
	if err != nil {
		o.NoHash = true
		return o, nil
	}
	defer f.Close()
	o.FileID = honeyHandleID(f)
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, honeyMaxHash+1))
	switch {
	case err != nil:
		o.NoHash = true
	case n > honeyMaxHash:
		o.SHA256 = "too-big"
	default:
		o.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	return o, nil
}

// honeySiblings: the regular files next to rec with its size (a rename keeps the size).
func honeySiblings(rec honeyRecord) []honeyObs {
	ents, err := os.ReadDir(filepath.Dir(rec.Path))
	if err != nil {
		return nil
	}
	var out []honeyObs
	for _, e := range ents {
		if len(out) >= honeyMaxSibling {
			break
		}
		if !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil || fi.Size() != rec.Size {
			continue
		}
		p := filepath.Join(filepath.Dir(rec.Path), e.Name())
		if p == rec.Path {
			continue
		}
		if o, err := honeyObserve(p); err == nil && o != nil {
			out = append(out, *o)
		}
	}
	return out
}

// honeyScan checks every record against the disk and returns what happened.
func honeyScan(recs []honeyRecord) []honeyEvent {
	var out []honeyEvent
	for _, r := range recs {
		cur, err := honeyObserve(r.Path)
		if err != nil {
			continue // e.g. a disk that went away for a moment: next round decides
		}
		var sib []honeyObs
		if cur == nil {
			sib = honeySiblings(r)
		}
		if k, now := honeyDecide(r, cur, sib); k != honeyOK {
			out = append(out, honeyEvent{Rec: r, Kind: k, Now: now})
		}
	}
	return out
}

// honeyBaitNames: tempting names. They follow the UI language, so an English Windows
// gets English decoys; once written, the path is what is recorded.
func honeyBaitNames() []string {
	return []string{
		T("Κωδικοί τράπεζας.xlsx"),
		T("Διαβατήριο σκαναρισμένο.pdf"),
		T("Κωδικοί πρόσβασης.docx"),
		T("Αντίγραφο ταυτότητας.pdf"),
		T("Στοιχεία καρτών.xlsx"),
		T("Εκκαθαριστικό μισθοδοσίας.pdf"),
		T("Φορολογική δήλωση.pdf"),
		T("Κλειδιά πορτοφολιού crypto.txt"),
	}
}

// honeyContent: n random bytes. The first byte is 0, so the content can never start
// with a header a program acts on (MZ, PK, #!, %PDF, {\rtf…).
func honeyContent(rnd io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rnd, b); err != nil {
		return nil, err
	}
	b[0] = 0
	return b, nil
}

func honeyRandInt(rnd io.Reader, n int) int {
	if n <= 1 {
		return 0
	}
	v, err := crand.Int(rnd, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// The refusals, as messages in the UI language (made when returned, after setLang).
func errHoneyNotDir() error { return errors.New(T("Ο φάκελος δεν υπάρχει.")) }
func errHoneyLink() error {
	return errors.New(T("Ο φάκελος είναι σύνδεσμος (symlink/junction) ή περνά από σύνδεσμο: παγίδες εκεί δεν μπαίνουν."))
}
func errHoneySystem() error {
	return errors.New(T("Φάκελος του συστήματος ή των προγραμμάτων: εκεί το Zzip δεν γράφει."))
}
func errHoneyRoot() error {
	return errors.New(T("Ολόκληρος δίσκος δεν γίνεται. Διάλεξε έναν φάκελο."))
}
func errHoneyNoNewName() error {
	return errors.New(T("Όλα τα ονόματα παγίδων υπάρχουν ήδη σε αυτόν τον φάκελο."))
}

func honeySamePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// honeyDirCheck: dir may hold decoys. Not a drive root, not a system or program
// folder, not a link and not under one (the resolved path must be the path itself).
func honeyDirCheck(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return errHoneyNotDir()
	}
	dir = filepath.Clean(dir)
	if filepath.Dir(dir) == dir {
		return errHoneyRoot()
	}
	if honeySystemDir(dir) {
		return errHoneySystem()
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return errHoneyNotDir()
	}
	if fi.Mode()&os.ModeSymlink != 0 || honeyIsReparse(fi) {
		return errHoneyLink()
	}
	if !fi.IsDir() {
		return errHoneyNotDir()
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || !honeySamePath(filepath.Clean(real), dir) {
		return errHoneyLink()
	}
	if honeySystemDir(real) {
		return errHoneySystem()
	}
	return nil
}

// honeyPlant writes up to n decoys into dir and returns their records. It never
// overwrites: a name that exists is skipped (O_EXCL, which also refuses a link there).
func honeyPlant(dir string, n int, names []string, rnd io.Reader) ([]honeyRecord, error) {
	if err := honeyDirCheck(dir); err != nil {
		return nil, err
	}
	dir = filepath.Clean(dir)
	if n < 1 {
		n = 1
	}
	if rnd == nil {
		rnd = crand.Reader
	}
	start := honeyRandInt(rnd, len(names))
	var recs []honeyRecord
	var firstErr error
	for i := 0; i < len(names) && len(recs) < n; i++ {
		name := names[(start+i)%len(names)]
		if name == "" || filepath.Base(name) != name {
			continue
		}
		p := filepath.Join(dir, name)
		size := honeyMinSize + honeyRandInt(rnd, honeyMaxSize-honeyMinSize)
		data, err := honeyContent(rnd, size)
		if err != nil {
			return recs, err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if firstErr == nil && !errors.Is(err, os.ErrExist) {
				firstErr = err
			}
			continue
		}
		_, werr := f.Write(data)
		if serr := f.Sync(); werr == nil {
			werr = serr
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(p)
			if firstErr == nil {
				firstErr = werr
			}
			continue
		}
		o, err := honeyObserve(p)
		if err != nil || o == nil || o.Link || !o.Regular || o.NoHash {
			os.Remove(p)
			continue
		}
		recs = append(recs, honeyRecord{Path: p, Size: o.Size, SHA256: o.SHA256, ModTime: o.ModTime, FileID: o.FileID})
	}
	if len(recs) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, errHoneyNoNewName()
	}
	return recs, nil
}

// honeyRemove deletes the decoys that are still exactly what Zzip wrote. One that was
// changed or replaced is NOT deleted (it may now be someone else's file): its path is
// returned in kept. A decoy that is already gone counts as removed.
func honeyRemove(recs []honeyRecord) (removed int, kept []string) {
	for _, r := range recs {
		cur, err := honeyObserve(r.Path)
		if err == nil && cur == nil {
			removed++
			continue
		}
		if err != nil {
			kept = append(kept, r.Path)
			continue
		}
		if k, _ := honeyDecide(r, cur, nil); k != honeyOK {
			kept = append(kept, r.Path)
			continue
		}
		if os.Remove(r.Path) != nil {
			kept = append(kept, r.Path)
			continue
		}
		removed++
	}
	return removed, kept
}

// honeyInDir: the records whose decoy lives directly in dir.
func honeyInDir(recs []honeyRecord, dir string) (in, out []honeyRecord) {
	for _, r := range recs {
		if honeySamePath(filepath.Dir(r.Path), filepath.Clean(dir)) {
			in = append(in, r)
		} else {
			out = append(out, r)
		}
	}
	return in, out
}

func honeyEncodeRecords(recs []honeyRecord) string {
	if len(recs) == 0 {
		return ""
	}
	b, _ := json.Marshal(recs)
	return string(b)
}

func honeyDecodeRecords(s string) []honeyRecord {
	var recs []honeyRecord
	if strings.TrimSpace(s) == "" || json.Unmarshal([]byte(s), &recs) != nil {
		return nil
	}
	out := recs[:0]
	for _, r := range recs {
		if r.Path != "" && filepath.IsAbs(r.Path) {
			out = append(out, r)
		}
	}
	return out
}

func honeyEncodeFolders(dirs []string) string { return strings.Join(dirs, "\n") }

func honeyDecodeFolders(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || !filepath.IsAbs(l) {
			continue
		}
		k := strings.ToLower(filepath.Clean(l))
		if seen[k] || len(out) >= honeyMaxFolders {
			continue
		}
		seen[k] = true
		out = append(out, filepath.Clean(l))
	}
	sort.Strings(out)
	return out
}
