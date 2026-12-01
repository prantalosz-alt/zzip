package core

// «Κλειδωμένοι φάκελοι» (docs/lockfolder-design.md): a normal local folder (Pictures,
// Downloads…) whose files are moved into a hidden cloud-vault engine stored INSIDE the
// folder itself (<folder>\.zzipvault\vault): same volume, so locking needs no extra
// space beyond one file and moves at disk speed. Every original is encrypted, the
// encrypted copy is decrypted again and compared byte by byte, and only then the
// original is overwritten with the passes of Method (7 by default) and deleted. A
// journal (encrypted with a key of the vault) makes the job resumable after a crash.

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// LFBoxName is the hidden folder inside a locked folder that holds its vault.
	LFBoxName     = ".zzipvault"
	lfVaultSub    = "vault"
	lfJournalName = "journal.zzj"
	lfThumbsName  = "thumbs.zzt"
	lfRestoreExt  = ".~zzr" // a file being restored (renamed to its name when complete)
	lfJournalMag  = "ZZLJ"
	lfBatchFiles  = 32
	lfBatchBytes  = 256 << 20
	lfReserve     = 64 << 20 // free space kept on the disk while locking / restoring
)

// Errors of the locked folders.
var (
	ErrLFNotLocked = errors.New("Ο φάκελος δεν είναι κλειδωμένος φάκελος του Zzip")
	ErrLFExists    = errors.New("Ο φάκελος είναι ήδη κλειδωμένος φάκελος του Zzip")
	ErrLFNoSpace   = errors.New("Δεν φτάνει ο ελεύθερος χώρος στον δίσκο· η εργασία σταμάτησε (ό,τι έγινε ως εδώ είναι ασφαλές)")
	ErrLFBusy      = errors.New("Τρέχει ήδη κλείδωμα ή επαναφορά σε αυτόν τον φάκελο")
)

// lfDiskFree is diskFree (tests replace it).
var lfDiskFree = diskFree

// lfHooks are for tests only.
var (
	lfBeforeShred func(f *LockedFolder, src string) // just before an original is overwritten
	lfAfterWrite  func(src, zzc string)             // after an encrypted copy is written
	lfAfterVerify func()                            // after a batch is verified, before shredding
)

// LFBox is the hidden vault folder of root.
func LFBox(root string) string { return filepath.Join(root, LFBoxName) }

func lfVaultDir(root string) string { return filepath.Join(root, LFBoxName, lfVaultSub) }

// IsLockedFolder reports whether root has a locked-folder vault.
func IsLockedFolder(root string) bool { return IsCVault(lfVaultDir(root)) }

// LockedFolderKDFOK: the session password may be tried silently on root's vault (and
// its key cached): its Argon2 settings are not below SessionKDFFloor (CVaultKDFOK).
// A planted vault.json with cheap settings must never get the session password.
func LockedFolderKDFOK(root string) error { return CVaultKDFOK(lfVaultDir(root)) }

// LFAccessWarning returns a warning (Greek) when other users of this PC can read the
// folder (so new files, before they are locked, and restored files are readable by
// them) or when the vault folder belongs to someone else; "" when all is well.
func LFAccessWarning(root string) string {
	var w []string
	if lfOthersCanRead(root) {
		w = append(w, msgf("Άλλοι χρήστες αυτού του υπολογιστή μπορούν να διαβάσουν τον φάκελο «%s»: όσα αρχεία δεν έχουν κλειδωθεί ακόμα (νέες λήψεις) ή επαναφέρεις, τα βλέπουν κι αυτοί. Τα κλειδωμένα μένουν κρυπτογραφημένα.", root))
	}
	if box := LFBox(root); lfForeignOwner(box) {
		w = append(w, msgf("Ο κρυφός φάκελος %s ανήκει σε άλλον χρήστη: μπορεί να αντικαταστάθηκε. Μην κλειδώσεις νέα αρχεία πριν το ελέγξεις.", LFBoxName))
	}
	return strings.Join(w, "\n")
}

// LFUnfinished reports whether a lock job of root was interrupted (crash, power cut,
// Panic before it finished): the next unlock finishes it.
func LFUnfinished(root string) bool {
	_, err := os.Stat(filepath.Join(LFBox(root), lfJournalName))
	return err == nil
}

// LockedFolder is an unlocked locked folder. Methods are safe for concurrent use; only
// one Lock/Restore job runs at a time.
type LockedFolder struct {
	Root string
	V    *CVault

	jAEAD  cipher.AEAD // journal
	tAEAD  cipher.AEAD // thumbnail cache
	job    sync.Mutex
	thumbs *lfThumbs
	// carry: journal records of originals whose overwrite started and could not be
	// finished: kept in every journal written until they are (never rescanned)
	carry []lfJEnt
}

// CreateLockedFolder makes root a locked folder (nothing is locked yet: run Lock).
func CreateLockedFolder(root, password string, p Params) (*LockedFolder, error) {
	root = filepath.Clean(root)
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("δεν είναι φάκελος")
	}
	if IsLockedFolder(root) {
		return nil, ErrLFExists
	}
	if err := os.MkdirAll(LFBox(root), 0o700); err != nil {
		return nil, err
	}
	lfMakeBoxPrivate(LFBox(root)) // before anything is written into it
	lfHideBox(LFBox(root))
	v, err := CreateCVault(lfVaultDir(root), password, p)
	if err != nil {
		return nil, err
	}
	return lfWrap(root, v)
}

// OpenLockedFolder unlocks root's vault with the password.
func OpenLockedFolder(ctx context.Context, root, password string) (*LockedFolder, error) {
	root = filepath.Clean(root)
	if !IsLockedFolder(root) {
		return nil, ErrLFNotLocked
	}
	lfMakeBoxPrivate(LFBox(root)) // vaults locked by older builds, or ACLs changed since
	v, err := OpenCVault(ctx, lfVaultDir(root), password)
	if err != nil {
		return nil, err
	}
	return lfWrap(root, v)
}

func lfWrap(root string, v *CVault) (*LockedFolder, error) {
	j, err1 := v.lfSub("zzip lockfolder journal v1")
	t, err2 := v.lfSub("zzip lockfolder thumbs v1")
	if err := errors.Join(err1, err2); err != nil {
		v.Lock()
		return nil, err
	}
	f := &LockedFolder{Root: root, V: v, jAEAD: j, tAEAD: t}
	f.thumbs = &lfThumbs{f: f}
	return f, nil
}

// lfSub derives a sub-key of the vault's master key.
func (v *CVault) lfSub(info string) (cipher.AEAD, error) {
	if err := v.begin(); err != nil {
		return nil, err
	}
	defer v.end()
	return cvSubAEAD(v.mk, v.vid, info)
}

// Close forgets every key (vault, journal, thumbnails) and the thumbnails in memory.
// A job still running stops at its next check (what it did so far is consistent).
func (f *LockedFolder) Close() {
	if f == nil {
		return
	}
	f.V.Lock()
	f.thumbs.forget()
	go func() { // a running job stops at its next check; its keys go once it has
		f.job.Lock()
		wipeAEAD(f.jAEAD)
		wipeAEAD(f.tAEAD)
		f.job.Unlock()
	}()
}

// Closed reports whether Close was called.
func (f *LockedFolder) Closed() bool { return f == nil || f.V.Locked() }

// ---- what is in the folder ----

// LFSkip is a file the job did not lock, and why (Greek).
type LFSkip struct {
	Path, Reason string
}

// Reasons in LFSkip.
const (
	LFReasonInUse       = "είναι ανοιχτό σε άλλο πρόγραμμα ή γράφεται ακόμα· θα ξαναδοκιμαστεί"
	LFReasonChanging    = "άλλαξε πρόσφατα (ίσως κατεβαίνει ακόμα)· θα ξαναδοκιμαστεί"
	LFReasonDownloading = "μισοκατεβασμένο ή προσωρινό αρχείο· θα κλειδωθεί όταν τελειώσει"
	LFReasonCloud       = "υπάρχει μόνο στο cloud (OneDrive «κατ' απαίτηση»)· δεν κατεβάζεται χωρίς να ρωτήσει"
	LFReasonLink        = "συντόμευση, σύνδεσμος ή σημείο προσάρτησης· παραλείφθηκε"
	LFReasonSystem      = "αρχείο συστήματος· παραλείφθηκε"
	LFReasonChanged     = "άλλαξε μετά την κρυπτογράφηση· το αρχικό ΔΕΝ σβήστηκε, θα ξανακλειδωθεί"
	LFReasonNotVerified = "το κρυπτογραφημένο αντίγραφο δεν επαληθεύτηκε· το αρχικό ΔΕΝ σβήστηκε"
	LFReasonShredFailed = "κρυπτογραφήθηκε και ελέγχθηκε, αλλά η οριστική διαγραφή του αρχικού απέτυχε"
	LFReasonError       = "σφάλμα ανάγνωσης"
	LFReasonNoSpace     = "δεν χωράει στον ελεύθερο χώρο του δίσκου· θα ξαναδοκιμαστεί"
	LFReasonVault       = "κρυπτογραφημένος φάκελος του Zzip (ήδη κρυπτογραφημένα αρχεία)· παραλείφθηκε"
	LFReasonZzip        = "αρχείο .zzip (ήδη κρυπτογραφημένο)· παραλείφθηκε"
	LFReasonZzipTemp    = "όνομα προσωρινού αρχείου του Zzip· δεν κλειδώθηκε (μετονόμασέ το αν είναι δικό σου)"
)

// lfClass is what lfClassify (platform) says about a file.
type lfClass int

const (
	lfPlain       lfClass = iota
	lfLink                // symlink, junction, mount point, other reparse points
	lfPlaceholder         // cloud file not on this PC (reading it would download it)
	lfSystem              // system attribute
)

type lfCand struct {
	path string
	rel  string // "/"-separated, relative to the root
	size int64
	mod  time.Time
}

// ClassifyEntry tells the scan what lfClassify tells the lock job: link is a symlink,
// junction or other reparse point (not a hydrated cloud file), placeholder a cloud file
// that is not on this PC (reading it would download it). Nothing is opened for a
// plain file; nothing is ever downloaded.
func ClassifyEntry(p string, d fs.DirEntry) (link, placeholder bool) {
	switch lfClassify(p, d) {
	case lfLink:
		return true, false
	case lfPlaceholder:
		return false, true
	}
	return false, false
}

// lfIgnoredName: Explorer's own files, never locked (quietly).
func lfIgnoredName(name string) bool {
	switch strings.ToLower(name) {
	case "desktop.ini", "thumbs.db", ".ds_store", "ehthumbs.db", "ehthumbs_vista.db":
		return true
	}
	return false
}

// lfVolumeTop: p is directly in the root of its volume (where Windows keeps
// $Recycle.Bin and System Volume Information).
func lfVolumeTop(p string) bool {
	parent := filepath.Dir(p)
	return filepath.Dir(parent) == parent
}

// lfSpecialName: names Zzip treats as its own; such files are not locked but always
// reported (Skipped), so a name alone can never hide a file silently.
func lfSpecialName(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.HasSuffix(l, ".zzip"):
		return LFReasonZzip
	case strings.HasPrefix(name, cvTmpPrefix), strings.Contains(l, lfRestoreExt):
		return LFReasonZzipTemp
	}
	return ""
}

// lfRealVault: dir holds a vault.json that parses as a Zzip vault (a cloud vault, or
// the box of another locked folder). A file merely named vault.json is not enough.
func lfRealVault(dir string) bool {
	_, err := readCVConfig(dir)
	return err == nil
}

// lfDownloading: browsers' and tools' partial files, and Office lock files.
func lfDownloading(name string) bool {
	l := strings.ToLower(name)
	for _, s := range []string{".crdownload", ".part", ".partial", ".download", ".opdownload", ".!ut", ".!qb", ".tmp", ".temp"} {
		if strings.HasSuffix(l, s) {
			return true
		}
	}
	return strings.HasPrefix(name, "~$") || strings.HasPrefix(l, ".~lock")
}

// LFSurvey is what a folder holds, before locking (shown to the user first).
type LFSurvey struct {
	Files        int
	Bytes        int64
	Largest      int64
	Placeholders []string // cloud-only files (not downloaded)
	Skipped      []LFSkip // links, system files, partial downloads
	Free         uint64   // free space on the folder's disk
}

// SurveyFolder lists what Lock would lock in root (and what it would skip).
func SurveyFolder(ctx context.Context, root string) (LFSurvey, error) {
	var s LFSurvey
	cands, skips, err := lfScan(ctx, root)
	if err != nil {
		return s, err
	}
	for _, c := range cands {
		s.Files++
		s.Bytes += c.size
		s.Largest = max(s.Largest, c.size)
	}
	for _, k := range skips {
		if k.Reason == LFReasonCloud {
			s.Placeholders = append(s.Placeholders, k.Path)
		} else {
			s.Skipped = append(s.Skipped, k)
		}
	}
	s.Free, _ = lfDiskFree(root)
	return s, nil
}

// lfScan walks root (never into the box, links or other vaults) and returns the
// plaintext files to lock, sorted by path, and the ones it skips.
func lfScan(ctx context.Context, root string) (cands []lfCand, skips []LFSkip, err error) {
	root = filepath.Clean(root)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if p == root {
				return err
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == root {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if strings.EqualFold(p, LFBox(root)) { // this folder's own vault
				return fs.SkipDir
			}
			if lfVolumeTop(p) && (strings.EqualFold(name, "$recycle.bin") || strings.EqualFold(name, "system volume information")) {
				return fs.SkipDir
			}
			if c := lfClassify(p, d); c == lfLink {
				skips = append(skips, LFSkip{p, LFReasonLink})
				return fs.SkipDir
			}
			if lfRealVault(p) || lfRealVault(lfVaultDir(p)) || lfRealVault(filepath.Join(p, lfVaultSub)) {
				skips = append(skips, LFSkip{p, LFReasonVault})
				return fs.SkipDir
			}
			return nil
		}
		if lfIgnoredName(name) {
			return nil
		}
		if IsScrubDummy(name) { // a killed scrub's empty dummy: ours, never the user's
			if fi, err := d.Info(); err == nil && fi.Size() == 0 {
				os.Remove(p)
			}
			return nil
		}
		if r := lfSpecialName(name); r != "" {
			skips = append(skips, LFSkip{p, r})
			return nil
		}
		switch lfClassify(p, d) {
		case lfLink:
			skips = append(skips, LFSkip{p, LFReasonLink})
			return nil
		case lfPlaceholder:
			skips = append(skips, LFSkip{p, LFReasonCloud})
			return nil
		case lfSystem:
			skips = append(skips, LFSkip{p, LFReasonSystem})
			return nil
		}
		if !d.Type().IsRegular() {
			skips = append(skips, LFSkip{p, LFReasonLink})
			return nil
		}
		if lfDownloading(name) {
			skips = append(skips, LFSkip{p, LFReasonDownloading})
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		cands = append(cands, lfCand{path: p, rel: filepath.ToSlash(rel), size: info.Size(), mod: info.ModTime()})
		return nil
	})
	sort.Slice(cands, func(i, j int) bool { return cands[i].rel < cands[j].rel })
	return cands, skips, err
}

// ---- stability (the watcher): a file is locked only after it stopped changing ----

// LFStability remembers when each file was last seen changing. Safe for concurrent use.
type LFStability struct {
	mu   sync.Mutex
	seen map[string]lfObs
}

type lfObs struct {
	size  int64
	mod   time.Time
	since time.Time
}

// NewLFStability makes an empty tracker.
func NewLFStability() *LFStability { return &LFStability{seen: map[string]lfObs{}} }

// ready reports whether the file has been seen unchanged for at least quiet.
func (s *LFStability) ready(p string, size int64, mod, now time.Time, quiet time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := strings.ToLower(p)
	o, ok := s.seen[k]
	if !ok || o.size != size || !o.mod.Equal(mod) {
		s.seen[k] = lfObs{size, mod, now}
		return quiet <= 0
	}
	return now.Sub(o.since) >= quiet
}

func (s *LFStability) forget(p string) {
	s.mu.Lock()
	delete(s.seen, strings.ToLower(p))
	s.mu.Unlock()
}

// ---- the journal ----

type lfJEnt struct {
	Src      string `json:"s"`           // relative to the folder ("/"): the folder may move
	ID       string `json:"i"`           // base32 raw id of its .zzc
	Verified bool   `json:"v,omitempty"` // the .zzc matched the original: never delete it
	// the original's identity (volume + file ID), recorded with Verified, before any
	// overwrite pass starts: after a crash a half-overwritten original is recognised by
	// it (also under the random name the shred gives it) and shredded, never relocked
	Vol  uint64 `json:"vo,omitempty"`
	FID  uint64 `json:"fi,omitempty"`
	Size int64  `json:"n,omitempty"`
	// Prior: the copy was in the vault before this job (priorCopy): never removed
	Prior bool `json:"p,omitempty"`
}

// abs: a journal path inside the folder.
func (f *LockedFolder) abs(rel string) string {
	return filepath.Join(f.Root, filepath.FromSlash(rel))
}

type lfJournal struct {
	Version int      `json:"version"`
	Started int64    `json:"started"`
	Ents    []lfJEnt `json:"ents"`
}

func (f *LockedFolder) journalPath() string { return filepath.Join(LFBox(f.Root), lfJournalName) }

func (f *LockedFolder) saveJournal(j *lfJournal) error {
	all := *j
	all.Ents = append([]lfJEnt(nil), j.Ents...)
	for _, c := range f.carry {
		dup := false
		for _, e := range j.Ents {
			dup = dup || e.ID == c.ID
		}
		if !dup {
			all.Ents = append(all.Ents, c)
		}
	}
	pt, err := json.Marshal(&all)
	if err != nil {
		return err
	}
	defer clear(pt)
	b, err := cvSeal32(f.jAEAD, lfJournalMag, f.V.vid, pt)
	if err != nil {
		return err
	}
	if err := cvWriteAtomic(f.journalPath(), b); err != nil {
		return err
	}
	return lfSyncDir(LFBox(f.Root)) // the rename too must be on the disk before any overwrite
}

func (f *LockedFolder) loadJournal() (*lfJournal, error) {
	b, err := os.ReadFile(f.journalPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pt, err := cvOpen32(f.jAEAD, lfJournalMag, f.V.vid, b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", msg("το ημερολόγιο του κλειδώματος είναι αλλοιωμένο"), err)
	}
	defer clear(pt)
	var j lfJournal
	if err := json.Unmarshal(pt, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

// dropJournal: the job is complete; records still carried stay.
func (f *LockedFolder) dropJournal() {
	if len(f.carry) > 0 {
		f.saveJournal(&lfJournal{Version: 1, Started: time.Now().Unix()})
		return
	}
	os.Remove(f.journalPath())
}

// ---- locking ----

// LockOptions control a lock job.
type LockOptions struct {
	// Quiet: a file is locked only after it has not changed for this long (0: at once;
	// the session end uses 0). With Stability set, "not changed" is what the tracker saw
	// across runs; without it, the file's modification time.
	Quiet     time.Duration
	Stability *LFStability
	// InUse reports that another program has the file open (nil: only the exclusive
	// open decides). Files in use are postponed, never forced.
	InUse func(path string) bool
	// Hydrate: also lock cloud-only files (reading them downloads them first).
	Hydrate bool
	// Force (Panic): no background priority.
	Force bool
	// Progress gets bytes done of the bytes to lock (may be nil).
	Progress Progress
	Now      func() time.Time
}

// LockReport says what a lock job did.
type LockReport struct {
	Locked    []string // encrypted, verified, original shredded
	Unscrubed []string // locked, but the original could only be deleted (cloud, compressed, hard links)
	Postponed []LFSkip // in use, changing, downloading: next run
	Skipped   []LFSkip // links, system files, cloud-only
	Failed    []LFSkip // not verified / shred failed (the encrypted copy is kept if verified)
	Bytes     int64
	Resumed   int // files of an interrupted job finished first
}

// Lock locks every plaintext file of the folder (first an interrupted job is finished).
// It can be cancelled at any time: every file ends up either still plaintext and
// untouched, or encrypted, verified and shredded, never both and never neither.
func (f *LockedFolder) Lock(ctx context.Context, opt LockOptions) (rep LockReport, err error) {
	if !f.job.TryLock() {
		return rep, ErrLFBusy
	}
	defer f.job.Unlock()
	if f.Closed() {
		return rep, ErrCVLocked
	}
	if !opt.Force {
		defer lfBackground()()
	}
	now := time.Now
	if opt.Now != nil {
		now = opt.Now
	}
	keepOut, err := f.resume(ctx, &rep)
	if err != nil {
		return rep, err
	}
	cands, skips, err := lfScan(ctx, f.Root)
	if err != nil {
		return rep, err
	}
	if len(keepOut) > 0 || len(f.carry) > 0 {
		kept := cands[:0]
		for _, c := range cands {
			if keepOut[c.path] || f.carried(c.path) {
				rep.Failed = append(rep.Failed, LFSkip{c.path, LFReasonShredFailed})
			} else {
				kept = append(kept, c)
			}
		}
		cands = kept
	}
	for _, k := range skips {
		switch {
		case k.Reason == LFReasonZzipTemp && strings.HasSuffix(strings.ToLower(k.Path), f.restoreExt()):
			WipeAndRemove(k.Path) // a restore cut short (plaintext, incomplete): ours, carries this vault's id
		case k.Reason == LFReasonDownloading:
			rep.Postponed = append(rep.Postponed, k)
		case k.Reason == LFReasonCloud && opt.Hydrate:
			if st, err := os.Stat(k.Path); err == nil && st.Mode().IsRegular() {
				rel, _ := filepath.Rel(f.Root, k.Path)
				cands = append(cands, lfCand{path: k.Path, rel: filepath.ToSlash(rel), size: st.Size(), mod: st.ModTime()})
			}
		default:
			rep.Skipped = append(rep.Skipped, k)
		}
	}
	var todo []lfCand
	var total int64
	t := now()
	for _, c := range cands {
		switch {
		case opt.Stability != nil && !opt.Stability.ready(c.path, c.size, c.mod, t, opt.Quiet):
			rep.Postponed = append(rep.Postponed, LFSkip{c.path, LFReasonChanging})
		case opt.Stability == nil && opt.Quiet > 0 && t.Sub(c.mod) < opt.Quiet:
			rep.Postponed = append(rep.Postponed, LFSkip{c.path, LFReasonChanging})
		case opt.InUse != nil && opt.InUse(c.path):
			rep.Postponed = append(rep.Postponed, LFSkip{c.path, LFReasonInUse})
		default:
			todo = append(todo, c)
			total += c.size
		}
	}
	var done int64
	step := func(n int64) {
		done += n
		if opt.Progress != nil {
			opt.Progress(done, total)
		}
	}
	dirs := map[string]bool{}
	defer func() { f.removeEmptied(dirs) }()
	// each folder's index is scrubbed once, as soon as the job is done with it (not
	// after every batch: that rewrote the same big folder again and again)
	last := map[string]int{}
	for i, c := range todo {
		last[filepath.Dir(c.path)] = i
	}
	prior := lfPrior{}
	for _, e := range f.Entries() {
		if !e.Conflict {
			k := strings.ToLower(e.Path)
			prior[k] = append(prior[k], e.File)
		}
	}
	pend := map[string]bool{}
	flush := func(upto int) {
		var ds []string
		for d := range pend {
			if last[d] < upto {
				ds = append(ds, d)
				delete(pend, d)
			}
		}
		ScrubDirNames(ds)
	}
	defer flush(len(todo) + 1) // also on error / cancel: everything pending
	pos := 0
	for pos < len(todo) {
		n, size := 0, int64(0)
		for pos+n < len(todo) && n < lfBatchFiles && (n == 0 || size+todo[pos+n].size <= lfBatchBytes) {
			size += todo[pos+n].size
			n++
		}
		batch := todo[pos : pos+n]
		pos += n
		if err := f.lockBatch(ctx, batch, &rep, step, opt.Stability, dirs, pend, prior); err != nil {
			return rep, err
		}
		flush(pos)
	}
	return rep, nil
}

type lfWritten struct {
	c     lfCand
	raw   []byte
	rec   *cvRec
	prior bool // rec was already in the vault (a restore cut short): never removed here
}

// lfPrior: the vault's files by lower-case path when the job started (priorCopy).
type lfPrior map[string][]string

// drop removes this job's copy (never one that was already in the vault).
func (f *LockedFolder) drop(w lfWritten) {
	if !w.prior {
		f.removeRec(w.rec)
	}
}

// lockBatch: journal → encrypt each → verify each → mark verified → shred each → commit.
// Folders where originals were deleted go into pend; the caller scrubs them.
func (f *LockedFolder) lockBatch(ctx context.Context, batch []lfCand, rep *LockReport, step func(int64), stab *LFStability, dirs, pend map[string]bool, prior lfPrior) error {
	v := f.V
	if err := v.begin(); err != nil {
		return err
	}
	defer v.end()
	defer v.commit()
	j := &lfJournal{Version: 1, Started: time.Now().Unix()}
	raws := make([][]byte, len(batch))
	for i, c := range batch {
		raw, err := newCVID()
		if err != nil {
			return err
		}
		raws[i] = raw
		j.Ents = append(j.Ents, lfJEnt{Src: c.rel, ID: cvB32.EncodeToString(raw), Size: c.size})
	}
	if err := f.saveJournal(j); err != nil { // before any .zzc exists
		return err
	}
	var written []lfWritten
	rollback := func() { // cancelled / locked / out of space: nothing of this batch stays twice
		for _, w := range written {
			f.drop(w)
		}
		f.dropJournal()
	}
	for i, c := range batch {
		if err := v.alive(ctx); err != nil {
			rollback()
			return err
		}
		if free, err := lfDiskFree(v.Dir); err == nil && free < uint64(c.size)+lfReserve {
			rep.Postponed = append(rep.Postponed, LFSkip{c.path, LFReasonNoSpace}) // the others may fit
			continue
		}
		if r := f.priorCopy(prior, c); r != nil { // restored, but its copy was not removed yet
			j.Ents[i].ID, j.Ents[i].Prior = cvB32.EncodeToString(r.raw), true
			written = append(written, lfWritten{c, r.raw, r, true})
			step(c.size)
			continue
		}
		r, err := f.lockOne(ctx, c, raws[i], step)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrCVLocked) {
				rollback()
				return err
			}
			reason := LFReasonInUse
			if !errors.Is(err, errCVShort) && !lfSharing(err) {
				reason = LFReasonError + ": " + err.Error()
			}
			rep.Postponed = append(rep.Postponed, LFSkip{c.path, reason})
			continue
		}
		if lfAfterWrite != nil {
			lfAfterWrite(c.path, filepath.Join(v.Dir, filepath.FromSlash(r.File)))
		}
		written = append(written, lfWritten{c, raws[i], r, false})
	}
	// verify every copy against its original (decrypted in full, authenticated)
	want := map[string]verified{}
	var good []lfWritten
	for _, w := range written {
		if err := v.alive(ctx); err != nil {
			rollback()
			return err
		}
		m, _, _, err := v.verifyLocked(ctx, []CVAdded{{Src: w.c.path, File: w.rec.File}})
		if err != nil {
			if ctx.Err() != nil {
				rollback()
				return ctx.Err()
			}
			f.drop(w)
			rep.Failed = append(rep.Failed, LFSkip{w.c.path, LFReasonNotVerified})
			continue
		}
		want[w.c.path] = m[w.c.path]
		good = append(good, w)
	}
	for i := range j.Ents {
		src := f.abs(j.Ents[i].Src)
		if _, ok := want[src]; !ok {
			continue
		}
		vol, id := lfIdentityOf(src)
		if id == 0 { // no identity, no overwrite: a crash could not be told apart later
			delete(want, src)
			continue
		}
		j.Ents[i].Verified, j.Ents[i].Vol, j.Ents[i].FID = true, vol, id
	}
	kept := good[:0]
	for _, w := range good {
		if _, ok := want[w.c.path]; ok {
			kept = append(kept, w)
		} else {
			f.drop(w)
			rep.Postponed = append(rep.Postponed, LFSkip{w.c.path, LFReasonInUse})
		}
	}
	good = kept
	// the invariant: before any original is overwritten, its verified copy AND the
	// journal record (verified + identity) are on the disk
	if err := f.durable(good); err != nil {
		rollback()
		return err
	}
	if err := f.saveJournal(j); err != nil {
		rollback()
		return err
	}
	if lfAfterVerify != nil {
		lfAfterVerify()
	}
	// shred: past this point a copy is never removed unless its original is intact
	var scrub []string
	var pending []lfJEnt // overwrite started and failed: finished by the next run
	entOf := func(path string) lfJEnt {
		for _, e := range j.Ents {
			if f.abs(e.Src) == path {
				return e
			}
		}
		return lfJEnt{}
	}
	for _, w := range good {
		if ctx.Err() != nil { // the rest: originals untouched, copies removed
			for _, x := range good {
				if _, ok := want[x.c.path]; ok {
					f.drop(x)
				}
			}
			for _, d := range scrub {
				pend[d] = true
			}
			f.carry = append(f.carry, pending...)
			f.dropJournal()
			return ctx.Err()
		}
		if lfBeforeShred != nil {
			lfBeforeShred(f, w.c.path)
		}
		out, err := shredMatching(w.c.path, want[w.c.path])
		delete(want, w.c.path)
		switch out {
		case lfShredded, lfDeletedOnly:
			rep.Locked = append(rep.Locked, w.c.path)
			if out == lfDeletedOnly {
				rep.Unscrubed = append(rep.Unscrubed, w.c.path)
			}
			rep.Bytes += w.c.size
			scrub = append(scrub, filepath.Dir(w.c.path))
			dirs[filepath.Dir(w.c.path)] = true
			if stab != nil {
				stab.forget(w.c.path)
			}
		case lfUntouched: // in use or changed: the original is intact, the copy goes
			f.drop(w)
			reason := LFReasonChanged
			if err != nil {
				reason = LFReasonInUse
			}
			rep.Postponed = append(rep.Postponed, LFSkip{w.c.path, reason})
		default: // the overwrite failed midway: the copy stays; the rest of the original goes
			e := entOf(w.c.path)
			if lfBeforeShred != nil {
				lfBeforeShred(f, w.c.path)
			}
			if ok, _ := shredIfIdentity(w.c.path, e.Vol, e.FID); ok {
				rep.Locked = append(rep.Locked, w.c.path)
				rep.Bytes += w.c.size
				scrub = append(scrub, filepath.Dir(w.c.path))
				dirs[filepath.Dir(w.c.path)] = true
				break
			}
			pending = append(pending, e)
			msg := LFReasonShredFailed
			if err != nil {
				msg += ": " + err.Error()
			}
			rep.Failed = append(rep.Failed, LFSkip{w.c.path, msg})
		}
	}
	for _, d := range scrub {
		pend[d] = true
	}
	f.carry = append(f.carry, pending...) // never rescanned as new files: finished later
	f.dropJournal()
	return nil
}

// durable flushes the folders of the copies (their rename into place) so a copy is on
// the disk before its original is overwritten (Windows: FlushFileBuffers on each).
func (f *LockedFolder) durable(ws []lfWritten) error {
	seen := map[string]bool{}
	for _, w := range ws {
		d := filepath.Dir(filepath.Join(f.V.Dir, filepath.FromSlash(w.rec.File)))
		if !seen[d] {
			seen[d] = true
			if err := lfSyncDir(d); err != nil {
				return err
			}
		}
	}
	return nil
}

// priorCopy: the vault already holds this very file at this path (a restore killed
// after the file was back but before its copy was removed): same path, same size,
// same content. The original is then only shredded, no second copy is made.
func (f *LockedFolder) priorCopy(prior lfPrior, c lfCand) *cvRec {
	p, err := CVCleanPath(c.rel)
	if err != nil {
		return nil
	}
	for _, file := range prior[strings.ToLower(p)] {
		r, err := f.V.rec(file)
		if err != nil || r.IsDir || r.conflict || r.Size != c.size {
			continue
		}
		if same, _ := f.sameAsDisk(r, c.path); same {
			return r
		}
	}
	return nil
}

// lfIdentityOf: volume + file ID of a path (0, 0 if unknown), without following links.
func lfIdentityOf(p string) (vol, id uint64) {
	fh, err := lfOpenNoFollow(p)
	if err != nil {
		return 0, 0
	}
	defer fh.Close()
	vol, id, _, err = lfIdentity(fh)
	if err != nil {
		return 0, 0
	}
	return vol, id
}

// shredIfIdentity overwrites and deletes p (whatever it now holds) only if it is the
// very file recorded (vol, id ≠ 0): an original whose overwrite was interrupted.
func shredIfIdentity(p string, vol, id uint64) (bool, error) {
	if id == 0 {
		return false, nil
	}
	same := func(h *os.File) bool {
		v2, id2, _, err := lfIdentity(h)
		return err == nil && v2 == vol && id2 == id
	}
	fh, keep, err := openForShred(p, same) // never chmod by path (it may be a link now)
	if errors.Is(err, errShredSwapped) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	v2, id2, _, err := lfIdentity(fh)
	if err != nil || v2 != vol || id2 != id {
		keep()
		fh.Close()
		return false, err
	}
	if _, err := shredOpenEx(fh, p); err != nil {
		return false, err
	}
	return true, nil
}

// lfShredName: the random name shredOpenEx gives a file before deleting it (hex, a
// multiple of 15 characters).
func lfShredName(name string) bool {
	if len(name) < 15 || len(name) > 255 || len(name)%15 != 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// lockOne encrypts one file into a new .zzc with id raw. The file is opened so that
// nobody can write to it meanwhile (Windows); a file that grows or shrinks while it is
// read fails with errCVShort.
func (f *LockedFolder) lockOne(ctx context.Context, c lfCand, raw []byte, step func(int64)) (*cvRec, error) {
	v := f.V
	fh, err := lfOpenRead(c.path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("δεν είναι κανονικό αρχείο")
	}
	p, err := CVCleanPath(c.rel)
	if err != nil || p == "" {
		return nil, errors.New(msgf("μη έγκυρο όνομα: %q", c.rel))
	}
	p = v.uniquePath(p)
	key, err := newCVKey()
	if err != nil {
		return nil, err
	}
	defer clear(key)
	r, err := v.writeRec(ctx, raw, cvMeta{Path: p, Size: st.Size(), Mod: st.ModTime().UnixNano(), Key: key, Ver: 1}, fh, step)
	if err != nil {
		return nil, err
	}
	v.put(r)
	v.noteLive(r)
	return r, nil
}

// verifyLocked is verifyAdded for a caller that already holds begin().
func (v *CVault) verifyLocked(ctx context.Context, added []CVAdded) (map[string]verified, []string, int64, error) {
	want := map[string]verified{}
	var order []string
	var total int64
	for _, a := range added {
		r, err := v.rec(a.File)
		if err != nil {
			return nil, nil, 0, err
		}
		src, err := os.Open(a.Src)
		if err != nil {
			return nil, nil, 0, err
		}
		fi, err := src.Stat()
		if err != nil {
			src.Close()
			return nil, nil, 0, err
		}
		fh, cr, err := v.openRec(r)
		if err != nil {
			src.Close()
			return nil, nil, 0, err
		}
		sum := sha256.New()
		same, err := sameContent(src, io.TeeReader(&ctxReader{ctx: ctx, v: v, r: cr}, sum))
		if err == nil && same {
			err = cr.finish()
		}
		cr.close()
		fh.Close()
		src.Close()
		if err != nil {
			return nil, nil, 0, err
		}
		if !same {
			return nil, nil, 0, errors.New("τα περιεχόμενα διαφέρουν")
		}
		want[a.Src] = verified{[32]byte(sum.Sum(nil)), fi}
		order = append(order, a.Src)
		total += fi.Size()
	}
	return want, order, total, nil
}

type lfShredOut int

const (
	lfUntouched   lfShredOut = iota // not opened, or not the verified content: intact
	lfShredded                      // overwritten with Method and deleted
	lfDeletedOnly                   // deleted, could not be overwritten in place
	lfDamaged                       // the overwrite started and failed
)

// shredMatching destroys src only if it still is exactly what was verified: the same
// file (identity), size and SHA-256, read through the exclusive handle that then
// overwrites it (as ShredOriginals / ShredVerified).
func shredMatching(src string, w verified) (lfShredOut, error) {
	fh, keep, err := openForShred(src, func(h *os.File) bool { // no chmod by path
		st, err := h.Stat()
		return err == nil && os.SameFile(st, w.fi)
	})
	if errors.Is(err, errShredSwapped) {
		return lfUntouched, nil
	}
	if err != nil {
		return lfUntouched, err
	}
	st, err := fh.Stat()
	if err != nil || !os.SameFile(st, w.fi) || st.Size() != w.fi.Size() {
		keep()
		fh.Close()
		return lfUntouched, nil
	}
	fp := newFingerprinter(st.Size(), true)
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(h, fp.writer()), fh); err != nil || [32]byte(h.Sum(nil)) != w.sum {
		keep()
		fh.Close()
		return lfUntouched, nil
	}
	if _, err := fh.Seek(0, io.SeekStart); err != nil {
		keep()
		fh.Close()
		return lfUntouched, err
	}
	info, err := shredOpenEx(fh, src)
	if err != nil { // may have stopped halfway through the passes: the copy must stay
		return lfDamaged, err
	}
	fp.commitAdd()
	if info.Overwritten {
		return lfShredded, nil
	}
	return lfDeletedOnly, nil
}

// removeRec deletes a .zzc this job wrote (no keys needed for the file itself).
func (f *LockedFolder) removeRec(r *cvRec) {
	if r == nil {
		return
	}
	v := f.V
	if err := os.Remove(filepath.Join(v.Dir, filepath.FromSlash(r.File))); err == nil || os.IsNotExist(err) {
		v.drop(r.File)
		v.noteGone(r)
	}
}

// removeEmptied removes folders the job emptied (their names would say what was in
// them), up to but never including the root.
func (f *LockedFolder) removeEmptied(dirs map[string]bool) {
	list := make([]string, 0, len(dirs))
	for d := range dirs {
		for p := d; len(p) > len(f.Root) && strings.HasPrefix(strings.ToLower(p), strings.ToLower(f.Root)+string(filepath.Separator)); p = filepath.Dir(p) {
			list = append(list, p)
		}
	}
	sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	seen := map[string]bool{}
	for _, d := range list {
		if !seen[d] {
			seen[d] = true
			removeEmptyDir(d)
		}
	}
}

// resume finishes an interrupted job from its journal, in three steps: (1) decide
// for every record, verifying copies; (2) record "verified + identity" for every
// original about to be overwritten and put the journal on the disk; (3) overwrite.
// A file whose identity matches a verified record is never imported again. It returns
// the paths the scan of this run must not lock.
func (f *LockedFolder) resume(ctx context.Context, rep *LockReport) (map[string]bool, error) {
	keepOut := map[string]bool{}
	j, err := f.loadJournal()
	if err != nil || j == nil {
		f.cleanTmp()
		return keepOut, err
	}
	v := f.V
	if err := v.Refresh(ctx); err != nil { // a crashed job's .zzc may be missing from the index
		return keepOut, err
	}
	if err := v.begin(); err != nil {
		return keepOut, err
	}
	defer v.end()
	defer v.commit()
	dirs := map[string]bool{}
	var scrub []string
	f.carry = nil
	done := func(src string) {
		rep.Resumed++
		rep.Locked = append(rep.Locked, src)
		scrub = append(scrub, filepath.Dir(src))
		dirs[filepath.Dir(src)] = true
	}
	type todo struct {
		e     *lfJEnt
		src   string
		r     *cvRec
		m     verified
		match bool // the copy matches: shredMatching; else our half-overwritten original
	}
	var shred []todo
	var keep []lfJEnt // records still needed after this resume
	for i := range j.Ents {
		e := &j.Ents[i]
		raw, err := cvB32.DecodeString(e.ID)
		if err != nil || len(raw) != cvIDLen {
			continue
		}
		src := f.abs(e.Src)
		rel := cvRel(raw)
		r, rerr := v.rec(rel)
		_, serr := os.Lstat(src)
		switch {
		case rerr != nil: // never written (or not complete): the original is all there is
			os.Remove(filepath.Join(v.Dir, filepath.FromSlash(rel)))
		case serr != nil: // original gone: shredded, or renamed by a shred cut short
			if e.Verified && e.FID != 0 {
				f.shredRenamed(src, *e)
			}
			rep.Resumed++
		default:
			m, _, _, err := v.verifyLocked(ctx, []CVAdded{{Src: src, File: r.File}})
			if err == nil {
				if !e.Verified || e.FID == 0 {
					vol, id := lfIdentityOf(src)
					if id == 0 { // no identity: not overwritten (retried by the scan)
						if !e.Prior {
							f.removeRec(r)
						}
						continue
					}
					e.Verified, e.Vol, e.FID = true, vol, id
				}
				shred = append(shred, todo{e, src, r, m[src], true})
				keep = append(keep, *e)
				continue
			}
			if ctx.Err() != nil {
				return keepOut, ctx.Err()
			}
			switch {
			case e.Verified && e.FID != 0 && lfSameID(src, *e): // our original, half overwritten
				shred = append(shred, todo{e: e, src: src, r: r})
				keep = append(keep, *e)
			case e.Verified: // another file took the name: the copy stays, the new file is new
			case !e.Prior: // the copy never matched and nothing was overwritten: the original is the truth
				f.removeRec(r)
			}
		}
	}
	// (2) on the disk before any overwrite: the copies' folders and the journal
	if len(shred) > 0 {
		ws := make([]lfWritten, 0, len(shred))
		for _, t := range shred {
			ws = append(ws, lfWritten{rec: t.r})
		}
		if err := f.durable(ws); err != nil {
			return keepOut, err
		}
		if err := f.saveJournal(&lfJournal{Version: 1, Started: j.Started, Ents: keep}); err != nil {
			return keepOut, err
		}
	}
	// (3) overwrite
	for _, t := range shred {
		if lfBeforeShred != nil {
			lfBeforeShred(f, t.src)
		}
		ok := false
		if t.match {
			switch out, _ := shredMatching(t.src, t.m); out {
			case lfShredded, lfDeletedOnly:
				ok = true
			case lfUntouched: // in use or changed since: the original is intact
				if t.e.Prior {
					continue
				}
				if lfSameID(t.src, *t.e) { // same file, changed: the copy is stale
					f.removeRec(t.r)
					continue
				}
			default:
				ok, _ = shredIfIdentity(t.src, t.e.Vol, t.e.FID)
			}
		} else {
			ok, _ = shredIfIdentity(t.src, t.e.Vol, t.e.FID)
		}
		if ok {
			done(t.src)
		} else if _, err := os.Lstat(t.src); err == nil && lfSameID(t.src, *t.e) {
			keepOut[t.src] = true
			f.carry = append(f.carry, *t.e)
		}
	}
	ScrubDirNames(scrub)
	f.removeEmptied(dirs)
	f.cleanTmp()
	f.dropJournal() // keeps f.carry
	return keepOut, nil
}

// carried: p is (by identity) an original whose overwrite is still to be finished.
func (f *LockedFolder) carried(p string) bool {
	if len(f.carry) == 0 {
		return false
	}
	vol, id := lfIdentityOf(p)
	for _, c := range f.carry {
		if id != 0 && c.Vol == vol && c.FID == id {
			return true
		}
	}
	return false
}

// lfSameID: p is the file recorded in e.
func lfSameID(p string, e lfJEnt) bool {
	vol, id := lfIdentityOf(p)
	return id != 0 && vol == e.Vol && id == e.FID
}

// shredRenamed finds the original of e under the random name an interrupted shred gave
// it (same folder) and finishes the shred.
func (f *LockedFolder) shredRenamed(src string, e lfJEnt) {
	ents, err := os.ReadDir(filepath.Dir(src))
	if err != nil {
		return
	}
	for _, d := range ents {
		if d.Type().IsRegular() && lfShredName(d.Name()) {
			p := filepath.Join(filepath.Dir(src), d.Name())
			if lfSameID(p, e) {
				shredIfIdentity(p, e.Vol, e.FID)
				return
			}
		}
	}
}

// cleanTmp removes temporary .zzc of an interrupted write (ciphertext) and restored
// files that were not complete (plaintext: shredded).
func (f *LockedFolder) cleanTmp() {
	// the whole box, not only its data folder: an interrupted write of the index or the
	// settings leaves its temporary file next to them, at the box's root (QA seed 7).
	filepath.WalkDir(f.V.Dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), cvTmpPrefix) {
			os.Remove(p)
		}
		return nil
	})
	LFCleanDummies(f.Root)
}

// LFCleanDummies removes the empty dummy files a scrub leaves when Zzip is killed
// during it (outside Windows; on Windows they are delete-on-close), in a locked folder
// and its sub-folders, never in its vault. No keys needed: called at startup too.
func LFCleanDummies(root string) int {
	box := LFBox(root)
	return CleanScrubDummies(root, true, func(p string) bool { return strings.EqualFold(p, box) })
}

// ---- reading ----

// Entries lists the files of the folder (no folders).
func (f *LockedFolder) Entries() []CVEntry {
	var out []CVEntry
	for _, e := range f.V.Entries() {
		if !e.IsDir {
			out = append(out, e)
		}
	}
	return out
}

// ReadAll decrypts one file into memory (at most max bytes).
func (f *LockedFolder) ReadAll(ctx context.Context, file string, max int64) ([]byte, CVEntry, error) {
	return f.V.ReadAll(ctx, file, max)
}

// Export decrypts files into dest (never overwriting); it returns the paths written.
// The caller tracks them (relock at the session end).
func (f *LockedFolder) Export(ctx context.Context, files []string, base, dest string, prog Progress) ([]string, error) {
	return f.V.Export(ctx, files, base, dest, prog)
}

// ReplaceFromFile saves the contents of src (an edited temporary copy) as the new
// version of file, if file still is version ver. Streams: fit for big videos.
func (f *LockedFolder) ReplaceFromFile(ctx context.Context, file, ver, src string) (CVEntry, error) {
	v := f.V
	if err := v.begin(); err != nil {
		return CVEntry{}, err
	}
	defer v.end()
	defer v.commit()
	r, err := v.rec(file)
	if err != nil {
		return CVEntry{}, ErrCVChanged
	}
	cur, err := v.loadRec(r.File, r.raw, r.conflict)
	if err != nil || cur.Ver != ver || cur.IsDir {
		return CVEntry{}, ErrCVChanged
	}
	fh, err := os.Open(src)
	if err != nil {
		return CVEntry{}, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return CVEntry{}, err
	}
	nr, err := v.writeNew(ctx, cur.Path, false, st.Size(), st.ModTime(), fh, nil)
	if err != nil {
		return CVEntry{}, err
	}
	f.removeRec(r)
	f.thumbs.drop(r.File)
	return nr.CVEntry, nil
}

// ---- restoring ----

// RestoreSpace: bytes the restore needs free at most (each file's copy is removed
// as soon as it is restored, so the peak is the largest file) and the total.
func (f *LockedFolder) RestoreSpace() (need, total int64, free uint64) {
	for _, e := range f.Entries() {
		total += e.Size
		need = max(need, e.Size)
	}
	free, _ = lfDiskFree(f.Root)
	return need + lfReserve, total, free
}

// RestoreReport says what Restore did.
type RestoreReport struct {
	Restored []string // paths written
	Renamed  []string // written as "name (2)" because another file had the name
	Done     bool     // the vault is empty and was removed: the folder is plain again
}

// Restore decrypts every file back to its place (never overwriting another file) and
// removes each encrypted copy once its file is complete; when all are back, the box
// goes. Resumable: a file whose plaintext is already there (same content) is skipped.
func (f *LockedFolder) Restore(ctx context.Context, prog Progress) (rep RestoreReport, err error) {
	if !f.job.TryLock() {
		return rep, ErrLFBusy
	}
	defer f.job.Unlock()
	v := f.V
	// an interrupted lock job first: a half-overwritten original must be shredded, not
	// left beside the restored photo (which would then become «name (2)»)
	if _, err := f.resume(ctx, &LockReport{}); err != nil {
		return rep, err
	}
	if LFUnfinished(f.Root) {
		return rep, errors.New("ένα κλείδωμα που διακόπηκε δεν ολοκληρώθηκε (κάποιο αρχείο είναι ανοιχτό σε άλλο πρόγραμμα)· κλείσε το και ξαναδοκίμασε")
	}
	if err := v.begin(); err != nil {
		return rep, err
	}
	locked := true
	defer func() {
		if locked {
			v.commit()
			v.end()
		}
	}()
	f.shredStaleRestores()
	var fps []*fingerprinter // forgotten from the index in batches, not one by one
	defer func() { lfForgetBatch(fps) }()
	var total, done int64
	list := f.Entries()
	for _, e := range list {
		total += e.Size
	}
	step := func(n int64) {
		done += n
		if prog != nil {
			prog(done, total)
		}
	}
	for _, e := range list {
		if err := v.alive(ctx); err != nil {
			return rep, err
		}
		r, err := v.rec(e.File)
		if err != nil {
			continue
		}
		if free, err := lfDiskFree(f.Root); err == nil && free < uint64(e.Size)+lfReserve {
			return rep, ErrLFNoSpace
		}
		target, err := safeJoin(f.Root, e.Path)
		if err != nil {
			return rep, err
		}
		if same, _ := f.sameAsDisk(r, target); same { // restored before a crash
			f.removeRec(r)
			step(e.Size)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return rep, err
		}
		tmp := target + f.restoreExt()
		os.Remove(tmp)
		fp, err := f.restoreOne(ctx, r, tmp, step)
		if err != nil {
			return rep, err
		}
		final, renamed, err := lfRenameUnique(tmp, target)
		if err != nil {
			os.Remove(tmp)
			return rep, err
		}
		if fp != nil {
			if fps = append(fps, fp); len(fps) >= 512 {
				lfForgetBatch(fps)
				fps = nil
			}
		}
		rep.Restored = append(rep.Restored, final)
		if renamed {
			rep.Renamed = append(rep.Renamed, final)
		}
		f.removeRec(r)
		f.thumbs.drop(r.File)
	}
	for _, e := range v.Entries() { // empty folders stored in the vault
		if e.IsDir {
			if t, err := safeJoin(f.Root, e.Path); err == nil {
				os.MkdirAll(t, 0o700)
			}
			if r, err := v.rec(e.File); err == nil {
				f.removeRec(r)
			}
		}
	}
	if len(v.Entries()) == 0 {
		v.commit()
		v.end()
		locked = false
		f.V.Lock()
		f.thumbs.forget()
		f.dropJournal()
		lfRemoveBox(f.Root)
		rep.Done = true
	}
	return rep, nil
}

// sameAsDisk: target exists and holds exactly r's content.
func (f *LockedFolder) sameAsDisk(r *cvRec, target string) (bool, error) {
	st, err := os.Stat(target)
	if err != nil || st.Size() != r.Size || !st.Mode().IsRegular() {
		return false, err
	}
	src, err := os.Open(target)
	if err != nil {
		return false, err
	}
	defer src.Close()
	fh, cr, err := f.V.openRec(r)
	if err != nil {
		return false, err
	}
	defer fh.Close()
	defer cr.close()
	same, err := sameContent(src, cr)
	if err == nil && same {
		err = cr.finish()
	}
	return same && err == nil, err
}

// restoreExt: the suffix of a file being restored, with part of the vault id, so the
// cleanup after a crash never matches a file of the user's.
func (f *LockedFolder) restoreExt() string { return lfRestoreExt + f.V.vidHex()[:12] }

// shredStaleRestores: incomplete restored files of an interrupted restore.
func (f *LockedFolder) shredStaleRestores() {
	filepath.WalkDir(f.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && strings.EqualFold(d.Name(), LFBoxName) {
			return fs.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), f.restoreExt()) {
			WipeAndRemove(p) // only ours: the suffix carries this vault's id
		}
		return nil
	})
}

// lfRenameUnique renames tmp to target, or to "name (2).ext"… if target is taken.
func lfRenameUnique(tmp, target string) (string, bool, error) {
	ext := filepath.Ext(target)
	for i := 1; i < 1000; i++ {
		name := target
		if i > 1 {
			name = strings.TrimSuffix(target, ext) + fmt.Sprintf(" (%d)", i) + ext
		}
		if _, err := os.Lstat(name); err == nil {
			continue
		}
		if err := os.Rename(tmp, name); err != nil {
			return "", false, err
		}
		return name, i > 1, nil
	}
	return "", false, ErrCVExists
}

// lfRemoveBox removes the (empty) vault of a restored folder.
func lfRemoveBox(root string) {
	box := LFBox(root)
	filepath.WalkDir(box, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			os.Remove(p) // ciphertext and keys wrapped by the password
		}
		return nil
	})
	var dirs []string
	filepath.WalkDir(box, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		lfUnhide(d)
		os.Remove(d)
	}
}

// ---- importing (the scan's «Μετακίνηση στις κλειδωμένες Φωτογραφίες») ----

// ImportFiles moves files from elsewhere (e.g. photos found by «Έλεγχος & διαγραφή»)
// into the locked folder, under sub ("/"-separated, "" = top): each is encrypted into
// the vault, all are decrypted again and compared, and only then the originals are
// shredded (CVault.ShredOriginals: nothing is destroyed unless every copy matches).
func (f *LockedFolder) ImportFiles(ctx context.Context, files []string, sub string, prog Progress) (LockReport, error) {
	var rep LockReport
	if f.Closed() {
		return rep, ErrCVLocked
	}
	sub, err := CVCleanPath(sub)
	if err != nil {
		return rep, err
	}
	added, skipped, err := f.V.AddPaths(ctx, files, sub, prog)
	for _, s := range skipped {
		rep.Skipped = append(rep.Skipped, LFSkip{s, LFReasonLink})
	}
	if err != nil {
		return rep, err
	}
	res, err := f.V.ShredOriginals(ctx, nil, added, nil)
	if err != nil {
		for _, a := range added {
			rep.Failed = append(rep.Failed, LFSkip{a.Src, LFReasonNotVerified})
		}
		return rep, err
	}
	rep.Locked = append(append(rep.Locked, res.Shredded...), res.DeletedOnly...)
	rep.Unscrubed = res.DeletedOnly
	for _, p := range res.Failed {
		rep.Postponed = append(rep.Postponed, LFSkip{p, LFReasonInUse})
	}
	for _, p := range res.Changed {
		rep.Postponed = append(rep.Postponed, LFSkip{p, LFReasonChanged})
	}
	return rep, nil
}

// restoreOne decrypts r into tmp (created new; removed again if anything fails or does
// not authenticate) and fingerprints the content as it is written, for the index of
// shredded originals (no second read of the file).
func (f *LockedFolder) restoreOne(ctx context.Context, r *cvRec, tmp string, step func(int64)) (*fingerprinter, error) {
	v := f.V
	w, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	fp := newFingerprinter(r.Size, false)
	src, cr, err := v.openRec(r)
	if err == nil {
		err = v.copyN(ctx, io.MultiWriter(w, fp.writer()), cr, r.Size, step)
		if err == nil {
			err = cr.finish()
		}
		cr.close()
		src.Close()
	}
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp) // never leave a partial or unauthenticated file
		return nil, err
	}
	os.Chtimes(tmp, time.Now(), r.ModTime)
	return fp, nil
}

// lfForgetBatch withdraws restored files from the index of shredded originals (as
// Extract does, so «Υπολείμματα» does not report them), reading the index once and
// appending all tombstones in one write.
func lfForgetBatch(fps []*fingerprinter) {
	if len(fps) == 0 {
		return
	}
	fpMu.Lock()
	defer fpMu.Unlock()
	live := loadLocked()
	var recs [][]byte
	for _, fp := range fps {
		if fp == nil || fpKeys != fp.keys {
			continue
		}
		if sum := fp.h.Sum(nil); live.contains(fp.size, sum) {
			recs = append(recs, fp.keys.record(fp.size, sum, recTombstone))
		}
	}
	appendLocked(recs)
}
