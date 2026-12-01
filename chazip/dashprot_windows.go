package main

// The Windows side of the score cards: what the drives, the browsers and Office
// leftovers look like (read in the background, at most every two minutes, never with
// administrator rights), the counts the store remembers, and the «Διόρθωσε» actions.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"chazip/core"

	"golang.org/x/sys/windows/registry"
)

const protProbeEvery = 2 * time.Minute

// browserProbe: what is read from the disk / registry for one installed browser.
type browserProbe struct {
	id, name                         string
	migrated                         bool
	normal                           core.Tri
	sync                             int
	isDefault, shortcuts, registered bool
	csv                              int
}

var protProbe struct {
	mu       sync.Mutex
	at       time.Time
	running  bool
	gen      int                // the probe that may still clear running and store its results
	drives   []core.DriveInputs // without the times and leftovers (from the store)
	bins     map[string]int
	office   int
	browsers []browserProbe
}

// protProbeStart reads everything again in the background if it is old.
func (a *app) protProbeStart(force bool) {
	protProbe.mu.Lock()
	if protProbe.running || (!force && time.Since(protProbe.at) < protProbeEvery) {
		protProbe.mu.Unlock()
		return
	}
	protProbe.running = true
	protProbe.gen++
	gen := protProbe.gen
	protProbe.mu.Unlock()
	done := func() {
		protProbe.mu.Lock()
		if protProbe.gen == gen {
			protProbe.running = false
		}
		protProbe.mu.Unlock()
	}
	// a probe stuck past protProbeMax (a call that never returns) no longer blocks the
	// next one; a panic clears running through safeGoRecover's onPanic
	stop := time.AfterFunc(protProbeMax, done)
	clouds := a.clouds
	safeGoRecover("dash-probe", done, func() {
		defer done()
		defer stop.Stop()
		drives := probeDrives(clouds)
		bins := core.RecycleBinByDrive()
		office := officeLeftoverCount()
		var bs []browserProbe
		for _, b := range browsers {
			if findBrowser(b) != "" {
				bs = append(bs, probeBrowser(b))
			}
		}
		protProbe.mu.Lock()
		if protProbe.gen == gen { // not overtaken by a newer probe
			protProbe.at, protProbe.drives, protProbe.bins, protProbe.office, protProbe.browsers = time.Now(), drives, bins, office, bs
		}
		protProbe.mu.Unlock()
		if !a.mw.IsDisposed() {
			a.mw.Synchronize(func() { a.dashRefresh(false) })
		}
	})
}

const (
	driveProbeTimeout = 5 * time.Second // one drive (a dead or sleeping disk must not hold up the rest)
	protProbeMax      = 2 * time.Minute // the whole probe
)

// probeDrives: the disks of this PC (not SUBST letters, USB disks, VeraCrypt / VHD
// volumes or a cloud app's virtual drive), each read with a time limit. A drive that
// does not answer in time is left out; the system drive is then shown with everything
// unknown (its score capped while BitLocker is unknown).
func probeDrives(clouds []cloudTarget) []core.DriveInputs {
	sys := strings.ToUpper(filepath.VolumeName(os.Getenv("SystemRoot")))
	var out []core.DriveInputs
	for _, l := range core.FixedDriveLetters() {
		isSys := strings.EqualFold(l, sys)
		var mine []cloudTarget // only this drive's clouds: a hang elsewhere is not this drive's
		for _, c := range clouds {
			if len(c.Root) >= 2 && strings.EqualFold(c.Root[:2], l) {
				mine = append(mine, c)
			}
		}
		d, ok := withTimeout("dash-probe-drive", driveProbeTimeout, func() *core.DriveInputs { return probeDrive(l, isSys, sys, mine) })
		switch {
		case ok && d != nil:
			out = append(out, *d)
		case !ok && isSys:
			out = append(out, unknownDrive(l, true))
		}
	}
	return out
}

func unknownDrive(l string, isSys bool) core.DriveInputs {
	return core.DriveInputs{Letter: l, System: isSys, BitLocker: core.BLUnknown, SSD: core.TriUnknown, Hiberfil: core.TriUnknown,
		ThumbBytes: -1, BinItems: -1, Leftovers: -1,
		RestorePoints: core.TriUnknown, Indexing: core.TriUnknown, PagefileCleared: core.TriUnknown}
}

// probeDrive reads one drive; nil if it is not a disk of this PC.
func probeDrive(l string, isSys bool, sys string, clouds []cloudTarget) *core.DriveInputs {
	if !isSys {
		if core.DriveSkipReason(l) != "" || len(cloudDriveLetters(clouds, sys, isDir)) > 0 {
			return nil
		}
	}
	d := unknownDrive(l, isSys)
	d.BitLocker = core.BitLockerStatuses([]string{l})[l]
	d.SSD, d.Hiberfil = core.DriveSSD(l), core.FileExistsTri(l+`\hiberfil.sys`)
	if d.System { // machine-wide settings live with the system drive
		d.RestorePoints, d.PagefileCleared, d.Indexing = core.SystemRestoreOn(), core.PagefileCleared(), core.SearchIndexing()
		d.ThumbBytes = core.ThumbCacheBytes()
	}
	return &d
}

// officeLeftoverCount: AutoRecover / unsaved copies Office keeps (.asd, .xar, .wbk,
// «~$» owner files, UnsavedFiles), two levels deep, no links followed.
func officeLeftoverCount() int {
	n := 0
	var walk func(dir string, depth int, all bool)
	walk = func(dir string, depth int, all bool) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			name := strings.ToLower(e.Name())
			switch {
			case e.Type()&(os.ModeSymlink|os.ModeIrregular) != 0:
			case e.IsDir() && depth < 2:
				walk(filepath.Join(dir, e.Name()), depth+1, all)
			case !e.Type().IsRegular():
			case all, strings.HasPrefix(name, "~$"), strings.HasSuffix(name, ".asd"), strings.HasSuffix(name, ".xar"), strings.HasSuffix(name, ".wbk"):
				n++
			}
		}
	}
	if d := os.Getenv("APPDATA"); d != "" {
		for _, p := range []string{"Word", "Excel", "PowerPoint"} {
			walk(filepath.Join(d, "Microsoft", p), 1, false)
		}
	}
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		walk(filepath.Join(d, "Microsoft", "Office", "UnsavedFiles"), 1, true)
	}
	return n
}

func probeBrowser(b browser) browserProbe {
	v := chromeVault{dir: vaultDirFor(b.id)}
	p := browserProbe{id: b.id, name: b.name, sync: core.SyncUnknown, csv: -1}
	m, ok := v.migration()
	p.migrated = ok && m.Browser == b.id
	p.normal, p.sync = normalProfileState(normalUserData(b))
	progID, _, regApp := chromeHandlerNames(b.id, b.name)
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice`, registry.QUERY_VALUE); err == nil {
		if s, _, err := k.GetStringValue("ProgId"); err == nil {
			p.isDefault = strings.EqualFold(s, progID)
		}
		k.Close()
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\RegisteredApplications`, registry.QUERY_VALUE); err == nil {
		_, _, err := k.GetStringValue(regApp)
		p.registered = err == nil
		k.Close()
	}
	_, err := os.Lstat(filepath.Join(shortcutsDir(v), "manifest.json"))
	p.shortcuts = err == nil
	seen := map[string]bool{}
	if ok {
		for _, c := range m.CSVPaths {
			if st, err := os.Lstat(c); err == nil && st.Mode().IsRegular() {
				seen[strings.ToLower(c)] = true
			}
		}
	}
	for _, c := range newPasswordCSVs(csvFolders(), time.Time{}) {
		seen[strings.ToLower(c)] = true
	}
	p.csv = len(seen)
	return p
}

// normalProfileState: whether the normal profiles still hold data, and their sync
// state, from file sizes and the Preferences JSON (never the databases themselves).
func normalProfileState(ud string) (core.Tri, int) {
	if !isDir(ud) {
		return core.TriNo, core.SyncOff
	}
	data, sync, readable := core.TriNo, core.SyncOff, false
	size := func(p string) int64 {
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
			return st.Size()
		}
		return 0
	}
	for _, dir := range normalProfileDirs(ud) {
		// a fresh profile has no Bookmarks and small, empty databases
		if size(filepath.Join(dir, "Bookmarks")) > 0 || size(filepath.Join(dir, "Login Data")) > 64<<10 ||
			size(filepath.Join(dir, "History")) > 512<<10 || size(filepath.Join(dir, "Network", "Cookies")) > 256<<10 {
			data = core.TriYes
		}
		s, ok := prefsSync(filepath.Join(dir, "Preferences"))
		if ok {
			readable = true
			sync = max(sync, s)
		}
	}
	if !readable && data == core.TriYes {
		sync = core.SyncUnknown
	}
	return data, sync
}

// prefsSync reads the sync state from a profile's Preferences: «sync.has_setup_completed»
// (Chromium's kSyncInitialSyncFeatureSetupComplete) or a signed-in account.
func prefsSync(path string) (int, bool) {
	f, err := os.Open(path)
	if err != nil {
		return core.SyncOff, os.IsNotExist(err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16<<20))
	if err != nil {
		return 0, false
	}
	var p struct {
		Sync struct {
			Done bool `json:"has_setup_completed"`
		} `json:"sync"`
		Accounts []json.RawMessage `json:"account_info"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return 0, false
	}
	switch {
	case p.Sync.Done:
		return core.SyncOn, true
	case len(p.Accounts) > 0:
		return core.SyncSignin, true
	}
	return core.SyncOff, true
}

// ---- the inputs ----

// protInputs fills the cards' part of in (UI thread).
func (a *app) protInputs(in *dashInputs) {
	a.protProbeStart(false)
	l := actLoaded()
	a.protRemember(l)
	memo := l.memoCopy()

	protProbe.mu.Lock()
	drives := append([]core.DriveInputs(nil), protProbe.drives...)
	bins, office, bps := protProbe.bins, protProbe.office, append([]browserProbe(nil), protProbe.browsers...)
	probed := !protProbe.at.IsZero()
	protProbe.mu.Unlock()

	// documents
	d := core.DocInputs{Now: in.Now, Scanning: a.scanning, SessionUnlocked: in.Unlocked + in.OpenFiles, OfficeLeftovers: -1}
	if probed {
		d.OfficeLeftovers = office
	}
	if memo.ScanAt > 0 {
		d.Scanned, d.ScanAt = true, time.Unix(memo.ScanAt, 0)
		d.Counts.Unlocked = memo.Unlocked
	}
	if a.scannedOnce { // this run's list is the freshest (and shrinks as files are locked)
		d.Counts.Unlocked = [core.DocTypes][core.DocPlaces]int{}
		home, clouds := os.Getenv("USERPROFILE"), a.cloudRootList()
		for _, f := range a.scanFindings { // never a folder's listing (lockWholeFolder)
			if t, ok := core.DocTypeOf(f.Path); ok {
				d.Counts.Unlocked[t][core.DocPlaceOf(f.Path, home, clouds)]++
			}
		}
	}
	for s := 0; s < lockSrcs; s++ {
		if memo.LockedKnown[s] {
			for t := range d.Counts.Locked {
				d.Counts.Locked[t] += memo.Locked[s][t]
			}
		}
	}

	// drives: the probe, plus the dates and counts of the store
	lastLock := time.Time{}
	if h, ok := l.last(actLock); ok {
		lastLock = wallTime(h, time.Local)
	}
	risk := core.TriNo
	for i := range drives {
		dr := &drives[i]
		dr.Now = in.Now
		k := driveKey(dr.Letter)
		if v := memo.FreeWipe[k]; v > 0 {
			dr.LastFreeWipe = time.Unix(v, 0)
		}
		if v := memo.Deleted[k]; v > 0 {
			dr.LastDelete = time.Unix(v, 0)
		}
		if dr.System && lastLock.After(dr.LastDelete) { // locks (with delete by default) of this run's log
			dr.LastDelete = lastLock
		}
		if n, ok := bins[strings.ToUpper(dr.Letter)]; ok {
			dr.BinItems = n
		} else if bins != nil {
			dr.BinItems = 0
		}
		if dr.System {
			dr.Leftovers = memo.Leftovers
			d.FreeSpaceSSD = dr.SSD == core.TriYes
		}
		if !dr.LastDelete.IsZero() && dr.LastFreeWipe.Before(dr.LastDelete) && !dr.BitLocker.Encrypted() {
			risk = core.TriYes
		}
	}
	d.FreeSpaceRisk = risk
	if !probed {
		d.FreeSpaceRisk = core.TriUnknown
	}
	in.DocsOn, in.Docs, in.Drives = true, d, drives

	// browsers
	for _, p := range bps {
		running := a.chrome != nil && a.chrome.browser == p.id
		st := (chromeVault{dir: vaultDirFor(p.id)}).state() // live: it changes with every open / lock
		in.BrowserInfo = append(in.BrowserInfo, core.BrowserInputs{ID: p.id, Name: p.name,
			VaultSetup: st != vaultNotSetup, Migrated: p.migrated, NormalHasData: p.normal, Sync: p.sync,
			DefaultBrowser: p.isDefault, ShortcutsReplaced: p.shortcuts, URLRegistered: p.registered,
			CSVLeft: p.csv, Leftover: st == vaultOpen && !running, RelockOn: !in.LockEndsOff})
	}
	in.SelDrive, in.SelBrowser, in.HowOpen = dash.selDrive, dash.selBrowser, dash.howOpen
}

func (a *app) cloudRootList() []string {
	var out []string
	for _, c := range a.clouds {
		out = append(out, c.Root)
	}
	return out
}

// protRemember updates the store with what is known now: locked documents per kind
// (names of .zzip files, open locked folders, the open cloud folder) and the last
// free-space wipe (from the certificate of the last wipe job). Counts only.
func (a *app) protRemember(l *actLog) {
	before := l.memoCopy()
	var archives []string
	if mf.scannedOnce && !mf.scanning {
		for _, f := range mf.all {
			archives = append(archives, filepath.Base(f.Path))
		}
	}
	var folderNames []string
	open, all := 0, len(lfs.folders)
	for _, lf := range lfs.folders {
		if lf.f != nil && !lf.f.Closed() {
			open++
			for _, e := range lf.f.Entries() {
				if !e.IsDir {
					folderNames = append(folderNames, e.Path)
				}
			}
		}
	}
	var cloudNames []string
	if cvs.v != nil {
		for _, e := range cvs.v.Entries() {
			if !e.IsDir {
				cloudNames = append(cloudNames, e.Path)
			}
		}
	}
	l.updateMemo(func(m *protMemo) {
		if mf.scannedOnce && !mf.scanning {
			m.Locked[srcArchives], m.LockedKnown[srcArchives] = lockedArchiveCounts(archives), true
		}
		if open > 0 && (open == all || !m.LockedKnown[srcFolders]) {
			m.Locked[srcFolders], m.LockedKnown[srcFolders] = lockedEntryCounts(folderNames), true
		}
		if cvs.v != nil {
			m.Locked[srcCloud], m.LockedKnown[srcCloud] = lockedEntryCounts(cloudNames), true
		}
		if c := lastCert; c != nil && c.Target == core.CertFreeSpace && !c.Cancelled && !c.Finished.IsZero() {
			if k := driveKey(c.Description); k != 0 && c.Finished.Unix() > m.FreeWipe[k] {
				m.FreeWipe[k] = c.Finished.Unix()
			}
		}
	})
	if after := l.memoCopy(); actLogOn() && !memoEqual(before, after) {
		actSave(l)
	}
}

func memoEqual(a, b protMemo) bool {
	return strings.Join(a.encode(), ";") == strings.Join(b.encode(), ";")
}

// dashScanFinished: a full «Έλεγχος» ended (scanui_windows.go); its counts per kind and
// folder category go into the store, never a name.
func dashScanFinished(found []finding, clouds []cloudTarget) {
	if !actLogOn() {
		return
	}
	var roots []string
	for _, c := range clouds {
		roots = append(roots, c.Root)
	}
	l := actLoaded()
	l.updateMemo(func(m *protMemo) { scanMemo(m, time.Now(), found, os.Getenv("USERPROFILE"), roots) })
	actSave(l)
}

// protNoteDeleted: a lock deleted the plaintext originals paths (only their drive
// letters are kept). One batch, one save of the log.
func protNoteDeleted(paths ...string) {
	if len(paths) == 0 || !actLogOn() {
		return
	}
	l := actLoaded()
	changed := false
	l.updateMemo(func(m *protMemo) { changed = m.noteDeleted(paths, time.Now().Unix()) })
	if changed {
		actSave(l)
	}
}

// dashLeftoversFound: a search for leftovers of locked files ended with n found
// (to be called by the leftovers / deep-clean jobs).
func dashLeftoversFound(n int) {
	if !actLogOn() {
		return
	}
	l := actLoaded()
	l.updateMemo(func(m *protMemo) { m.Leftovers = max(0, n) })
	actSave(l)
}

// ---- clicks ----

// protClick handles the hits of the cards; false if id is not one of them.
func (a *app) protClick(kind, arg string) bool {
	switch kind {
	case "how":
		dash.howOpen = !dash.howOpen
	case "tab":
		card, id, _ := strings.Cut(arg, ":")
		if card == "disk" {
			dash.selDrive = id
		} else {
			dash.selBrowser = id
		}
	case "dtype":
		var t core.DocType
		if _, err := fmt.Sscanf(arg, "%d", &t); err == nil && t >= 0 && t < core.DocTypes {
			a.showFindingsOf(t)
		}
		return true
	case "dlock":
		var t core.DocType
		if _, err := fmt.Sscanf(arg, "%d", &t); err == nil && t >= 0 && t < core.DocTypes {
			a.dashLockType(t)
		}
	case "pfix":
		card, check, _ := strings.Cut(arg, ":")
		for _, c := range dash.view.Cards {
			if c.ID != card {
				continue
			}
			for _, ch := range c.Checks {
				if ch.ID == check {
					a.protFix(ch.Fix, c.Ctx)
				}
			}
		}
	default:
		return false
	}
	a.dashRefresh(true)
	return true
}

// showFindingsOf: «Έλεγχος» with the plaintext documents of kind t selected.
func (a *app) showFindingsOf(t core.DocType) {
	if !a.scannedOnce {
		a.startScan(true)
		a.setStatus(Tf("Γίνεται έλεγχος για ακρυπτογράφητα %s…", T(core.DocTypeNames[t])))
		return
	}
	a.showPage(3)
	a.showScanList() // the scan's results, not a folder's listing
	var idx []int
	for i, f := range a.findings {
		if k, ok := core.DocTypeOf(f.Path); ok && k == t {
			idx = append(idx, i)
		}
	}
	if a.lbScan != nil {
		a.lbScan.SetSelectedIndexes(idx)
	}
	a.setStatus(Tf("Επιλέχθηκαν %d ακρυπτογράφητα %s. Πάτα «Κλείδωμα με τον κωδικό της συνεδρίας».", len(idx), T(core.DocTypeNames[t])))
}

// dashLockType: «Κλείδωσέ τα» for one kind: the lock-findings flow with the session
// password (strength check, confirmation, verified lock, originals shredded).
func (a *app) dashLockType(t core.DocType) {
	if !a.requirePro() {
		return
	}
	var sel []finding
	for _, f := range a.scanFindings { // the last «Έλεγχος» only
		if k, ok := core.DocTypeOf(f.Path); ok && k == t {
			sel = append(sel, f)
		}
	}
	if len(sel) == 0 {
		if !a.scannedOnce {
			a.startScan(true)
			a.setStatus(T("Πρώτα ο έλεγχος: μετά πάτα ξανά «Κλείδωσέ τα»."))
		} else {
			a.setStatus(Tf("Δεν έμειναν ακρυπτογράφητα %s.", T(core.DocTypeNames[t])))
		}
		return
	}
	if !a.sessionActive() {
		a.warn(T("Για να κλειδώσεις με ένα κλικ χρειάζεται ενεργή συνεδρία: γράψε τον κωδικό σου και ξαναπάτα «Κλείδωσέ τα»."))
		a.showSessionDialog()
		return
	}
	kr := a.sess.kr
	strong := false
	kr.Use(0, func(p string) error {
		strong = core.PasswordLen(p) >= core.MinPasswordLen && core.StrengthBits(p) >= core.MinStrengthBits
		return nil
	})
	if !strong {
		a.warn(T("Ο κωδικός της συνεδρίας είναι πολύ μικρός ή εύκολος για νέα αρχεία. Στον «Έλεγχο» γράψε έναν ισχυρό κωδικό και πάτα «Κλείδωμα επιλεγμένων»."))
		a.showFindingsOf(t)
		return
	}
	a.lockFindingsWith(sel, func(f func(string) error) error { return kr.Use(0, f) })
}

// protFix runs a «Διόρθωσε»; ctx is the drive letter or the browser id.
func (a *app) protFix(fix, ctx string) {
	if name, ok := strings.CutPrefix(fix, "lock:"); ok {
		for t := core.DocType(0); t < core.DocTypes; t++ {
			if core.DocTypeNames[t] == name {
				a.dashLockType(t)
			}
		}
		return
	}
	if step, ok := strings.CutPrefix(fix, "br:"); ok {
		a.selectBrowser(ctx)
		a.showPage(pageChrome)
		switch step {
		case "migrate":
			a.chromeMigrateWizard()
		case "wipe":
			a.wipeNormalProfile()
		case "takeover":
			a.chromeTakeOver()
		case "csv":
			a.chromeShredCSV()
		case "recover":
			a.chromeRecoverFix(ctx) // the safe dialog: «Αργότερα» by default, shredding asks twice
		case "sync":
			a.warn(Tf("Άνοιξε το κανονικό %s → Ρυθμίσεις → «Εσύ και η Google» (ή «Προφίλ») και πάτα «Απενεργοποίηση» / «Αποσύνδεση». Αλλιώς ό,τι σβηστεί από το κανονικό προφίλ ξανακατεβαίνει από τον λογαριασμό.", browserByID(ctx).name))
		}
		return
	}
	switch fix {
	case "scan":
		a.startScan(true)
	case "relock":
		a.dashGo(goRelock, "")
	case "deepclean":
		a.deepClean()
	case "freespace":
		a.wipeFreeSpace()
	case "leftovers":
		a.cleanLeftovers()
	case "recyclebin":
		a.showPage(pageRecycleBin)
	case "traces":
		a.cleanTraces()
	case "settings":
		a.showSettings()
	case "indexing":
		exec.Command(sysExe("control.exe"), "srchadmin.dll").Start()
	case "bitlocker":
		// Home: «Κρυπτογράφηση συσκευής» in Settings; Pro / Enterprise: the BitLocker control panel
		if windowsHome() {
			openShell("ms-settings:deviceencryption")
		} else {
			exec.Command(sysExe("control.exe"), "/name", "Microsoft.BitLockerDriveEncryption").Start()
		}
	}
}

// windowsHome: an edition without BitLocker management (EditionID "Core…").
func windowsHome() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	ed, _, _ := k.GetStringValue("EditionID")
	return strings.HasPrefix(ed, "Core")
}
