package main

// «Κλειδωμένοι φάκελοι» (docs/lockfolder-design.md): Pictures, Downloads (and any
// folder the user picks) locked file by file into a hidden vault inside the folder
// (core/lockfolder.go). Browsed here while the session is unlocked: thumbnails made in
// memory, photos in the in-memory viewer, other files through the existing viewers or
// a protected temporary copy. New files are locked at the session end (and, if chosen,
// a few minutes after they stop changing).

import (
	"bytes"
	"context"
	"errors"
	"image/jpeg"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// pageLockedFolders is the page index (main_windows.go adds it to pageNames/pageSubs).
const pageLockedFolders = 10

// lfHonest is shown on the page and before the first lock (also in ΔΙΑΒΑΣΕ_ΜΕ). One
// literal, so that it is one catalogue key (T(lfHonest) at its call sites).
const lfHonest = `Τι να ξέρεις:
• Όσο είναι κλειδωμένα, άλλα προγράμματα (Φωτογραφίες των Windows, Εξερεύνηση, επεξεργαστές) ΔΕΝ τα βλέπουν· ανοίγουν μόνο από εδώ, μέχρι να κάνεις «Επαναφορά φακέλου».
• Αντίγραφα ασφαλείας που υπάρχουν ήδη (OneDrive, Google Photos, iCloud, Φωτογραφίες των Windows, κινητό) ΔΕΝ σβήνονται: σβήσ' τα κι από εκεί αν χρειάζεται.
• Σε SSD, κομμάτια των αρχικών μπορεί να μείνουν σε εφεδρικά μπλοκ του δίσκου που κανένα πρόγραμμα δεν φτάνει. Γι' αυτό προτείνεται και BitLocker.
• Το πρώτο κλείδωμα μιας μεγάλης βιβλιοθήκης κρατά ώρα (κάθε αρχείο κρυπτογραφείται, ελέγχεται και σβήνεται οριστικά). Τρέχει στο παρασκήνιο και συνεχίζει μετά από διακοπή.
• Ό,τι νέο μπαίνει στον φάκελο (λήψεις, φωτογραφίες από κινητό) μένει ακρυπτογράφητο μέχρι να κλειδωθεί: στο τέλος της συνεδρίας ή λίγα λεπτά αφού σταματήσει να αλλάζει, αν το ενεργοποιήσεις.`

// Names written to disk, not labels: they must be the same whatever the UI language is,
// so they are never translated (lfFromScanDir is a subfolder inside the vault, and the
// two others are parts of file names). Where one appears inside a sentence it is given
// to Tf as an argument.
const (
	lfCopyPrefix    = "Αρχείο-"
	lfChangedSuffix = " (αλλαγμένο)"
	lfFromScanDir   = "Από τον έλεγχο"
)

// lfPictures is the name of the Pictures known folder; lfImportFindings matches on it.
const lfPictures = "Εικόνες"

type lfFolder struct {
	root    string
	f       *core.LockedFolder // nil: locked (or not a locked folder yet)
	watch   *core.LFWatcher
	busy    bool // a lock / restore job runs
	hydrate bool // the next job also downloads cloud-only files
	noSess  int  // lfs.gen+1 when the session password did not open it (not retried this session)
}

// lfTemp is a file opened with its program through a protected temporary copy.
type lfTemp struct {
	f            *core.LockedFolder
	e            core.CVEntry
	path, dir    string
	size         int64
	mod          time.Time
	opened       time.Time
	proc         windows.Handle
	rule         sessionState
	done         bool
	shown, label string
}

type lfUI struct {
	page                      *walk.Composite
	lockedBox, openBox, empty *walk.Composite
	folderCB, sortCB, viewCB  *walk.ComboBox
	watchCB                   *walk.ComboBox
	search, pw                *walk.LineEdit
	sv                        *walk.ScrollView
	grid                      *walk.CustomWidget
	tv                        *walk.TableView
	model                     *lfModel
	info, jobLbl              *walk.TextLabel
	cancelBtn                 *walk.PushButton
	autoLock                  *walk.CheckBox

	folders []*lfFolder
	cur     int
	items   []core.CVEntry // shown: filtered and sorted
	sel     map[int]bool
	anchor  int
	lastClk time.Time
	lastIdx int
	thumbs  map[string]*walk.Bitmap
	used    map[string]uint64 // thumbnail -> when it was last drawn or made (lfUse)
	useN    uint64            // the counter behind lfs.used
	queued  map[string]bool
	thumbCh chan lfThumbReq
	gen     int
	temps   []*lfTemp
	exports *core.LFExports
	jobStop context.CancelFunc
	ticker  bool
	hooked  bool

	// the grid's geometry: the columns in force (0: not measured yet), the height
	// forced on the grid, and the size they were decided for, so that a size event
	// that changes none of them writes nothing (see lfOnResize)
	cols, gridH            int
	builtW, builtH, builtD int
	laying                 bool // lfLayoutGrid is running: its own layout must not reenter it
}

type lfThumbReq struct {
	f   *core.LockedFolder
	e   core.CVEntry
	gen int
}

var lfs = lfUI{sel: map[int]bool{}, thumbs: map[string]*walk.Bitmap{}, used: map[string]uint64{}, queued: map[string]bool{}}

const (
	lfCell     = 212 // grid cell, pixels at 96 DPI
	lfThumbMax = 600 // thumbnail bitmaps kept (~110 MB at most)
)

// ---- settings ----

func lfRoots() []string {
	var out []string
	for _, l := range strings.Split(getSetting("LockedFolders"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func lfSaveRoots() {
	var l []string
	for _, f := range lfs.folders {
		l = append(l, f.root)
	}
	setSetting("LockedFolders", strings.Join(l, "\n"))
}

func lfWatchMinutes() int {
	switch getSetting("LFWatchMin") {
	case "5":
		return 5
	case "15":
		return 15
	case "60":
		return 60
	}
	return 0
}

func lfExportsPath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "lockfolder-exports.journal")
}

// ---- known folders ----

// lfKnownFolders: Pictures, Downloads, Documents as Windows resolves them (OneDrive
// folder backup and redirection included).
func lfKnownFolders() []struct{ name, path string } {
	var out []struct{ name, path string }
	for _, k := range []struct {
		name string
		id   *windows.KNOWNFOLDERID
	}{{T(lfPictures), windows.FOLDERID_Pictures}, {T("Λήψεις"), windows.FOLDERID_Downloads}, {T("Έγγραφα"), windows.FOLDERID_Documents}} {
		if p, err := windows.KnownFolderPath(k.id, windows.KF_FLAG_DEFAULT); err == nil && isDir(p) {
			out = append(out, struct{ name, path string }{k.name, p})
		}
	}
	return out
}

// lfCheckRoot refuses folders that must never be locked this way.
func (a *app) lfCheckRoot(p string) error {
	p = filepath.Clean(p)
	l := strings.ToLower(p)
	if len(p) <= 3 || filepath.Dir(p) == p {
		return errors.New(T("Ολόκληρος δίσκος δεν κλειδώνεται έτσι. Διάλεξε έναν φάκελο."))
	}
	under := func(dir string) bool {
		if dir == "" {
			return false
		}
		d := strings.ToLower(filepath.Clean(dir))
		return l == d || strings.HasPrefix(l, d+`\`)
	}
	for _, bad := range []string{os.Getenv("SystemRoot"), os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"),
		os.Getenv("ProgramData"), os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")} {
		if under(bad) {
			return errors.New(Tf("Ο φάκελος «%s» είναι φάκελος του συστήματος ή των προγραμμάτων και δεν κλειδώνεται.", p))
		}
	}
	if home := os.Getenv("USERPROFILE"); home != "" && strings.EqualFold(filepath.Clean(home), p) {
		return errors.New(T("Ολόκληρος ο φάκελος χρήστη δεν κλειδώνεται (έχει ρυθμίσεις προγραμμάτων). Διάλεξε π.χ. τις Εικόνες ή τις Λήψεις."))
	}
	if d := cvVaultDir(); d != "" {
		cd := strings.ToLower(filepath.Clean(d))
		if strings.HasPrefix(cd, l+`\`) || cd == l {
			return errors.New(T("Μέσα σε αυτόν τον φάκελο είναι ο «Φάκελος cloud» σου. Κλείδωσε έναν άλλον φάκελο."))
		}
	}
	for _, f := range lfs.folders {
		o := strings.ToLower(f.root)
		if l == o || strings.HasPrefix(l, o+`\`) || strings.HasPrefix(o, l+`\`) {
			return errors.New(Tf("Ο φάκελος είναι ήδη (ή περιέχει) κλειδωμένο φάκελο: %s", f.root))
		}
	}
	return nil
}

// ---- the page ----

func (a *app) lockedFoldersPage(section Font, muted walk.Color) Composite {
	lfs.model = &lfModel{}
	a.onSessionEnd(a.lfSessionEnd)
	for _, r := range lfRoots() {
		lfs.folders = append(lfs.folders, &lfFolder{root: r})
	}
	roots := lfRoots()
	safeGo("locked folder dummies", func() { // empty scrub dummies of a killed job (no keys needed)
		for _, r := range roots {
			core.LFCleanDummies(r)
		}
	})
	if ex, err := core.OpenLFExports(lfExportsPath(), core.DPAPIJournal); err == nil {
		lfs.exports = ex
	} else {
		lfs.exports = ex // damaged / other user: kept untouched, a new list starts
	}
	tb := func(text string, f func()) PushButton {
		return PushButton{Text: text, OnClicked: func() { safely(f) }}
	}
	hero := newPanel(func(w int, sc, fs float64) *uiScene {
		return uiHeroScene(heroSpec{Icon: iconFolder, Tone: toneOK, Label: lfPageName, Title: T("Κλειδωμένοι"), Chip: T("Κλειδωμένο")}, w, sc, fs, uiM())
	}, func() string {
		return T("Οι κλειδωμένοι φάκελοι είναι κλειδωμένοι")
	})
	return Composite{
		AssignTo:   &lfs.page,
		Visible:    false,
		Background: bgBrush{Color: gdiColor(cCard)},
		Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
		Children: []Widget{
			uiEmpty(&lfs.empty, iconFolder, T("Δεν υπάρχει κλειδωμένος φάκελος ακόμα"),
				T("Κλείδωσε τις Εικόνες, τις Λήψεις ή όποιον φάκελο θέλεις: ανοίγουν μόνο εδώ, με τη συνεδρία."),
				PushButton{Text: T("Προσθήκη φακέλου…"), OnClicked: func() { safely(a.lfAddFolder) }}),
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				ComboBox{AssignTo: &lfs.folderCB, MinSize: Size{Width: 200}, OnCurrentIndexChanged: func() {
					safely(func() {
						if i := lfs.folderCB.CurrentIndex(); i >= 0 && i != lfs.cur {
							lfs.cur = i
							a.lfShow()
						}
					})
				}},
				HSpacer{},
			}},
			pillRow(
				primary(tb(T("Κλείδωμα φακέλου"), a.lfLockNow)),
				tb(T("Προσθήκη φακέλου…"), a.lfAddFolder),
				tb(T("Επαναφορά φακέλου…"), a.lfRestore),
			),
			// locked: password (only without a session)
			Composite{AssignTo: &lfs.lockedBox, Layout: VBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				hero.widget(),
				Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					LineEdit{AssignTo: &lfs.pw, PasswordMode: true, CueBanner: T("Κωδικός (της συνεδρίας ή των φακέλων)"), OnKeyDown: func(k walk.Key) {
						if k == walk.KeyReturn {
							safely(a.lfUnlockTyped)
						}
					}},
					primary(tb(T("Ξεκλείδωμα"), a.lfUnlockTyped)),
				}},
				TextLabel{TextColor: muted, MinSize: Size{Width: 500}, Text: T("Με ενεργή συνεδρία ξεκλειδώνουν μόνοι τους. Κλειδώνουν ξανά με τον Πανικό, το Win+L, την αδράνεια και το κλείσιμο του Zzip.")},
			}},
			// open: browse
			Composite{AssignTo: &lfs.openBox, Layout: VBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					LineEdit{AssignTo: &lfs.search, CueBanner: T("Αναζήτηση…"), MinSize: Size{Width: 140}, OnTextChanged: func() { safely(a.lfFill) }},
					ComboBox{AssignTo: &lfs.sortCB, Model: []string{T("Νεότερα πρώτα"), T("Παλαιότερα πρώτα"), T("Όνομα"), T("Μέγεθος")}, CurrentIndex: 0,
						OnCurrentIndexChanged: func() { safely(a.lfFill) }},
					ComboBox{AssignTo: &lfs.viewCB, Model: []string{T("Μικρογραφίες"), T("Λίστα")}, CurrentIndex: 0,
						OnCurrentIndexChanged: func() { safely(a.lfFill) }},
				}},
				pillRow(
					tb(T("Άνοιγμα"), a.lfOpenSelected),
					tb(T("Άνοιγμα με πρόγραμμα"), a.lfOpenWithSelected),
					tb(T("Εξαγωγή επιλεγμένων…"), a.lfExportSelected),
				),
				ScrollView{
					AssignTo: &lfs.sv, HorizontalFixed: true, MinSize: Size{Height: 260},
					Layout: VBox{MarginsZero: true},
					Children: []Widget{
						CustomWidget{
							AssignTo: &lfs.grid, PaintPixels: a.lfPaintGrid, InvalidatesOnResize: true,
							Background:  bgBrush{Color: gdiColor(cCard)},
							OnMouseDown: func(x, y int, b walk.MouseButton) { safely(func() { a.lfGridClick(x, y, b) }) },
							OnKeyDown:   func(k walk.Key) { safely(func() { a.lfKey(k) }) },
						},
					},
				},
				TableView{
					AssignTo: &lfs.tv, Model: lfs.model, MultiSelection: true, AlternatingRowBG: true, LastColumnStretched: true,
					Visible: false, MinSize: Size{Height: 260},
					Columns: []TableViewColumn{
						{Title: T("Όνομα"), Width: 280},
						{Title: T("Φάκελος"), Width: 160},
						{Title: T("Μέγεθος"), Width: 80, Alignment: AlignFar},
						{Title: T("Ημερομηνία"), Width: 130},
					},
					OnItemActivated: func() { safely(a.lfOpenSelected) },
				},
				Composite{Layout: HBox{MarginsZero: true, Spacing: 6}, Children: []Widget{
					CheckBox{AssignTo: &lfs.autoLock, Text: T("Αυτόματο κλείδωμα νέων αρχείων στο τέλος της συνεδρίας"),
						Checked: settingOn("LFAutoLock", true), OnCheckedChanged: func() { boolSetting("LFAutoLock", lfs.autoLock.Checked()) }},
					ComboBox{AssignTo: &lfs.watchCB, Model: []string{T("και όσο δουλεύω: όχι"), Tf("και %d′ αφού σταματήσει να αλλάζει", 5), Tf("και %d′ αφού σταματήσει να αλλάζει", 15), Tf("και %d′ αφού σταματήσει να αλλάζει", 60)},
						CurrentIndex: map[int]int{0: 0, 5: 1, 15: 2, 60: 3}[lfWatchMinutes()],
						OnCurrentIndexChanged: func() {
							safely(func() {
								setSetting("LFWatchMin", []string{"0", "5", "15", "60"}[max(lfs.watchCB.CurrentIndex(), 0)])
								a.lfStartWatchers()
							})
						}},
					HSpacer{},
				}},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				TextLabel{AssignTo: &lfs.jobLbl, TextColor: muted, MinSize: Size{Width: 480}},
				PushButton{AssignTo: &lfs.cancelBtn, Text: T("Διακοπή"), Visible: false, OnClicked: func() {
					if lfs.jobStop != nil {
						lfs.jobStop()
					}
				}},
			}},
			TextLabel{AssignTo: &lfs.info, TextColor: muted, MinSize: Size{Width: 500}},
			TextLabel{TextColor: muted, MinSize: Size{Width: 500}, Text: T(lfHonest)},
		},
	}
}

// showLockedFoldersPage is called by showPage for every page change.
func (a *app) showLockedFoldersPage(visible bool) {
	if lfs.page == nil {
		return
	}
	lfs.page.SetVisible(visible)
	if !lfs.hooked {
		lfs.hooked = true
		lfs.sv.SizeChanged().Attach(func() { safely(a.lfOnResize) })
		a.lfStartTicker()
	}
	if visible {
		a.lfEnsureOpen()
		a.lfShow()
	}
}

func (a *app) lfCur() *lfFolder {
	if lfs.cur >= 0 && lfs.cur < len(lfs.folders) {
		return lfs.folders[lfs.cur]
	}
	return nil
}

func lfName(root string) string {
	for _, k := range lfKnownFolders() {
		if strings.EqualFold(filepath.Clean(k.path), filepath.Clean(root)) {
			return Tf("%s — %s", k.name, root)
		}
	}
	return root
}

// lfShow redraws the page for the current state.
func (a *app) lfShow() {
	if lfs.page == nil {
		return
	}
	var names []string
	for _, f := range lfs.folders {
		mark := "🔒 "
		if f.f != nil {
			mark = "🔓 "
		}
		if !core.IsLockedFolder(f.root) {
			mark = "○ "
		}
		names = append(names, mark+lfName(f.root))
	}
	lfs.folderCB.SetModel(names)
	if lfs.cur >= len(names) {
		lfs.cur = len(names) - 1
	}
	if lfs.cur >= 0 {
		lfs.folderCB.SetCurrentIndex(lfs.cur)
	}
	cur := a.lfCur()
	ask := false // a locked folder the session cannot open: ask for its password
	for _, f := range lfs.folders {
		if f.f == nil && core.IsLockedFolder(f.root) && (!a.sessionActive() || f.noSess == lfs.gen+1) {
			ask = true
		}
	}
	lfs.lockedBox.SetVisible(ask)
	lfs.empty.SetVisible(len(lfs.folders) == 0)
	lfs.openBox.SetVisible(cur != nil && cur.f != nil)
	a.lfFill()
	switch {
	case len(lfs.folders) == 0:
		lfs.info.SetText(T("Δεν υπάρχει κλειδωμένος φάκελος ακόμα. «Προσθήκη φακέλου…» προτείνει τις Εικόνες και τις Λήψεις σου."))
	case cur != nil && !core.IsLockedFolder(cur.root):
		lfs.info.SetText(T("Ο φάκελος δεν έχει κλειδωθεί ακόμα. Πάτα «Κλείδωμα φακέλου»."))
	case cur != nil && cur.f == nil && a.sessionActive():
		lfs.info.SetText(T("Ξεκλειδώνει με τον κωδικό της συνεδρίας…"))
	case cur != nil && cur.f != nil:
		n, size := 0, int64(0)
		for _, e := range cur.f.Entries() {
			n++
			size += e.Size
		}
		lfs.info.SetText(Tf("%s (%s). Άνοιγμα: διπλό κλικ. Ctrl+κλικ για πολλά.", Tn(n, "%d κλειδωμένο αρχείο", "%d κλειδωμένα αρχεία"), sizeGR(size)))
	default:
		lfs.info.SetText("")
	}
}

// ---- unlocking ----

// lfEnsureOpen unlocks the folders with the session password (silently).
func (a *app) lfEnsureOpen() {
	if !a.sessionActive() {
		return
	}
	var todo []*lfFolder
	weak := false
	for _, f := range lfs.folders {
		if f.f != nil || f.busy || f.noSess == lfs.gen+1 || !core.IsLockedFolder(f.root) {
			continue
		}
		if core.LockedFolderKDFOK(f.root) != nil { // cheap key settings: never the session password
			f.noSess = lfs.gen + 1 // → the password box
			weak = true
			continue
		}
		todo = append(todo, f)
	}
	if weak && lfs.page != nil {
		a.lfShow()
	}
	if len(todo) == 0 {
		return
	}
	kr := a.sess.kr // tried only for folders still locked and not tried this session
	if kr == nil {
		return
	}
	a.lfOpenWith(todo, func(f func(string) error) error { return kr.Use(0, f) }, true)
}

// lfPwUse runs f with a password and leaves no copy of it behind: the session's
// (Keyring.Use, from any goroutine) or one the user typed.
type lfPwUse func(f func(pw string) error) error

// lfSessionOrTyped: the session password, else the one in the box (cleared); nil if none.
func (a *app) lfSessionOrTyped() lfPwUse {
	if kr := a.sess.kr; kr != nil && a.sessionActive() {
		return func(f func(string) error) error { return kr.Use(0, f) }
	}
	pw := lfs.pw.Text()
	if pw == "" {
		return nil
	}
	lfs.pw.SetText("")
	return func(f func(string) error) error { return f(pw) }
}

func (a *app) lfUnlockTyped() {
	pw := lfs.pw.Text()
	lfs.pw.SetText("")
	if pw == "" {
		return
	}
	var todo []*lfFolder
	for _, f := range lfs.folders {
		if f.f == nil && !f.busy && core.IsLockedFolder(f.root) {
			todo = append(todo, f)
		}
	}
	a.lfOpenWith(todo, func(f func(string) error) error { return f(pw) }, false)
}

// lfOpenWith unlocks folders in the background; then exported files left from a
// crash are relocked, an interrupted job is finished and the watchers start.
func (a *app) lfOpenWith(todo []*lfFolder, use lfPwUse, quiet bool) {
	gen := lfs.gen
	for _, f := range todo {
		f.busy = true
	}
	safeGo("locked folder open", func() {
		type res struct {
			lf   *lfFolder
			f    *core.LockedFolder
			err  error
			note string // other users can read the folder / the vault is not ours
		}
		var out []res
		for _, lf := range todo {
			var f *core.LockedFolder
			err := use(func(pw string) error {
				var err error
				f, err = core.OpenLockedFolder(context.Background(), lf.root, pw)
				return err
			})
			note := ""
			if err == nil {
				note = core.LFAccessWarning(lf.root)
			}
			out = append(out, res{lf, f, err, note})
		}
		a.mw.Synchronize(func() {
			var failed, notes []string
			for _, r := range out {
				r.lf.busy = false
				if r.err != nil {
					if quiet { // the session password does not open it: not again this session
						r.lf.noSess = gen + 1
					}
					failed = append(failed, Tf("%s: %s", r.lf.root, errText(r.err)))
					continue
				}
				if gen != lfs.gen || r.lf.f != nil { // locked again meanwhile
					r.f.Close()
					continue
				}
				r.lf.f = r.f
				actRecord(actUnlock, areaFolder)
				for _, w := range r.f.V.Warnings() {
					failed = append(failed, Tf("%s: %s", r.lf.root, w.Text))
				}
				if r.note != "" {
					notes = append(notes, r.note)
				}
			}
			if len(failed) > 0 && !quiet {
				a.warn(Tf("Δεν ξεκλείδωσαν όλοι οι φάκελοι:\n\n%s", strings.Join(failed, "\n")))
			}
			if len(notes) > 0 {
				if quiet { // silent session unlock: the status line, not a popup
					a.setStatus("⚠ " + strings.ReplaceAll(strings.Join(notes, " "), "\n", " "))
				} else {
					a.warn(strings.Join(notes, "\n\n"))
				}
			}
			a.lfAfterUnlock()
			a.lfShow()
		})
	})
}

// lfAfterUnlock: leftovers of a crash first, then the watchers.
func (a *app) lfAfterUnlock() {
	if lfs.exports != nil && len(lfs.exports.Pending()) > 0 {
		open := lfOpenMap()
		go lfs.exports.Relock(context.Background(), func(r string) *core.LockedFolder { return open[strings.ToLower(r)] })
	}
	for _, lf := range lfs.folders {
		if lf.f != nil && core.LFUnfinished(lf.root) {
			a.lfRunJob(lf, T("Ολοκληρώνεται το κλείδωμα που είχε διακοπεί"), false)
		}
	}
	a.lfStartWatchers()
}

func lfOpenMap() map[string]*core.LockedFolder {
	m := map[string]*core.LockedFolder{}
	for _, lf := range lfs.folders {
		if lf.f != nil {
			m[strings.ToLower(lf.root)] = lf.f
		}
	}
	return m
}

// lfStartWatchers starts (or stops) «N λεπτά αφού σταματήσει να αλλάζει».
func (a *app) lfStartWatchers() {
	minutes := lfWatchMinutes()
	for _, lf := range lfs.folders {
		if lf.watch != nil && (minutes == 0 || lf.f == nil) {
			go lf.watch.Stop()
			lf.watch = nil
		}
		if minutes > 0 && lf.f != nil && lf.watch == nil {
			root := lf.root
			lf.watch = lf.f.Watch(time.Duration(minutes)*time.Minute, isLocked, func(rep core.LockReport, err error) {
				a.mw.Synchronize(func() {
					if err != nil {
						a.setStatus(Tf("Κλειδωμένοι φάκελοι: %s", errText(err)))
						return
					}
					a.setStatus(Tf("%s στο %s.", Tn(len(rep.Locked), "Κλειδώθηκε %d νέο αρχείο", "Κλειδώθηκαν %d νέα αρχεία"), filepath.Base(root)))
					if lfs.page != nil && lfs.page.Visible() {
						a.lfShow()
					}
				})
			})
		}
	}
}

// ---- adding a folder and locking it ----

func (a *app) lfAddFolder() {
	var dlg *walk.Dialog
	known := lfKnownFolders()
	checks := make([]*walk.CheckBox, len(known))
	var kids []Widget
	kids = append(kids, TextLabel{Text: T("Ποιους φακέλους να κλειδώνει το Zzip μαζί με τη συνεδρία;"), MinSize: Size{Width: 420}})
	for i, k := range known {
		taken := a.lfCheckRoot(k.path) != nil
		kids = append(kids, CheckBox{AssignTo: &checks[i], Text: Tf("%s (%s)", k.name, k.path), Checked: !taken && i < 2, Enabled: !taken})
	}
	var other string
	kids = append(kids,
		PushButton{Text: T("Άλλος φάκελος…"), OnClicked: func() {
			fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Φάκελος για κλείδωμα")}
			if ok, _ := fd.ShowBrowseFolder(dlg); ok {
				other = fd.FilePath
				dlg.Accept()
			}
		}},
		Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
			HSpacer{},
			PushButton{Text: T("Προσθήκη"), OnClicked: func() { dlg.Accept() }},
			PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
		}},
	)
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, Title: T("Κλειδωμένοι φάκελοι"), Layout: VBox{}, Children: kids, MinSize: Size{Width: 460}}).Run(a.mw); err != nil {
		a.fail(err)
		return
	}
	if dlg.Result() != walk.DlgCmdOK {
		return
	}
	var add []string
	for i, cb := range checks {
		if cb.Checked() && cb.Enabled() && i < len(known) {
			add = append(add, known[i].path)
		}
	}
	if other != "" {
		add = append(add, other)
	}
	for _, p := range add {
		if err := a.lfCheckRoot(p); err != nil {
			a.warn(errText(err))
			continue
		}
		lfs.folders = append(lfs.folders, &lfFolder{root: filepath.Clean(p)})
		lfs.cur = len(lfs.folders) - 1
	}
	lfSaveRoots()
	a.lfShow()
	if len(add) > 0 {
		a.lfLockNow()
	}
}

// lfLockNow: first time, make the vault (survey + confirmation first); then lock
// every plaintext file of the current folder.
func (a *app) lfLockNow() {
	lf := a.lfCur()
	if lf == nil || lf.busy {
		return
	}
	if core.IsLockedFolder(lf.root) {
		if lf.f == nil {
			a.warn(T("Ξεκλείδωσε πρώτα τον φάκελο (ή ξεκίνα συνεδρία)."))
			return
		}
		a.lfRunJob(lf, T("Κλείδωμα νέων αρχείων"), false)
		return
	}
	use := a.lfSessionOrTyped()
	if use == nil {
		a.warn(T("Ξεκίνα πρώτα συνεδρία (ο φάκελος κλειδώνει με τον κωδικό της) ή γράψε έναν ισχυρό κωδικό στο πεδίο «Κωδικός»."))
		lfs.lockedBox.SetVisible(true)
		return
	}
	lf.busy = true
	lfs.jobLbl.SetText(T("Μετράω τα αρχεία του φακέλου…"))
	root := lf.root
	safeGoRecover("locked folder survey", func() { a.mw.Synchronize(func() { lf.busy = false; lfs.jobLbl.SetText("") }) }, func() {
		s, err := core.SurveyFolder(context.Background(), root)
		a.mw.Synchronize(func() {
			lf.busy = false
			lfs.jobLbl.SetText("")
			if err != nil {
				a.fail(err)
				return
			}
			hydrate, ok := a.lfConfirmFirst(root, s)
			if !ok {
				return
			}
			lf.busy = true
			lfs.jobLbl.SetText(T("Δημιουργία του κλειδιού του φακέλου…"))
			params, gen := lockParams(), lfs.gen
			safeGo("locked folder create", func() { // Argon2 off the UI thread; the password is used, never copied
				var f *core.LockedFolder
				err := use(func(pw string) error {
					var err error
					f, err = core.CreateLockedFolder(root, pw, params)
					return err
				})
				a.mw.Synchronize(func() {
					lf.busy = false
					lfs.jobLbl.SetText("")
					if err != nil {
						a.fail(err)
						return
					}
					if gen != lfs.gen { // the session ended meanwhile: locked, the job runs at the next unlock
						f.Close()
						a.lfShow()
						return
					}
					lf.f = f
					lf.hydrate = hydrate
					a.lfRunJob(lf, T("Πρώτο κλείδωμα του φακέλου"), false)
					a.lfStartWatchers()
				})
			})
		})
	})
}

func (a *app) lfConfirmFirst(root string, s core.LFSurvey) (hydrate, ok bool) {
	est := time.Duration(float64(s.Bytes)/(60<<20)) * time.Second * 3 // read+verify+7 passes, rough
	msg := Tf("Κλείδωμα του «%s»\n\n%s, %s.", root, Tn(s.Files, "%d αρχείο", "%d αρχεία"), sizeGR(s.Bytes))
	if est > 2*time.Minute {
		msg += " " + Tf("Θα κρατήσει περίπου %s· τρέχει στο παρασκήνιο, μπορείς να δουλεύεις και να το διακόψεις.", lfDur(est))
	}
	msg += "\n\n" + Tf("Κάθε αρχείο κρυπτογραφείται μέσα στον φάκελο (κρυφός υποφάκελος %s), αποκρυπτογραφείται ξανά και συγκρίνεται byte προς byte, και μόνο τότε το αρχικό γράφεται από πάνω (μέθοδος «%s») και σβήνεται.", core.LFBoxName, core.Method.Name())
	if s.Free < uint64(s.Largest)+(64<<20) {
		msg += "\n\n⚠ " + Tf("Ο ελεύθερος χώρος (%s) δεν φτάνει ούτε για το μεγαλύτερο αρχείο (%s).", sizeGR(int64(s.Free)), sizeGR(s.Largest))
	}
	if c, ok := insideCloud(root, a.clouds); ok {
		msg += "\n\n" + Tf("Ο φάκελος είναι μέσα στο %s: το %s θα ανεβάσει τα κρυπτογραφημένα αρχεία (όχι ονόματα ή περιεχόμενο) και κρατά ήδη ακρυπτογράφητα αντίγραφα και παλιές εκδόσεις στο web.", c.Name, c.Name)
	}
	if w := core.LFAccessWarning(root); w != "" {
		msg += "\n\n⚠ " + w
	}
	if len(s.Skipped) > 0 {
		msg += "\n\n" + Tn(len(s.Skipped), "Παραλείπεται %d (συντόμευση, αρχείο συστήματος ή μισοκατεβασμένο).", "Παραλείπονται %d (συντομεύσεις, αρχεία συστήματος, μισοκατεβασμένα).")
	}
	msg += "\n\n" + T("Αν ξεχάσεις τον κωδικό, τα αρχεία χάνονται για πάντα (εκτός αν έχεις κιτ ανάκτησης).") + "\n\n" + T(lfHonest) + "\n\n" + T("Συνέχεια;")
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return false, false
	}
	if n := len(s.Placeholders); n > 0 {
		hydrate = walk.MsgBox(a.mw, appName, Tn(n, "%d αρχείο του φακέλου υπάρχει μόνο στο cloud (OneDrive «κατ' απαίτηση») και ΔΕΝ είναι σε αυτόν τον υπολογιστή.", "%d αρχεία του φακέλου υπάρχουν μόνο στο cloud (OneDrive «κατ' απαίτηση») και ΔΕΝ είναι σε αυτόν τον υπολογιστή.")+
			"\n\n"+T("Να κατέβουν και να κλειδωθούν κι αυτά; Θα κατέβουν όλα (χρόνος και χώρος), και το OneDrive θα κρατήσει τα αρχικά στον κάδο του στο web.\n\nΌχι: μένουν όπως είναι, στο cloud."),
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) == walk.DlgCmdYes
	}
	return hydrate, true
}

func lfDur(d time.Duration) string {
	if d >= time.Hour {
		return Tf("%.1f ώρες", d.Hours())
	}
	return Tn(int(d.Minutes())+1, "%d λεπτό", "%d λεπτά")
}

// lfRunJob locks the folder's plaintext files in the background (one job at a time
// per folder; the page stays usable).
func (a *app) lfRunJob(lf *lfFolder, title string, force bool) {
	if lf.f == nil || lf.busy {
		return
	}
	lf.busy = true
	ctx, cancel := context.WithCancel(context.Background())
	lfs.jobStop = cancel
	lfs.cancelBtn.SetVisible(true)
	lfs.jobLbl.SetText(Tf("%s…", title))
	var last time.Time
	opt := core.LockOptions{InUse: isLocked, Force: force, Hydrate: lf.hydrate, Progress: func(done, total int64) {
		if time.Since(last) < 300*time.Millisecond || total == 0 {
			return
		}
		last = time.Now()
		a.mw.Synchronize(func() {
			lfs.jobLbl.SetText(Tf("%s… %.1f%% (%s από %s)", title, float64(done)*100/float64(total), sizeGR(done), sizeGR(total)))
		})
	}}
	f := lf.f
	safeGo("locked folder lock", func() {
		rep, err := f.Lock(ctx, opt)
		if len(rep.Locked) > 0 {
			actRecord(actLock, areaFolder)
		}
		a.mw.Synchronize(func() {
			lf.busy = false
			lf.hydrate = false
			cancel()
			if lfs.jobStop != nil {
				lfs.jobStop = nil
			}
			lfs.cancelBtn.SetVisible(false)
			lfs.jobLbl.SetText(lfReportText(rep, err))
			a.setStatus(strings.SplitN(lfReportText(rep, err), "\n", 2)[0])
			a.lfShow()
		})
	})
}

func lfReportText(rep core.LockReport, err error) string {
	msg := Tf("%s (%s).", Tn(len(rep.Locked), "Κλειδώθηκε %d αρχείο", "Κλειδώθηκαν %d αρχεία"), sizeGR(rep.Bytes))
	if rep.Resumed > 0 {
		msg += " " + Tn(rep.Resumed, "Ολοκληρώθηκε %d από διακοπή.", "Ολοκληρώθηκαν %d από διακοπή.")
	}
	if n := len(rep.Postponed); n > 0 {
		msg += " " + Tn(n, "%d περιμένει (ανοιχτό ή κατεβαίνει ακόμα).", "%d περιμένουν (ανοιχτά ή κατεβαίνουν ακόμα).")
	}
	cloud := 0
	for _, s := range rep.Skipped {
		if s.Reason == core.LFReasonCloud {
			cloud++
		}
	}
	if cloud > 0 {
		msg += " " + Tn(cloud, "%d είναι μόνο στο cloud και δεν κατέβηκε.", "%d είναι μόνο στο cloud και δεν κατέβηκαν.")
	}
	if n := len(rep.Failed); n > 0 {
		msg += "\n⚠ " + Tf("%s: %s — %s", Tn(n, "%d ΔΕΝ κλειδώθηκε", "%d ΔΕΝ κλειδώθηκαν"), filepath.Base(rep.Failed[0].Path), rep.Failed[0].Reason)
	}
	if len(rep.Unscrubed) > 0 {
		msg += "\n" + Tn(len(rep.Unscrubed), "%d σβήστηκε χωρίς αντικατάσταση (cloud, συμπιεσμένο ή με δεύτερο όνομα): προτείνεται «Καθαρισμός ελεύθερου χώρου».", "%d σβήστηκαν χωρίς αντικατάσταση (cloud, συμπιεσμένα ή με δεύτερο όνομα): προτείνεται «Καθαρισμός ελεύθερου χώρου».")
	}
	switch {
	case errors.Is(err, context.Canceled):
		msg += "\n" + T("Διακόπηκε: ό,τι κλειδώθηκε είναι ασφαλές, τα υπόλοιπα έμειναν όπως ήταν.")
	case errors.Is(err, core.ErrCVLocked):
		msg += "\n" + T("Σταμάτησε επειδή ο φάκελος κλείδωσε· θα συνεχίσει στο επόμενο ξεκλείδωμα.")
	case err != nil:
		msg += "\n⚠ " + errText(err)
	}
	return msg
}

// ---- restore ----

func (a *app) lfRestore() {
	lf := a.lfCur()
	if lf == nil || lf.busy {
		return
	}
	if lf.f == nil {
		if !core.IsLockedFolder(lf.root) {
			if walk.MsgBox(a.mw, appName, T("Ο φάκελος δεν είναι κλειδωμένος. Να βγει από τη λίστα;"), walk.MsgBoxYesNo) == walk.DlgCmdYes {
				lfs.folders = append(lfs.folders[:lfs.cur], lfs.folders[lfs.cur+1:]...)
				lfSaveRoots()
				a.lfShow()
			}
			return
		}
		a.warn(T("Ξεκλείδωσε πρώτα τον φάκελο."))
		return
	}
	need, total, free := lf.f.RestoreSpace()
	msg := Tf("Επαναφορά του «%s»\n\nΌλα τα αρχεία (%s) αποκρυπτογραφούνται πίσω στη θέση τους, ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ, και ο φάκελος παύει να είναι κλειδωμένος. Κάθε κρυπτογραφημένο αντίγραφο σβήνεται μόλις το αρχείο του γραφτεί ολόκληρο, οπότε χρειάζεται ελεύθερος χώρος περίπου όσο το μεγαλύτερο αρχείο (%s). Ελεύθερα τώρα: %s.",
		lf.root, sizeGR(total), sizeGR(need), sizeGR(int64(free)))
	if free < uint64(need) {
		msg += "\n\n⚠ " + T("ΔΕΝ φτάνει ο χώρος: η επαναφορά θα σταματήσει όταν τελειώσει (ό,τι έγινε ως εκεί είναι ασφαλές).")
	}
	msg += "\n\n" + T("Αρχείο με το ίδιο όνομα που ήδη υπάρχει δεν αντικαθίσταται: το επαναφερόμενο παίρνει « (2)».") + "\n\n" + T("Συνέχεια;")
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	if lf.watch != nil {
		go lf.watch.Stop()
		lf.watch = nil
	}
	lf.busy = true
	ctx, cancel := context.WithCancel(context.Background())
	lfs.jobStop = cancel
	lfs.cancelBtn.SetVisible(true)
	f := lf.f
	var last time.Time
	safeGo("locked folder restore", func() {
		rep, err := f.Restore(ctx, func(done, total int64) {
			if time.Since(last) < 300*time.Millisecond || total == 0 {
				return
			}
			last = time.Now()
			a.mw.Synchronize(func() {
				lfs.jobLbl.SetText(Tf("Επαναφορά… %.1f%%", float64(done)*100/float64(total)))
			})
		})
		a.mw.Synchronize(func() {
			lf.busy = false
			cancel()
			lfs.jobStop = nil
			lfs.cancelBtn.SetVisible(false)
			msg := Tn(len(rep.Restored), "Επαναφέρθηκε %d αρχείο.", "Επαναφέρθηκαν %d αρχεία.")
			if len(rep.Renamed) > 0 {
				msg += " " + Tn(len(rep.Renamed), "%d πήρε « (2)» γιατί το όνομα υπήρχε.", "%d πήραν « (2)» γιατί το όνομα υπήρχε.")
			}
			if err != nil {
				msg += "\n⚠ " + Tf("%s — ξαναπάτα «Επαναφορά φακέλου» για να συνεχίσει.", errText(err))
			}
			if rep.Done {
				lf.f = nil
				lfs.folders = append(lfs.folders[:lfs.cur], lfs.folders[lfs.cur+1:]...)
				lfSaveRoots()
				msg += " " + T("Ο φάκελος δεν είναι πια κλειδωμένος.")
			}
			lfs.jobLbl.SetText(msg)
			a.lfShow()
		})
	})
}

// ---- the list / grid ----

type lfModel struct {
	walk.TableModelBase
}

func (m *lfModel) RowCount() int { return len(lfs.items) }

func (m *lfModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(lfs.items) {
		return ""
	}
	e := lfs.items[row]
	switch col {
	case 0:
		return path.Base(e.Path)
	case 1:
		return path.Dir("/" + e.Path)[1:]
	case 2:
		return sizeGR(e.Size)
	case 3:
		return e.ModTime.Format("02/01/2006 15:04")
	}
	return ""
}

// lfFill filters and sorts the current folder's files.
func (a *app) lfFill() {
	cur := a.lfCur()
	lfs.items = nil
	lfs.sel = map[int]bool{}
	if cur != nil && cur.f != nil {
		q := strings.ToLower(strings.TrimSpace(lfs.search.Text()))
		for _, e := range cur.f.Entries() {
			if q == "" || strings.Contains(strings.ToLower(e.Path), q) {
				lfs.items = append(lfs.items, e)
			}
		}
	}
	it := lfs.items
	switch lfs.sortCB.CurrentIndex() {
	case 1:
		sort.SliceStable(it, func(i, j int) bool { return it[i].ModTime.Before(it[j].ModTime) })
	case 2:
		sort.SliceStable(it, func(i, j int) bool { return strings.ToLower(it[i].Path) < strings.ToLower(it[j].Path) })
	case 3:
		sort.SliceStable(it, func(i, j int) bool { return it[i].Size > it[j].Size })
	default:
		sort.SliceStable(it, func(i, j int) bool { return it[i].ModTime.After(it[j].ModTime) })
	}
	grid := lfs.viewCB.CurrentIndex() != 1
	lfs.sv.SetVisible(grid)
	lfs.tv.SetVisible(!grid)
	lfs.model.PublishRowsReset()
	a.lfLayoutGrid()
}

func lfDPI() float64 { return float64(lfs.grid.DPI()) / 96 }

// lfGridW: the width the cells are laid out in (the ScrollView's, less its margins).
func lfGridW() int { return lfs.sv.ClientBoundsPixels().Width - int(20*lfDPI()) }

// lfCols: the columns the grid is laid out in. The paint and the hit test must agree
// with the layout, so they all read the count lfLayoutGrid settled on.
func lfCols() int {
	if lfs.cols < 1 {
		if lfs.grid == nil || lfs.sv == nil {
			return 1
		}
		lfs.cols = lfGridCols(lfGridW(), int(lfCell*lfDPI()), 0)
	}
	return lfs.cols
}

// lfOnResize is the ScrollView's size signal. The grid is sized again only when the
// size change can have changed its geometry: a change that leaves the width, the
// height and the DPI alone cannot, and writing the same size again only asks for
// another layout — repeated, a flicker.
func (a *app) lfOnResize() {
	if lfs.grid == nil || lfs.sv == nil {
		return
	}
	b := lfs.sv.ClientBoundsPixels()
	if b.Width <= 0 {
		return
	}
	dpi := lfs.grid.DPI()
	if lfs.cols > 0 && b.Width == lfs.builtW && b.Height == lfs.builtH && dpi == lfs.builtD {
		return
	}
	lfs.builtW, lfs.builtH, lfs.builtD = b.Width, b.Height, dpi
	a.lfLayoutGrid()
}

// lfLayoutGrid sizes the grid to hold every cell (the ScrollView scrolls it).
// It runs from the size signal, and the size it writes asks for another layout, which
// changes the size again and comes back here: so it is guarded against reentrancy,
// decides the column count with a dead band (lfGridCols), and writes nothing that is
// already set.
func (a *app) lfLayoutGrid() {
	if lfs.grid == nil || lfs.laying {
		return
	}
	lfs.laying = true
	defer func() { lfs.laying = false }()
	cell := int(lfCell * lfDPI())
	cols := lfGridCols(lfGridW(), cell, lfs.cols)
	rows := (len(lfs.items) + cols - 1) / cols
	h := max(rows*cell, lfs.sv.ClientBoundsPixels().Height)
	if cols != lfs.cols || h != lfs.gridH {
		lfs.cols, lfs.gridH = cols, h
		lfs.sv.SetSuspended(true)
		defer lfs.sv.SetSuspended(false)                                                             // one layout and one repaint for the change
		lfs.grid.SetMinMaxSizePixels(walk.Size{Width: 0, Height: h}, walk.Size{Width: 0, Height: h}) //uicheck:ok guarded by lfs.laying, written only when it changed
		lfs.sv.RequestLayout()                                                                       //uicheck:ok guarded by lfs.laying, only for a size that changed
	}
	lfs.grid.Invalidate()
}

func (a *app) lfPaintGrid(c *walk.Canvas, upd walk.Rectangle) error {
	cur := a.lfCur()
	if cur == nil || cur.f == nil {
		return nil
	}
	s := lfDPI()
	cell, thumb := int(lfCell*s), int(float64(core.LFThumbSize)*s)
	cols := lfCols()
	font := a.mw.Font()
	selBrush, _ := walk.NewSolidColorBrush(walk.RGB(0xE4, 0xE0, 0xFF))
	boxBrush, _ := walk.NewSolidColorBrush(walk.RGB(0xF1, 0xF0, 0xF6))
	defer selBrush.Dispose()
	defer boxBrush.Dispose()
	first := max(0, upd.Y/cell*cols)
	last := min(len(lfs.items), (upd.Y+upd.Height)/cell*cols+2*cols)
	for i := first; i < last; i++ {
		e := lfs.items[i]
		x, y := (i%cols)*cell, (i/cols)*cell
		if lfs.sel[i] {
			c.FillRectanglePixels(selBrush, walk.Rectangle{X: x + 2, Y: y + 2, Width: cell - 4, Height: cell - 4})
		}
		area := walk.Rectangle{X: x + (cell-thumb)/2, Y: y + int(4*s), Width: thumb, Height: thumb}
		if bmp := lfs.thumbs[e.File]; bmp != nil {
			lfUse(e.File) // drawn now: the eviction below never takes this one
			sz := bmp.Size()
			w, h := core.FitSize(sz.Width, sz.Height, thumb)
			if sz.Width < thumb && sz.Height < thumb {
				w, h = sz.Width, sz.Height
			}
			c.DrawImageStretchedPixels(bmp, walk.Rectangle{X: area.X + (thumb-w)/2, Y: area.Y + (thumb-h)/2, Width: w, Height: h})
		} else {
			c.FillRectanglePixels(boxBrush, area)
			ext := strings.ToUpper(strings.TrimPrefix(path.Ext(e.Path), "."))
			if ext == "" {
				ext = T("ΑΡΧΕΙΟ")
			}
			c.DrawTextPixels(ext, font, gdiColor(cMuted), area, walk.TextCenter|walk.TextVCenter|walk.TextSingleLine)
			if core.IsViewableImage(e.Path) {
				a.lfQueueThumb(cur.f, e)
			}
		}
		c.DrawTextPixels(path.Base(e.Path), font, walk.RGB(0x22, 0x20, 0x33),
			walk.Rectangle{X: x + int(4*s), Y: area.Y + thumb + int(2*s), Width: cell - int(8*s), Height: int(18 * s)},
			walk.TextCenter|walk.TextSingleLine|walk.TextEndEllipsis)
	}
	return nil
}

// lfQueueThumb asks the thumbnail goroutine for one thumbnail (once).
func (a *app) lfQueueThumb(f *core.LockedFolder, e core.CVEntry) {
	if lfs.queued[e.File] {
		return
	}
	lfs.queued[e.File] = true
	if lfs.thumbCh == nil {
		lfs.thumbCh = make(chan lfThumbReq, 4096)
		go a.lfThumbWorker(lfs.thumbCh)
	}
	select {
	case lfs.thumbCh <- lfThumbReq{f, e, lfs.gen}:
	default:
		delete(lfs.queued, e.File) // full: asked again at the next paint
	}
}

// lfThumbWorker makes thumbnails one at a time: decrypted, decoded and scaled in
// memory; the JPEG goes to the encrypted cache in the vault, the bitmap to the grid.
func (a *app) lfThumbWorker(ch chan lfThumbReq) {
	for r := range ch {
		if r.f.Closed() {
			continue
		}
		jp, err := r.f.Thumb(context.Background(), r.e)
		if err != nil {
			continue
		}
		img, err := jpeg.Decode(bytes.NewReader(jp))
		if err != nil {
			continue
		}
		a.mw.Synchronize(func() {
			defer core.ZeroImage(img)
			if r.gen != lfs.gen || lfs.grid == nil {
				return
			}
			bmp, err := walk.NewBitmapFromImageForDPI(img, 96)
			if err != nil {
				return
			}
			if prev := lfs.thumbs[r.e.File]; prev != nil {
				prev.Dispose() // made twice (evicted and asked for again): one bitmap per file
			}
			lfs.thumbs[r.e.File] = bmp
			lfUse(r.e.File)
			lfEvictThumbs()
			lfs.grid.Invalidate()
		})
	}
}

// lfUse marks a thumbnail as used now (drawn, or just made).
func lfUse(key string) {
	lfs.useN++
	lfs.used[key] = lfs.useN
}

// lfEvictThumbs keeps at most lfThumbMax thumbnail bitmaps, dropping the ones that
// have gone longest without being drawn. Until 2.6.2 this was a queue in the order the
// bitmaps were MADE, and the eviction also forgot that the file had been asked for
// (lfs.queued): the same file could then be queued a second time and end up twice in
// that queue, where the older entry disposed the bitmap the newer one had just put on
// screen — thumbnails blinking out while scrolling a folder of more than 600 images.
// A thumbnail that lfPaintGrid draws is used by definition, so it is never the one
// taken away.
func lfEvictThumbs() {
	for len(lfs.thumbs) > lfThumbMax {
		oldest, at := "", uint64(0)
		for k := range lfs.thumbs {
			u := lfs.used[k]
			if oldest == "" || u < at {
				oldest, at = k, u
			}
		}
		if b := lfs.thumbs[oldest]; b != nil {
			b.Dispose()
		}
		delete(lfs.thumbs, oldest)
		delete(lfs.used, oldest)
		delete(lfs.queued, oldest) // gone: it may be asked for again when it is drawn
	}
}

// lfForgetThumbs disposes every thumbnail bitmap (lock).
func lfForgetThumbs() {
	for _, b := range lfs.thumbs {
		b.Dispose()
	}
	lfs.thumbs, lfs.queued, lfs.used = map[string]*walk.Bitmap{}, map[string]bool{}, map[string]uint64{}
	lfs.useN = 0
}

func (a *app) lfGridClick(x, y int, b walk.MouseButton) {
	lfs.grid.SetFocus()
	cell := int(lfCell * lfDPI())
	col, row := x/cell, y/cell
	if col >= lfCols() {
		return
	}
	i := row*lfCols() + col
	if i < 0 || i >= len(lfs.items) {
		lfs.sel = map[int]bool{}
		lfs.grid.Invalidate()
		return
	}
	switch {
	case walk.ControlDown():
		lfs.sel[i] = !lfs.sel[i]
	case walk.ShiftDown():
		lfs.sel = map[int]bool{}
		for k := min(lfs.anchor, i); k <= max(lfs.anchor, i); k++ {
			lfs.sel[k] = true
		}
	default:
		dbl := i == lfs.lastIdx && time.Since(lfs.lastClk) < lfDoubleClick()
		lfs.sel = map[int]bool{i: true}
		lfs.anchor = i
		lfs.lastIdx, lfs.lastClk = i, time.Now()
		if dbl && b == walk.LeftButton {
			lfs.lastClk = time.Time{}
			a.lfOpen(i, false)
		}
	}
	lfs.grid.Invalidate()
}

func (a *app) lfKey(k walk.Key) {
	sel := lfSelected()
	i := 0
	if len(sel) > 0 {
		i = sel[0]
	}
	move := map[walk.Key]int{walk.KeyLeft: -1, walk.KeyRight: 1, walk.KeyUp: -lfCols(), walk.KeyDown: lfCols()}
	switch {
	case k == walk.KeyReturn && len(sel) == 1:
		a.lfOpen(sel[0], false)
	case k == walk.KeyA && walk.ControlDown():
		for j := range lfs.items {
			lfs.sel[j] = true
		}
		lfs.grid.Invalidate()
	case move[k] != 0 && len(lfs.items) > 0:
		i = min(max(i+move[k], 0), len(lfs.items)-1)
		lfs.sel = map[int]bool{i: true}
		lfs.anchor = i
		lfs.grid.Invalidate()
	}
}

var procGetDoubleClickTime = windows.NewLazySystemDLL("user32.dll").NewProc("GetDoubleClickTime")

func lfDoubleClick() time.Duration {
	if ms, _, _ := procGetDoubleClickTime.Call(); ms > 0 && ms < 5000 {
		return time.Duration(ms) * time.Millisecond
	}
	return 500 * time.Millisecond
}

// lfSelected: indexes into lfs.items selected in the grid or the list, in order.
func lfSelected() []int {
	var out []int
	if lfs.tv != nil && lfs.tv.Visible() {
		return append(out, lfs.tv.SelectedIndexes()...)
	}
	for i, on := range lfs.sel {
		if on && i < len(lfs.items) {
			out = append(out, i)
		}
	}
	sort.Ints(out)
	return out
}

// ---- opening ----

func (a *app) lfOpenSelected() {
	if s := lfSelected(); len(s) == 1 {
		a.lfOpen(s[0], false)
	} else if len(s) > 1 {
		a.warn(T("Διάλεξε ένα αρχείο για άνοιγμα."))
	}
}

func (a *app) lfOpenWithSelected() {
	if s := lfSelected(); len(s) == 1 {
		a.lfOpen(s[0], true)
	}
}

// lfOpen opens items[i]: photos in the image viewer, text/PDF/Office in the existing
// in-memory viewers (as the cloud vault does), the rest with its program through a
// protected temporary copy or «Εξαγωγή…».
func (a *app) lfOpen(i int, withProgram bool) {
	cur := a.lfCur()
	if cur == nil || cur.f == nil || i < 0 || i >= len(lfs.items) {
		return
	}
	f, e := cur.f, lfs.items[i]
	name := path.Base(e.Path)
	if !withProgram && core.IsViewableImage(name) {
		var list []core.CVEntry
		idx := 0
		for _, x := range lfs.items {
			if core.IsViewableImage(x.Path) {
				if x.File == e.File {
					idx = len(list)
				}
				list = append(list, x)
			}
		}
		load := func(ctx context.Context, x core.CVEntry) ([]byte, error) {
			b, _, err := f.ReadAll(ctx, x.File, core.MaxImageFile)
			return b, err
		}
		if err := a.openImageViewer(list, idx, load); err != nil {
			a.fail(err)
		}
		return
	}
	kind := memKind(name)
	office := kind == "" && isLibreOfficeDoc(name)
	if office {
		if _, ok := findLibreOffice(); !ok {
			office = false
		}
	}
	if kind == "pdf" && !webView2Available() {
		kind = ""
	}
	if withProgram || (kind == "" && !office) {
		pol := policyForTempOpen(name)
		style := walk.MsgBoxYesNoCancel | walk.MsgBoxIconQuestion
		if pol.confirm {
			style = walk.MsgBoxYesNoCancel | walk.MsgBoxIconWarning | walk.MsgBoxDefButton2 // a program: «Όχι» (export) by default
		}
		switch walk.MsgBox(a.mw, appName, Tf("Το «%s» δεν ανοίγει μέσα στο Zzip.\n\nΝαι: «Άνοιγμα με πρόγραμμα» — ένα ΑΚΡΥΠΤΟΓΡΑΦΗΤΟ προσωρινό αντίγραφο με τυχαίο όνομα, στον ιδιωτικό φάκελο του Zzip· όταν το κλείσεις ξανακλειδώνεται (με τις αλλαγές) και σβήνεται οριστικά.\nΌχι: «Εξαγωγή…» σε φάκελο που θα διαλέξεις (ξανακλειδώνεται στο τέλος της συνεδρίας).", name),
			style) {
		case walk.DlgCmdYes:
			a.lfOpenTemp(f, e)
		case walk.DlgCmdNo:
			a.lfExport(f, []core.CVEntry{e})
		}
		return
	}
	limit := int64(core.MaxMemText)
	switch {
	case kind == "pdf":
		limit = core.MaxMemPDF
	case office:
		limit = maxLODoc
	}
	gen := lfs.gen
	var data []byte
	var got core.CVEntry
	a.runThen(T("Αποκρυπτογράφηση στη μνήμη…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var err error
		data, got, err = f.ReadAll(ctx, e.File, limit)
		if errors.Is(err, core.ErrEntryTooBig) {
			return "", errors.New(Tf("Το «%s» είναι πολύ μεγάλο για να ανοίξει μέσα στο Zzip (όριο %d MB). Χρησιμοποίησε «Άνοιγμα με πρόγραμμα».", name, limit>>20))
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + Tf("Το «%s» άνοιξε από τη μνήμη. Δεν γράφτηκε ακρυπτογράφητο στον δίσκο.", name), nil
	}, func() {
		defer func() {
			if r := recover(); r != nil {
				core.Zero(data)
				a.fail(errors.New(T("Το παράθυρο προβολής δεν άνοιξε λόγω εσωτερικού σφάλματος.")))
			}
		}()
		if gen != lfs.gen || f.Closed() {
			core.Zero(data)
			return
		}
		var err error
		switch {
		case kind == "text":
			err = a.cvOpenText(f.V, got, data) // saves go into this folder's vault
		case kind == "pdf":
			err = a.openPDFViewer(name, data)
		default:
			err = a.cvOpenLO(f.V, got, data)
		}
		if err != nil {
			core.Zero(data)
			a.fail(err)
		}
	})
}

// lfOpenTemp: protected temporary copy (as openEntryFile does for .zzip), opened with
// its program and locked back into the folder when it is closed.
func (a *app) lfOpenTemp(f *core.LockedFolder, e core.CVEntry) {
	// the same warning as openEntryFile (openfile_windows.go:90): opening a program or
	// script RUNS it. Asked here, the one way into a temporary copy, «Όχι» by default.
	if policyForTempOpen(e.Path).confirm {
		if walk.MsgBox(a.mw, appName, Tf("Το «%s» είναι πρόγραμμα ή σενάριο εντολών.\n\nΑυτό είναι πρόγραμμα. Άνοιγμα μόνο αν εμπιστεύεσαι τον αποστολέα.\n\nΆνοιγμα;", path.Base(e.Path)),
			walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
	}
	dir := filepath.Join(openRoot(), randomName())
	gen := lfs.gen
	a.run(T("Ξεκλείδωμα για άνοιγμα…"), func(ctx context.Context, prog core.Progress) (string, error) {
		prepareOpenRoot() // first: the private root and its EFS, so the new folder inherits both
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		setFileAttrs(dir, windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
		out, err := f.Export(ctx, []string{e.File}, path.Dir("/" + e.Path)[1:], dir, prog)
		if err != nil || len(out) != 1 {
			wipeDir(dir)
			if err == nil {
				err = errors.New(T("δεν γράφτηκε"))
			}
			return "", err
		}
		// a neutral random name: programs and Windows record the names of opened files
		p := filepath.Join(dir, lfCopyPrefix+randomName()[:6]+strings.ToLower(path.Ext(e.Path)))
		if err := os.Rename(out[0], p); err != nil {
			wipeDir(dir)
			return "", err
		}
		if policyForTempOpen(e.Path).markWeb {
			// a program or script: Mark of the Web (zone 3) on the copy, so SmartScreen and
			// the script hosts check it as if downloaded. Before the Stat below, so the
			// re-lock check does not take the mark for a change.
			markFromInternet(p)
		}
		st, err := os.Stat(p)
		if err != nil {
			wipeDir(dir)
			return "", err
		}
		t := &lfTemp{f: f, e: e, path: p, dir: dir, size: st.Size(), mod: st.ModTime(), opened: time.Now(), label: path.Base(e.Path)}
		stale := make(chan bool, 1)
		a.mw.Synchronize(func() { stale <- gen != lfs.gen; lfs.temps = append(lfs.temps, t) })
		if <-stale || ctx.Err() != nil {
			wipeDir(dir)
			return "", errors.New(T("ακυρώθηκε"))
		}
		proc, err := shellOpenProc(p)
		if err != nil {
			return "", err
		}
		a.mw.Synchronize(func() { t.proc = proc })
		return quietPrefix + Tf("Άνοιξε το «%s». Όταν το κλείσεις, ξανακλειδώνεται και το αντίγραφο σβήνεται οριστικά.", t.label), nil
	})
}

// lfStartTicker: every 2 s, on the UI thread: temporary copies closed by their
// program are locked back; every 10 s, with a session, folders are unlocked.
func (a *app) lfStartTicker() {
	if lfs.ticker {
		return
	}
	lfs.ticker = true
	safeGoRecover("locked folder ticker", nil, func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop() // time.Tick's ticker was never stopped: it kept firing after the return
		n := 0
		for range t.C {
			n++
			if a.mw.IsDisposed() {
				return
			}
			a.mw.Synchronize(func() {
				safely(a.lfWatchTemps)
				if n%5 == 0 && len(lfs.folders) > 0 {
					safely(a.lfEnsureOpen)
				}
			})
		}
	})
}

func (a *app) lfWatchTemps() {
	for _, t := range lfs.temps {
		if t.done {
			continue
		}
		signs := sessionSigns{inUse: isLocked(t.path), titled: len(windowsShowing(titleKeys(t.path))) > 0, ageSec: time.Since(t.opened).Seconds()}
		if procAlive(t.proc) {
			signs.procAlive, signs.procWin = true, procHasWindow(t.proc)
		} else if t.proc != 0 {
			windows.CloseHandle(t.proc)
			t.proc = 0
		}
		if !t.rule.step(signs) {
			continue
		}
		if st, err := os.Stat(t.path); err == nil && time.Since(st.ModTime()) < 3*time.Second {
			continue
		}
		t.done = true
		safeGo("locked folder temp finish", func() {
			msg := lfFinishTemp(t)
			a.mw.Synchronize(func() {
				a.lfDropTemp(t)
				a.setStatus(msg)
				if lfs.page != nil && lfs.page.Visible() {
					a.lfShow()
				}
			})
		})
		return // one at a time
	}
}

// lfFinishTemp locks a temporary copy back (if changed) and wipes it. Any goroutine.
func lfFinishTemp(t *lfTemp) string {
	if t.proc != 0 {
		windows.CloseHandle(t.proc)
		t.proc = 0
	}
	msg := Tf("Το «%s» έκλεισε· το προσωρινό αντίγραφο σβήστηκε οριστικά.", t.label)
	if st, err := os.Stat(t.path); err == nil && (st.Size() != t.size || !st.ModTime().Equal(t.mod)) {
		if _, err := t.f.ReplaceFromFile(context.Background(), t.e.File, t.e.Ver, t.path); err != nil {
			// keep the edits: the copy goes into the folder itself, locked with the next job
			dst := filepath.Join(t.f.Root, strings.TrimSuffix(t.label, path.Ext(t.label))+lfChangedSuffix+path.Ext(t.label))
			if cerr := lfCopyFile(t.path, dst); cerr != nil {
				return "⚠ " + Tf("Οι αλλαγές στο «%s» ΔΕΝ αποθηκεύτηκαν (%s). Το αντίγραφο μένει στο %s", t.label, errText(err), t.dir)
			}
			msg = Tf("Οι αλλαγές στο «%s» μπήκαν στον φάκελο ως νέο αρχείο και κλειδώνουν με το επόμενο κλείδωμα.", t.label)
		} else {
			msg = Tf("Οι αλλαγές στο «%s» κλειδώθηκαν ξανά στον φάκελο.", t.label)
		}
	}
	wipeDir(t.dir)
	scrubOpenTracesSoon()
	return msg
}

func lfCopyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	defer core.Zero(b)
	return os.WriteFile(dst, b, 0o600)
}

func (a *app) lfDropTemp(t *lfTemp) {
	var keep []*lfTemp
	for _, o := range lfs.temps {
		if o != t {
			keep = append(keep, o)
		}
	}
	lfs.temps = keep
}

// ---- export ----

func (a *app) lfExportSelected() {
	cur := a.lfCur()
	if cur == nil || cur.f == nil {
		return
	}
	var list []core.CVEntry
	for _, i := range lfSelected() {
		list = append(list, lfs.items[i])
	}
	if len(list) == 0 {
		a.warn(T("Διάλεξε πρώτα αρχεία (Ctrl+κλικ για πολλά)."))
		return
	}
	a.lfExport(cur.f, list)
}

// lfExport decrypts files into a folder the user picks. They are tracked: at the end
// of the session unchanged ones are shredded and edited ones go back into the vault.
func (a *app) lfExport(f *core.LockedFolder, list []core.CVEntry) {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Φάκελος για την εξαγωγή (τα αρχεία θα είναι ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ)")}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	dest := dlg.FilePath
	if strings.HasPrefix(strings.ToLower(filepath.Clean(dest))+`\`, strings.ToLower(f.Root)+`\`) {
		a.warn(T("Η εξαγωγή μέσα στον ίδιο τον κλειδωμένο φάκελο δεν έχει νόημα: θα ξανακλειδωθούν. Διάλεξε άλλον φάκελο."))
		return
	}
	var files, entries []string
	for _, e := range list {
		files, entries = append(files, e.File), append(entries, e.Path)
	}
	track := settingOn("SessionRelockExtracted", true) && lfs.exports != nil
	root := f.Root
	a.run(T("Εξαγωγή…"), func(ctx context.Context, prog core.Progress) (string, error) {
		out, err := f.Export(ctx, files, "", dest, prog)
		if track && len(out) > 0 {
			if terr := lfs.exports.Add(root, out, entries[:len(out)]); terr != nil && err == nil {
				err = errors.New(Tf("τα αρχεία γράφτηκαν, αλλά δεν θα ξανακλειδωθούν μόνα τους: %s", errText(terr)))
			}
		}
		if err != nil {
			return "", err
		}
		msg := Tf("%s, ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ, στο %s.", Tn(len(out), "Εξήχθη %d αρχείο", "Εξήχθησαν %d αρχεία"), dest)
		if track {
			msg += "\n\n" + T("Στο τέλος της συνεδρίας σβήνονται οριστικά· όσα άλλαξες μπαίνουν πρώτα ξανά στον κλειδωμένο φάκελο (δίπλα στο αρχικό).")
		}
		return msg, nil
	})
}

// ---- moving files in (from «Έλεγχος & διαγραφή») ----

// lfImportFindings moves files found by the scan into the locked folder that is
// Pictures (or the first unlocked one): encrypted, verified, originals shredded.
func (a *app) lfImportFindings(paths []string) {
	var target *lfFolder
	pics := ""
	for _, k := range lfKnownFolders() {
		if k.name == T(lfPictures) {
			pics = k.path
		}
	}
	for _, lf := range lfs.folders {
		if lf.f != nil && (target == nil || strings.EqualFold(lf.root, pics)) {
			target = lf
		}
	}
	if target == nil {
		a.warn(Tf("Δεν υπάρχει ξεκλείδωτος κλειδωμένος φάκελος. Άνοιξε «%s», πρόσθεσε τις Εικόνες και ξεκλείδωσέ τες.", lfPageName))
		return
	}
	if walk.MsgBox(a.mw, appName, Tf("Μετακίνηση %s στον κλειδωμένο φάκελο «%s» (υποφάκελος «%s»);\n\nΚρυπτογραφούνται, ελέγχονται byte προς byte και μετά τα αρχικά σβήνονται οριστικά.",
		Tn(len(paths), "%d αρχείου", "%d αρχείων"), lfName(target.root), lfFromScanDir),
		walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	f := target.f
	a.run(T("Μετακίνηση στον κλειδωμένο φάκελο…"), func(ctx context.Context, prog core.Progress) (string, error) {
		rep, err := f.ImportFiles(ctx, paths, lfFromScanDir, prog)
		if err != nil {
			return "", err
		}
		return lfReportText(rep, nil), nil
	})
}

// ---- session end ----

// lfSessionEnd (registered with onSessionEnd, UI thread, before the keyring is
// cleared): browsing ends at once (viewers, thumbnails, the list); then, in the
// background: temporary copies are locked back, exported files relocked, new files
// in the folders locked (if «Αυτόματο κλείδωμα» is on), and the keys wiped.
func (a *app) lfSessionEnd(force bool) {
	lfs.gen++
	lfForgetThumbs()
	lfs.items, lfs.sel = nil, map[int]bool{}
	if lfs.model != nil {
		lfs.model.PublishRowsReset()
	}
	if lfs.pw != nil {
		lfs.pw.SetText("")
	}
	if lfs.jobStop != nil { // a manual job: stops consistently; the session-end job takes over
		lfs.jobStop()
	}
	var folders []*core.LockedFolder
	var watches []*core.LFWatcher
	for _, lf := range lfs.folders {
		if lf.watch != nil {
			watches = append(watches, lf.watch)
			lf.watch = nil
		}
		if lf.f != nil {
			folders = append(folders, lf.f)
			lf.f = nil
		}
	}
	temps := lfs.temps
	lfs.temps = nil
	open := map[string]*core.LockedFolder{}
	for _, f := range folders {
		open[strings.ToLower(f.Root)] = f
	}
	auto := settingOn("LFAutoLock", true)
	if lfs.page != nil {
		a.lfShow()
	}
	if len(folders) == 0 && len(temps) == 0 {
		return
	}
	// part of the session end: safeGoRecover (a panic must not start another session end),
	// each step in endStep so the others (and every f.Close: keys out of RAM) still run.
	// Counted in bgJobs: the exit waits for it with every other job (safego.go).
	safeGoRecoverJob(&bgJobs, "locked folders session end", nil, func() {
		defer func() {
			for _, f := range folders {
				if !f.Closed() { // a step above panicked before its folder was closed
					endStep("locked folder close", f.Close)
				}
			}
		}()
		for _, w := range watches {
			endStep("locked folder watcher", w.Stop)
		}
		var tempPaths []string
		var procs []windows.Handle
		for _, t := range temps {
			tempPaths = append(tempPaths, t.path)
			if t.proc != 0 {
				procs = append(procs, t.proc)
			}
		}
		if len(temps) > 0 {
			endStep("locked folder close programs", func() { closeHolders(nil, tempPaths, procs, 4*time.Second) })
			for _, t := range temps {
				endStep("locked folder temp", func() { lfFinishTemp(t) })
			}
		}
		if lfs.exports != nil {
			endStep("locked folder exports", func() {
				lfs.exports.Relock(context.Background(), func(r string) *core.LockedFolder { return open[strings.ToLower(r)] })
			})
		}
		limit := 30 * time.Minute // what is left is finished from the journal next time
		if force {
			limit = 10 * time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		for _, f := range folders {
			endStep("locked folder lock", func() {
				for auto && ctx.Err() == nil { // a manual job may still be stopping
					if _, err := f.Lock(ctx, core.LockOptions{InUse: isLocked, Force: force}); !errors.Is(err, core.ErrLFBusy) {
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
			})
			endStep("locked folder close", f.Close)
		}
	})
}
