package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

const pageChrome = 5

type chromeRun struct {
	browser    string      // which browser (chrome, edge, brave)
	vault      chromeVault // its vault
	exe        string      // the verified browser exe
	procs      *chromeProcs
	exited     atomic.Bool // fallback when there is no job object
	freeTicks  int
	id         *core.Identity // vault key, in memory only while Chrome is open
	locking    atomic.Bool    // a relock has started (only one may run)
	relocked   chan struct{}  // closed when the run is over
	lockErr    error
	finishOnce sync.Once
}

// chromePending: a link that waits for the locked browser to be unlocked.
type chromePending struct{ id, url string }

var chromePendingURL chromePending

// chromeSessionPassword gives the work session's password, if the session has one
// (installed by chromeUnlockPassword). Without it the Browsers page asks.
var chromeSessionPassword func() (string, bool)

// chromeUnlockPassword is the hook for the work session: f returns the session password
// (ok=false: there is none, or the user cancelled).
func chromeUnlockPassword(f func() (string, bool)) { chromeSessionPassword = f }

var (
	chromeLockNowBtn *walk.PushButton
	chromeMigrateBox *walk.Composite
)

// browser: a Chromium browser whose separate profile Zzip keeps encrypted.
type browser struct {
	id, name, exe string
	vendor        string // folder under Program Files / LocalAppData
}

var browsers = []browser{
	{"chrome", "Chrome", "chrome.exe", `Google\Chrome\Application`},
	{"edge", "Edge", "msedge.exe", `Microsoft\Edge\Application`},
	{"brave", "Brave", "brave.exe", `BraveSoftware\Brave-Browser\Application`},
}

// validBrowserID: id is exactly one of browsers.
func validBrowserID(id string) bool {
	for _, b := range browsers {
		if b.id == id {
			return true
		}
	}
	return false
}

func browserByID(id string) browser {
	for _, b := range browsers {
		if b.id == id {
			return b
		}
	}
	return browsers[0]
}

// vaultDir keeps Chrome where it always was; the others next to it.
func vaultDirFor(id string) string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", id)
}

func vaultDir() string { return vaultDirFor("chrome") }

func (a *app) br() browser { return browserByID(a.browserID) }

// selectBrowser switches the page (and the vault it works on) to another browser.
func (a *app) selectBrowser(id string) {
	if a.chrome != nil && a.chrome.browser != id {
		return // one locked browser at a time; the open one decides
	}
	a.browserID = id
	a.vault = chromeVault{dir: vaultDirFor(id)}
	setSetting("Browser", id)
	if a.browserBox != nil {
		for i, b := range browsers {
			if b.id == id && a.browserBox.CurrentIndex() != i {
				a.browserBox.SetCurrentIndex(i)
			}
		}
	}
	a.refreshChrome()
}

// findBrowser looks ONLY where the official installers put the browser: Program Files
// (machine-wide, not writable without admin) FIRST, and the vendor's own per-user folder
// (%LOCALAPPDATA%, writable by any program the user runs) only if there is none there
// (browserCandidates, trust.go). The folders come from the shell's known folders, not
// from environment variables a per-user setting could change. No setting or registry
// entry can point Zzip to another program, and the publisher's signature is checked
// again right before launch, with the file held so it cannot be replaced in between.
func findBrowser(b browser) string {
	known := func(id *windows.KNOWNFOLDERID, env string) string {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" {
			return p
		}
		return os.Getenv(env)
	}
	machine := []string{known(windows.FOLDERID_ProgramFiles, "ProgramFiles"), known(windows.FOLDERID_ProgramFilesX86, "ProgramFiles(x86)")}
	for _, p := range browserCandidates(machine, known(windows.FOLDERID_LocalAppData, "LOCALAPPDATA"), b.vendor, b.exe) {
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// holdExe opens path for reading WITHOUT FILE_SHARE_WRITE / FILE_SHARE_DELETE: while the
// handle is open nobody can write, replace, rename or delete the file (nor rename its
// folder), but Windows can still read and run it. Held from the signature check until
// CreateProcess has mapped it, so the program checked is the program started. It fails
// if someone already has the file open for writing.
func holdExe(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return 0, errNotGenuine
	}
	return h, nil
}

// chromeHeaderActions: the page header's pills (the shortcut, and «Κλείδωμα τώρα»
// while the browser is open).
func (a *app) chromeHeaderActions() []Widget {
	return []Widget{
		PushButton{Text: T("Συντόμευση στην επιφάνεια"), OnClicked: a.chromeShortcut},
		primary(PushButton{AssignTo: &chromeLockNowBtn, Text: T("Κλείδωμα τώρα"), Visible: false, OnClicked: func() { a.chromeLockNow(false) }}),
	}
}

// chromePage: a status hero (which browser, locked or open) with the password field,
// then the wizard as a progress card of steps.
func (a *app) chromePage(section Font, muted walk.Color) Composite {
	a.chromeHero = newPanel(func(w int, sc, fs float64) *uiScene {
		return uiHeroScene(a.chromeHeroSpec, w, sc, fs, uiM())
	}, func() string {
		h := a.chromeHeroSpec
		return h.Label + ": " + h.Title + ". " + h.Text
	})
	a.chromeStepsHead = newPanel(func(w int, sc, fs float64) *uiScene {
		return uiStepsHead(T("Κλείδωσε το κανονικό σου browser"), a.chromeDone, len(a.chromeSteps), w, sc, fs, uiM())
	}, func() string {
		return Tf("Κλείδωσε το κανονικό σου browser: %d από 3 βήματα έγιναν", a.chromeDone)
	})
	return uiPageBox(&a.pageChrome,
		uiCardBox(nil,
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					secLabel("Browser"),
					ComboBox{AssignTo: &a.browserBox, Model: browserNames(), CurrentIndex: browserIndex(a.browserID), OnCurrentIndexChanged: func() {
						if i := a.browserBox.CurrentIndex(); i >= 0 && i < len(browsers) {
							if a.chrome != nil && a.chrome.browser != browsers[i].id {
								a.warn(Tf("Κλείσε πρώτα το %s: ανοίγει ένα κλειδωμένο browser τη φορά.", browserByID(a.chrome.browser).name))
								a.browserBox.SetCurrentIndex(browserIndex(a.chrome.browser))
								return
							}
							a.selectBrowser(browsers[i].id)
						}
					}},
					HSpacer{},
				},
			},
			a.chromeHero.widget(),
			Composite{
				AssignTo: &a.chromeSetup,
				Layout:   Grid{Columns: 2, MarginsZero: true, Spacing: 8},
				Children: []Widget{
					LineEdit{AssignTo: &a.chromePw1, PasswordMode: true, CueBanner: T("Κωδικός για αυτό το browser (20+ χαρακτήρες)")},
					LineEdit{AssignTo: &a.chromePw2, PasswordMode: true, CueBanner: T("Ξανά ο κωδικός")},
					primary(PushButton{AssignTo: &a.chromeSetupBtn, Text: T("Ενεργοποίηση κλειδώματος"), ColumnSpan: 2, OnClicked: a.chromeDoSetup}),
				},
			},
			Composite{
				AssignTo: &a.chromeLocked,
				Layout:   HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					LineEdit{AssignTo: &a.chromePw, PasswordMode: true, CueBanner: T("Κωδικός του browser"), OnKeyDown: func(k walk.Key) {
						if k == walk.KeyReturn {
							a.chromeOpen()
						}
					}},
					primary(PushButton{AssignTo: &a.chromeOpenBtn, Text: T("Άνοιγμα"), OnClicked: a.chromeOpen}),
				},
			},
		),
		uiCardBox(nil,
			a.chromeStepsHead.widget(),
			Composite{
				AssignTo: &chromeMigrateBox,
				Layout:   VBox{MarginsZero: true, Spacing: 0},
				Children: []Widget{
					stepButton(1, T("Σελιδοδείκτες, ιστορικό, κωδικοί, cookies, αυτόματη συμπλήρωση, επεκτάσεις και ρυθμίσεις πάνε στο κλειδωμένο, με έλεγχο ότι ήρθαν όλα."), T("Μεταφορά"), true, false,
						PushButton{AssignTo: &a.chromeSteps[0], Text: T("1. Μεταφορά όλου του προφίλ…"), OnClicked: a.chromeMigrateWizard}),
					stepButton(2, T("Μετά τον έλεγχο σβήνονται οριστικά (7 περάσματα) από το κανονικό προφίλ· το κανονικό browser ανοίγει πια άδειο."), T("Σβήσιμο"), false, false,
						PushButton{AssignTo: &a.chromeSteps[1], Text: T("2. Σβήσιμο από το κανονικό προφίλ…"), OnClicked: a.wipeNormalProfile}),
					stepButton(3, T("Οι συντομεύσεις (επιφάνεια, Έναρξη, γραμμή εργασιών) και οι σύνδεσμοι από άλλα προγράμματα ανοίγουν το κλειδωμένο."), T("Ρύθμιση"), false, true,
						PushButton{AssignTo: &a.chromeSteps[2], Text: T("3. Συντομεύσεις και σύνδεσμοι…"), OnClicked: a.chromeTakeOver}),
					VSpacer{Size: 8},
					pillRow(
						PushButton{Text: T("Σβήσιμο αρχείου CSV κωδικών…"), OnClicked: a.chromeShredCSV},
						PushButton{Text: T("Επαναφορά…"), OnClicked: a.chromeRestore},
					),
				},
			},
			TextLabel{TextColor: muted, MinSize: Size{Width: 300}, Text: T("ΣΥΓΧΡΟΝΙΣΜΟΣ: αν είναι ανοιχτός (λογαριασμός Google/Microsoft/Brave), ο πάροχος κρατά αντίγραφο των σελιδοδεικτών, του ιστορικού και των κωδικών. Κλείσ' τον ή βάλε φράση πρόσβασης συγχρονισμού.\nΣύνδεσμοι που ανοίγουν άλλα προγράμματα πάνε στο ΚΑΝΟΝΙΚΟ browser, εκτός αν διαλέξεις το «(κλειδωμένο)» ως προεπιλογή στις Ρυθμίσεις των Windows.\nΣε άλλον υπολογιστή ή μετά από επαναφορά κωδικού Windows μπορεί να χαθούν κωδικοί και cookies. Όσο είναι ξεκλείδωτο, το προφίλ είναι ακρυπτογράφητο σε προστατευμένο φάκελο του λογαριασμού σου.")},
		),
	)
}

func browserNames() []string {
	out := make([]string, len(browsers))
	for i, b := range browsers {
		out[i] = b.name
	}
	return out
}

func browserIndex(id string) int {
	for i, b := range browsers {
		if b.id == id {
			return i
		}
	}
	return 0
}

func (a *app) refreshChrome() {
	if a.pageChrome == nil {
		return
	}
	b := a.br()
	st := a.vault.state()
	running := a.chrome != nil && a.chrome.browser == b.id
	a.chromeSetup.SetVisible(st == vaultNotSetup)
	a.chromeLocked.SetVisible(st == vaultLocked || a.chromeRecovering)
	if !a.chromeRecovering {
		a.chromeOpenBtn.SetText(Tf("Άνοιγμα %s", b.name))
	}
	a.chromeSetupBtn.SetText(Tf("Ενεργοποίηση κλειδωμένου %s", b.name))
	if chromeLockNowBtn != nil && chromeLockNowBtn.Visible() != running {
		chromeLockNowBtn.SetVisible(running)
		a.hdrWide = 0 // the header's pills changed: fit them again
		a.headerFit()
	}
	ready := st != vaultNotSetup && findBrowser(b) != ""
	if chromeMigrateBox != nil {
		chromeMigrateBox.SetEnabled(ready)
	}
	_, migrated := a.vault.migration()
	a.chromeDone = 0
	if migrated {
		a.chromeDone = 1
	}
	for i, pb := range a.chromeSteps {
		if pb != nil {
			setStep(pb, i == 0 && migrated, ready && i == a.chromeDone)
		}
	}
	a.chromeHeroSpec = chromeHero(b.name, findBrowser(b) != "", st, running)
	if a.chromeHero != nil {
		a.chromeHero.relayout()
		a.chromeStepsHead.relayout()
	}
}

func (a *app) chromeDoSetup() {
	if !a.requirePro() {
		return
	}
	p1, p2 := a.chromePw1.Text(), a.chromePw2.Text()
	if !a.strongEnough(p1) {
		return
	}
	if p1 != p2 {
		a.warn(T("Οι δύο κωδικοί δεν ταιριάζουν."))
		return
	}
	b, v := a.br(), a.vault
	a.run(Tf("Ενεργοποίηση κλειδωμένου %s…", b.name), func(ctx context.Context, prog core.Progress) (string, error) {
		if _, err := v.setup(p1); err != nil {
			return "", err
		}
		a.mw.Synchronize(func() {
			a.chromePw1.SetText("")
			a.chromePw2.SetText("")
			a.refreshChrome()
		})
		return Tf("Έτοιμο. Από εδώ και πέρα άνοιγε το %s από το Zzip (ή από τη συντόμευση).\n\nΧΩΡΙΣ τον κωδικό τα δεδομένα του δεν ανακτώνται.", b.name), nil
	})
}

func (a *app) chromeOpen() {
	if a.chrome != nil {
		return
	}
	if a.chromeRecovering {
		a.chromeRecoverWith(a.chromePw.Text())
		return
	}
	a.chromeOpenWith(a.chromePw.Text())
}

// chromeOpenWith unlocks the selected browser's profile and starts the browser on it,
// with the link that waits for it (chromePendingURL), if any.
func (a *app) chromeOpenWith(pw string) {
	if a.chrome != nil {
		return
	}
	b, v := a.br(), a.vault
	exe := findBrowser(b)
	if exe == "" {
		a.warn(Tf("Δεν βρέθηκε το %s στη θέση που το εγκαθιστά ο κατασκευαστής.", b.name))
		return
	}
	// held (no write/delete sharing) from this check until the browser has started
	held, err := holdExe(exe)
	if err == nil {
		err = verifyPublisher(exe, browserPublishers[b.id])
	}
	if err != nil {
		if held != 0 {
			windows.CloseHandle(held)
		}
		a.warn(Tf("Δεν ανοίγω το ξεκλείδωτο προφίλ με το\n%s\n\n%s.\n\nΊσως κάποιο πρόγραμμα το αντικατέστησε. Εγκατέστησε ξανά το %s από την επίσημη σελίδα.", exe, errText(err), b.name))
		return
	}
	var urls []string
	if chromePendingURL.id == b.id && chromePendingURL.url != "" {
		urls = []string{chromePendingURL.url}
	}
	gen := a.lockGen
	a.run(Tf("Ξεκλείδωμα του %s…", b.name), func(ctx context.Context, prog core.Progress) (string, error) {
		defer windows.CloseHandle(held) // after launchChrome: the image is mapped by then
		id, err := v.unlock(pw)
		if err != nil {
			return "", err
		}
		staleCh := make(chan bool, 1)
		a.mw.Synchronize(func() { staleCh <- gen != a.lockGen })
		if ctx.Err() != nil || <-staleCh || verifyPublisher(exe, browserPublishers[b.id]) != nil {
			v.lock(context.Background(), id, nil) // panic meanwhile, or the browser changed: never launch
			return "", errors.New(Tf("ακυρώθηκε: το %s κλείδωσε ξανά", b.name))
		}
		noBackground(v.live())
		procs, h, err := launchChrome(exe, v.live(), urls)
		if err != nil {
			v.lock(context.Background(), id, nil) // never leave it open
			return "", err
		}
		run := &chromeRun{id: id, browser: b.id, vault: v, exe: exe, procs: procs, relocked: make(chan struct{})}
		safeGoRecover("browser exit wait", nil, func() {
			windows.WaitForSingleObject(h, windows.INFINITE)
			windows.CloseHandle(h)
			run.exited.Store(true)
		})
		actRecord(actUnlock, areaBrowser)
		a.mw.Synchronize(func() {
			a.chrome = run
			chromePendingURL = chromePending{}
			a.chromePw.SetText("")
			if a.tray == nil {
				a.setupTray()
			}
			a.refreshChrome()
		})
		return quietPrefix + Tf("Το %s άνοιξε ξεκλείδωτο. Θα κλειδώσει μόλις το κλείσεις.", b.name), nil
	})
}

// watchChrome (every 2 s) re-locks when Chrome has exited and released its profile.
func (a *app) watchChrome() {
	r := a.chrome
	if r == nil || a.busy || r.locking.Load() {
		return
	}
	lockfile := filepath.Join(r.vault.live(), "lockfile")
	if r.alive() || isLocked(lockfile) {
		r.freeTicks = 0
		return
	}
	if r.freeTicks++; r.freeTicks < 2 { // Chrome may restart itself after an update
		return
	}
	a.chromeRelock(r)
}

func (a *app) chromeRelock(r *chromeRun) {
	if !r.locking.CompareAndSwap(false, true) {
		return // chromeLockNow is already on it
	}
	name := browserByID(r.browser).name
	a.runThen(Tf("Κλείδωμα του %s…", name), func(ctx context.Context, prog core.Progress) (string, error) {
		if err := r.vault.lock(context.Background(), r.id, prog); err != nil {
			r.locking.Store(false) // the watcher tries again; the profile stays as it is
			return "", fmt.Errorf(T("Το %s ΔΕΝ κλειδώθηκε: %w"), name, err)
		}
		r.finish(nil)
		actRecord(actLock, areaBrowser)
		return quietPrefix + Tf("Το %s κλειδώθηκε: κωδικοί, ιστορικό και cookies είναι κρυπτογραφημένα.", name), nil
	}, func() {
		a.chrome = nil
		a.refreshChrome()
		if a.tray != nil {
			a.tray.ShowInfo(appName, Tf("Το %s κλειδώθηκε.", name))
		}
		a.chromeCSVAfterImport(r.browser)
		if a.chromeOnly && !a.mw.Visible() {
			a.quitting = true
			a.mw.Close()
		}
	})
}

// chromeRecover handles a profile left open by a crash or power cut: it must be
// signed with the vault key, so we ask for the Chrome password and lock it at once.
func (a *app) chromeRecover() { a.chromeRecoverFirst("") }

// chromeRecoverFix: the dashboard's «Διόρθωσε» for a leftover of browser id. It
// always lands on chromeLeftoverChoice (whose default is «Αργότερα»), never shreds
// by itself, and says why when there is nothing to ask now.
func (a *app) chromeRecoverFix(id string) {
	switch {
	case a.chrome != nil || a.busy:
		a.setStatus(T("Περίμενε να τελειώσει ό,τι τρέχει (ή κλείσε το browser) και πάτα ξανά «Διόρθωσε»."))
	case !a.chromeRecoverFirst(id):
		a.setStatus(T("Δεν βρέθηκε ξεκλείδωτο υπόλοιπο: το προφίλ είναι κλειδωμένο."))
	}
}

// chromeRecoverFirst looks for a profile a crash left unlocked (browser prefer
// first) and asks what to do with it; false if there was none.
func (a *app) chromeRecoverFirst(prefer string) bool {
	if a.chrome != nil {
		return false
	}
	order := browsers
	if prefer != "" {
		order = nil
		for _, b := range browsers {
			if b.id == prefer {
				order = append([]browser{b}, order...)
			} else {
				order = append(order, b)
			}
		}
	}
	found := ""
	for _, b := range order {
		v := chromeVault{dir: vaultDirFor(b.id)}
		if !a.busy {
			v.wipeLeftovers() // partial unpack/migration copies: plaintext nobody needs
		}
		if v.state() == vaultOpen && !isLocked(filepath.Join(v.live(), "lockfile")) {
			found = b.id
			break
		}
	}
	if found == "" {
		return false
	}
	a.selectBrowser(found)
	name := a.br().name
	v := a.vault
	v.protectLive() // at least private and not indexed until the user decides
	a.showPage(pageChrome)
	sessionPw := ""
	if chromeSessionPassword != nil {
		if pw, ok := chromeSessionPassword(); ok {
			if _, err := v.key(pw); err == nil {
				sessionPw = pw
			}
		}
	}
	switch a.chromeLeftoverChoice(name, sessionPw != "") {
	case 1: // shred (confirmed twice), no password needed
		a.runThen(Tf("Σβήσιμο του ξεκλείδωτου υπολοίπου του %s…", name), func(ctx context.Context, prog core.Progress) (string, error) {
			if err := v.discardLive(); err != nil {
				return "", err
			}
			return Tf("Το ξεκλείδωτο υπόλοιπο του %s σβήστηκε οριστικά. Το κλειδωμένο προφίλ είναι όπως στο τελευταίο κλείδωμα.", name), nil
		}, func() {
			a.chromeRecover() // another browser may also have been left open
			a.refreshChrome()
		})
	case 2: // relock with the session password: the changes are kept
		a.chromeRecoverWith(sessionPw)
	case 3: // relock with the browser's password, typed on the page
		a.chromeLocked.SetVisible(true)
		a.chromeOpenBtn.SetText(T("Κλείδωμα τώρα"))
		a.chromeRecovering = true
		a.chromePw.SetFocus()
	}
	return true
}

// chromeLeftoverChoice asks what to do with a profile a crash left unlocked:
// 0 later (the default and the cancel button: Enter or Esc changes nothing),
// 1 shred (only after a second Yes/No whose default is No), 2 relock with the
// session password, 3 relock with a typed password.
func (a *app) chromeLeftoverChoice(name string, haveSession bool) int {
	var dlg *walk.Dialog
	var laterBtn *walk.PushButton
	choice := 0
	pick := func(n int) func() { return func() { choice = n; dlg.Accept() } }
	shred := func() {
		if walk.MsgBox(dlg, appName, chromeShredConfirm(name), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return // back to the choices
		}
		choice = 1
		dlg.Accept()
	}
	relock := PushButton{Text: T("Κλείδωμα ξανά με τον κωδικό…"), OnClicked: pick(3)}
	if haveSession {
		relock = PushButton{Text: T("Κλείδωμα ξανά (κωδικός συνεδρίας)"), OnClicked: pick(2)}
	}
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, DefaultButton: &laterBtn, CancelButton: &laterBtn, Title: Tf("Ξεκλείδωτο υπόλοιπο του %s", name),
		Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 520},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			TextLabel{MinSize: Size{Width: 480}, MaxSize: Size{Width: 480}, Text: Tf("Το προφίλ του %s έμεινε ΞΕΚΛΕΙΔΩΤΟ στον δίσκο (π.χ. από διακοπή ρεύματος ή κόλλημα).\n\n«Κλείδωμα ξανά»: κρατά και τις αλλαγές, αλλά θέλει τον κωδικό.\n\n«Σβήσε το ξεκλείδωτο υπόλοιπο»: σβήνεται οριστικά (7 περάσματα), χωρίς κωδικό. Ό,τι άλλαξε από το τελευταίο κλείδωμα (νέο ιστορικό, κωδικοί, συνδέσεις) ΧΑΝΕΤΑΙ· το κλειδωμένο προφίλ μένει όπως ήταν.\n\n«Αργότερα»: δεν αλλάζει τίποτα· θα ξαναρωτηθείς.", name)},
			pillRow(
				relock,
				dangerPill(PushButton{Text: T("Σβήσε το ξεκλείδωτο υπόλοιπο του browser…"), OnClicked: shred}),
				PushButton{AssignTo: &laterBtn, Text: T("Αργότερα"), OnClicked: pick(0)},
			),
		}}).Run(a.mw); err != nil {
		return 0
	}
	return choice
}

func (a *app) chromeRecoverWith(pw string) {
	v, name := a.vault, a.br().name
	a.runThen(Tf("Κλείδωμα του %s…", name), func(ctx context.Context, prog core.Progress) (string, error) {
		id, err := v.key(pw)
		if err != nil {
			return "", err
		}
		if err := v.lock(ctx, id, prog); err != nil {
			return "", err
		}
		return quietPrefix + Tf("Το %s κλειδώθηκε.", name), nil
	}, func() {
		a.chromeRecovering = false
		a.chromeRecover() // another browser may also have been left open
		a.chromePw.SetText("")
		a.refreshChrome()
	})
}

// chromeShortcut puts «Chrome (κλειδωμένο)» on the desktop: it runs Zzip --chrome.
func (a *app) chromeShortcut() {
	desk := filepath.Join(os.Getenv("USERPROFILE"), "Desktop")
	if od := os.Getenv("OneDrive"); od != "" && isDir(filepath.Join(od, "Desktop")) {
		desk = filepath.Join(od, "Desktop")
	}
	b := a.br()
	if err := lockedShortcut(filepath.Join(desk, lockedName(b.name)+".lnk"), b); err != nil {
		a.fail(err)
		return
	}
	a.setStatus(Tf("Δημιουργήθηκε η συντόμευση «%s» στην επιφάνεια εργασίας.", lockedName(b.name)))
}

// lockedShortcut writes (or rewrites in place) a shortcut at lnk that runs
// «Zzip --chrome <id>» with the browser's icon.
func lockedShortcut(lnk string, b browser) error {
	// PowerShell treats ' and the typographic quotes ‘ ’ ‚ ‛ alike: double them all
	q := func(s string) string {
		for _, c := range []string{"'", "\u2018", "\u2019", "\u201A", "\u201B"} {
			s = strings.ReplaceAll(s, c, c+c)
		}
		return "'" + s + "'"
	}
	icon := findBrowser(b)
	if icon == "" {
		icon = exePath()
	}
	script := "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + q(lnk) + ");" +
		"$s.TargetPath=" + q(exePath()) + ";$s.Arguments='--chrome '+" + q(b.id) + ";$s.IconLocation=" + q(icon+",0") +
		";$s.Description=" + q(Tf("%s με κλειδωμένο προφίλ (Zzip)", b.name)) + ";$s.Save()"
	sysDir, _ := windows.GetSystemDirectory()
	cmd := exec.Command(filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New(Tf("Η συντόμευση %s δεν δημιουργήθηκε: %s %s", lnk, errText(err), out))
	}
	return nil
}

// normalUserData: where the browser keeps its ordinary (unprotected) profiles.
func normalUserData(b browser) string {
	return filepath.Join(os.Getenv("LOCALAPPDATA"), strings.TrimSuffix(b.vendor, `\Application`), "User Data")
}

// sensitive files of an ordinary profile: saved passwords, history, cookies,
// autofill/cards and open tabs. Everything else (settings, extensions) stays.
var profileSecrets = func() []string {
	var out []string
	for _, f := range []string{"Login Data", "Login Data For Account", "History", "Cookies", `Network\Cookies`,
		"Web Data", "Top Sites", "Shortcuts", "Favicons", "Extension Cookies", `Network\Trust Tokens`} {
		// SQLite keeps recent rows in -journal / -wal / -shm files next to the database
		out = append(out, f, f+"-journal", f+"-wal", f+"-shm")
	}
	return append(out, "Visited Links", "Current Session", "Current Tabs", "Last Session", "Last Tabs", `Network\Network Persistent State`)
}()

// folders of an ordinary profile that hold site logins (tokens), open tabs and cached pages
var profileSecretDirs = []string{"Sessions", "Local Storage", "Session Storage", "IndexedDB", "Service Worker",
	"Cache", "Code Cache", "File System", "WebStorage"}

// wipeNormalProfile shreds the passwords, history and cookies the browser keeps in its
// ordinary profiles, so the only copy left is the encrypted one in Zzip.
func (a *app) wipeNormalProfile() {
	if m, ok := a.vault.migration(); ok && m.Browser == a.br().id {
		a.chromeWipeMigrated(m) // after a verified move: the full list
		return
	}
	b := a.br()
	ud := normalUserData(b)
	if !isDir(ud) {
		a.setStatus(Tf("Δεν υπάρχει κανονικό προφίλ %s σε αυτόν τον λογαριασμό.", b.name))
		return
	}
	if isLocked(filepath.Join(ud, "lockfile")) {
		a.warn(Tf("Το κανονικό %s είναι ανοιχτό. Κλείσ' το εντελώς (και από την περιοχή ειδοποιήσεων) και ξαναπάτα.", b.name))
		return
	}
	msg := Tf("Θα σβηστούν ΟΡΙΣΤΙΚΑ από ΟΛΑ τα κανονικά προφίλ του %[1]s:\n\n• οι αποθηκευμένοι κωδικοί\n• το ιστορικό\n• τα cookies και οι συνδέσεις των σελίδων (θα αποσυνδεθείς παντού)\n• η αυτόματη συμπλήρωση και οι αποθηκευμένες κάρτες\n• οι ανοιχτές καρτέλες και οι αποθηκευμένες σελίδες (cache)\n\nΡυθμίσεις, σελιδοδείκτες και επεκτάσεις μένουν. Το κλειδωμένο %[1]s του Zzip δεν επηρεάζεται.\n\nΈκανες ΠΡΩΤΑ εξαγωγή και εισαγωγή των κωδικών στο κλειδωμένο %[1]s;\nΑν το κανονικό προφίλ συγχρονίζεται (λογαριασμός Google/Microsoft/Brave), τα δεδομένα θα ξανακατέβουν: σβήσ' τα και από τον λογαριασμό ή βγες από τον συγχρονισμό.\n\nΣυνέχεια;", b.name)
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	a.run(Tf("Σβήσιμο από το κανονικό %s…", b.name), func(ctx context.Context, prog core.Progress) (string, error) {
		// link-safe: only real profile folders, nothing reached through a link or junction
		// inside them; each file identified as it is found (Root: its profile folder)
		var targets []core.ShredTarget
		var dirs []string
		slash := func(l []string) []string {
			out := make([]string, len(l))
			for i, x := range l {
				out[i] = filepath.ToSlash(strings.ReplaceAll(x, `\`, "/"))
			}
			return out
		}
		for _, p := range normalProfileDirs(ud) {
			for _, it := range wipeTargetsIn(p, slash(profileSecrets), slash(profileSecretDirs)) {
				targets = append(targets, it.Targets...)
				if it.Dir {
					dirs = append(dirs, filepath.Join(p, filepath.FromSlash(it.Rel)))
				}
			}
		}
		outs, err := core.ShredTargets(ctx, targets, prog)
		if err != nil {
			return "", err
		}
		for _, d := range dirs {
			removeEmptyTree(d)
		}
		t := tallyShred(outs, shredBusy)
		msg := t.message(Tf("αρχεία με κωδικούς, ιστορικό και cookies από το κανονικό %s", b.name))
		if len(t.Busy) > 0 {
			msg += "\n\n" + Tf("Κλείσε εντελώς το %s (και από την περιοχή ειδοποιήσεων) και ξαναπροσπάθησε.", b.name)
		}
		if t.failed() {
			return "", errors.New(msg)
		}
		return msg, nil
	})
}

// noBackground turns off the browser's «continue running background apps» in the locked
// profile, so closing the last window really ends it (and Zzip can lock the profile).
func noBackground(live string) {
	ls := filepath.Join(live, "Local State")
	// raw JSON: every other value (os_crypt keys, big numbers) is written back unchanged
	m := map[string]json.RawMessage{}
	if b, err := os.ReadFile(ls); err == nil {
		if json.Unmarshal(b, &m) != nil || m == nil {
			return // leave a file we cannot parse alone
		}
	}
	bg := map[string]json.RawMessage{}
	if raw, ok := m["background_mode"]; ok && (json.Unmarshal(raw, &bg) != nil || bg == nil) {
		bg = map[string]json.RawMessage{}
	}
	bg["enabled"] = json.RawMessage("false")
	var err error
	if m["background_mode"], err = rawJSON(bg); err != nil {
		return
	}
	if b, err := rawJSON(m); err == nil {
		os.WriteFile(ls, b, 0o600)
	}
}
