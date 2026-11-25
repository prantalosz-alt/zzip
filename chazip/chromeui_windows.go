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
	"strconv"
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
// (machine-wide, not writable without admin) or the vendor's own per-user folder. No
// setting or registry entry can point Zzip to another program, and the publisher's
// signature is checked again right before launch.
func findBrowser(b browser) string {
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		p := filepath.Join(base, b.vendor, b.exe)
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// chromeHeaderActions: the page header's pills (the shortcut, and «Κλείδωμα τώρα»
// while the browser is open).
func (a *app) chromeHeaderActions() []Widget {
	return []Widget{
		PushButton{Text: "Συντόμευση στην επιφάνεια", OnClicked: a.chromeShortcut},
		primary(PushButton{AssignTo: &chromeLockNowBtn, Text: "Κλείδωμα τώρα", Visible: false, OnClicked: func() { a.chromeLockNow(false) }}),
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
		return uiStepsHead("Κλείδωσε το κανονικό σου browser", a.chromeDone, len(a.chromeSteps), w, sc, fs, uiM())
	}, func() string {
		return "Κλείδωσε το κανονικό σου browser: " + strconv.Itoa(a.chromeDone) + " από 3 βήματα έγιναν"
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
								a.warn("Κλείσε πρώτα το " + browserByID(a.chrome.browser).name + ": ανοίγει ένα κλειδωμένο browser τη φορά.")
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
					LineEdit{AssignTo: &a.chromePw1, PasswordMode: true, CueBanner: "Κωδικός για αυτό το browser (20+ χαρακτήρες)"},
					LineEdit{AssignTo: &a.chromePw2, PasswordMode: true, CueBanner: "Ξανά ο κωδικός"},
					primary(PushButton{AssignTo: &a.chromeSetupBtn, Text: "Ενεργοποίηση κλειδώματος", ColumnSpan: 2, OnClicked: a.chromeDoSetup}),
				},
			},
			Composite{
				AssignTo: &a.chromeLocked,
				Layout:   HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					LineEdit{AssignTo: &a.chromePw, PasswordMode: true, CueBanner: "Κωδικός του browser", OnKeyDown: func(k walk.Key) {
						if k == walk.KeyReturn {
							a.chromeOpen()
						}
					}},
					primary(PushButton{AssignTo: &a.chromeOpenBtn, Text: "Άνοιγμα", OnClicked: a.chromeOpen}),
				},
			},
		),
		uiCardBox(nil,
			a.chromeStepsHead.widget(),
			Composite{
				AssignTo: &chromeMigrateBox,
				Layout:   VBox{MarginsZero: true, Spacing: 0},
				Children: []Widget{
					stepButton(1, "Σελιδοδείκτες, ιστορικό, κωδικοί, cookies, αυτόματη συμπλήρωση, επεκτάσεις και ρυθμίσεις πάνε στο κλειδωμένο, με έλεγχο ότι ήρθαν όλα.", "Μεταφορά", true, false,
						PushButton{AssignTo: &a.chromeSteps[0], Text: "1. Μεταφορά όλου του προφίλ…", OnClicked: a.chromeMigrateWizard}),
					stepButton(2, "Μετά τον έλεγχο σβήνονται οριστικά (7 περάσματα) από το κανονικό προφίλ· το κανονικό browser ανοίγει πια άδειο.", "Σβήσιμο", false, false,
						PushButton{AssignTo: &a.chromeSteps[1], Text: "2. Σβήσιμο από το κανονικό προφίλ…", OnClicked: a.wipeNormalProfile}),
					stepButton(3, "Οι συντομεύσεις (επιφάνεια, Έναρξη, γραμμή εργασιών) και οι σύνδεσμοι από άλλα προγράμματα ανοίγουν το κλειδωμένο.", "Ρύθμιση", false, true,
						PushButton{AssignTo: &a.chromeSteps[2], Text: "3. Συντομεύσεις και σύνδεσμοι…", OnClicked: a.chromeTakeOver}),
					VSpacer{Size: 8},
					pillRow(
						PushButton{Text: "Σβήσιμο αρχείου CSV κωδικών…", OnClicked: a.chromeShredCSV},
						PushButton{Text: "Επαναφορά…", OnClicked: a.chromeRestore},
					),
				},
			},
			TextLabel{TextColor: muted, MinSize: Size{Width: 300}, Text: "ΣΥΓΧΡΟΝΙΣΜΟΣ: αν είναι ανοιχτός (λογαριασμός Google/Microsoft/Brave), ο πάροχος κρατά αντίγραφο των σελιδοδεικτών, του ιστορικού και των κωδικών. Κλείσ' τον ή βάλε φράση πρόσβασης συγχρονισμού.\n" +
				"Σύνδεσμοι που ανοίγουν άλλα προγράμματα πάνε στο ΚΑΝΟΝΙΚΟ browser, εκτός αν διαλέξεις το «(κλειδωμένο)» ως προεπιλογή στις Ρυθμίσεις των Windows.\n" +
				"Σε άλλον υπολογιστή ή μετά από επαναφορά κωδικού Windows μπορεί να χαθούν κωδικοί και cookies. Όσο είναι ξεκλείδωτο, το προφίλ είναι ακρυπτογράφητο σε προστατευμένο φάκελο του λογαριασμού σου."},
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
		a.chromeOpenBtn.SetText("Άνοιγμα " + b.name)
	}
	a.chromeSetupBtn.SetText("Ενεργοποίηση κλειδωμένου " + b.name)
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
		a.warn("Οι δύο κωδικοί δεν ταιριάζουν.")
		return
	}
	b, v := a.br(), a.vault
	a.run("Ενεργοποίηση κλειδωμένου "+b.name+"…", func(ctx context.Context, prog core.Progress) (string, error) {
		if _, err := v.setup(p1); err != nil {
			return "", err
		}
		a.mw.Synchronize(func() {
			a.chromePw1.SetText("")
			a.chromePw2.SetText("")
			a.refreshChrome()
		})
		return "Έτοιμο. Από εδώ και πέρα άνοιγε το " + b.name + " από το Zzip (ή από τη συντόμευση).\n\nΧΩΡΙΣ τον κωδικό τα δεδομένα του δεν ανακτώνται.", nil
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
		a.warn("Δεν βρέθηκε το " + b.name + " στη θέση που το εγκαθιστά ο κατασκευαστής.")
		return
	}
	if err := verifyPublisher(exe, browserPublishers[b.id]); err != nil {
		a.warn("Δεν ανοίγω το ξεκλείδωτο προφίλ με το\n" + exe + "\n\n" + err.Error() + ".\n\nΊσως κάποιο πρόγραμμα το αντικατέστησε. Εγκατέστησε ξανά το " + b.name + " από την επίσημη σελίδα.")
		return
	}
	var urls []string
	if chromePendingURL.id == b.id && chromePendingURL.url != "" {
		urls = []string{chromePendingURL.url}
	}
	gen := a.lockGen
	a.run("Ξεκλείδωμα του "+b.name+"…", func(ctx context.Context, prog core.Progress) (string, error) {
		id, err := v.unlock(pw)
		if err != nil {
			return "", err
		}
		staleCh := make(chan bool, 1)
		a.mw.Synchronize(func() { staleCh <- gen != a.lockGen })
		if ctx.Err() != nil || <-staleCh || verifyPublisher(exe, browserPublishers[b.id]) != nil {
			v.lock(context.Background(), id, nil) // panic meanwhile, or the browser changed: never launch
			return "", errors.New("ακυρώθηκε: το " + b.name + " κλείδωσε ξανά")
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
		return quietPrefix + "Το " + b.name + " άνοιξε ξεκλείδωτο. Θα κλειδώσει μόλις το κλείσεις.", nil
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
	a.runThen("Κλείδωμα του "+name+"…", func(ctx context.Context, prog core.Progress) (string, error) {
		if err := r.vault.lock(context.Background(), r.id, prog); err != nil {
			r.locking.Store(false) // the watcher tries again; the profile stays as it is
			return "", fmt.Errorf("Το %s ΔΕΝ κλειδώθηκε: %w", name, err)
		}
		r.finish(nil)
		actRecord(actLock, areaBrowser)
		return quietPrefix + "Το " + name + " κλειδώθηκε: κωδικοί, ιστορικό και cookies είναι κρυπτογραφημένα.", nil
	}, func() {
		a.chrome = nil
		a.refreshChrome()
		if a.tray != nil {
			a.tray.ShowInfo(appName, "Το "+name+" κλειδώθηκε.")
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
		a.setStatus("Περίμενε να τελειώσει ό,τι τρέχει (ή κλείσε το browser) και πάτα ξανά «Διόρθωσε».")
	case !a.chromeRecoverFirst(id):
		a.setStatus("Δεν βρέθηκε ξεκλείδωτο υπόλοιπο: το προφίλ είναι κλειδωμένο.")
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
		a.runThen("Σβήσιμο του ξεκλείδωτου υπολοίπου του "+name+"…", func(ctx context.Context, prog core.Progress) (string, error) {
			if err := v.discardLive(); err != nil {
				return "", err
			}
			return "Το ξεκλείδωτο υπόλοιπο του " + name + " σβήστηκε οριστικά. Το κλειδωμένο προφίλ είναι όπως στο τελευταίο κλείδωμα.", nil
		}, func() {
			a.chromeRecover() // another browser may also have been left open
			a.refreshChrome()
		})
	case 2: // relock with the session password: the changes are kept
		a.chromeRecoverWith(sessionPw)
	case 3: // relock with the browser's password, typed on the page
		a.chromeLocked.SetVisible(true)
		a.chromeOpenBtn.SetText("Κλείδωμα τώρα")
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
	relock := PushButton{Text: "Κλείδωμα ξανά με τον κωδικό…", OnClicked: pick(3)}
	if haveSession {
		relock = PushButton{Text: "Κλείδωμα ξανά (κωδικός συνεδρίας)", OnClicked: pick(2)}
	}
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, DefaultButton: &laterBtn, CancelButton: &laterBtn, Title: "Ξεκλείδωτο υπόλοιπο του " + name,
		Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 520},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			TextLabel{MinSize: Size{Width: 480}, MaxSize: Size{Width: 480}, Text: "Το προφίλ του " + name + " έμεινε ΞΕΚΛΕΙΔΩΤΟ στον δίσκο (π.χ. από διακοπή ρεύματος ή κόλλημα).\n\n" +
				"«Κλείδωμα ξανά»: κρατά και τις αλλαγές, αλλά θέλει τον κωδικό.\n\n" +
				"«Σβήσε το ξεκλείδωτο υπόλοιπο»: σβήνεται οριστικά (7 περάσματα), χωρίς κωδικό. Ό,τι άλλαξε από το τελευταίο κλείδωμα (νέο ιστορικό, κωδικοί, συνδέσεις) ΧΑΝΕΤΑΙ· το κλειδωμένο προφίλ μένει όπως ήταν.\n\n" +
				"«Αργότερα»: δεν αλλάζει τίποτα· θα ξαναρωτηθείς."},
			pillRow(
				relock,
				dangerPill(PushButton{Text: "Σβήσε το ξεκλείδωτο υπόλοιπο του browser…", OnClicked: shred}),
				PushButton{AssignTo: &laterBtn, Text: "Αργότερα", OnClicked: pick(0)},
			),
		}}).Run(a.mw); err != nil {
		return 0
	}
	return choice
}

func (a *app) chromeRecoverWith(pw string) {
	v, name := a.vault, a.br().name
	a.runThen("Κλείδωμα του "+name+"…", func(ctx context.Context, prog core.Progress) (string, error) {
		id, err := v.key(pw)
		if err != nil {
			return "", err
		}
		if err := v.lock(ctx, id, prog); err != nil {
			return "", err
		}
		return quietPrefix + "Το " + name + " κλειδώθηκε.", nil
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
	if err := lockedShortcut(filepath.Join(desk, b.name+" (κλειδωμένο).lnk"), b); err != nil {
		a.fail(err)
		return
	}
	a.setStatus("Δημιουργήθηκε η συντόμευση «" + b.name + " (κλειδωμένο)» στην επιφάνεια εργασίας.")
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
		";$s.Description=" + q(b.name+" με κλειδωμένο προφίλ (Zzip)") + ";$s.Save()"
	sysDir, _ := windows.GetSystemDirectory()
	cmd := exec.Command(filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("Η συντόμευση %s δεν δημιουργήθηκε: %v %s", lnk, err, out)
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
		a.setStatus("Δεν υπάρχει κανονικό προφίλ " + b.name + " σε αυτόν τον λογαριασμό.")
		return
	}
	if isLocked(filepath.Join(ud, "lockfile")) {
		a.warn("Το κανονικό " + b.name + " είναι ανοιχτό. Κλείσ' το εντελώς (και από την περιοχή ειδοποιήσεων) και ξαναπάτα.")
		return
	}
	msg := "Θα σβηστούν ΟΡΙΣΤΙΚΑ από ΟΛΑ τα κανονικά προφίλ του " + b.name + ":\n\n" +
		"• οι αποθηκευμένοι κωδικοί\n• το ιστορικό\n• τα cookies και οι συνδέσεις των σελίδων (θα αποσυνδεθείς παντού)\n• η αυτόματη συμπλήρωση και οι αποθηκευμένες κάρτες\n• οι ανοιχτές καρτέλες και οι αποθηκευμένες σελίδες (cache)\n\n" +
		"Ρυθμίσεις, σελιδοδείκτες και επεκτάσεις μένουν. Το κλειδωμένο " + b.name + " του Zzip δεν επηρεάζεται.\n\n" +
		"Έκανες ΠΡΩΤΑ εξαγωγή και εισαγωγή των κωδικών στο κλειδωμένο " + b.name + ";\n" +
		"Αν το κανονικό προφίλ συγχρονίζεται (λογαριασμός Google/Microsoft/Brave), τα δεδομένα θα ξανακατέβουν: σβήσ' τα και από τον λογαριασμό ή βγες από τον συγχρονισμό.\n\nΣυνέχεια;"
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	a.run("Σβήσιμο από το κανονικό "+b.name+"…", func(ctx context.Context, prog core.Progress) (string, error) {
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
		msg := t.message("αρχεία με κωδικούς, ιστορικό και cookies από το κανονικό " + b.name)
		if len(t.Busy) > 0 {
			msg += "\n\nΚλείσε εντελώς το " + b.name + " (και από την περιοχή ειδοποιήσεων) και ξαναπροσπάθησε."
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
