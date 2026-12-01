// Zzip: Windows GUI for XChaCha20-Poly1305 encrypted, Zstandard-compressed archives.
package main

import (
	_ "chazip/dllsafe" // first: restrict DLL search path
	"errors"

	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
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

type app struct {
	mw                    *walk.MainWindow
	pageLock, pageUnlock  *walk.Composite
	pageText, pageScan    *walk.Composite
	pageShare, pageChrome *walk.Composite
	chromeHero            *uiPanel // the status hero of «Browsers»
	chromeHeroSpec        heroSpec
	chromeStepsHead       *uiPanel            // «ΒΗΜΑΤΑ · 1 από 3 έγινε»
	chromeSteps           [3]*walk.PushButton // the wizard's step rows
	chromeDone            int
	chromeSetup           *walk.Composite
	chromeLocked          *walk.Composite
	chromePw1, chromePw2  *walk.LineEdit
	chromePw              *walk.LineEdit
	vault                 chromeVault
	chrome                *chromeRun
	chromeOnly            bool
	keepPw                bool
	lockGen               int // bumped by panic / screen lock / sleep: late job results are discarded
	shuttingDown          bool
	updating              bool    // an update check/download is running
	nextUpdateCheck       float64 // clock time of the next automatic check // Windows is shutting down: lock everything and exit // the next successful job keeps the unlock password (contents list)
	panicking             bool
	panicOn               bool // the Πανικός button is shown (panic key enabled)
	// «Ελαχιστοποίηση στο ρολόι» (traymin_windows.go): the window is hidden, only the
	// notification-area icon is left; trayTemp: that icon exists only for it.
	trayHidden              bool
	trayTemp                bool
	screenLocked            bool // the Windows screen is locked (no question may come up)
	sideFoot                *fx
	footHover               int
	senderOK                map[string]bool
	chromeOpenBtn           *walk.PushButton
	chromeSetupBtn          *walk.PushButton
	browserBox              *walk.ComboBox
	browserID               string // chrome, edge or brave (the «Chrome» page)
	chromeRecovering        bool
	pageAboutC              *walk.Composite
	pagePasswordsC          *walk.Composite
	pw                      pwUI
	vaultPw                 *core.PwVault // the unlocked password vault (nil = locked)
	licLbl                  *walk.Label
	buyBtn, licKeyBtn       *walk.PushButton
	lic                     licStatus
	trial                   time.Time
	idNew, idLocked, idOpen *walk.Composite
	idLbl, shareFilesLbl    *walk.Label
	cbShred, cbShred2       *walk.CheckBox
	idName, idPw1, idPw2    *walk.LineEdit
	idPw                    *walk.LineEdit
	lbContacts              *walk.ListBox
	cbTextTo                *walk.ComboBox
	txtHint, txtFrom        *walk.Label
	textTo                  []core.Contact // contacts behind cbTextTo items 1…
	identity                *core.Identity
	identityPw              string
	hdr, arcPanel           *uiPanel            // the page header; the locked-file banner
	hdrRow, arcBox          *walk.Composite     //
	hdrActs                 [16]*walk.Composite // the header pills of each page
	hdrWide                 int                 // the header row's layout: 1 one row, 2 two rows
	hdrFitting              bool                // headerFit is running: its own relayout must not reenter it
	hdrActsOn               *walk.Composite     // the pills whose maximum width is set, and to what
	hdrActsMax              int
	hdrMinute               int
	headerLast              headerFrame // what the logo last painted: it is repainted only when this changes
	arcSpec                 bannerSpec
	fontScale               float64
	pageSwitch              bool     // showPage is running: it owns the window's suspended flag
	modals                  []func() // dialogs waiting for a turn of the message loop (queueModal)
	modalOpen               bool     // one of them is open now
	navHover                int
	lbScan                  *walk.ListBox
	scanLbl, sessionLbl     *walk.Label
	pwS                     *walk.LineEdit
	chkDelete               *walk.CheckBox
	sessionBar              *walk.Composite
	findings                []finding // what the «Έλεγχος» list shows (the last scan, or a folder's listing)
	scanFindings            []finding // the last «Έλεγχος» scan only: the dashboard counts and «Κλείδωσέ τα» use these
	folderRoot              string    // the list shows every file of this folder (lockWholeFolder); "" = the scan
	listingFolder           bool
	notified                map[string]bool
	scanning, scannedOnce   bool
	sessions                []*openSession
	entries                 []core.Entry
	tray                    *walk.NotifyIcon
	quitting                bool
	lastWatch, lastScan     float64
	lastInbox               float64
	txtIn, txtOut           *walk.TextEdit
	pwT                     *walk.LineEdit
	lbFiles, lbContents     *walk.ListBox
	pw1, pw2, pwX, arcPath  *walk.LineEdit
	strength, status        *walk.Label
	busyWidgets             []*walk.PushButton
	cancelBtn               *walk.PushButton
	files                   []string
	fileKeys                map[string]struct{} // lowercased a.files: addPath without a scan
	fileKeysN               int                 // len(a.files) when fileKeys was built
	fileLabel               map[string]string   // path -> list line («[φάκελος]  …»): one os.Stat each
	clouds                  []cloudTarget
	cbDest                  *walk.ComboBox
	cancel                  context.CancelFunc
	sess                    workSession     // «Συνεδρία εργασίας» (session_windows.go)
	sessHint                *walk.Label     // «Ξεκλείδωμα»: the session is tried first
	keepPwCB                *walk.CheckBox  // «Κράτα τον στη συνεδρία»
	pageMyFilesC            *walk.Composite // «Τα αρχεία μου»
	exitReady               bool            // everything is locked: the window may close now
	autoOpen                string          // archive just opened: a single document in it opens at once

	// animated widgets and their state
	header, segment, progress, meter           *fx
	page                                       int
	segPos, shackle, spin, flash, prog, meterV anim
	tone                                       int
	marquee, busy                              bool
	clock                                      float64
	fTitle, fSub, fSeg, fBtn                   *walk.Font
	fRegular, fSemi                            *walk.Font // the body fonts setFontScale set on the tree
}

// The long messages of this file, each one literal so each is one catalogue key.
const (
	stillRunningMsg = `Η ενημέρωση ολοκληρώθηκε, αλλά η προηγούμενη έκδοση του Zzip εκτελείται ακόμη, γι' αυτό η νέα δεν άνοιξε.

Κλείσε το Zzip που εκτελείται: δεξί κλικ στο εικονίδιό του δίπλα από το ρολόι → «Έξοδος». Αν δεν φαίνεται πουθενά, κάνε επανεκκίνηση του υπολογιστή.

Μετά άνοιξε κανονικά το Zzip: η νέα έκδοση είναι ήδη εγκατεστημένη.`

	cloudOriginalWarn = `Προσοχή: το «%s» βρίσκεται ήδη μέσα στο %s, άρα έχει ήδη ανέβει ΑΚΡΥΠΤΟΓΡΑΦΗΤΟ στο cloud.

Μετά τη δημιουργία του .zzip, σβήσε τα πρωτότυπα από το %s και άδειασε τον κάδο του στο web.

Συνέχεια;`
)

// destChoices lists where a new archive can be saved: a folder picked each time, or a cloud folder.
func (a *app) destChoices() []string {
	out := []string{T("Φάκελο που θα διαλέγω κάθε φορά…")}
	for _, c := range a.clouds {
		out = append(out, "Cloud: "+c.Name+"   ("+c.Dir()+")")
	}
	return out
}

// driveLetters lists D:\ … Z:\ — the drives cloud detection looks at. A letter that is
// a mapped network drive whose server is gone answers no query at all, and a stat on it
// blocks in the kernel for its own timeout (30 s and more). Two or three of them used
// to mean a minute of startup with no window on screen at all, which looks exactly like
// «το Zzip δεν ανοίγει». So every letter is probed with a 300 ms deadline, all of them
// at once, and the dead ones are simply left out: at worst 300 ms for the whole set.
func driveLetters() []string {
	const probe = 300 * time.Millisecond
	type res struct {
		d  string
		ok bool
	}
	ch := make(chan res, 'Z'-'D'+1)
	n := 0
	for c := 'D'; c <= 'Z'; c++ {
		d := string(c) + `:\`
		n++
		go func() {
			live, ok := withTimeout("drive probe", probe, func() bool { return isDir(d) })
			ch <- res{d, live && ok}
		}()
	}
	var out []string
	for ; n > 0; n-- {
		if r := <-ch; r.ok {
			out = append(out, r.d)
		}
	}
	sort.Strings(out) // the answers come back in any order
	return out
}

func main() {
	// First, before anything can show a word: the saved choice, else the Windows UI
	// language, else English (i18n.go). The elevated helpers and the native host below
	// speak to the user too, so this cannot wait for the window.
	setLang(initLang(getSetting("Lang")))
	if isNativeHostCall() { // started by the browser for autofill: no window, no single instance
		runNativeHost()
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "--wipe-disk" { // elevated helper (UAC): no window
		os.Exit(runWipeDiskHelper(os.Args[2:]))
	}
	if len(os.Args) >= 2 && os.Args[1] == core.ScheduleArg { // Task Scheduler / «Εκτέλεση τώρα»: no window
		os.Exit(runScheduledClean(os.Args[2:]))
	}
	if len(os.Args) >= 2 && os.Args[1] == core.BackupArg { // Task Scheduler: «Αντίγραφα ασφαλείας», no window
		os.Exit(runBackupHeadless(os.Args[2:]))
	}
	if len(os.Args) == 2 && os.Args[1] == "--unregister-quiet" { // used by the uninstaller
		removeScheduleTask()
		removeBackupTask()
		unregisterAssociation()
		unregisterContextMenu()
		binMenuRemove()
		setRunAtLogin(false)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--register-quiet" { // the installer, after every install or update
		cleanStaleRegistrations()
		chromeURLHandlerUpgrade()
		reregisterAfterUpdate()
		reregisterBinMenu()
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--unregister" {
		unregisterAssociation()
		unregisterContextMenu()
		boolSetting("ContextMenu", false)
		walk.MsgBox(nil, appName, T("Αφαιρέθηκαν το διπλό κλικ στα .zzip, καθώς και τα «Κλείδωμα με Zzip» και «Οριστική διαγραφή (Zzip)» από το δεξί κλικ."), walk.MsgBoxIconInformation)
		return
	}
	justUpdated := len(os.Args) > 1 && os.Args[1] == "--updated"
	if justUpdated {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	// inbox messages are never taken from the command line, only from the inbox
	os.Args = append(os.Args[:1:1], dropControlArgs(os.Args[1:])...)
	// a link from the http/https handler: one URL after --single-argument (or the
	// earlier three-argument form); anything else after --chrome-url is ignored
	chromeID, chromeURL, chromeCmd, chromeOK := chromeURLArgs(os.Args[1:], windows.UTF16PtrToString(windows.GetCommandLine()), validBrowserID)
	if chromeCmd && !chromeOK {
		return
	}
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--add" {
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "--shred" { // Explorer: «Οριστική διαγραφή (Zzip)»
		var req []string
		for _, p := range args[1:] {
			req = append(req, shredRequest+p)
		}
		args = req
		os.Args = append([]string{os.Args[0]}, req...)
	}
	if req, ok := emptyBinArgs(args); ok { // the Recycle Bin's right-click: «--empty-bin»
		args = req
		os.Args = append([]string{os.Args[0]}, req...)
	}
	claimed := claimSingleInstance()
	for i := 0; !claimed && justUpdated && i < 60; i++ {
		time.Sleep(250 * time.Millisecond) // the old version is still closing
		claimed = claimSingleInstance()
	}
	if !claimed {
		// never run two copies: the running Zzip takes over (files, or a Chrome request)
		switch {
		case len(args) > 0 && args[0] == "--chrome":
			id := "chrome"
			if len(args) > 1 {
				id = browserByID(args[1]).id
			}
			sendToRunning([]string{chromeRequest + id})
		case chromeCmd: // a link clicked while Zzip already runs
			sendToRunning([]string{chromeURLMessage(chromeID, chromeURL)})
		case len(args) > 0 && strings.HasPrefix(args[0], "--"):
			sendToRunning(nil)
		default:
			sendToRunning(args)
		}
		if justUpdated {
			// 15 s of waiting and the previous copy is STILL there (hung, or a window
			// with Zzip's title in another session). Exiting without a word here is
			// exactly what «το Zzip δεν ανοίγει μετά την ενημέρωση» looks like, so say
			// what happened and what to do about it.
			walk.MsgBox(nil, appName, T(stillRunningMsg), walk.MsgBoxIconWarning)
		}
		return
	}
	promoteCrashLog() // a crash report the previous run left (crashlog_windows.go)
	prevCrash := startCrashLog()
	if len(os.Args) > 1 && os.Args[1] == "--add" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	a := &app{notified: map[string]bool{}, senderOK: map[string]bool{}, vault: chromeVault{dir: vaultDir()}}
	startHidden := len(os.Args) == 2 && os.Args[1] == "--tray"
	startPasswords := len(os.Args) == 2 && os.Args[1] == "--passwords" // started by the browser extension
	if startHidden || startPasswords {
		os.Args = os.Args[:1]
	}
	a.browserID = browserByID(getSetting("Browser")).id
	if len(os.Args) >= 2 && os.Args[1] == "--chrome" {
		a.chromeOnly = true
		if len(os.Args) > 2 {
			a.browserID = browserByID(os.Args[2]).id
		}
		os.Args = os.Args[:1]
	}
	var startURL chromePending
	if chromeCmd { // Zzip started by a clicked link
		a.chromeOnly = true
		a.browserID = browserByID(chromeID).id
		startURL = chromePending{id: a.browserID, url: chromeURL}
		os.Args = os.Args[:1]
	}
	chromeUnlockPassword(a.sessionPassword)
	a.vault = chromeVault{dir: vaultDirFor(a.browserID)}
	a.clouds = detectClouds(os.Getenv, driveLetters())
	cloudHint := T("Βρέθηκαν: ")
	for i, c := range a.clouds {
		if i > 0 {
			cloudHint += ", "
		}
		cloudHint += c.Name
	}
	if len(a.clouds) == 0 {
		cloudHint = T("Δεν βρέθηκε OneDrive, Google Drive ή Dropbox σε αυτό το PC.")
	} else {
		cloudHint += T(" · ανεβαίνει ήδη κρυπτογραφημένο.")
	}
	a.fTitle = mustFont(fontSemibold, 20, 0)
	a.fSub = mustFont(fontRegular, 10, 0)
	a.fSeg = mustFont(fontSemibold, 10, 0)
	a.fBtn = mustFont(fontSemibold, 11, 0)
	section := Font{Family: fontSemibold, PointSize: 11}
	body := Font{Family: fontRegular, PointSize: 10}
	muted := gdiColor(cMuted)

	a.header = &fx{sig: func() any { return a.headerFrame() }, render: func(w, h int, s float64) *canvas {
		return renderHeader(w, h, lockState{t: a.clock, shackle: a.shackle.v, spin: a.spin.v, flash: a.flash.v, tone: a.tone}, s)
	}, text: func(c *walk.Canvas, b walk.Rectangle, s float64) {
		x := int(72 * s)
		white := walk.RGB(255, 255, 255)
		c.DrawTextPixels(appName, a.fTitle, white, walk.Rectangle{X: x, Y: 0, Width: b.Width - x, Height: b.Height}, walk.TextLeft|walk.TextSingleLine|walk.TextVCenter)
	}}
	navRow := 46.0
	a.segment = &fx{render: func(w, h int, s float64) *canvas {
		icons := make([]int, len(navOrder))
		for i, p := range navOrder {
			icons[i] = navIcons[p]
		}
		return renderNav(w, h, len(navOrder), navRow*s, a.segPos.v, a.navHover, a.segment.hover.v, icons, s)
	}, text: func(c *walk.Canvas, b walk.Rectangle, s float64) {
		rh := int(navRow * s)
		for i, p := range navOrder {
			sel := clamp01(1 - abs(a.segPos.v-float64(i)))
			col := gdiColor(mix(cSideText, rgb(255, 255, 255), sel))
			c.DrawTextPixels(T(pageNames[p]), a.fSeg, col, walk.Rectangle{X: int(58 * s), Y: i * rh, Width: b.Width - int(64*s), Height: rh}, walk.TextLeft|walk.TextVCenter|walk.TextSingleLine|walk.TextEndEllipsis)
		}
	}}
	a.segment.onTap = func() {
		var pt win.POINT
		win.GetCursorPos(&pt)
		win.ScreenToClient(a.segment.cw.Handle(), &pt)
		row := int(float64(pt.Y) / (navRow * float64(a.segment.cw.DPI()) / 96))
		if row >= 0 && row < len(navOrder) {
			a.showPage(navOrder[row])
		}
	}
	a.panicOn = settingOn("PanicKey", false)
	a.footHover = -1
	a.sideFoot = &fx{render: func(w, h int, s float64) *canvas {
		return renderSideFooter(w, h, a.sessionActive(), a.panicOn, a.footHover, a.sideFoot.hover.v, s)
	}, text: func(c *walk.Canvas, b walk.Rectangle, s float64) {
		L := footerLayout(b.Width, s)
		light, red := gdiColor(cSideText), walk.RGB(0xF7, 0xC1, 0xC1)
		box := func(r frect) walk.Rectangle {
			return walk.Rectangle{X: int(r.x), Y: int(r.y), Width: int(r.w), Height: int(r.h)}
		}
		{
			r := box(L[footSession])
			r.X += int(40 * s)
			r.Width -= int(44 * s)
			title, sub := a.sessionFooterText()
			a.sess.sub = sub
			top, bottom := r, r
			top.Height = r.Height / 2
			top.Y += int(2 * s)
			bottom.Y += r.Height / 2
			bottom.Height = r.Height/2 - int(2*s)
			c.DrawTextPixels(title, a.fSeg, light, top, walk.TextLeft|walk.TextVCenter|walk.TextSingleLine|walk.TextEndEllipsis)
			c.DrawTextPixels(sub, a.fSub, gdiColor(mix(cSideText, cSide, 0.2)), bottom, walk.TextLeft|walk.TextVCenter|walk.TextSingleLine|walk.TextEndEllipsis)
		}
		if a.panicOn {
			r := box(L[footPanic])
			r.X += int(40 * s)
			r.Width -= int(44 * s)
			c.DrawTextPixels(Tf("Πανικός  %s", strings.ReplaceAll(panicHotkeyText, " ", "")), a.fSeg, red, r, walk.TextLeft|walk.TextVCenter|walk.TextSingleLine|walk.TextEndEllipsis)
		}
		r := box(L[footSettings])
		r.X += int(40 * s)
		r.Width -= int(44 * s)
		c.DrawTextPixels(T("Ρυθμίσεις"), a.fSeg, light, r, walk.TextLeft|walk.TextVCenter|walk.TextSingleLine)
		for k, t := range map[int]string{footSmaller: "A−", footReset: "A", footBigger: "A+"} {
			c.DrawTextPixels(t, a.fSeg, walk.RGB(255, 255, 255), box(L[k]), walk.TextCenter|walk.TextVCenter|walk.TextSingleLine)
		}
		{
			r := box(L[footAbout])
			r.X += int(26 * s)
			r.Width -= int(28 * s)
			col := gdiColor(mix(cSideText, cSide, 0.25))
			if a.footHover == footAbout {
				col = gdiColor(cSideText)
			}
			c.DrawTextPixels(Tf("Σχετικά · έκδοση %s", appVersion), a.fSub, col, r, walk.TextLeft|walk.TextVCenter|walk.TextSingleLine|walk.TextEndEllipsis)
		}
	}}
	a.sideFoot.onTap = func() {
		switch a.footItemAtCursor() {
		case footSession:
			a.showSessionDialog()
		case footPanic:
			if a.panicOn {
				a.panicLock()
			}
		case footSettings:
			a.showSettings()
		case footAbout:
			a.showPage(pageAbout)
		case footSmaller:
			a.setFontScale(a.fontScale - 0.15)
		case footReset:
			a.setFontScale(1)
		case footBigger:
			a.setFontScale(a.fontScale + 0.15)
		}
	}
	a.progress = &fx{render: func(w, h int, s float64) *canvas {
		return renderProgress(w, h, a.prog.v, a.marquee, a.clock, a.tone, cBg, s)
	}}
	a.meter = &fx{render: func(w, h int, s float64) *canvas {
		return renderStrength(w, h, a.meterV.v, cCard, s)
	}}

	var btnAddF, btnAddD, btnRemove, btnClear, btnGen, btnCopy, btnPick, btnList, btnLockGo, btnUnlockGo *walk.PushButton
	a.hdr = newPanel(func(w int, sc, fs float64) *uiScene {
		return uiHeaderScene(plainLabel(T(pageNames[a.page])), T(pageSubs[a.page]), time.Now(), w, sc, fs, uiM())
	}, func() string { return plainLabel(T(pageNames[a.page])) + ". " + T(pageSubs[a.page]) })
	a.arcPanel = newPanel(func(w int, sc, fs float64) *uiScene {
		return uiBannerScene(a.arcSpec, w, sc, fs, uiM())
	}, func() string { return a.arcSpec.Name + ". " + a.arcSpec.Meta + ". " + a.arcSpec.State })
	uiInstall()
	var showC, showX *walk.CheckBox
	cw := func(f *fx, minH int, extra ...func(*CustomWidget)) CustomWidget {
		// PaintBuffered: the frame is built off screen and blitted in one go. Without
		// it walk erases the widget to the background colour and only then draws the
		// frame over it, which is seen as a flicker on every repaint.
		c := CustomWidget{AssignTo: &f.cw, PaintPixels: f.paint, InvalidatesOnResize: true, PaintMode: PaintBuffered,
			MinSize: Size{Height: minH}, MaxSize: Size{Height: minH}}
		for _, e := range extra {
			e(&c)
		}
		return c
	}

	err := MainWindow{
		AssignTo:    &a.mw,
		Title:       windowTitle,
		MinSize:     Size{Width: 860, Height: 720},
		Size:        Size{Width: 980, Height: 800},
		Background:  bgBrush{Color: gdiColor(cBg)},
		Font:        body,
		Layout:      HBox{MarginsZero: true, Spacing: 0, Alignment: AlignHNearVNear},
		OnDropFiles: a.handlePaths,
		Children: []Widget{
			Composite{ // sidebar
				Background: bgBrush{Color: gdiColor(cSide)},
				MinSize:    Size{Width: 230},
				MaxSize:    Size{Width: 230},
				Layout:     VBox{Margins: Margins{Left: 0, Top: 8, Right: 0, Bottom: 8}, Spacing: 6},
				Children: []Widget{
					cw(a.header, 76),
					VSpacer{Size: 4},
					cw(a.segment, int(navRow)*len(navOrder)),
					VSpacer{},
					cw(a.sideFoot, footerHeight),
				},
			},
			Composite{ // content
				Layout: VBox{Margins: Margins{Left: 22, Top: 22, Right: 22, Bottom: 12}, Spacing: 10, Alignment: AlignHNearVNear},
				Children: []Widget{
					a.headerRow([]Widget{
						Composite{AssignTo: &a.hdrActs[0], Visible: false, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
							PushButton{Text: T("Κρυφή θυρίδα (δύο κωδικοί)…"), OnClicked: a.createHidden},
						}},
						Composite{AssignTo: &a.hdrActs[1], Visible: false, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
							PushButton{Text: T("Τα αρχεία μου…"), OnClicked: func() { a.showPage(pageMyFiles) }},
							PushButton{Text: T("Φωτογραφίες && φάκελοι…"), OnClicked: func() { a.showPage(pageLockedFolders) }},
						}},
						Composite{AssignTo: &a.hdrActs[2], Visible: false, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
							PushButton{Text: T("Ασφαλές μήνυμα…"), OnClicked: func() { a.openSecureMsg("", "") }}, // securemsgui_windows.go
						}},
						Composite{AssignTo: &a.hdrActs[pageChrome], Visible: false, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: a.chromeHeaderActions()},
					}),
					uiPageBox(&a.pageLock,
						uiCardBox(nil,
							secLabel(T("Αρχεία και φάκελοι")),
							Label{Text: T("Σύρε τα μέσα στο παράθυρο ή πρόσθεσέ τα με τα κουμπιά."), TextColor: muted},
							ListBox{AssignTo: &a.lbFiles, MultiSelection: true, MinSize: Size{Height: 96}},
							pillRow(
								PushButton{AssignTo: &btnAddF, Text: T("+ Αρχεία"), OnClicked: a.addFiles},
								PushButton{AssignTo: &btnAddD, Text: T("+ Φάκελος"), OnClicked: a.addFolder},
								PushButton{AssignTo: &btnRemove, Text: T("Αφαίρεση"), OnClicked: a.removeSelected},
								PushButton{AssignTo: &btnClear, Text: T("Καθαρισμός"), OnClicked: func() { a.files = nil; a.refresh() }},
							),
						),
						uiCardBox(nil,
							secLabel(Tf("Κωδικός · τουλάχιστον %d χαρακτήρες", core.MinPasswordLen)),
							Composite{
								Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 8},
								Children: []Widget{
									LineEdit{AssignTo: &a.pw1, PasswordMode: true, CueBanner: T("Κωδικός"), OnTextChanged: a.updateStrength},
									PushButton{AssignTo: &btnGen, Text: T("Τυχαίος κωδικός"), OnClicked: func() { a.generate(showC) }},
									LineEdit{AssignTo: &a.pw2, PasswordMode: true, CueBanner: T("Ξανά ο κωδικός"), OnTextChanged: a.updateStrength},
									PushButton{AssignTo: &btnCopy, Text: T("Αντιγραφή"), OnClicked: a.copyPassword},
								},
							},
							cw(a.meter, 6),
							Composite{
								Layout: HBox{MarginsZero: true},
								Children: []Widget{
									Label{AssignTo: &a.strength, TextColor: muted},
									HSpacer{},
									CheckBox{AssignTo: &showC, Text: T("Εμφάνιση"), OnCheckedChanged: func() {
										a.pw1.SetPasswordMode(!showC.Checked())
										a.pw2.SetPasswordMode(!showC.Checked())
									}},
								},
							},
						),
						uiCardBox(nil,
							secLabel(T("Αποθήκευση")),
							ComboBox{AssignTo: &a.cbDest, Model: a.destChoices(), CurrentIndex: 0, OnCurrentIndexChanged: a.saveDestChoice},
							Label{Text: cloudHint, TextColor: muted},
							CheckBox{AssignTo: &a.cbShred, Text: shredLabel, Checked: settingOn("Shred", false), OnCheckedChanged: func() { a.syncShred(a.cbShred) }},
							Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
								HSpacer{},
								primary(PushButton{AssignTo: &btnLockGo, Text: T("Κλείδωμα αρχείων  →"), OnClicked: a.create}),
							}},
						),
					),
					uiPageBox(&a.pageUnlock,
						Composite{
							AssignTo: &a.arcBox,
							Visible:  false,
							Layout:   VBox{MarginsZero: true},
							Children: []Widget{a.arcPanel.widget()},
						},
						uiCardBox(nil,
							secLabel(T("Αρχείο .zzip")),
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									LineEdit{AssignTo: &a.arcPath, ReadOnly: true, CueBanner: T("Διάλεξε ή σύρε εδώ ένα αρχείο .zzip")},
									PushButton{AssignTo: &btnPick, Text: T("Επιλογή…"), OnClicked: a.pickArchive},
								},
							},
							secLabel(T("Κωδικός")),
							LineEdit{AssignTo: &a.pwX, PasswordMode: true, CueBanner: T("Ο κωδικός του αρχείου")},
							Composite{
								Layout: Flow{MarginsZero: true, Spacing: 16},
								Children: []Widget{
									CheckBox{AssignTo: &showX, Text: T("Εμφάνιση"), OnCheckedChanged: func() { a.pwX.SetPasswordMode(!showX.Checked()) }},
									CheckBox{AssignTo: &a.keepPwCB, Text: T("Κράτα τον στη συνεδρία")},
								},
							},
							Label{AssignTo: &a.sessHint, TextColor: walk.RGB(0x16, 0x65, 0x34)},
						),
						uiCardBox(nil,
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									secLabel(T("Περιεχόμενα")),
									HSpacer{},
									PushButton{AssignTo: &btnList, Text: T("Προβολή περιεχομένων"), OnClicked: a.list},
								},
							},
							Label{Text: T("Διπλό κλικ σε ένα αρχείο το ανοίγει (Word, Excel, PDF…). Όταν το κλείσεις, ξανακλειδώνεται μόνο του."), TextColor: muted},
							ListBox{AssignTo: &a.lbContents, OnItemActivated: func() {
								if i := a.lbContents.CurrentIndex(); i >= 0 && i < len(a.entries) && !a.entries[i].IsDir {
									a.openEntry(a.entries[i].Name)
								}
							}},
							Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
								HSpacer{},
								primary(PushButton{AssignTo: &btnUnlockGo, Text: T("Ξεκλείδωμα σε φάκελο…"), OnClicked: a.extract}),
							}},
						),
					),
					Composite{
						AssignTo:   &a.pageText,
						Visible:    false,
						Background: bgBrush{Color: gdiColor(cCard)},
						Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
						Children: []Widget{
							secLabel(T("Μήνυμα ή κλειδωμένο κείμενο")),
							Label{Text: T("Γράψε το μήνυμα για να το κλειδώσεις, ή επικόλλησε ένα κλειδωμένο μήνυμα Zzip για να το διαβάσεις."), TextColor: muted},
							TextEdit{AssignTo: &a.txtIn, VScroll: true, MinSize: Size{Height: 120}},
							secLabel(T("Για")),
							ComboBox{AssignTo: &a.cbTextTo, OnCurrentIndexChanged: a.textToChanged},
							Label{AssignTo: &a.txtHint, TextColor: muted},
							LineEdit{AssignTo: &a.pwT, PasswordMode: true, CueBanner: T("Κωδικός · τουλάχιστον 20 χαρακτήρες")},
							Composite{
								Layout: Flow{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									primary(PushButton{Text: T("Κλείδωμα μηνύματος"), OnClicked: a.lockText}),
									PushButton{Text: T("Ξεκλείδωμα μηνύματος"), OnClicked: a.unlockText},

									PushButton{Text: T("Αντιγραφή αποτελέσματος"), OnClicked: func() {
										// not into Win+V history / cloud clipboard; cleared after 2 minutes
										if err := secureCopy(a.mw, a.txtOut.Text(), 2*time.Minute); err != nil {
											a.fail(err)
											return
										}
										a.setStatus(T("Αντιγράφηκε (χωρίς ιστορικό Win+V/cloud). Το πρόχειρο καθαρίζει σε 2 λεπτά."))
									}},
								},
							},
							Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
								secLabel(T("Αποτέλεσμα")),
								HSpacer{},
								Label{AssignTo: &a.txtFrom, Font: section},
							}},
							TextEdit{AssignTo: &a.txtOut, ReadOnly: true, VScroll: true, MinSize: Size{Height: 120}},
						},
					},
					a.scanPage(section, muted),
					a.sharePage(section, muted),
					a.chromePage(section, muted),
					a.passwordsPage(section, muted),
					a.cloudVaultPage(section, muted),
					a.lockedFoldersPage(section, muted),
					a.myFilesPage(section, muted),
					a.recycleBinPage(section, muted),
					a.backupPage(section, muted),
					a.aboutPage(section, muted),
					a.overviewPage(),
					Composite{
						AssignTo:   &a.sessionBar,
						Visible:    false,
						Background: bgBrush{Color: walk.RGB(0xFE, 0xF3, 0xD6)},
						Layout:     HBox{Margins: Margins{Left: 14, Top: 6, Right: 8, Bottom: 6}, Spacing: 8},
						Children: []Widget{
							Label{AssignTo: &a.sessionLbl, TextColor: walk.RGB(0x8A, 0x4B, 0x08)},
							HSpacer{},
							primary(PushButton{Text: T("Τελείωσα — κλείδωσέ τα"), OnClicked: a.finishAll}),
						},
					},
					cw(a.progress, 8),
					Composite{
						Layout: HBox{MarginsZero: true},
						Children: []Widget{
							Label{AssignTo: &a.status, Text: T("Έτοιμο."), TextColor: muted, EllipsisMode: EllipsisEnd, MinSize: Size{Width: 300}, MaxSize: Size{Width: 520}},
							HSpacer{},
							PushButton{AssignTo: &a.cancelBtn, Text: T("Ακύρωση"), Enabled: false, MaxSize: Size{Width: 100}},
						},
					},
					VSpacer{StretchFactor: 100},
				},
			},
		},
	}.Create()
	if err != nil {
		walk.MsgBox(nil, appName, Tf("Σφάλμα εκκίνησης: %s", errText(err)), walk.MsgBoxIconError)
		return
	}
	a.cancelBtn.Clicked().Attach(func() {
		if a.cancel != nil {
			a.cancel()
		}
	})
	if icon, err := walk.NewIconFromResourceId(2); err == nil {
		a.mw.SetIcon(icon)
	}
	a.segment.hookMouse()
	a.sideFoot.hookMouse()
	for _, f := range []*fx{a.header, a.segment, a.sideFoot, a.progress, a.meter} {
		f.hookFrame()
	}
	a.dashHook()
	a.busyWidgets = []*walk.PushButton{btnAddF, btnAddD, btnRemove, btnClear, btnGen, btnCopy, btnPick, btnList, btnLockGo, btnUnlockGo}
	uiCardify(a.mw)
	uiThemeRoot(a.mw.Handle())
	a.updateStrength()
	a.loadDestChoice()
	a.refreshIdentity()
	a.trial = trialStart()
	a.refreshLicense()
	a.setFontScale(settingFloat("FontScale", 1))
	a.sessionInit()
	a.newFilesLoad() // «νέα αρχεία στον φάκελο εξαγωγής» an earlier session end left
	// a recovered panic in a background job (safeGo) ends the session at once: nothing
	// stays unlocked because of a bug
	setEmergencyHook(func(job string) {
		a.mw.Synchronize(func() { a.lockEverything(lockOpts{reason: endEmergency, why: T("σφάλμα στο Zzip")}) })
	})
	// backstop for a minimize that did not come through SC_MINIMIZE (Win+Down, the
	// taskbar, another program): the iconified window goes to the clock as well.
	a.mw.SizeChanged().Attach(func() {
		if !a.exitReady && !a.trayHidden && win.IsIconic(a.mw.Handle()) {
			a.minimizeToTray()
		}
	})
	a.mw.Activating().Attach(func() { // the window opened again after a quiet session end
		if a.sess.newFilesArmed {
			a.mw.Synchronize(a.newFilesWhenOpen) // after the activation, when no dialog is up
		}
	})
	a.showPage(pageOverview) // the start page
	// The startup steps run on the NEXT turn of the message loop (Synchronize), not
	// here: Starting() fires while the creation of the main window is still on the
	// stack, and every dialog among these steps pumps a nested message loop, which
	// delivers WM_SIZE into the layout code before the first layout has settled — the
	// shape of the 2.6.0 startup crash. The dialogs themselves go through queueModal,
	// which shows one per turn of the loop instead of six nested in each other.
	a.mw.Starting().Attach(func() {
		if startHidden { // «--tray»: hidden before anything else, so it is not seen at all
			a.mw.Hide()
			setUIHidden(true)
		}
		a.mw.Synchronize(func() {
			wipeBrowserDirsLater(wipeBrowserDirsNow()) // PDF viewer browser folders left by a crash
			go wipeLibreOfficeLeftovers()              // protected LibreOffice profiles left by a crash
			startupPrivacy()                           // WER exclusion, traces of copies opened earlier (deepclean_windows.go)
			werRestore()                               // viewer WER exclusions a crash left (wer_windows.go)
			if left := leftoverOpenFiles(a.trackedPath); len(left) > 0 {
				a.queueModal(func() { a.leftoverOpenDialog(left) }) // never opens Explorer on the unlocked copies
			}
			a.queueModal(func() { showCrashNotice(prevCrash) })
			cleanStaleRegistrations()         // registrations whose exe is gone (moved, deleted portable copy)
			chromeURLHandlerUpgrade()         // an http/https handler of the old form: --single-argument
			a.queueModal(a.warnWeakExeFolder) // Zzip.exe where every user may write: warned once
			// the registrations Zzip re-asserts at every start. On the first run they
			// wait for «Ρυθμίσεις» to close, because what the user chooses there is
			// what gets registered (the association is left to that dialog alone).
			reassert := func(assoc bool) {
				if assoc && getSetting("Assoc") == "yes" && !associationOK() && mayRegister(nil, "") {
					registerAssociation() // the exe was moved: follow it (never to a portable copy unasked)
				}
				if settingOn("ContextMenu", true) && !contextMenuOK() && mayRegister(nil, "") {
					registerContextMenu()
				}
				// undo any tampering with the Run key (a portable copy never takes it over)
				if !settingOn("RunAtLogin", false) {
					setRunAtLogin(false)
				} else if mayRegister(nil, "") {
					setRunAtLogin(true)
				}
			}
			if getSetting("FirstRun") == "" {
				a.queueModal(a.showSettings)
				a.queueModal(func() { reassert(false) })
			} else {
				reassert(true)
			}
			a.setupTray()
			if settingOn("ScanStart", true) || startHidden {
				a.startScan(false)
			}
			a.queueModal(a.chromeRecover) // asks what to do with a profile a crash left unlocked
			themeTitleBar(a.mw.Handle())
			a.watchShutdown()
			go core.CleanupStaleWipeFillers() // filler left by a free-space wipe that was cut off
			a.wipePartialLeftovers()          // half-written extraction folders an earlier run left
			a.startAutofill()
			a.afterUpdateStartup(justUpdated)
			if a.chromeOnly {
				a.showPage(pageChrome)
				a.chromePw.SetFocus()
				if startURL.url != "" {
					a.chromeOpenURL(startURL.id, startURL.url)
				}
			}
			if startPasswords {
				a.showPage(pagePasswords)
			}
			a.refreshSessionUI()
			if !startHidden && !a.chromeOnly && !startPasswords && settingOn("SessionAsk", true) {
				a.queueModal(a.showSessionDialog) // «Συνεδρία: ζήτα τον κωδικό όταν ανοίγει το Zzip»
			}
			if !startHidden {
				a.queueModal(a.pendingNotice)    // what an earlier run could not lock (once)
				a.queueModal(a.newFilesWhenOpen) // new files an earlier session end found (asks what to do)
			}
		})
	})
	a.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if a.exitReady { // everything was locked by lockEverything: really close
			if a.tray != nil {
				a.tray.Dispose()
			}
			return
		}
		a.pwLock() // closing (or hiding) the window always locks the passwords
		clearOurClipboard(a.mw)
		*canceled = true
		if a.panicking {
			return // a session end is running: it closes Zzip itself if needed
		}
		explicit := a.quitting || a.shuttingDown // tray «Έξοδος», update, Windows shutting down
		a.quitting = false
		if closeToTray(settingOn("CloseToTray", false), explicit) && a.tray != nil {
			a.mw.Hide() // the user chose «Ελαχιστοποίηση στην περιοχή ειδοποιήσεων»
			setUIHidden(true)
			a.tray.ShowInfo(appName, trayStillRunning)
			return
		}
		// closing the window IS exit: everything is locked, with no question
		a.exitAndLock()
	})
	// the timer also drives the safety watchers (idle lock, re-locking files and the
	// browser, updates): it always runs
	(&animator{mw: a.mw, tick: a.tick, idle: uiHidden.Load}).run()
	if settingOn("PanicKey", false) {
		a.startPanicKey()
	}
	a.startSecureMsgHotkey() // «Ασφαλές μήνυμα», Ctrl+Alt+M by default
	a.startHoneyWatch()      // «Παγίδες»: honeyui_windows.go
	// never a switch left over: only paths and the messages made from --shred/--empty-bin
	if paths := startupPaths(os.Args[1:]); len(paths) > 0 {
		a.handlePaths(paths)
	}
	a.mw.Run()
}

// windowTitle shows the version first: «Zzip 2.4.0 — …».
var windowTitle = mainWindowTitle(appVersion)

// quietPrefix marks a job result that goes to the status line without a popup.
const quietPrefix = "\x00"

const pageShare = 4

// navOrder: page index for each sidebar row. Nine rows fit the 720 px minimum
// height; «Σχετικά» is in the sidebar footer (the version line).
var navOrder = []int{pageOverview, 0, 1, pageShare, pageCloud, pagePasswords, pageChrome, 2, 3}
var navIcons = map[int]int{pageOverview: iconOverview, 0: iconLock, 1: iconUnlock, 2: iconMail, 3: iconSearch, pageShare: iconPeople, pageChrome: iconGlobe, pagePasswords: iconKey, pageCloud: iconCloud}

func navRowOf(page int) int {
	if page == pageMyFiles {
		page = 1 // shown under «Ξεκλείδωμα»
	}
	if page == pageLockedFolders {
		page = pageCloud // shown under «Φάκελος cloud»
	}
	if page == pageRecycleBin || page == pageBackup {
		page = 3 // shown under «Έλεγχος & διαγραφή»
	}
	for i, p := range navOrder {
		if p == page {
			return i
		}
	}
	return -1 // not in the sidebar («Σχετικά»): no row highlighted
}

// refreshTextTo fills «Για»: a password, or each contact of the unlocked identity.
func (a *app) refreshTextTo() {
	keep := a.cbTextTo.CurrentIndex()
	items := []string{T("Με κωδικό")}
	a.textTo = nil
	if a.identity != nil {
		for _, c := range a.identity.Contacts {
			name := c.Name + " · " + core.ShortTag(c.Pub)
			if c.Verified {
				name += " · " + T("επαληθευμένη")
			}
			items = append(items, name)
			a.textTo = append(a.textTo, c)
		}
	}
	a.cbTextTo.SetModel(items)
	if keep < 0 || keep >= len(items) {
		keep = 0
	}
	a.cbTextTo.SetCurrentIndex(keep)
	a.textToChanged()
}

func (a *app) textToChanged() {
	pw := a.cbTextTo.CurrentIndex() <= 0
	a.pwT.SetVisible(pw)
	switch {
	case !pw:
		a.txtHint.SetText(T("Χωρίς κωδικό: το ανοίγει μόνο η επαφή (κι εσύ), και βλέπει ότι το έγραψες εσύ."))
	case a.identity == nil:
		a.txtHint.SetText(T("Τον κωδικό τον λες από άλλο κανάλι. Χωρίς κωδικό: ξεκλείδωσε την ταυτότητά σου στην «Κοινή χρήση»."))
	case len(a.textTo) == 0:
		a.txtHint.SetText(T("Τον κωδικό τον λες από άλλο κανάλι. Χωρίς κωδικό: πρόσθεσε επαφές στην «Κοινή χρήση»."))
	default:
		a.txtHint.SetText(T("Τον κωδικό τον λες από άλλο κανάλι, ποτέ στο ίδιο email. Ή διάλεξε επαφή."))
	}
}

func (a *app) lockText() {
	if !a.requirePro() {
		return
	}
	msg := a.txtIn.Text()
	if strings.TrimSpace(msg) == "" {
		a.warn(T("Γράψε πρώτα το μήνυμα."))
		return
	}
	a.txtFrom.SetText("")
	if i := a.cbTextTo.CurrentIndex(); i > 0 && i <= len(a.textTo) {
		c, me := a.textTo[i-1], a.identity
		if me == nil {
			a.warn(T("Ξεκλείδωσε πρώτα την ταυτότητά σου στην «Κοινή χρήση»."))
			return
		}
		if !c.Verified && walk.MsgBox(a.mw, appName, Tf("Δεν έχετε συγκρίνει ακόμα τον «αριθμό ασφαλείας» με %s.\r\n\r\nΑν κάποιος είχε βάλει ψεύτικο κλειδί στη θέση του, θα διάβαζε το μήνυμα. Να κλειδωθεί παρ' όλα αυτά;", c.Name), walk.MsgBoxYesNo|walk.MsgBoxIconWarning) != walk.DlgCmdYes {
			return
		}
		a.run(Tf("Κλείδωμα μηνύματος για %s…", c.Name), func(ctx context.Context, prog core.Progress) (string, error) {
			out, err := core.EncryptTextTo(msg, [][]byte{c.Pub}, me)
			if err != nil {
				return "", err
			}
			a.mw.Synchronize(func() { a.txtOut.SetText(out) })
			msg := Tf("Κλειδώθηκε για %s. Πάτα «Αντιγραφή αποτελέσματος» και επικόλλησέ το στο email.", c.Name)
			if !core.SharedPQ([]core.Contact{c}) {
				msg += "\n\n" + T("Η επαφή έχει παλιά πρόσκληση· το μήνυμα κλειδώνεται χωρίς κβαντική προστασία. Ζήτα της νέα πρόσκληση.")
			}
			return msg, nil
		})
		return
	}
	pw := a.pwT.Text()
	if !a.strongEnough(pw) {
		return
	}
	a.run(T("Κλείδωμα μηνύματος…"), func(ctx context.Context, prog core.Progress) (string, error) {
		out, err := core.EncryptText(msg, pw, core.MaxParams)
		if err != nil {
			return "", err
		}
		a.mw.Synchronize(func() { a.txtOut.SetText(out) })
		return T("Το μήνυμα κλειδώθηκε. Πάτα «Αντιγραφή αποτελέσματος» και επικόλλησέ το στο email."), nil
	})
}

func (a *app) unlockText() {
	in := a.txtIn.Text()
	a.txtFrom.SetText("")
	show := func(out string) {
		a.mw.Synchronize(func() { a.txtOut.SetText(strings.ReplaceAll(strings.ReplaceAll(out, "\r\n", "\n"), "\n", "\r\n")) })
	}
	if core.TextIsShared(in) {
		me := a.identity
		if me == nil {
			a.warn(T("Το μήνυμα κλειδώθηκε για εσένα με την ταυτότητά σου. Ξεκλείδωσέ τη στην «Κοινή χρήση» και ξαναπάτα."))
			return
		}
		a.run(T("Ξεκλείδωμα μηνύματος…"), func(ctx context.Context, prog core.Progress) (string, error) {
			out, signer, err := core.DecryptTextShared(in)
			if err != nil {
				return "", err
			}
			if mc, ok, err := core.MsgFromText(out); ok { // an «Ασφαλές μήνυμα» for contacts
				if err != nil {
					return "", err
				}
				a.mw.Synchronize(func() { a.showMsgViewer(mc, msgSigner(me, signer)) })
				return T("Το ασφαλές μήνυμα άνοιξε σε δικό του παράθυρο."), nil
			}
			from, col := Tf("Από: άγνωστο κλειδί (%s)", core.ShortTag(signer)), walk.RGB(0xB4, 0x23, 0x18)
			switch c := me.ContactFor(signer); {
			case string(signer) == string(me.SignPublic()):
				from, col = T("Από: εσένα"), gdiColor(cMuted)
			case c != nil && c.Verified:
				from, col = Tf("Από: %s · υπογραφή έγκυρη · επαληθευμένη", c.Name), walk.RGB(0x0F, 0x6E, 0x56)
			case c != nil:
				from, col = Tf("Από: %s · υπογραφή έγκυρη · μη επαληθευμένη", c.Name), walk.RGB(0x85, 0x4F, 0x0B)
			}
			show(out)
			a.mw.Synchronize(func() {
				a.txtFrom.SetTextColor(col)
				a.txtFrom.SetText(from)
			})
			return T("Το μήνυμα ξεκλειδώθηκε."), nil
		})
		return
	}
	pw := a.pwT.Text()
	if pw == "" {
		a.cbTextTo.SetCurrentIndex(0)
		a.textToChanged()
		a.warn(T("Γράψε τον κωδικό."))
		return
	}
	a.run(T("Ξεκλείδωμα μηνύματος…"), func(ctx context.Context, prog core.Progress) (string, error) {
		out, err := core.DecryptText(in, pw)
		if err != nil {
			return "", err
		}
		show(out)
		return T("Το μήνυμα ξεκλειδώθηκε."), nil
	})
}

func abs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

// headerFrame is everything renderHeader (the logo at the top of the sidebar) draws
// from. The logo is repainted only when this changes: tick runs 40 times a second, and
// repainting a widget that draws the same pixels again is what made the logo flicker
// all the time on real Windows.
type headerFrame struct {
	shackle, spin, flash, t float64
	tone                    int
}

// headerFrame reads the logo's state, with the parts renderHeader ignores left out:
// the clock only moves the spinner, and the flash is drawn only with a tone.
func (a *app) headerFrame() headerFrame {
	f := headerFrame{shackle: a.shackle.v, tone: a.tone}
	if a.spin.v > 0.01 {
		f.spin, f.t = a.spin.v, a.clock
	}
	if f.tone != 0 {
		f.flash = a.flash.v
	}
	return f
}

// tick advances every animation and repaints only what moved.
func (a *app) tick(dt, t float64) {
	a.clock = t
	uiFlush()
	if m := time.Now().Minute(); m != a.hdrMinute && a.hdr != nil { // the date line
		a.hdrMinute = m
		a.hdr.relayout()
	}
	if t-a.lastInbox > 0.5 {
		a.lastInbox = t
		if paths, show := readInbox(); show {
			a.restoreFromTray()
			if len(paths) > 0 {
				a.handlePaths(paths)
			}
		}
	}
	if t-a.lastWatch > 2 {
		a.lastWatch = t
		a.watchSessions()
		a.watchChrome()
		a.idleLock()
		a.sessionTick()
		a.updateTick(t)
	}
	a.pwTotpTick(false)
	if a.sess.askPlan && a.sessionActive() {
		// «Πόσο να μείνει ξεκλείδωτη η συνεδρία;»: at the first good moment after the
		// password, not two seconds later (sessiondur_windows.go)
		left, _ := sessionPlanLeft(a.sess.plan, time.Now(), systemIdle())
		a.sessionAskTick(left)
	}
	if !a.mw.Visible() {
		return // hidden in the tray: no drawing
	}
	a.dashTick(t)
	if a.segment.underCursor() {
		var pt win.POINT
		win.GetCursorPos(&pt)
		win.ScreenToClient(a.segment.cw.Handle(), &pt)
		if r := int(float64(pt.Y) / (46 * float64(a.segment.cw.DPI()) / 96)); r != a.navHover {
			a.navHover = r
			a.segment.cw.Invalidate()
		}
	}
	if it := a.footItemAtCursor(); it != a.footHover {
		a.footHover = it
		a.sideFoot.cw.Invalidate()
	}
	for _, f := range []*fx{a.segment, a.sideFoot} {
		h := 0.0
		if f.enabled() && f.underCursor() {
			h = 1
		}
		f.hover.set(h)
		moved := f.hover.step(dt, 10)
		moved = f.press.step(dt, 25) || moved
		if moved && f.cw.Visible() {
			f.cw.Invalidate()
		}
	}
	if a.segPos.step(dt, 12) {
		a.segment.cw.Invalidate()
	}
	if a.flash.target > 0 && !a.flash.step(dt, 4) {
		a.flash.set(0) // flash up, then fade out
	} else if a.flash.target == 0 {
		a.flash.step(dt, 1.2)
	}
	a.shackle.step(dt, 6)
	a.spin.step(dt, 6)
	if f := a.headerFrame(); f != a.headerLast { // the logo: only when it really moved
		a.headerLast = f
		a.header.cw.Invalidate()
	}
	if a.prog.step(dt, 8) || a.marquee || (a.busy && a.prog.v > 0 && a.prog.v < 1) {
		a.progress.cw.Invalidate()
	}
	if a.meterV.step(dt, 9) {
		a.meter.cw.Invalidate()
	}
}

// showPage makes page i the one on screen. The whole switch — 14 SetVisible calls, the
// header row and the refresh of the page that appears — happens with the window
// suspended, so the content area is laid out and repainted once instead of ~14 times
// (2.6.2 flickered on every click of the sidebar). walk's suspended flag is a bool and
// not a counter, so only the outermost call owns it.
func (a *app) showPage(i int) {
	if !a.pageSwitch {
		a.pageSwitch = true
		a.mw.SetSuspended(true)
		defer func() {
			a.mw.SetSuspended(false) // one layout and one repaint for the whole switch
			a.pageSwitch = false
			// last, and only once the layout above has run: headerFit measures the
			// pills against the width the content area has WITH the new page shown.
			// Called before that (2.6.2 did, halfway through the switch) it measured
			// them against the old page's width and the header jumped on every click.
			a.headerFit()
		}()
	}
	a.page = i
	a.pwCaptureGuard() // the passwords page, unlocked: out of screen capture
	if r := navRowOf(i); r >= 0 {
		if a.segPos.v < 0 {
			a.segPos.jump(float64(r))
		}
		a.segPos.set(float64(r))
	} else {
		a.segPos.jump(-2) // above the first row: nothing highlighted
	}
	a.hdrRow.SetVisible(i != pageOverview)
	for p, c := range a.hdrActs {
		if c != nil {
			c.SetVisible(p == i)
		}
	}
	a.hdr.relayout()
	dash.page.SetVisible(i == pageOverview)
	if i == pageOverview {
		a.dashShown()
	}
	if i == pageShare {
		a.refreshIdentity()
	}
	if !a.busy {
		a.shackle.set(float64(i % 2))
	}
	a.pageLock.SetVisible(i == 0)
	a.pageUnlock.SetVisible(i == 1)
	a.pageText.SetVisible(i == 2)
	if i == 2 {
		a.refreshTextTo()
	}
	a.pageScan.SetVisible(i == 3)
	a.pageShare.SetVisible(i == pageShare)
	a.pageChrome.SetVisible(i == pageChrome)
	a.pageAboutC.SetVisible(i == pageAbout)
	a.pagePasswordsC.SetVisible(i == pagePasswords)
	a.showCloudPage(i == pageCloud)
	a.showLockedFoldersPage(i == pageLockedFolders)
	a.pageMyFilesC.SetVisible(i == pageMyFiles)
	if i == pageMyFiles {
		a.myFilesShown()
	}
	a.showRecycleBinPage(i == pageRecycleBin)
	a.showBackupPage(i == pageBackup)
	if i == pagePasswords {
		a.refreshPasswords()
	}
	if i == pageAbout {
		a.refreshLicense()
	}
	if i == pageChrome {
		a.refreshChrome()
	}
	a.segment.cw.Invalidate()
}

// queueModal asks for f (a dialog, or a step that must follow one) to run on a turn of
// the message loop of its own. Every modal dialog runs a nested Win32 message loop, so
// six of them opened one after the other from the same handler are six nested loops on
// the stack, each delivering sizing and painting messages into code that the one below
// it is in the middle of. Queued, each one runs with nothing of Zzip's own above it.
func (a *app) queueModal(f func()) {
	if f == nil {
		return
	}
	a.modals = append(a.modals, f)
	a.pumpModals()
}

// pumpModals posts the next queued dialog, unless one is still open.
func (a *app) pumpModals() {
	if a.modalOpen || len(a.modals) == 0 || a.mw == nil || a.mw.IsDisposed() {
		return
	}
	f := a.modals[0]
	a.modals = a.modals[1:]
	a.modalOpen = true
	a.mw.Synchronize(func() {
		defer func() {
			a.modalOpen = false
			a.pumpModals() // the next one, again on a turn of its own
		}()
		safely(f) // a dialog that panics never costs the ones behind it
	})
}

// chromeRequest in the inbox: a second launch from a «<browser> (κλειδωμένο)» shortcut.
const chromeRequest = "::chrome:"

func (a *app) handlePaths(paths []string) {
	paths = a.takeBinRequest(paths) // the Recycle Bin's «Οριστικό άδειασμα με Zzip»
	paths, shred := splitShredRequests(paths)
	if len(shred) > 0 {
		a.queueShred(shred) // one question for the whole selection, never without it
	}
	if len(paths) == 0 {
		return
	}
	if len(paths) == 1 && a.chromeHandleRequest(paths[0]) {
		return
	}
	if len(paths) == 1 && strings.HasPrefix(paths[0], chromeRequest) {
		a.selectBrowser(browserByID(strings.TrimPrefix(paths[0], chromeRequest)).id)
		a.showPage(pageChrome)
		a.chromePw.SetFocus()
		return
	}
	if len(paths) == 1 && strings.EqualFold(filepath.Ext(paths[0]), ext) {
		a.openArchiveWithSession(paths[0]) // with a session: opens without asking
		return
	}
	if len(paths) > bigAddPaths { // «Κλείδωμα με Zzip» on a whole folder: never on this thread
		if !a.idle() {
			return
		}
		a.addPathsJob(paths)
		return
	}
	for _, p := range paths {
		a.addPath(p)
	}
	a.showPage(0)
	a.refresh()
}

// bigAddPaths: more paths than this at once are added off the UI thread (addPathsJob).
const bigAddPaths = 2000

// addPathsJob adds a very large selection without freezing the window: Explorer hands
// over every file of a folder («Κλείδωμα με Zzip» on a folder with 50 000 files), and
// until 2.6.2 the duplicate check and the os.Stat of every path ran on the UI thread —
// 46 s with no progress and no way out. Here they run in the background, the status
// line shows how far they got and «Ακύρωση» stops them (what was already read stays).
func (a *app) addPathsJob(paths []string) {
	a.showPage(0)
	have := append([]string(nil), a.files...)
	var add, labels []string
	a.runThen(T("Προσθήκη στη λίστα…"), func(ctx context.Context, prog core.Progress) (string, error) {
		seen := make(map[string]struct{}, len(have)+len(paths))
		for _, f := range have {
			seen[strings.ToLower(f)] = struct{}{}
		}
		stopped := false
		for i, p := range paths {
			if i%256 == 0 {
				if ctx.Err() != nil {
					stopped = true
					break
				}
				prog(int64(i), int64(len(paths)))
			}
			k := strings.ToLower(p)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			add = append(add, p)
			labels = append(labels, fileListLabel(p)) // the os.Stat for «[φάκελος]», cached
		}
		if stopped {
			return quietPrefix + Tf("Σταμάτησε: διαβάστηκαν %d από %s.", len(add), Tn(len(paths), "%d στοιχείο", "%d στοιχεία")), nil
		}
		return quietPrefix + Tn(len(paths), "Διαβάστηκε %d στοιχείο.", "Διαβάστηκαν %d στοιχεία."), nil
	}, func() {
		for i, p := range add {
			if a.addPath(p) {
				a.fileLabel[p] = labels[i]
			}
		}
		a.refresh()
	})
}

// addPath puts p in the list unless it is already there (case-insensitively). The
// lowercased paths are kept in a map beside the slice: the scan this used to do made
// adding n paths O(n²) — 20 000 paths froze the window for 9 s. true = it was added.
func (a *app) addPath(p string) bool {
	a.fileKeysSync()
	k := strings.ToLower(p)
	if _, dup := a.fileKeys[k]; dup {
		return false
	}
	a.fileKeys[k] = struct{}{}
	a.files = append(a.files, p)
	a.fileKeysN = len(a.files)
	return true
}

// fileKeysSync rebuilds the key and label maps whenever they no longer describe
// a.files: other pages replace the list (clearing it after locking, the hidden-part
// page), and they know nothing about the maps.
func (a *app) fileKeysSync() {
	if a.fileKeys != nil && a.fileKeysN == len(a.files) {
		return
	}
	a.fileKeys = make(map[string]struct{}, len(a.files)+8)
	keep := make(map[string]string, len(a.files)+8)
	for _, f := range a.files {
		a.fileKeys[strings.ToLower(f)] = struct{}{}
		if l, ok := a.fileLabel[f]; ok {
			keep[f] = l // the labels of paths that are gone are dropped with the rest
		}
	}
	a.fileLabel = keep
	a.fileKeysN = len(a.files)
}

// fileListLabel is one line of the «Κλείδωμα» list: folders are marked.
func fileListLabel(f string) string {
	if st, err := os.Stat(f); err == nil && st.IsDir() {
		return T("[φάκελος]") + "  " + f
	}
	return f
}

func (a *app) refresh() {
	a.fileKeysSync()
	items := make([]string, len(a.files))
	for i, f := range a.files {
		l, ok := a.fileLabel[f]
		if !ok {
			l = fileListLabel(f)
			a.fileLabel[f] = l
		}
		items[i] = l
	}
	a.lbFiles.SetModel(items)
	if a.shareFilesLbl != nil {
		a.shareFilesLbl.SetText(Tf("Αρχεία προς μοίρασμα: %d (τα ίδια με την καρτέλα «Κλείδωμα»).", len(a.files)))
	}
	a.setStatus(Tn(len(a.files), "%d στοιχείο στη λίστα.", "%d στοιχεία στη λίστα."))
}

func (a *app) addFiles() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Επιλογή αρχείων"), Filter: T("Όλα τα αρχεία (*.*)|*.*")}
	if ok, _ := dlg.ShowOpenMultiple(a.mw); ok {
		for _, f := range dlg.FilePaths {
			a.addPath(f)
		}
		a.refresh()
	}
}

func (a *app) addFolder() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Επιλογή φακέλου")}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); ok {
		a.addPath(dlg.FilePath)
		a.refresh()
	}
}

func (a *app) removeSelected() {
	sel := a.lbFiles.SelectedIndexes()
	if len(sel) == 0 {
		return
	}
	drop := map[int]bool{}
	for _, i := range sel {
		drop[i] = true
	}
	var keep []string
	for i, f := range a.files {
		if !drop[i] {
			keep = append(keep, f)
		}
	}
	a.files = keep
	a.refresh()
}

func (a *app) generate(show *walk.CheckBox) {
	p, err := core.GeneratePassword(20)
	if err != nil {
		a.fail(err)
		return
	}
	a.pw1.SetText(p)
	a.pw2.SetText(p)
	show.SetChecked(true)
	a.updateStrength()
	a.setStatus(T("Νέος τυχαίος κωδικός 20 χαρακτήρων. Πάτα «Αντιγραφή» και φύλαξέ τον στο password manager."))
}

func (a *app) copyPassword() {
	if a.pw1.Text() == "" {
		return
	}
	if err := secureCopy(a.mw, a.pw1.Text(), 30*time.Second); err != nil {
		a.fail(err)
		return
	}
	a.setStatus(T("Αντιγράφηκε (δεν μπαίνει στο ιστορικό Win+V/cloud). Το πρόχειρο καθαρίζει σε 30 δευτερόλεπτα."))
}

func (a *app) updateStrength() {
	p1, p2 := a.pw1.Text(), a.pw2.Text()
	n := core.PasswordLen(p1)
	switch {
	case n == 0:
		a.strength.SetText(T("Γράψε κωδικό ή πάτα «Τυχαίος»."))
	case n < core.MinPasswordLen:
		a.strength.SetText(Tf("Πολύ μικρός: %d/%d χαρακτήρες", n, core.MinPasswordLen))
	case p2 != "" && p1 != p2:
		a.strength.SetText(T("Οι δύο κωδικοί δεν ταιριάζουν"))
	default:
		bits := core.StrengthBits(p1)
		label := T("αδύναμος (θα απορριφθεί)")
		switch {
		case bits >= 100:
			label = T("πολύ ισχυρός")
		case bits >= 75:
			label = T("ισχυρός")
		case bits >= core.MinStrengthBits:
			label = T("αποδεκτός")
		}
		match := ""
		if p1 == p2 {
			match = " · " + T("ταιριάζουν")
		}
		a.strength.SetText(Tf("%d χαρακτήρες · ~%.0f bit · %s%s", n, bits, label, match))
	}
	v := 0.0
	if n > 0 {
		v = math.Min(core.StrengthBits(p1)/110, 1)
		if n < core.MinPasswordLen {
			v = math.Min(v, 0.24)
		}
	}
	if a.meter != nil {
		a.meterV.set(v)
	}
}

func (a *app) create() {
	if !a.requirePro() {
		return
	}
	if len(a.files) == 0 {
		a.warn(T("Πρόσθεσε πρώτα αρχεία ή φακέλους."))
		return
	}
	p1, p2 := a.pw1.Text(), a.pw2.Text()
	if !a.strongEnough(p1) {
		return
	}
	if p1 != p2 {
		a.warn(T("Ο κωδικός και η επιβεβαίωση δεν ταιριάζουν."))
		return
	}
	for _, f := range a.files {
		if c, ok := insideCloud(f, a.clouds); ok {
			msg := Tf(cloudOriginalWarn, filepath.Base(f), c.Name, c.Name)
			if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning) != walk.DlgCmdYes {
				return
			}
			break
		}
	}
	if !a.confirmShred(a.files) {
		return
	}
	if i := a.cbDest.CurrentIndex(); i > 0 && i <= len(a.clouds) {
		c := a.clouds[i-1]
		if err := os.MkdirAll(c.Dir(), 0o755); err != nil {
			a.fail(err)
			return
		}
		// Neutral name: the archive's name is visible in the cloud, its contents are not.
		name := "backup-" + time.Now().Format("2006-01-02-1504")
		out := filepath.Join(c.Dir(), name+ext)
		for n := 2; ; n++ {
			if _, err := os.Stat(out); os.IsNotExist(err) {
				break
			}
			out = filepath.Join(c.Dir(), fmt.Sprintf("%s-%d%s", name, n, ext))
		}
		a.startCreate(out, append([]string{}, a.files...), p1, c.Name)
		return
	}
	base := strings.TrimSuffix(filepath.Base(a.files[0]), filepath.Ext(a.files[0]))
	if len(a.files) > 1 {
		base = T("Αρχείο")
	}
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT,
		Title:          T("Αποθήκευση κρυπτογραφημένου αρχείου"),
		Filter:         "Zzip (*.zzip)|*.zzip",
		FilePath:       base + ext,
		InitialDirPath: filepath.Dir(a.files[0]),
	}
	ok, _ := dlg.ShowSave(a.mw)
	if !ok {
		return
	}
	out := dlg.FilePath
	if !strings.EqualFold(filepath.Ext(out), ext) {
		out += ext
	}
	if _, err := os.Stat(out); err == nil {
		if walk.MsgBox(a.mw, appName, Tf("Το αρχείο υπάρχει ήδη. Αντικατάσταση;\n%s", out), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			return
		}
	}
	a.startCreate(out, append([]string{}, a.files...), p1, "")
}

func (a *app) startCreate(out string, files []string, pw, cloud string) {
	var skipped []string
	shred := a.cbShred.Checked()
	a.runThen(T("Παραγωγή κλειδιού (Argon2id, μερικά δευτερόλεπτα)…"), func(ctx context.Context, prog core.Progress) (string, error) {
		start := time.Now()
		res, err := core.Create(ctx, out, files, pw, lockParams(), prog)
		if err != nil {
			return "", err
		}
		actRecord(actLock, areaArchive)
		defer func() { skipped = res.Skipped }()
		st, _ := os.Stat(out)
		msg := Tf("Έτοιμο σε %s: %s (%s)", time.Since(start).Round(time.Second), filepath.Base(out), human(st.Size()))
		if shred {
			msg += a.shredAfter(ctx, out, pw, files, prog)
		}
		if cloud != "" {
			msg += "\n\n" + Tf("Αποθηκεύτηκε στο %s. Η εφαρμογή του %s θα το ανεβάσει μόλις υπάρχει σύνδεση.", cloud, cloud)
		}
		return msg, nil
	}, func() {
		if shred {
			a.files = nil // the originals are gone
			a.refresh()
			if !a.sess.freeSpaceAsked { // once per session, not per file
				a.sess.freeSpaceAsked = true
				if walk.MsgBox(a.mw, appName, freeSpaceNote, walk.MsgBoxYesNo|walk.MsgBoxIconInformation|walk.MsgBoxDefButton2) == walk.DlgCmdYes {
					a.showPage(3)
					a.wipeFreeSpace()
					return
				}
			}
		}
		if len(skipped) > 0 {
			list := strings.Join(skipped[:min(len(skipped), 10)], "\n")
			if len(skipped) > 10 {
				list += "\n" + Tn(len(skipped)-10, "… και άλλο %d", "… και άλλα %d")
			}
			walk.MsgBox(a.mw, appName, Tf("%s:\n\n%s", Tn(len(skipped),
				"Προσοχή: %d στοιχείο ΔΕΝ μπήκε στο αρχείο (συντόμευση ή χωρίς δικαίωμα ανάγνωσης)",
				"Προσοχή: %d στοιχεία ΔΕΝ μπήκαν στο αρχείο (συντομεύσεις ή χωρίς δικαίωμα ανάγνωσης)"), list), walk.MsgBoxIconWarning)
		}
		if walk.MsgBox(a.mw, appName, T("Άνοιγμα του φακέλου με το αρχείο;"), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
			exec.Command(explorerExe(), "/select,", out).Start()
		}
	})
}

func (a *app) saveDestChoice() {
	i := a.cbDest.CurrentIndex()
	if i > 0 && i <= len(a.clouds) {
		setSetting("Dest", a.clouds[i-1].Root)
	} else {
		setSetting("Dest", "")
	}
}

func (a *app) loadDestChoice() {
	want := getSetting("Dest")
	for i, c := range a.clouds {
		if want != "" && strings.EqualFold(c.Root, want) {
			a.cbDest.SetCurrentIndex(i + 1)
			return
		}
	}
}

func (a *app) pickArchive() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Άνοιγμα αρχείου Zzip"), Filter: T("Zzip (*.zzip)|*.zzip|Όλα τα αρχεία (*.*)|*.*")}
	for _, c := range a.clouds {
		if isDir(c.Dir()) {
			dlg.InitialDirPath = c.Dir()
			break
		}
	}
	if ok, _ := dlg.ShowOpen(a.mw); ok {
		a.openArchiveWithSession(dlg.FilePath)
	}
}

func (a *app) checkExtractInputs() (string, string, bool) {
	arc, pw := a.arcPath.Text(), a.pwX.Text()
	if arc == "" {
		a.warn(T("Διάλεξε πρώτα ένα αρχείο .zzip."))
		return "", "", false
	}
	if info, err := core.Inspect(arc); err == nil && info.Shared {
		if !a.needIdentity() {
			return "", "", false
		}
		okKey := arc + "|" + string(info.Signer)
		if !a.senderOK[okKey] {
			from := T("ΑΓΝΩΣΤΟ αποστολέα (δεν είναι στις επαφές σου)")
			icon := walk.MsgBoxIconWarning
			switch c := a.identity.ContactFor(info.Signer); {
			case string(info.Signer) == string(a.identity.SignPublic()):
				from, icon = T("εσένα"), walk.MsgBoxIconInformation
			case c != nil && c.Verified:
				from, icon = Tf("«%s» ✓ επαληθευμένη επαφή", c.Name), walk.MsgBoxIconInformation
			case c != nil:
				from = Tf("«%s» (ΜΗ επαληθευμένη επαφή)", c.Name)
			}
			kind := T("Κοινόχρηστο αρχείο")
			if info.PQ {
				kind = T("Κοινόχρηστο αρχείο (κβαντικά ανθεκτικό)")
			}
			msg := Tf("%s υπογεγραμμένο από %s.\n\nΠαραλήπτες (%d): %s.\n\nΗ υπογραφή ελέγχεται ολόκληρη κατά το άνοιγμα· αν το αρχείο αλλοιώθηκε, δεν θα ανοίξει.\n\nΣυνέχεια;",
				kind, from, len(info.Recipients),
				strings.Join(recipientNames(info.Recipients, a.identity.Public(), a.identity.Contacts), ", "))
			if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|icon) != walk.DlgCmdYes {
				return "", "", false
			}
			a.senderOK[okKey] = true
		}
		// opened with your identity, and ONLY if still signed by the sender just approved
		return arc, core.SignerKey(info.Signer), true
	}
	// «Συνεδρία εργασίας»: an empty box means "use the session" (sessionplan.go)
	i, known := a.sess.known[pathKey(arc)]
	switch chooseUnlock(pw, a.sessionLen(), known, a.sess.probed[pathKey(arc)]) {
	case useSession:
		if p, err := a.sess.kr.Copy(i); err == nil {
			return arc, p, true
		}
	case probeSession:
		a.probeArchive(arc, a.list) // silently, in the background; lists the contents on a hit
		return "", "", false
	}
	if pw == "" {
		a.warn(T("Γράψε τον κωδικό."))
		a.pwX.SetFocus()
		return "", "", false
	}
	return arc, pw, true
}

func (a *app) list() {
	arc, pw, ok := a.checkExtractInputs()
	if !ok {
		return
	}
	a.keepPw = true // so a file can be opened from the list without typing it again
	typed := a.pwX.Text() != ""
	keep := typed && a.keepPwCB.Checked() // «Κράτα τον στη συνεδρία»
	if !typed && a.sessionActive() {
		a.setArcState(arcTrying)
	}
	var single string // the one document in it, opened at once after a double-click
	a.runThen(T("Έλεγχος κωδικού και ανάγνωση περιεχομένων…"), func(ctx context.Context, prog core.Progress) (string, error) {
		if err := a.pwGate(ctx, typed); err != nil { // wait earned by wrong passwords (defense.go)
			return "", err
		}
		entries, err := core.List(arc, pw)
		a.pwResult(typed, err)
		if err != nil {
			wrong := errors.Is(err, core.ErrWrongPassword)
			if !typed && wrong { // the archive changed its password
				a.mw.Synchronize(func() { delete(a.sess.known, pathKey(arc)) })
			}
			a.mw.Synchronize(func() {
				if wrong {
					a.setArcState(arcWrongPw)
				}
			})
			return "", err
		}
		single = singleDocument(entries)
		if keep {
			a.mw.Synchronize(func() {
				if i, err := a.sessionAdd(pw); err == nil {
					a.sess.known[pathKey(arc)] = i
				} else {
					a.setStatus(Tf("Ο κωδικός δεν κρατήθηκε στη συνεδρία: %s", errText(err)))
				}
				a.keepPwCB.SetChecked(false)
			})
		}
		a.mw.Synchronize(func() { a.entries = entries })
		items := make([]string, 0, len(entries))
		var total int64
		for _, e := range entries {
			if e.IsDir {
				items = append(items, T("[φάκελος]")+"  "+e.Name)
			} else {
				items = append(items, fmt.Sprintf("%s   (%s)", e.Name, human(e.Size)))
				total += e.Size
			}
		}
		a.mw.Synchronize(func() { a.lbContents.SetModel(items) })
		return quietPrefix + Tf("Σωστός κωδικός · %s · %s αποσυμπιεσμένα", Tn(len(entries), "%d στοιχείο", "%d στοιχεία"), human(total)), nil
	}, func() {
		a.setArcState(arcUnlocked)
		if a.autoOpen != "" && strings.EqualFold(a.autoOpen, arc) && strings.EqualFold(a.arcPath.Text(), arc) {
			a.autoOpen = ""
			if single != "" { // a single document: straight into its viewer
				a.openEntry(single)
			}
		}
	})
}

func (a *app) extract() {
	arc, pw, ok := a.checkExtractInputs()
	if !ok {
		return
	}
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Πού να γίνει η αποσυμπίεση;"), InitialDirPath: localDefaultDir(filepath.Dir(arc), a.clouds)}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	name := strings.TrimSuffix(filepath.Base(arc), filepath.Ext(arc))
	dest := filepath.Join(dlg.FilePath, name)
	for i := 2; ; i++ {
		if _, err := os.Stat(dest); os.IsNotExist(err) {
			break
		}
		dest = filepath.Join(dlg.FilePath, fmt.Sprintf("%s (%d)", name, i))
	}
	if c, ok := insideCloud(dest, a.clouds); ok {
		msg := Tf("ΠΡΟΣΟΧΗ: ο φάκελος βρίσκεται μέσα στο %s.\n\nΤα ξεκλείδωτα αρχεία θα ανέβουν ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ στο cloud.\n\nΝα συνεχίσω; (Προτείνεται «Όχι» και επιλογή τοπικού φακέλου, π.χ. στα Έγγραφα)", c.Name)
		if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
	}
	gen := a.lockGen
	var tr *core.Tracker
	if a.trackingOn() { // relocked when the session ends
		tr = a.sess.tracker
	}
	foreign := sharedFromOther(arc, a.identity) // shared by someone else: mark its files
	var files []core.ExtractedFile
	typed := a.pwX.Text() != ""
	a.runThen(T("Παραγωγή κλειδιού και αποκρυπτογράφηση…"), func(ctx context.Context, prog core.Progress) (string, error) {
		id, _ := core.HeaderID(arc)
		var err error
		if err = a.pwGate(ctx, typed); err != nil {
			return "", err
		}
		files, err = core.ExtractList(ctx, arc, pw, dest, prog) // exactly what was written
		a.pwResult(typed, err)
		if err != nil {
			return "", err
		}
		// tracked at once, inside the job: the session end (and the exit) waits for this
		// job, so the files are in the relock journal before it relocks or Zzip exits
		var tracked string
		if tr != nil {
			tracked = trackExtracted(tr, files, dest, arc, id)
		}
		actRecord(actUnlock, areaArchive)
		copyMOTW(arc, dest)
		if foreign { // files from someone else's archive always get the Mark of the Web
			markTreeFromInternet(dest)
		}
		return Tf("Αποσυμπιέστηκε στο: %s", dest) + tracked, nil
	}, func() {
		a.pwX.SetText("")
		if gen == a.lockGen && hasImages(files) {
			a.sess.thumbs = true // Explorer may make thumbnails of them: cleaned at the session end
		}
		// Explorer is NOT opened on the folder: it would build thumbnails of the unlocked
		// pictures in its cache (the path is in the message above)
	})
}

// run executes job in the background with progress and cancel support.
func (a *app) run(msg string, job func(context.Context, core.Progress) (string, error)) {
	a.runThen(msg, job, nil)
}

// runThen is run with an optional step after a successful job.
func (a *app) runThen(msg string, job func(context.Context, core.Progress) (string, error), after func()) {
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.setBusy(true)
	a.setStatus(msg)
	a.tone, a.marquee = 0, true
	a.prog.jump(0)
	last := -1
	prog := func(done, total int64) {
		if total <= 0 {
			return
		}
		v := int(done * 1000 / total)
		if v == last {
			return
		}
		last = v
		a.mw.Synchronize(func() {
			a.marquee = false
			a.prog.set(float64(v) / 1000)
			a.status.SetText(Tf("Επεξεργασία… %s", strings.Replace(fmt.Sprintf("%.1f%%", float64(v)/10), ".", ",", 1)))
		})
	}
	// the session end waits for it (userJobs) and names it if it is the one blocking
	safeGoJob(&userJobs, jobDisplayName(msg), func() {
		finished := false
		defer func() {
			if !finished { // the job panicked (safeGo relocks everything): the UI is freed
				a.mw.Synchronize(func() {
					cancel()
					a.cancel = nil
					a.setBusy(false)
					a.marquee = false
				})
			}
		}()
		res, err := job(ctx, prog)
		finished = true
		a.mw.Synchronize(func() {
			cancel()
			a.cancel = nil
			a.setBusy(false)
			a.marquee = false
			if err != nil {
				a.keepPw = false
				a.tone = -1
				a.prog.set(1)
				a.flash.set(1)
				a.fail(err)
				a.prog.jump(0)
				a.tone = 0
				return
			}
			a.tone = 1
			a.prog.set(1)
			a.flash.set(1)
			if a.keepPw {
				a.keepPw = false
			} else {
				a.clearPasswordFields() // done: no password stays in the boxes
			}
			a.setStatus(strings.ReplaceAll(strings.TrimPrefix(res, quietPrefix), "\n\n", " "))
			if !strings.HasPrefix(res, quietPrefix) {
				walk.MsgBox(a.mw, appName, res, walk.MsgBoxIconInformation)
			}
			if after != nil {
				after()
			}
		})
	})
}

func (a *app) setBusy(b bool) {
	a.busy = b
	for _, w := range a.busyWidgets {
		w.SetEnabled(!b)
	}
	a.cancelBtn.SetEnabled(b)
	if b {
		a.spin.set(1)
		a.shackle.set(0.6)
	} else {
		a.spin.set(0)
		a.shackle.set(float64(a.page % 2))
	}
}

func (a *app) setStatus(s string) { a.status.SetText(s) }

// clearPasswordFields empties every password box, so nothing typed stays on screen
// (or can be revealed with «Εμφάνιση») after the operation that needed it.
func (a *app) clearPasswordFields() {
	for _, e := range []*walk.LineEdit{a.pw.unlockPw, a.pw.newPw1, a.pw.newPw2, a.pw1, a.pw2, a.pwX, a.pwS, a.pwT, a.idPw, a.idPw1, a.idPw2, a.chromePw, a.chromePw1, a.chromePw2} {
		if e != nil && e.Text() != "" {
			e.SetText("")
		}
	}
}

func (a *app) warn(s string) { walk.MsgBox(a.mw, appName, s, walk.MsgBoxIconWarning) }

func (a *app) fail(err error) {
	switch {
	case os.IsPermission(err):
		err = errors.New(Tf("Δεν υπάρχει άδεια πρόσβασης: %v", err))
	case os.IsNotExist(err):
		err = errors.New(Tf("Δεν βρέθηκε το αρχείο ή ο φάκελος: %v", err))
	}
	a.setStatus(Tf("Σφάλμα: %s", errText(err)))
	walk.MsgBox(a.mw, appName, errText(err), walk.MsgBoxIconError)
}

// localDefaultDir suggests where to extract: never inside a cloud-synced folder.
func localDefaultDir(near string, clouds []cloudTarget) string {
	if _, in := insideCloud(near, clouds); !in {
		return near
	}
	if home := os.Getenv("USERPROFILE"); home != "" {
		dl := filepath.Join(home, "Downloads")
		if _, in := insideCloud(dl, clouds); !in && isDir(dl) {
			return dl
		}
	}
	if home := os.Getenv("USERPROFILE"); home != "" {
		return home // your own profile folder, never the shared root of C:
	}
	return os.Getenv("SystemDrive") + `\`
}

func settingFloat(name string, def float64) float64 {
	var v float64
	if _, err := fmt.Sscanf(getSetting(name), "%g", &v); err == nil && v > 0 {
		return v
	}
	return def
}

// setFontScale makes all text bigger or smaller (100%–175%) and remembers it. It walks
// the whole widget tree and makes six fonts, so it does nothing at all when the scale
// is already v: «A+» at 175% used to make six more HFONTs (and relayout everything) on
// every click, against the 10 000 GDI objects a process gets.
func (a *app) setFontScale(v float64) {
	v = math.Max(1, math.Min(1.75, v))
	if v == a.fontScale && a.fTitle != nil && a.fRegular != nil {
		return
	}
	a.fontScale = v
	setSetting("FontScale", fmt.Sprintf("%.2f", v))
	size := func(pt float64) int { return int(math.Round(pt * v)) }
	// the fonts of the previous scale: disposed at the end, once every widget that
	// had one has been given its replacement (dashFonts does the same)
	old := []*walk.Font{a.fTitle, a.fSub, a.fSeg, a.fBtn, a.fRegular, a.fSemi}
	a.fTitle = mustFont(fontSemibold, size(20), 0)
	a.fSub = mustFont(fontRegular, size(9), 0)
	a.fSeg = mustFont(fontSemibold, size(10.5), 0)
	a.fBtn = mustFont(fontSemibold, size(11), 0)
	a.fRegular = mustFont(fontRegular, size(10), 0)
	a.fSemi = mustFont(fontSemibold, size(11), 0)
	regular, semi := a.fRegular, a.fSemi
	var visit func(w walk.Window)
	visit = func(w walk.Window) {
		if f := w.Font(); f != nil && strings.Contains(strings.ToLower(f.Family()), "semibold") {
			w.SetFont(semi)
		} else if f == nil || f.Family() != "Consolas" {
			w.SetFont(regular)
		}
		if c, ok := w.(walk.Container); ok {
			for i := 0; i < c.Children().Len(); i++ {
				visit(c.Children().At(i))
			}
		}
	}
	a.mw.SetSuspended(true)
	visit(a.mw)
	uiFontScale(v)
	a.mw.SetSuspended(false)
	for _, f := range []*fx{a.header, a.segment} {
		f.cw.Invalidate()
	}
	a.dashRelayout()
	for _, f := range old { // nothing points at them any more: back to GDI
		if f != nil {
			f.Dispose()
		}
	}
}

// redrawForLang repaints what the UI builds fresh on every draw, after the language
// changed. The declarative labels created once with the window keep their old text
// until Zzip starts again, which is what the dialog tells the user.
func (a *app) redrawForLang() {
	a.mw.SetSuspended(true)
	for _, f := range []*fx{a.header, a.segment} {
		if f != nil && f.cw != nil && !f.cw.IsDisposed() {
			f.bmpSig = nil // the cached bitmap holds the old language
			f.cw.Invalidate()
		}
	}
	a.mw.SetSuspended(false)
	a.dashRelayout()
	a.showPage(a.page)
}

// strongEnough refuses passwords that are long but guessable (words, keyboard walks…).
func (a *app) strongEnough(pw string) bool {
	if core.PasswordLen(pw) < core.MinPasswordLen {
		a.warn(errText(core.ErrShortPassword) + ".")
		return false
	}
	if core.StrengthBits(pw) < core.MinStrengthBits {
		a.warn(T("Ο κωδικός είναι μακρύς αλλά εύκολος να μαντευτεί (λέξεις, ονόματα, σειρές πλήκτρων ή επαναλήψεις).\n\nΠάτα «Τυχαίος κωδικός» ή πρόσθεσε τυχαίους χαρακτήρες."))
		return false
	}
	return true
}

// footItemAtCursor returns the sidebar footer item under the mouse (-1 if none).
func (a *app) footItemAtCursor() int {
	if a.sideFoot == nil || a.sideFoot.cw == nil || !a.sideFoot.underCursor() {
		return -1
	}
	var pt win.POINT
	win.GetCursorPos(&pt)
	win.ScreenToClient(a.sideFoot.cw.Handle(), &pt)
	s := float64(a.sideFoot.cw.DPI()) / 96
	for k, r := range footerLayout(a.sideFoot.cw.ClientBoundsPixels().Width, s) {
		if (k != footPanic || a.panicOn) && r.has(float64(pt.X), float64(pt.Y)) {
			return k
		}
	}
	return -1
}

// lockParams are the Argon2id settings for a new password archive; with the setting
// «Όλα τα νέα αρχεία με κωδικό σε μορφή κρυφής θυρίδας» every one is in the deniable
// format (decoy only), so no one can tell which archives have a hidden part.
func lockParams() core.Params {
	p := core.MaxParams
	p.Deniable = settingOn("DeniableAll", false)
	return p
}
