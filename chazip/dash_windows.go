package main

// «Επισκόπηση»: the first page. One custom-drawn widget in a ScrollView: the shapes
// come from dashlayout.go as a bitmap, the texts are drawn over it with GDI. What it
// shows is read from what Zzip already knows (dashInputs); nothing new is written
// except the activity counts (activity_windows.go) and the «Αργότερα» dates.

import (
	"os/exec"
	"reflect"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

const (
	pageOverview   = 11
	snoozeSetting  = "DashSnooze"
	dashRefreshSec = 2.0
)

var dash struct {
	page *walk.Composite
	sv   *walk.ScrollView
	cw   *walk.CustomWidget

	m       *textMeasure
	view    dashView
	scene   *dashScene
	bmp     *walk.Bitmap
	hover   string
	click   clickGate // mouse-down and mouse-up on the same item, same layout
	rng     int
	sn      snoozes
	fonts   [dfCount]*walk.Font
	fontsFS float64
	last    float64 // clock time of the last refresh
	shown   bool

	// what the scene in hand was built for, and the height forced on the widget, so
	// that a size event that changes none of them writes nothing (see dashOnResize)
	builtW, builtDPI int
	builtFS          float64
	setH             int
	laying           bool // dashRelayout is running: its own layout must not reenter it

	// password health, counts only, from the last time the vault was open (memory)
	pwKnown                   bool
	pwTotal, pwWeak, pwReused int
	pwPwned                   int
	// automatic update checks in this run
	updOK, updFailed bool
	// the score cards: the drive and browser shown, «Πώς υπολογίζεται» open
	selDrive, selBrowser string
	howOpen              bool
}

func (a *app) overviewPage() Composite {
	dash.m = newTextMeasure()
	dash.sn = parseSnoozes(getSetting(snoozeSetting))
	return Composite{
		AssignTo: &dash.page,
		Visible:  false,
		Layout:   VBox{MarginsZero: true},
		Children: []Widget{ScrollView{
			AssignTo:        &dash.sv,
			HorizontalFixed: true,
			Background:      bgBrush{Color: gdiColor(cBg)},
			Layout:          VBox{MarginsZero: true},
			Children: []Widget{CustomWidget{
				AssignTo:            &dash.cw,
				PaintPixels:         a.dashPaint,
				InvalidatesOnResize: true,
				PaintMode:           PaintBuffered, // one off-screen frame: no erase-then-draw flicker
				MinSize:             Size{Height: 600},
			}},
		}},
	}
}

// dashHook attaches the mouse and resize handlers (after the window exists).
func (a *app) dashHook() {
	dash.cw.MouseMove().Attach(func(x, y int, _ walk.MouseButton) { a.dashSetHover(a.dashHitAt(x, y)) })
	dash.cw.MouseDown().Attach(func(x, y int, btn walk.MouseButton) {
		if btn == walk.LeftButton {
			dash.click.press(a.dashHitAt(x, y), dashSig())
		} else {
			dash.click.cancel()
		}
	})
	dash.cw.MouseUp().Attach(func(x, y int, btn walk.MouseButton) {
		if btn == walk.LeftButton {
			if id := dash.click.release(a.dashHitAt(x, y), dashSig()); id != "" {
				safely(func() { a.dashClick(id) })
			}
		}
	})
	dash.cw.SizeChanged().Attach(func() { a.dashOnResize() })
	dash.sv.SizeChanged().Attach(func() { a.dashOnResize() })
}

func dashSig() uint64 {
	if dash.scene == nil {
		return 0
	}
	return dash.scene.layoutSig()
}

func (a *app) dashHitAt(x, y int) string {
	if dash.scene == nil {
		return ""
	}
	return dash.scene.hitAt(float64(x), float64(y))
}

func (a *app) dashSetHover(id string) {
	if id == dash.hover {
		return
	}
	dash.hover = id
	if id != "" && !hasPrefix(id, "col:") {
		dash.cw.SetCursor(walk.CursorHand())
	} else {
		dash.cw.SetCursor(walk.CursorArrow())
	}
	a.dashRelayout()
}

func hasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }

// dashShown: the page was just opened.
func (a *app) dashShown() {
	if !mf.scannedOnce && !mf.scanning && mf.scanBtn != nil {
		a.myFilesScan() // «Κλειδωμένα αρχεία»: the same background count as «Τα αρχεία μου»
	}
	dash.shown = true
	a.protProbeStart(false)
	a.dashRefresh(true)
}

// dashTick (UI timer): keeps the page current while it is shown.
func (a *app) dashTick(t float64) {
	if a.page != pageOverview || dash.cw == nil {
		return
	}
	if dash.hover != "" && !dashUnderCursor() {
		a.dashSetHover("")
	}
	if t-dash.last >= dashRefreshSec {
		dash.last = t
		a.dashRefresh(false)
	}
}

func dashUnderCursor() bool { return (&fx{cw: dash.cw}).underCursor() }

// dashRefresh recomputes what the page shows; it is redrawn only if that changed.
func (a *app) dashRefresh(force bool) {
	if dash.cw == nil {
		return
	}
	in := a.dashInputs()
	var log *actLog
	if in.LogOn {
		l := actLoaded()
		changed := l.setScore(in.Now, dashScore(in))
		for _, p := range dashParts(in, 0)[1:] { // the cards' scores, for their lines
			if p.Known {
				pi := map[string]int{"docs": partDocs, "disk": partDisk, "browser": partBrowser}[p.ID]
				changed = l.setPart(in.Now, pi, p.Score) || changed
			}
		}
		if changed {
			actSave(l)
		}
		log = l.clone()
		for _, r := range loadSchedState().Runs { // the scheduled cleaning keeps its own log
			if !r.Postponed && r.Items > 0 {
				log.add(r.Start.Local(), actShred, areaSchedule, 1)
			}
		}
	}
	v := makeDashView(in, log, dash.sn, dash.rng)
	if !force && reflect.DeepEqual(v, dash.view) {
		return
	}
	dash.view = v
	a.dashRelayout()
}

// dashWidth: the width the page is laid out for (the widget's, or the ScrollView's
// before the widget has one).
func dashWidth() int {
	w := dash.cw.ClientBoundsPixels().Width
	if w <= 0 {
		w = dash.sv.ClientBoundsPixels().Width
	}
	return w
}

// dashOnResize is the two size signals (the widget's and the ScrollView's). It rebuilds
// the scene only when the size change can have changed it: a change that leaves the
// width, the DPI and the font scale alone (the window growing downwards, the header
// going to two rows) draws exactly the same scene, and rebuilding it there is a bitmap
// thrown away and a repaint for nothing — repeated, the flicker of 2.6.1. The same
// short-circuit as uiPanel.onResize (ui_windows.go).
func (a *app) dashOnResize() {
	if dash.cw == nil || dash.cw.IsDisposed() {
		return
	}
	w := dashWidth()
	if w <= 0 {
		return
	}
	if dash.scene != nil && w == dash.builtW && dash.cw.DPI() == dash.builtDPI && a.fontScale == dash.builtFS {
		return
	}
	a.dashRelayout()
}

// dashRelayout lays the page out for the widget's width and sizes it (the
// ScrollView scrolls it). Everything it writes here asks for another layout, which
// changes the size again and calls back: so it is guarded against reentrancy, decides
// the height with a dead band (dashHeight), and writes a size only when it changed.
func (a *app) dashRelayout() {
	if dash.cw == nil || dash.view.Now.IsZero() || dash.laying {
		return
	}
	w := dashWidth()
	if w <= 0 {
		return
	}
	dash.laying = true
	defer func() { dash.laying = false }()
	scale := float64(dash.cw.DPI()) / 96
	dash.scene = buildDash(&dash.view, w, scale, a.fontScale, dash.hover, dash.m)
	dash.builtW, dash.builtDPI, dash.builtFS = w, dash.cw.DPI(), a.fontScale
	if dash.bmp != nil {
		dash.bmp.Dispose()
		dash.bmp = nil
	}
	if h := dashHeight(dash.scene.H, dash.setH); h != dash.setH {
		dash.setH = h
		dash.sv.SetSuspended(true)
		defer dash.sv.SetSuspended(false)                                       // one layout and one repaint for the change
		dash.cw.SetMinMaxSizePixels(walk.Size{Height: h}, walk.Size{Height: h}) //uicheck:ok guarded by dash.laying, written only when dashHeight changed
		dash.sv.RequestLayout()                                                 //uicheck:ok guarded by dash.laying, only for a height that changed
	}
	dash.cw.Invalidate()
}

func (a *app) dashFonts() {
	if dash.fontsFS == a.fontScale && dash.fonts[0] != nil {
		return
	}
	for i, f := range dash.fonts {
		if f != nil {
			f.Dispose()
		}
		dash.fonts[i] = nil
	}
	for f := dashFont(0); f < dfCount; f++ {
		spec := dashFontSpec[f]
		family := fontRegular
		switch {
		case spec.mono:
			family = "Consolas"
		case spec.semi:
			family = fontSemibold
		}
		dash.fonts[f] = mustFont(family, dashPt(f, a.fontScale), 0)
	}
	dash.fontsFS = a.fontScale
}

func (a *app) dashPaint(c *walk.Canvas, _ walk.Rectangle) error {
	s := dash.scene
	if s == nil {
		return nil
	}
	// the whole client rectangle in one pass (PaintBuffered: nothing erases it first),
	// so a widget a few pixels taller than the scene shows the page colour, not noise
	if b := dash.cw.ClientBoundsPixels(); b.Height > s.H || b.Width > s.W {
		if br, err := bgBrushes.get(gdiColor(cBg)); err == nil { // dashScene.render's background
			c.FillRectanglePixels(br, b)
		}
	}
	if dash.bmp == nil {
		bmp, err := walk.NewBitmapFromImageForDPI(s.render().img, dash.cw.DPI())
		if err != nil {
			return err
		}
		dash.bmp = bmp
	}
	if err := c.DrawImagePixels(dash.bmp, walk.Point{}); err != nil {
		return err
	}
	a.dashFonts()
	for _, t := range s.texts {
		f := walk.TextLeft
		switch t.Align {
		case alignCenter:
			f = walk.TextCenter
		case alignRight:
			f = walk.TextRight
		}
		r := walk.Rectangle{X: int(t.R.x + 0.5), Y: int(t.R.y + 0.5), Width: int(t.R.w + 1.5), Height: int(t.R.h + 1.5)}
		c.DrawTextPixels(t.S, dash.fonts[t.F], gdiColor(t.Col), r, f|walk.TextTop|walk.TextSingleLine|walk.TextNoPrefix|walk.TextEndEllipsis)
	}
	return nil
}

// ---- clicks ----

func (a *app) dashClick(id string) {
	kind, arg := id, ""
	for i := 0; i < len(id); i++ {
		if id[i] == ':' {
			kind, arg = id[:i], id[i+1:]
			break
		}
	}
	switch kind {
	case "rng":
		if r := int(arg[0] - '0'); len(arg) == 1 && r >= 0 && r < rangeCount && r != dash.rng {
			dash.rng = r
			a.dashRefresh(true)
		}
	case "primary":
		if a.sessionActive() {
			a.lockAllButton()
		} else {
			a.showSessionDialog()
		}
		a.dashRefresh(false)
	case "row":
		for _, r := range dash.view.Rows {
			if r.ID == arg {
				a.dashGo(r.Go, "")
			}
		}
	case "need":
		for _, n := range dash.view.Needs {
			if n.ID == arg {
				a.dashGo(n.Go, n.Arg)
			}
		}
	case "snooze":
		for _, n := range dash.view.Needs {
			if n.ID == arg {
				dash.sn.snooze(n.ID, n.Count, time.Now())
				setSetting(snoozeSetting, dash.sn.String())
				a.setStatus(Tf("«%s»: θα το ξαναδείς σε 7 ημέρες (ή νωρίτερα, αν χειροτερέψει).", n.Title))
				a.dashRefresh(true)
			}
		}
	case "alert":
		for _, al := range dash.view.Alerts {
			if al.ID == arg {
				a.dashGo(al.Go, "")
			}
		}
	default:
		a.protClick(kind, arg)
	}
}

func (a *app) dashGo(t dashTarget, arg string) {
	switch t {
	case goSession:
		a.showSessionDialog()
	case goBrowsers:
		a.showPage(pageChrome)
	case goBrowserSetup:
		if arg != "" {
			a.selectBrowser(arg)
		}
		a.showPage(pageChrome)
	case goCloud:
		a.showPage(pageCloud)
	case goFolders:
		a.showPage(pageLockedFolders)
	case goPasswords:
		a.showPage(pagePasswords)
	case goSchedule:
		showScheduleDialog(a.mw)
	case goUpdates:
		a.showPage(pageAbout)
	case goCheckUpdate:
		a.checkUpdateNow()
	case goScan:
		a.showPage(3)
	case goKit:
		a.showRecoveryKitDialog(a.mw)
	case goRelock:
		if !a.sessionActive() {
			a.sess.offered = false // asked for: the session start offers them (needs the password)
			a.showSessionDialog()
		} else {
			a.offerLeftoverRelock()
		}
	case goSettings:
		a.showSettings()
	case goRecall:
		exec.Command(explorerExe(), "ms-settings:privacy").Start()
	case goRecycleBin:
		a.showPage(pageRecycleBin)
	case goRestart:
		a.restartForUpdate()
	case goNewFiles:
		a.offerNewFiles()
	case goProt:
		fix, ctx, _ := strings.Cut(arg, "|")
		a.protFix(fix, ctx)
	case goBackup:
		a.showPage(pageBackup)
	case goBackupTest:
		a.showPage(pageBackup)
		a.bkRestoreWizard(true)
	}
	a.dashRefresh(false)
}

// restartForUpdate: «Νέα έκδοση διαθέσιμη» → close (locking everything, as on exit)
// and start the new exe, which waits for this one to go.
func (a *app) restartForUpdate() {
	if a.busy || a.chrome != nil {
		a.warn(T("Περίμενε να τελειώσει η εργασία και κλείσε το κλειδωμένο browser· μετά ξαναπάτα «Επανεκκίνηση»."))
		return
	}
	exe := exePath()
	if exe == "" {
		return
	}
	if walk.MsgBox(a.mw, appName, T("Το Zzip θα κλείσει, κλειδώνοντας ό,τι είναι ανοιχτό, και θα ανοίξει η νέα έκδοση.\n\nΣυνέχεια;"), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	if err := exec.Command(exe, "--updated").Start(); err != nil {
		a.fail(err)
		return
	}
	a.quitting = true
	a.mw.Close()
}

// dashUpdateResult records an update check (UI thread).
func dashUpdateResult(err error) {
	if err != nil {
		dash.updFailed = true
		return
	}
	dash.updOK, dash.updFailed = true, false
}

// ---- what Zzip knows now ----

func (a *app) dashInputs() dashInputs {
	now := time.Now().Truncate(time.Minute) // the page changes at most once a minute
	in := dashInputs{Now: now, LogOn: actLogOn()}

	in.SessionActive = a.sessionActive()
	in.SessionNever = !a.sess.plan.limited()
	in.SessionLeft, _ = sessionPlanLeft(a.sess.plan, time.Now(), systemIdle())
	in.SessionLeft = in.SessionLeft.Truncate(time.Minute)
	if a.sess.tracker != nil {
		in.Unlocked = a.sess.tracker.Len()
	}
	for _, s := range a.sessions {
		if !s.done {
			in.OpenFiles++
		}
	}

	in.Scanned, in.Scanning, in.Unencrypted = a.scannedOnce, a.scanning, len(a.scanFindings)

	for _, b := range browsers {
		if findBrowser(b) == "" {
			continue
		}
		st := brNone
		switch (chromeVault{dir: vaultDirFor(b.id)}).state() {
		case vaultLocked:
			st = brLocked
		case vaultOpen:
			st = brLeftover
			if a.chrome != nil && a.chrome.browser == b.id {
				st = brRunning
			}
		}
		in.Browsers = append(in.Browsers, dashBrowser{b.id, b.name, st})
	}

	in.CloudDetected, in.CloudConfigured, in.CloudOpen = len(a.clouds) > 0, cvVaultDir() != "", cvs.v != nil
	in.Folders = len(lfRoots())
	for _, lf := range lfs.folders {
		if lf.f != nil {
			in.FoldersOpen++
		}
	}

	in.PwOpen = a.vaultPw != nil
	in.PwVault = in.PwOpen || fileExists(pwVaultPath())
	if v := a.vaultPw; v != nil {
		weak, reused := v.Health()
		dash.pwKnown, dash.pwTotal, dash.pwWeak, dash.pwReused, dash.pwPwned = true, len(v.Entries), len(weak), countTrue(reused), 0
		for _, e := range v.Entries {
			if a.pw.pwnedCount(e) > 0 {
				dash.pwPwned++
			}
		}
	}
	if in.PwVault && dash.pwKnown {
		in.PwKnown, in.PwTotal, in.PwWeak, in.PwReused, in.PwPwned = true, dash.pwTotal, dash.pwWeak, dash.pwReused, dash.pwPwned
	}

	cfg, ok := loadSavedSchedule()
	in.SchedEnabled = ok && cfg.Enabled()
	st := loadSchedState()
	if len(st.Runs) > 0 {
		r := st.Runs[0]
		in.SchedLast = r.Start.Local()
		if len(r.Errors) > 0 {
			in.SchedFailed, in.SchedError = true, r.Errors[0]
		}
	}
	if in.SchedEnabled && cfg.Periodic != core.PeriodicOff {
		in.SchedNext = cfg.NextRunAfter(time.Now())
	}

	in.Version = appVersion
	in.RelockOff = !settingOn("SessionRelockExtracted", true)
	in.LockEndsOff = !settingOn("SessionEndOnLock", true)
	in.Idle = sessionTimeout() // the remembered default duration / idle limit
	in.PanicOn = settingOn("PanicKey", false)
	in.CloseToTray = settingOn("CloseToTray", false)
	in.Recall = recallMayRun()
	if st := core.RecycleBinStatus(); st.Items > 0 {
		in.BinItems, in.BinBytes = st.Items, st.Bytes
	}

	in.UpdateOn = settingOn("AutoUpdate", true)
	in.UpdateOK, in.UpdateFailed = dash.updOK, dash.updFailed && !dash.updOK
	if v := getSetting("UpdatedTo"); v != "" && v != appVersion {
		in.UpdateReady = v
	}
	in.UpdateStale, in.UpdateStaleMsg = updateStaleStatus()
	in.NewFiles, in.NewFilesMore = len(a.sess.newFiles), a.sess.newFilesMore

	switch kit, err := core.LoadRecoveryConfig(recoveryConfigPath()); {
	case err != nil:
		in.Kit = 1
	case kit == nil:
		in.Kit = 0
	case !kit.Confirmed:
		in.Kit = 1
	default:
		in.Kit = 2
	}

	in.Archives, in.ArchivesCounting = len(mf.all), mf.scanning

	if lastCert != nil {
		in.LastShred = lastCert.Finished.Local()
	}
	for _, r := range st.Runs {
		if !r.Postponed && r.Items > 0 && r.Start.After(in.LastShred) {
			in.LastShred = r.Start.Local()
		}
	}
	if in.LogOn {
		if h, ok := actLoaded().last(actShred); ok {
			if t := wallTime(h, time.Local); in.LastShred.IsZero() || wallDay(t) > wallDay(in.LastShred) {
				in.LastShred, in.LastShredApprox = t, true
			}
		}
	}
	a.protInputs(&in)
	bcfg, _ := loadBackupConfig()
	bst := loadBackupState()
	bst.fixClock(now)
	in.BackupSetup, in.BackupLast, in.BackupBad, in.BackupRestore = bcfg.configured(), bst.LastOK, bst.CheckBad > 0, bst.LastRestore
	return in
}
