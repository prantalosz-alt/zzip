package main

// «Συνεδρία εργασίας»: the password typed once when Zzip opens opens every archive
// (and the cloud folder, the sharing identity, optionally the password manager) until
// the session ends: «Κλείδωμα όλων», exit, Panic, Win+L / sleep, idle.
// See docs/session-design.md; the decisions are in sessionplan.go.

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

type workSession struct {
	kr       *core.Keyring
	known    map[string]int    // archive (pathKey) -> index of the session password that opens it
	probed   map[string]bool   // archive -> every session password was tried, none opens it
	tracker  *core.Tracker     // files Zzip unlocked onto the disk (always open, also without a session)
	partials *core.PartialList // half-written extraction folders (rev24 B2)
	sub      string            // last footer line drawn (to repaint only when it changes)
	onEnd    []func(force bool)
	// upgraded: a Panic came while another session end was running (see panicUpgrade)
	upgraded bool
	// offered: the pending-files notice was shown in this run (it is shown once by itself)
	offered bool
	// thumbs: pictures were unlocked onto the disk in this session: the thumbnail cache
	// is cleaned when it ends
	thumbs bool
	// freeSpaceAsked: the free-space note after «διαγραφή πρωτοτύπων» was shown (once a session)
	freeSpaceAsked bool
	// newFiles: «νέα αρχεία στον φάκελο εξαγωγής» left by a session end, waiting for the
	// user («Κλείδωσέ τα» / «Σβήσ' τα» / «Άφησέ τα»); sealed in newFilesSetting meanwhile.
	// newFilesArmed: show the dialog at the next opening of the window (after a quiet end).
	newFiles       []core.NewFile
	newFilesMore   bool
	newFilesArmed  bool
	newFilesAsking bool
	// how long this session stays unlocked (sessionplan.go): plan is the running
	// budget plus the idle rule, askPlan that the «πόσο να μείνει ξεκλείδωτη;»
	// question is still owed, extendAsked that «θες κι άλλη ώρα;» was already asked
	// for this plan, asking that one of the two questions is on screen now.
	plan        sessionPlan
	askPlan     bool
	extendAsked bool
	asking      bool
}

// sessionOn mirrors sessionActive() for other goroutines.
var sessionOn atomic.Bool

// ---- small API for other features (e.g. «Κλείδωμα φακέλου») ----

// sessionPassword is the session's main password (the first one typed), as a copy the
// caller may keep for an open item; false without a session. UI thread. Prefer
// a.sess.kr.Use for a single call, which leaves no copy.
func (a *app) sessionPassword() (string, bool) {
	if !a.sessionActive() {
		return "", false
	}
	p, err := a.sess.kr.Copy(0)
	return p, err == nil
}

// onSessionEnd registers f, called on the UI thread at the start of every session end
// (force = Panic: no questions, as fast as possible), while sessionPassword still works.
// f must return quickly: start a goroutine for slow work (take the password first).
func (a *app) onSessionEnd(f func(force bool)) { a.sess.onEnd = append(a.sess.onEnd, f) }

// sessionNote is the honest note shown wherever a session is started. Its text is a
// catalogue key, translated at every use site (T(sessionNote)).
const sessionNote = "Όσο η συνεδρία είναι ενεργή, όποιος χρησιμοποιεί αυτόν τον υπολογιστή (ή κακόβουλο πρόγραμμα που τρέχει ως εσύ) μπορεί να ανοίξει τα αρχεία σου. Ο κωδικός μένει μόνο στη μνήμη αυτού του υπολογιστή, προστατευμένος (κρυπτογραφημένος και κλειδωμένος στη RAM, ποτέ στον δίσκο ή στο πρόχειρο), αλλά όχι άτρωτος. Η συνεδρία λήγει με Win+L, αναστολή, αδράνεια, Πανικό και κλείσιμο του Zzip: τότε όλα κλείνουν και ξανακλειδώνουν."

func pathKey(p string) string { return strings.ToLower(filepath.Clean(p)) }

func relockJournalPath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "relock.journal")
}

// trackGate gives the tracking of extracted files a context that the session end
// cancels: Track opens one file per entry, and a 50,000-entry archive must not keep
// Zzip from relocking and exiting (fix25 #3). Armed at the start and after every
// session end, cancelled when a session end begins.
type trackGate struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
}

var trackStop trackGate

func (g *trackGate) arm() {
	ctx, cancel := context.WithCancel(context.Background())
	g.mu.Lock()
	old := g.cancel
	g.ctx, g.cancel = ctx, cancel
	g.mu.Unlock()
	if old != nil {
		old()
	}
}

func (g *trackGate) stop() {
	g.mu.Lock()
	cancel := g.cancel
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// context: never nil (before the first arm: a plain background context).
func (g *trackGate) context() context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx == nil {
		return context.Background()
	}
	return g.ctx
}

// sessionInit opens the relock journal (files left unlocked by a crash are in it).
func (a *app) sessionInit() {
	trackStop.arm()
	a.sess.known, a.sess.probed = map[string]int{}, map[string]bool{}
	t, err := core.OpenTracker(relockJournalPath(), core.DPAPIJournal)
	a.sess.tracker = t
	if err != nil {
		a.setStatus("⚠ " + errText(err))
	}
	// half-written extraction folders are recorded before anything is written into them
	pl, err := core.OpenPartialList(filepath.Join(filepath.Dir(relockJournalPath()), "partial.list"), core.DPAPIJournal)
	if err != nil {
		a.setStatus("⚠ " + errText(err))
	}
	core.SetPartialList(pl)
	a.sess.partials = pl
}

// wipePartialLeftovers (start-up): the half-written extraction folders an earlier run
// left (Windows shut down or Zzip stopped in the middle of «Ξεκλείδωμα σε φάκελο») are
// shredded, with a notice. Only folders in the sealed list, never found by name alone.
func (a *app) wipePartialLeftovers() {
	pl := a.sess.partials
	if pl == nil || len(pl.Pending()) == 0 {
		return
	}
	safeGoRecoverJob(&bgJobs, "partial extraction leftovers", nil, func() {
		wiped, kept, err := pl.WipeLeftovers()
		if len(wiped)+len(kept) == 0 && err == nil {
			return
		}
		msg := partialLeftoversText(wiped, kept)
		if err != nil { // the list could not be written: the entries are tried again
			msg = strings.TrimSpace(msg + "\n⚠ " + errText(err))
		}
		a.mw.Synchronize(func() {
			a.setStatus(strings.ReplaceAll(msg, "\n", " "))
			if a.tray != nil {
				a.tray.ShowInfo(appName, msg)
			}
		})
	})
}

// sessionLen is how many passwords the session keeps (0 = no session).
func (a *app) sessionLen() int {
	if a.sess.kr == nil {
		return 0
	}
	return a.sess.kr.Len()
}

func (a *app) sessionActive() bool { return a.sessionLen() > 0 }

// sessionTimeout is the remembered default of «Ρυθμίσεις» (0 = «μέχρι να κλείσω το
// Zzip»): the duration the start question opens on, and the idle limit that keeps
// applying whatever duration the user picks.
func sessionTimeout() time.Duration {
	return sessionTimeouts[sessionTimeoutIndex(getSetting("SessionIdleMin"))].d
}

// sessionAdd keeps pw in the session (starting one if needed) and returns its index.
func (a *app) sessionAdd(pw string) (int, error) {
	first := a.sess.kr == nil
	if first {
		k, err := core.NewKeyring()
		if err != nil {
			return -1, err
		}
		a.sess.kr = k
		core.SetSessionKeyring(k)
		a.sess.known, a.sess.probed = map[string]int{}, map[string]bool{}
	}
	i, added, err := a.sess.kr.Add(pw)
	if err != nil {
		return -1, err
	}
	if first {
		actRecord(actUnlock, areaSession)
		// the remembered default applies from this moment, so the session is never
		// without a limit while the question is still waiting for a good moment
		d := sessionTimeout()
		a.sess.plan = newSessionPlan(d, d, time.Now())
		a.sess.extendAsked = false
		a.sess.askPlan = settingOn(sessionAskDurSetting, true)
	}
	if added {
		a.sess.probed = map[string]bool{} // a new password may open what the others did not
		a.unlockOthersFromSession()
		if helloEnabled() { // keep Windows Hello in step: sealing needs no prompt
			if err := a.helloReseal(); err != nil {
				a.setStatus(Tf("Windows Hello: δεν ενημερώθηκε: %s", errText(err)))
			}
		}
	}
	a.refreshSessionUI()
	return i, nil
}

// sessionTry tries the session's passwords with open, silently (any goroutine): the
// index of the one that worked, -1 if none. open must not keep pw (see Keyring.Use).
func sessionTry(kr *core.Keyring, open func(pw string) error) (int, error) {
	if kr == nil {
		return -1, nil
	}
	return findSessionPassword(kr.Len(), func(i int) error { return kr.Use(i, open) })
}

// probeArchive tries the session on arc in the background; on a hit it remembers it
// and runs then (e.g. list the contents), on a miss it asks for the password.
func (a *app) probeArchive(arc string, then func()) {
	kr := a.sess.kr
	found := -1
	a.runThen(T("Δοκιμάζω τον κωδικό της συνεδρίας…"), func(ctx context.Context, prog core.Progress) (string, error) {
		if err := core.ArchiveKDFOK(arc); errors.Is(err, core.ErrWeakKDF) {
			return quietPrefix + errText(err) + ".", nil // never tried silently: asked instead
		}
		i, err := sessionTry(kr, func(pw string) error { return core.CheckSessionPassword(arc, pw) })
		if err != nil {
			return "", err
		}
		found = i
		if i < 0 {
			return quietPrefix + T("Ο κωδικός της συνεδρίας δεν ανοίγει αυτό το αρχείο. Γράψε τον κωδικό του (με «Κράτα τον στη συνεδρία» δεν θα ξαναζητηθεί)."), nil
		}
		return quietPrefix + T("Άνοιξε με τον κωδικό της συνεδρίας."), nil
	}, func() {
		if a.sess.kr != kr || kr == nil {
			return // the session ended meanwhile
		}
		if found < 0 {
			a.sess.probed[pathKey(arc)] = true
			a.setArcState(arcNeedPw)
			a.pwX.SetFocus()
			return
		}
		a.sess.known[pathKey(arc)] = found
		a.refreshMyFiles()
		if then != nil && strings.EqualFold(a.arcPath.Text(), arc) {
			then()
		}
	})
}

// openArchiveWithSession is where a chosen .zzip goes (double-click in Explorer,
// «Άνοιγμα με», drag and drop, «Τα αρχεία μου»): with a session its contents are listed
// without asking, otherwise the password box gets the focus.
// It says first, clearly, what the file is (showArchiveBanner); a single document in
// it then opens straight in its viewer (list → autoOpen).
func (a *app) openArchiveWithSession(arc string) {
	a.arcPath.SetText(arc)
	a.lbContents.SetModel([]string{})
	a.entries = nil
	a.showPage(1)
	a.autoOpen = arc
	shared := a.showArchiveBanner(arc)
	if shared {
		a.setArcState(arcIdentity)
		a.pwX.SetFocus()
		return // shared: opens with the identity (unlocked from the session if it matches)
	}
	if a.sessionActive() && !a.busy {
		a.setArcState(arcTrying)
		a.list()
		return
	}
	a.setArcState(arcNeedPw)
	a.pwX.SetFocus()
}

// showArchiveBanner fills «🔒 Κλειδωμένο αρχείο Zzip · όνομα · μέγεθος · κλειδώθηκε με
// Zzip vN · ημερομηνία» and «Πληροφορίες αρχείου»; true = a shared archive.
func (a *app) showArchiveBanner(arc string) (shared bool) {
	st, err := os.Stat(arc)
	if err != nil {
		a.arcBox.SetVisible(false)
		return false
	}
	ver, ok := archiveFormat(arc)
	recipients := 0
	if info, err := core.Inspect(arc); err == nil {
		shared, recipients = info.Shared, len(info.Recipients)
	}
	info := T("Πληροφορίες αρχείου: δεν είναι αρχείο Zzip ή είναι κατεστραμμένο.")
	if ok {
		info = formatInfo(ver, recipients)
	}
	a.arcSpec = bannerOf(filepath.Base(arc), st.Size(), ver, ok, st.ModTime(), info).withState(arcNone)
	a.arcSpec.State = ""
	a.arcBox.SetVisible(true)
	a.arcPanel.relayout()
	return shared
}

// setArcState sets the line under the banner (arcNone hides it).
func (a *app) setArcState(s arcState) {
	if a.arcBox == nil {
		return
	}
	a.arcSpec = a.arcSpec.withState(s)
	a.arcPanel.relayout()
}

// unlockOthersFromSession: the sharing identity, the cloud folder and (only with the
// setting) the password manager unlock silently if a session password opens them.
func (a *app) unlockOthersFromSession() {
	kr := a.sess.kr
	if kr == nil {
		return
	}
	// only files with real key settings are ever tried silently (core.SessionKDFFloor)
	idPath := identityPath()
	tryID := a.identity == nil && fileExists(idPath) && core.ArchiveKDFOK(idPath) == nil
	cvDir := cvVaultDir()
	tryCV := cvs.v == nil && cvDir != "" && core.CVaultKDFOK(cvDir) == nil
	pwPath := pwVaultPath()
	tryPW := settingOn("SessionUnlocksPasswords", false) && a.vaultPw == nil && fileExists(pwPath) && core.ArchiveKDFOK(pwPath) == nil
	if !tryID && !tryCV && !tryPW {
		return
	}
	cvGen, pwGen, gen := cvs.gen, a.pw.gen, a.lockGen
	safeGo("session unlock others", func() {
		var id *core.Identity
		var idPw string
		var cv *core.CVault
		var pv *core.PwVault
		if tryID {
			sessionTry(kr, func(pw string) error {
				v, err := core.LoadIdentity(idPath, pw)
				if err == nil {
					id, idPw = v, string([]byte(pw)) // kept (as when typed): needed to save/upgrade it
				}
				return err
			})
		}
		if tryCV {
			sessionTry(kr, func(pw string) error {
				v, err := core.OpenCVault(context.Background(), cvDir, pw)
				if errors.Is(err, core.ErrCVWrongPassword) {
					return core.ErrWrongPassword
				}
				cv = v
				return err
			})
		}
		if tryPW {
			sessionTry(kr, func(pw string) error {
				v, err := core.OpenPwVault(pwPath, pw)
				pv = v
				return err
			})
		}
		a.mw.Synchronize(func() {
			var opened []string
			stale := gen != a.lockGen || a.sess.kr != kr
			if id != nil {
				if !stale && a.identity == nil { // otherwise simply dropped
					a.identityOpened(id, idPw, nil)
					opened = append(opened, T("η ταυτότητα"))
				}
			}
			if cv != nil {
				if stale || cvGen != cvs.gen || cvs.v != nil {
					cv.Lock()
				} else {
					a.cvOpened(cv)
					opened = append(opened, T("ο φάκελος cloud"))
				}
			}
			if pv != nil {
				if stale || !a.pwOpened(pv, pwGen) {
					pv.Lock()
				} else {
					opened = append(opened, T("οι Κωδικοί"))
				}
			}
			if len(opened) > 0 {
				a.setStatus(Tf("Με τον κωδικό της συνεδρίας ξεκλείδωσαν και %s.", strings.Join(opened, ", ")))
			}
		})
	})
}

// emptyClipboard empties the clipboard whatever is in it (the panic key).
func emptyClipboard(owner walk.Form) {
	if win.OpenClipboard(owner.Handle()) {
		win.EmptyClipboard()
		win.CloseClipboard()
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// refreshSessionUI updates everything that shows the session.
func (a *app) refreshSessionUI() {
	sessionOn.Store(a.sessionActive())
	if a.sideFoot != nil && a.sideFoot.cw != nil {
		a.sideFoot.cw.Invalidate()
	}
	if a.sessHint != nil {
		if a.sessionActive() {
			a.sessHint.SetText(T("🔓 Συνεδρία ενεργή: άφησε τον κωδικό κενό, δοκιμάζεται πρώτα ο κωδικός της συνεδρίας."))
		} else {
			a.sessHint.SetText("")
		}
	}
	a.refreshMyFiles()
}

// sessionFooterText is what the sidebar footer shows now: the time left under both
// rules of the running plan (the chosen duration and the idle limit).
func (a *app) sessionFooterText() (string, string) {
	left, _ := sessionPlanLeft(a.sess.plan, time.Now(), systemIdle())
	return sessionFooter(a.sessionActive(), left, !a.sess.plan.limited())
}

// sessionTick (every 2 s): ends the session after the idle time, keeps the footer current.
// After sleep the idle time includes the sleep (GetTickCount counts it), so the session
// would expire on the first tick: but the suspend handler has already ended it (keys
// wiped first, see lockEverything), so there is no session left and no second end; and
// while any end runs (panicking) the tick does nothing.
func (a *app) sessionTick() {
	if !a.sessionActive() || a.panicking {
		return
	}
	left, expired := sessionPlanLeft(a.sess.plan, time.Now(), systemIdle())
	if expired {
		a.lockEverything(lockOpts{reason: endIdle, why: sessionEndWhy(a.sess.plan, systemIdle())})
		return
	}
	a.sessionAskTick(left)
	if _, sub := a.sessionFooterText(); sub != a.sess.sub {
		a.sess.sub = sub
		a.sideFoot.cw.Invalidate()
	}
}

// showSessionDialog starts a session or adds a password to it; it also offers
// «Κλείδωμα όλων» and «Τα αρχεία μου».
func (a *app) showSessionDialog() {
	var dlg *walk.Dialog
	var pwE *walk.LineEdit
	var startBtn, cancelBtn *walk.PushButton
	var show *walk.CheckBox
	active := a.sessionActive()
	action := 0 // 1 start/add, 2 lock all, 3 my files
	pw := ""
	head := T("Γράψε τον κωδικό σου μία φορά")
	text := T("Όσο είναι ανοιχτό το Zzip, όλα τα αρχεία .zzip με αυτόν τον κωδικό ανοίγουν χωρίς να τον ξαναγράψεις: διπλό κλικ, «Τα αρχεία μου», Word/Excel/PDF. Αν ο φάκελος cloud ή η ταυτότητά σου έχουν τον ίδιο κωδικό, ξεκλειδώνουν κι αυτά.")
	btn := T("Έναρξη συνεδρίας")
	if active {
		title, sub := a.sessionFooterText()
		head = Tf("%s · %s · %s", title, sub, Tn(a.sessionLen(), "%d κωδικός", "%d κωδικοί"))
		text = T("Μπορείς να προσθέσεις κι άλλον κωδικό (έως 8), για αρχεία με διαφορετικό κωδικό.")
		btn = T("Πρόσθεσε τον κωδικό")
	}
	hs := sessionHero(active, head, text)
	hero := newPanel(func(w int, sc, fs float64) *uiScene { return uiHeroScene(hs, w, sc, fs, uiM()) },
		func() string { return hs.Title + ". " + hs.Text })
	children := []Widget{
		uiCardBox(nil,
			hero.widget(),
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				LineEdit{AssignTo: &pwE, PasswordMode: true, CueBanner: T("Ο κωδικός σου")},
				CheckBox{AssignTo: &show, Text: T("Εμφάνιση"), OnCheckedChanged: func() { pwE.SetPasswordMode(!show.Checked()) }},
			}},
		),
		TextLabel{Text: T(sessionNote), TextColor: gdiColor(cMuted), MinSize: Size{Width: 520}},
	}
	buttons := []Widget{
		PushButton{AssignTo: &startBtn, Text: btn, OnClicked: func() {
			pw = pwE.Text()
			pwE.SetText("")
			if pw == "" {
				return
			}
			action = 1
			dlg.Accept()
		}},
		PushButton{Text: T("Τα αρχεία μου…"), OnClicked: func() { action = 3; pw = ""; pwE.SetText(""); dlg.Accept() }},
	}
	if !active && helloEnabled() { // PIN / fingerprint instead of typing the password
		buttons = append([]Widget{PushButton{Text: T("🔑 Windows Hello"), OnClicked: func() { action = 4; pwE.SetText(""); dlg.Accept() }}}, buttons...)
	}
	if active {
		buttons = append(buttons, PushButton{Text: T("🔒 Κλείδωμα όλων"), OnClicked: func() { action = 2; pwE.SetText(""); dlg.Accept() }})
	}
	closeText := T("Όχι τώρα")
	if active {
		closeText = T("Κλείσιμο")
	}
	buttons = append(buttons, HSpacer{}, PushButton{AssignTo: &cancelBtn, Text: closeText, OnClicked: func() { pwE.SetText(""); dlg.Cancel() }})
	children = append(children, Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: buttons})
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         T("Zzip — Συνεδρία εργασίας"),
		DefaultButton: &startBtn, CancelButton: &cancelBtn,
		MinSize:  Size{Width: 560},
		Layout:   VBox{Margins: Margins{Left: 20, Top: 20, Right: 20, Bottom: 16}, Spacing: 12},
		Children: children,
	}.Run(a.mw)
	if err != nil {
		return
	}
	switch action {
	case 1:
		if _, err := a.sessionAdd(pw); err != nil {
			a.warn(errText(err))
			return
		}
		a.setStatus(Tf("🔓 Συνεδρία ενεργή (%s). Τα αρχεία ανοίγουν χωρίς κωδικό μέχρι να κλειδώσεις.",
			Tn(a.sessionLen(), "%d κωδικός", "%d κωδικοί")))
		if a.sess.tracker != nil && a.sess.tracker.Len() > 0 && !a.sess.offered {
			a.sess.offered = true
			a.offerLeftoverRelock()
		}
	case 2:
		a.lockAllButton()
	case 3:
		a.showPage(pageMyFiles)
	case 4:
		a.helloStartSession()
	}
}

// lockAllButton is «Κλείδωμα όλων»: no question. Unsaved text in Zzip's viewers is
// saved into its archive first (as Ctrl+S would), then the session ends.
func (a *app) lockAllButton() {
	a.lockEverything(lockOpts{reason: endButton, why: T("Κλείδωμα όλων")})
}

// exitAndLock is how Zzip closes (window, tray «Έξοδος», update restart, Windows shutting
// down): no question at all. Unsaved edits in Zzip's viewers are saved, everything is
// locked (viewers, LibreOffice, temporary copies, unlocked files, Chrome, locked
// folders, cloud folder, Κωδικοί), the session ends, and only a small window
// «Κλειδώνω όλα… (N)» shows meanwhile. What cannot be locked (a file another program
// keeps open) stays in the relock journal and is shown at the next start.
func (a *app) exitAndLock() {
	if a.panicking { // a session end is running: it closes Zzip itself if needed
		return
	}
	a.lockEverything(lockOpts{reason: endExit, why: T("κλείσιμο του Zzip"), done: func() {
		a.exitReady = true
		a.mw.Close()
	}})
}

// lockCount is what «Κλειδώνω όλα… (N)» counts: everything open that gets locked.
func (a *app) lockCount() int {
	n := len(openViewers)
	for _, s := range a.sessions {
		if !s.done {
			n++
		}
	}
	if a.sess.tracker != nil {
		n += len(a.sess.tracker.Confirmed())
	}
	for _, open := range []bool{a.chrome != nil, cvs.v != nil, a.vaultPw != nil, a.identity != nil} {
		if open {
			n++
		}
	}
	for _, lf := range lfs.folders {
		if lf.f != nil {
			n++
		}
	}
	return n
}

// saveViewersThen saves the unsaved edits of every viewer without asking (exitSave),
// waits for them (and for LibreOffice to close) at most wait, then calls next on the UI
// thread with the names whose save failed. The viewers of one archive save one after
// another (runExitSaves), each from the version the previous one wrote (the new
// HeaderID is passed on to the other windows of that archive: textViewer.saved). A save
// still running at the limit counts as failed: its window stays open, nothing is
// reported as locked.
func (a *app) saveViewersThen(wait time.Duration, note *progressNote, next func(failed []string)) {
	var items []exitSaver
	for _, v := range append([]memViewer{}, openViewers...) {
		items = append(items, exitSaver{name: viewerName(v), group: viewerSaveGroup(v), start: v.exitSave})
	}
	expire, left := runExitSaves(items, next)
	if left() == 0 {
		return
	}
	note.set(Tf("Αποθηκεύω τις αλλαγές και κλειδώνω… (%d)", left()))
	time.AfterFunc(wait, func() { a.mw.Synchronize(expire) })
}

// viewerSaveGroup: the archive a viewer saves into ("" for LibreOffice: its saves come
// whenever LibreOffice is answered and are serialised by the archive lock in core).
func viewerSaveGroup(v memViewer) string {
	switch t := v.(type) {
	case *textViewer:
		if t.arc != "" {
			return "zzip|" + core.ArchiveKey(t.arc)
		}
	case *cvTextViewer:
		if t.v != nil {
			return "cloud|" + core.ArchiveKey(t.v.Dir)
		}
	}
	return ""
}

// jobWaitNote is shown while the session end waits for a running job. Its text is a
// catalogue key, translated where it is shown.
const jobWaitNote = "Περιμένω να σταματήσει η εργασία…"

// viewerName names a viewer in a report.
func viewerName(v memViewer) string {
	switch t := v.(type) {
	case *textViewer:
		return filepath.Base(t.name)
	case *cvTextViewer:
		return t.name
	case *loSession:
		return filepath.Base(t.name)
	}
	return T("παράθυρο προβολής")
}

// ---- files Zzip unlocks onto the disk ----

// trackingOn: files written unlocked now are relocked at the end of the session.
func (a *app) trackingOn() bool {
	return a.sessionActive() && a.sess.tracker != nil && settingOn("SessionRelockExtracted", true)
}

// trackExtracted remembers exactly the files «Ξεκλείδωμα σε φάκελο» wrote into dest
// (worker goroutine).
func trackExtracted(tr *core.Tracker, files []core.ExtractedFile, dest, arc string, id []byte) string {
	if err := tr.Track(trackStop.context(), core.TrackedFromExtract(files, arc, dest, id)...); err != nil {
		return "\n\n⚠ " + Tf("Δεν καταγράφηκαν για αυτόματο ξανακλείδωμα (%s): σβήσ' τα οριστικά όταν τελειώσεις.", errText(err))
	}
	return "\n\n" + T("Θα ξανακλειδωθούν μόνα τους όταν τελειώσει η συνεδρία: όσα δεν άλλαξαν σβήνονται οριστικά, όσα άλλαξαν γράφονται πίσω στο .zzip τους.")
}

// trackCloudExport remembers what «Εξαγωγή» from the cloud folder wrote.
func trackCloudExport(tr *core.Tracker, out, entries []string, vaultDir, dest string) string {
	files, err := core.TrackedFromFiles(out, entries, vaultDir, dest)
	if err == nil {
		err = tr.Track(trackStop.context(), files...)
	}
	if err != nil {
		return "\n\n⚠ " + Tf("Δεν καταγράφηκαν για αυτόματο ξανακλείδωμα (%s).", errText(err))
	}
	return "\n\n" + T("Θα ξανακλειδωθούν μόνα τους όταν τελειώσει η συνεδρία (όσα αλλάξεις κλειδώνονται σε νέο .zzip δίπλα τους).")
}

// errNoSessionMsg is a catalogue key: the error is built before the language is known,
// so it is translated where it is shown (errText).
const errNoSessionMsg = "δεν υπάρχει ενεργή συνεδρία με κωδικό για αυτό το αρχείο"

var errNoSession = errors.New(errNoSessionMsg)

// relockEnv is how the tracker reaches the session's passwords and the programs.
// force (Panic): programs Zzip started may be ended even if they show other windows.
func relockEnv(kr *core.Keyring, p core.Params, closeWait time.Duration, force bool) core.RelockEnv {
	return core.RelockEnv{
		Params: p,
		WithPassword: func(try func(pw string) error) error {
			if kr == nil || kr.Len() == 0 {
				return errNoSession
			}
			i, err := sessionTry(kr, try)
			if err == nil && i < 0 {
				err = errors.New(T("κανένας κωδικός της συνεδρίας δεν ανοίγει το .zzip του"))
			}
			return err
		},
		WithMainPassword: func(f func(pw string) error) error {
			if kr == nil || kr.Len() == 0 {
				return errNoSession
			}
			return kr.Use(0, f)
		},
		InUse: isLocked,
		CloseUsers: func(paths []string) {
			if closeWait > 0 {
				_ = closeHoldersEx(paths, nil, nil, closeWait, force)
			}
		},
	}
}

// offerLeftoverRelock: files from a previous run (crash, power cut, or still open last
// time), or left by a sleep, are still unlocked on the disk. The user sees the paths and
// confirms: entries from an earlier run are never acted on without it (a forged
// journal must not make Zzip shred anything).
func (a *app) offerLeftoverRelock() {
	tr := a.sess.tracker
	if tr == nil || tr.Len() == 0 || a.busy {
		return
	}
	list := tr.Pending()
	shown := ""
	for i, f := range list {
		if i == 10 {
			shown += "\n" + Tn(len(list)-10, "… και άλλο %d", "… και άλλα %d")
			break
		}
		shown += "\n• " + f.Path
	}
	msg := Tf("%s%s\n\nΝα κλειδωθούν τώρα; Όσα δεν άλλαξαν σβήνονται οριστικά (υπάρχουν ήδη μέσα στο .zzip τους)· όσα άλλαξαν γράφονται πίσω με τον κωδικό της συνεδρίας.\n\nΑν δεν αναγνωρίζεις κάποια διαδρομή, πάτα «Όχι»: δεν αγγίζεται τίποτα και θα ξαναρωτηθείς.",
		Tn(len(list), "Έμεινε %d ξεκλείδωτο αρχείο που είχε ξεκλειδώσει το Zzip (π.χ. διακοπή ρεύματος, αναστολή ή ήταν ανοιχτό):",
			"Έμειναν %d ξεκλείδωτα αρχεία που είχε ξεκλειδώσει το Zzip (π.χ. διακοπή ρεύματος, αναστολή ή ήταν ανοιχτά):"), shown)
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	tr.ConfirmAll()
	kr, p := a.sess.kr, lockParams()
	var rep core.RelockReport
	a.runThen(Tn(len(list), "Κλειδώνω %d αρχείο…", "Κλειδώνω %d αρχεία…"), func(ctx context.Context, prog core.Progress) (string, error) {
		env := relockEnv(kr, p, 4*time.Second, false)
		env.Progress = func(d, t int) { prog(int64(d), int64(t)) }
		rep = tr.Relock(ctx, env)
		actRecord(actRelock, areaSession)
		s := relockSummary(rep, 0)
		if s == "" && rep.AllLocked() {
			s = T("Δεν έμεινε τίποτα να κλειδωθεί.")
		}
		return s, nil
	}, func() {
		if len(rep.NewFiles) > 0 {
			a.newFilesAdd(rep.NewFiles, rep.NewFilesMore)
			a.offerNewFiles()
		}
	})
}

// ---- ending the session (and the panic key) ----

type lockOpts struct {
	reason endReason
	why    string
	// suspend: the PC is going to sleep / hibernate. The keyring is wiped before any slow
	// work (RAM goes into hiberfil.sys); changed files wait for the next session.
	suspend bool
	done    func()        // UI thread, after everything (exit: closes Zzip)
	saved   bool          // the viewers' automatic saves are done (endSteps.autoSave)
	unsaved []string      // viewers whose automatic save failed or timed out (shutdown, endEmergency)
	note    *progressNote // «Κλειδώνω όλα… (N)», already shown
}

// lockEverything ends the session: viewers, programs that have our files open,
// temporary copies, files Zzip unlocked onto the disk, passwords and keys, clipboard.
// Order and behaviour per reason: planEnd (sessionplan.go), docs/session-design.md.
func (a *app) lockEverything(o lockOpts) {
	if a.panicking {
		if o.reason == endPanic {
			a.panicUpgrade()
		}
		return
	}
	steps := planEnd(o.reason, settingOn("PanicLockWindows", true) && !a.shuttingDown)
	a.panicking = true
	if steps.autoSave && !o.saved { // first the unsaved edits, as Ctrl+S would: no question
		if steps.progress && o.note == nil && (o.reason == endExit || a.lockCount() > 0) {
			o.note = a.showProgressNote(Tf("Κλειδώνω όλα… (%d)", a.lockCount()))
		}
		wait := 2 * time.Minute // LibreOffice may be asking about its unsaved changes
		if a.shuttingDown {
			wait = 20 * time.Second
		}
		a.saveViewersThen(wait, o.note, func(failed []string) {
			a.panicking = false
			if a.sess.upgraded { // a Panic came meanwhile: it closed the viewers; go on at once
				failed = nil
			}
			if !lockAfterSaves(o.reason, len(failed), a.shuttingDown) {
				o.note.close()
				msg := Tf("Δεν κλείδωσα ακόμα: οι αλλαγές στο «%s» ΔΕΝ αποθηκεύτηκαν μέσα στο .zzip (δες το παράθυρό του). Το παράθυρο έμεινε ανοιχτό για να μη χαθεί το κείμενο· αντίγραψέ το ή διόρθωσε το πρόβλημα και ξαναπάτα «Κλείδωμα όλων» ή κλείσε το Zzip.",
					strings.Join(failed, "», «"))
				a.setStatus("⚠ " + msg)
				if a.tray != nil {
					a.tray.ShowError(appName, msg)
				}
				return
			}
			o.saved, o.unsaved = true, failed
			a.lockEverything(o)
		})
		return
	}
	for _, f := range a.sess.onEnd { // other features, while the password is still here
		func() {
			defer func() { recover() }() // a bug there never stops the locking
			f(forceClose(o.reason))
		}()
	}
	a.lockGen++ // jobs still running (unlocking, extracting, opening) give up at their end
	trackStop.stop()
	a.autofillDropConns()
	if a.cancel != nil {
		a.cancel()
	}
	if steps.hideWindow {
		a.mw.Hide()
	}
	keptViewers, keptCloud := 0, false
	if o.reason == endEmergency {
		keptViewers, keptCloud = closeSavedViewers() // a window whose save failed stays open with its text
	} else {
		closeViewers() // in-memory text/PDF/LibreOffice windows: closed, memory zeroed
	}
	sessions := append([]*openSession{}, a.sessions...)
	chrome := a.chrome
	var chromeDone <-chan error
	if chrome != nil { // «Κλείδωσε το Chrome μου»: only our browser processes; Panic: at once
		chromeDone = a.chromeLockNow(forceClose(o.reason))
	}
	var temps []string
	var ours []windows.Handle
	for _, s := range sessions {
		if !s.done {
			temps = append(temps, s.path)
			if s.proc != 0 {
				ours = append(ours, s.proc)
			}
		}
	}
	// the UI forgets every secret now; the background work below keeps a private
	// reference to the keyring until the files are locked, then wipes it
	kr := a.sess.kr
	a.sess.kr = nil
	a.sess.known, a.sess.probed = map[string]int{}, map[string]bool{}
	a.identity, a.identityPw = nil, ""
	a.pwLock()
	if !keptCloud {
		a.cvLock("") // «Φάκελος cloud»: keys zeroed, its viewers closed
	}
	a.clearPasswordFields()
	clearOurClipboard(a.mw)
	if o.reason == endPanic {
		emptyClipboard(a.mw) // panic: whatever is in it
	}
	a.refreshSessionUI()
	tr := a.sess.tracker
	var tracked []string
	if tr != nil && settingOn("SessionRelockExtracted", true) {
		for _, f := range tr.Confirmed() { // never entries of an earlier run unconfirmed
			tracked = append(tracked, f.Path)
		}
	}
	relockOn := len(tracked) > 0
	force := forceClose(o.reason) // a bug in Zzip (endEmergency) never kills a program
	thumbs := a.sess.thumbs
	a.sess.thumbs, a.sess.freeSpaceAsked = false, false
	a.sess.plan, a.sess.askPlan, a.sess.extendAsked = sessionPlan{}, false, false
	params := lockParams()
	note := o.note
	if note == nil && steps.progress && (len(temps)+len(tracked)+userJobs.running()+bgJobs.running() > 0) {
		note = a.showProgressNote(Tf("Κλειδώνω όλα… (%d)", len(temps)+len(tracked)))
	}
	// The session end itself runs with safeGoRecover, never safeGo: a panic here must not
	// call the emergency hook (which is this very function). Each step runs in endStep:
	// a bug in one is logged (no secrets) and the others still run; the keyring is wiped
	// and the UI given back in deferred calls, whatever happens.
	exit, shuttingDown := o.reason == endExit, a.shuttingDown
	safeGoRecover("session end", nil, func() {
		var rep core.RelockReport
		failed := 0
		var asking []string // programs left asking about their unsaved changes
		defer func() {
			if kr != nil {
				endStep("wipe keyring", func() {
					core.ClearSessionKeyring(kr)
					kr.Wipe() // zeroed, unlocked and freed
				})
			}
			a.mw.Synchronize(func() { a.sessionEnded(o, steps, rep, failed, asking, keptViewers, note, chrome) })
		}()
		if o.suspend && kr != nil { // sleep: nothing secret stays in RAM for the hibernation file
			endStep("wipe keyring", func() {
				core.ClearSessionKeyring(kr)
				kr.Wipe()
			})
			kr = nil
		}
		// jobs of the main window were cancelled above: they stop (a cancelled extraction
		// shreds its half-written folder; a finished one has tracked its files) before
		// anything is relocked, and before Zzip exits (rev24 B2)
		if userJobs.running() > 0 {
			note.set(T(jobWaitNote))
			endStep("running jobs", func() {
				if !userJobs.waitNote(exitJobWait(exit, shuttingDown), func(names []string, left time.Duration) {
					note.set(jobWaitText(names, left))
				}) {
					noteJobsLeft(userJobs.blocking()) // given up on: finished at the next start
				}
			})
		}
		// programs: WM_CLOSE to those showing our files, force-close only ours
		var held holdersResult
		endStep("close programs", func() { held = closeHoldersEx(tracked, temps, ours, 4*time.Second, force) })
		// in-memory text saves stop (cancelled) or finish first
		endStep("viewer saves", func() { waitViewerSaves(3 * time.Second) })
		if relockOn { // unchanged files are shredded first, then edits are written back
			if !endStep("relock", func() {
				env := relockEnv(kr, params, time.Second, force)
				if note != nil {
					env.Progress = func(d, t int) { note.set(Tf("Κλειδώνω τα αρχεία… %d από %d", d, t)) }
				}
				rep = tr.Relock(context.Background(), env)
				actRecord(actRelock, areaSession)
			}) {
				failed++
			}
		}
		for _, s := range sessions {
			if s.done {
				continue
			}
			s.done = true
			if !endStep("temporary copy", func() {
				// a program of ours left running because it still shows a window: if that
				// is this file (Word asking «Save changes?»), the copy waits in the journal
				if s.proc != 0 && held.kept[s.proc] && (isLocked(s.path) || procShowsFile(s.proc, s.path)) {
					failed++
					asking = append(asking, procProgramName(s.proc))
					keepInJournal(tr, s)
					return
				}
				if isLocked(s.path) { // its program kept it open (e.g. Word asking about changes)
					failed++
					keepInJournal(tr, s)
					return
				}
				if st, err := os.Stat(s.path); err == nil && (st.Size() != s.size || !st.ModTime().Equal(s.mod)) {
					if err := core.ReplaceChecked(context.Background(), s.arc, s.pw, s.name, s.path, core.MaxParams, s.id); err != nil {
						failed++
						keepInJournal(tr, s) // keep the copy rather than lose the edits
						return
					}
				}
				wipeDir(s.dir)
				// Office's AutoRecover / unsaved copies are shredded only for a program that
				// exited by itself: one still running or ended by force may need them
				if officeCleanOK(s.proc, held) {
					officeLeftovers.add(s.path)
				}
			}) {
				failed++
				keepInJournal(tr, s)
			}
		}
		// Office autosave / owner files of our copies (officeclean_windows.go), then the
		// recent lists / Office MRU of the copies just wiped
		endStep("office leftovers", officeLeftovers.shred)
		endStep("open traces", scrubOpenTracesSoon)
		if o.reason == endPanic { // Zzip's own crash reports (crashlog_windows.go)
			endStep("crash reports", func() { wipeCrashLogs() })
		}
		if thumbs { // pictures were unlocked: Explorer's thumbnails of them
			endStep("thumbnails", func() {
				core.CleanTraces(context.Background(), []string{"thumbs"}, nil) // files in use by Explorer are skipped
			})
		}
		core.SetActiveIdentity(nil) // now nothing needs it any more
		if chromeDone != nil && <-chromeDone != nil {
			failed++
		}
		if kr != nil {
			endStep("wipe keyring", func() {
				core.ClearSessionKeyring(kr)
				kr.Wipe() // zeroed, unlocked and freed
			})
			kr = nil
		}
		if steps.lockWindows {
			procLockWorkStation.Call()
		}
		if exit { // every job, also those the session end started (Recycle Bin, locked folders)
			if userJobs.running()+bgJobs.running() > 0 {
				note.set(T(jobWaitNote))
			}
			endStep("running jobs", func() {
				// capped (exitJobWaitMax), so one stuck job can never hold the exit for
				// ever: what it leaves is in the relock journal and in the list of
				// half-written extraction folders and is finished at the next start
				d := exitJobWait(true, shuttingDown) // shutting down: even shorter
				onWait := func(names []string, left time.Duration) { note.set(jobWaitText(names, left)) }
				start := time.Now()
				if !userJobs.waitNote(d, onWait) {
					noteJobsLeft(userJobs.blocking())
				}
				if left := d - time.Since(start); left > 0 {
					if !bgJobs.waitNote(left, onWait) {
						noteJobsLeft(bgJobs.blocking())
					}
				} else {
					noteJobsLeft(bgJobs.blocking())
				}
			})
		}
	})
}

// sessionEnded is the end of lockEverything on the UI thread: the report, the new files
// in extraction folders, and exit if that was the reason.
func (a *app) sessionEnded(o lockOpts, steps endSteps, rep core.RelockReport, failed int, asking []string, keptViewers int, note *progressNote, chrome *chromeRun) {
	if note != nil {
		note.close()
	}
	a.panicking = false
	trackStop.arm()      // a later session tracks its extractions again
	if a.sess.upgraded { // a Panic came meanwhile: no question, no dialog, no exit change
		steps.quiet, steps.quit = true, false // quit only silences the warning box below
		a.sess.upgraded = false
	}
	a.sessions = nil
	a.refreshSessions()
	if chrome != nil {
		if a.chrome == chrome {
			a.chrome = nil
		}
		a.refreshChrome()
	}
	a.refreshIdentity()
	a.refreshSessionUI()
	if len(openViewers) == 0 {
		werRestore() // the viewers are closed: crash reports for them as before
	}
	a.lbContents.SetModel([]string{})
	a.entries = nil
	if a.arcBox.Visible() {
		a.setArcState(arcNeedPw) // locked again
	}
	a.txtIn.SetText("")
	a.txtOut.SetText("")
	detail := relockSummary(rep, failed)
	if t := askingText(asking); t != "" {
		detail += " " + t
	}
	// a job the exit gave up waiting for (exitJobWaitMax): said once, here
	leftJobs := takeJobsLeftText()
	if leftJobs != "" {
		detail = strings.TrimSpace(detail + " " + leftJobs)
	}
	short := T("Όλα έκλεισαν και κλειδώθηκαν")
	if o.reason == endPanic {
		short = T("Πανικός: όλα τα ανοιχτά αρχεία κλείσανε και κλειδώθηκαν")
	} else if o.why != "" {
		short = Tf("%s (%s)", short, o.why)
	}
	short += "."
	if len(o.unsaved) > 0 { // never «Όλα κλειδώθηκαν» when a save failed or was cut short
		detail = strings.TrimSpace("⚠ " + Tf("Οι αλλαγές στο «%s» ΔΕΝ αποθηκεύτηκαν μέσα στο .zzip.", strings.Join(o.unsaved, "», «")) + " " + detail)
	}
	if o.reason == endEmergency { // the emergency relock after a bug (safeGo): always this
		short = emergencyText
	} else if !rep.AllLocked() || failed > 0 || len(o.unsaved) > 0 || leftJobs != "" {
		short = "⚠ " + T("Κάποια αρχεία δεν ξανακλειδώθηκαν· άνοιξε το Zzip για λεπτομέρειες.")
		if onlyNewFilesLeft(rep, failed) {
			short = "⚠ " + T("Έμειναν νέα αρχεία στον φάκελο εξαγωγής· άνοιξε το Zzip για να τα κλειδώσεις ή να τα σβήσεις.")
		}
		if o.reason == endPanic {
			short = Tf("Πανικός: %s", short)
		}
	}
	// new files in an extraction folder: kept (sealed) at once, also when Zzip is
	// closing; never acted on without the user
	offer := false
	if len(rep.NewFiles) > 0 {
		a.newFilesAdd(rep.NewFiles, rep.NewFilesMore)
		if steps.quiet {
			a.sess.newFilesArmed = true // shown at the next opening of the window (or start)
		} else {
			offer = true
		}
	}
	if o.reason == endEmergency {
		if keptViewers > 0 {
			detail += " ⚠ " + Tn(keptViewers, "%d παράθυρο με αλλαγές που δεν αποθηκεύτηκαν έμεινε ανοιχτό.", "%d παράθυρα με αλλαγές που δεν αποθηκεύτηκαν έμειναν ανοιχτά.")
		}
		if a.mw.Visible() {
			walk.MsgBox(a.mw, appName, strings.TrimSpace(short+"\n\n"+strings.TrimSpace(detail)), walk.MsgBoxIconWarning)
		} else if a.tray != nil {
			a.tray.ShowError(appName, short)
		}
	}
	a.setStatus(strings.ReplaceAll(short+" "+detail, "\n", " "))
	if a.tray != nil && (steps.quiet || steps.hideWindow) && !steps.quit && o.reason != endEmergency {
		a.tray.ShowInfo(appName, short)
	}
	if !steps.quiet && detail != "" {
		walk.MsgBox(a.mw, appName, short+"\n\n"+detail, walk.MsgBoxIconInformation)
	}
	// exit: never held up by a box; what stayed unlocked is in the relock
	// journal and is listed at the next start (pendingNotice)
	if a.shuttingDown {
		procShutdownBlockReasonDestroy.Call(uintptr(a.mw.Handle()))
		a.quitting = true
		a.exitReady = true
		a.mw.Close() // gone: Windows continues shutting down by itself
		return
	}
	if offer {
		a.offerNewFiles()
	}
	if o.done != nil {
		o.done()
	}
}

// panicUpgrade: the panic key while another session end runs (exit, «Κλείδωμα όλων»,
// Win+L, idle): what the Panic adds is done at once, the running end finishes the rest.
func (a *app) panicUpgrade() {
	if a.sess.upgraded {
		return
	}
	a.sess.upgraded = true
	a.mw.Hide()
	closeViewers()
	if a.chrome != nil {
		a.chromeLockNow(true) // ends our browser processes at once
	}
	emptyClipboard(a.mw)
	if settingOn("PanicLockWindows", true) && !a.shuttingDown {
		procLockWorkStation.Call()
	}
}

// needsLockOnExit: closing Zzip now has something to lock first.
func (a *app) needsLockOnExit() bool {
	for _, s := range a.sessions {
		if !s.done {
			return true
		}
	}
	return a.sessionActive() || len(openViewers) > 0 || a.chrome != nil || cvs.v != nil ||
		a.sess.tracker != nil && len(a.sess.tracker.Confirmed()) > 0 && settingOn("SessionRelockExtracted", true)
}

// officeCleanOK: Office leftovers of a temporary copy may be shredded: the program Zzip
// started for it is gone by itself (not ended by force, not still running).
func officeCleanOK(proc windows.Handle, held holdersResult) bool {
	if proc == 0 {
		return true // not started by Zzip (or already seen exited)
	}
	return !held.killed[proc] && !held.kept[proc] && !procAlive(proc)
}

// keepInJournal: a temporary copy that could not be locked back on exit (its program
// still has it open, or the write-back failed) goes into the relock journal, with
// the hash it had when Zzip unlocked it: at the next session it is written back if
// it changed, shredded if not. Any goroutine.
func keepInJournal(tr *core.Tracker, s *openSession) {
	if tr == nil || s.sha == "" {
		return // stays in the private folder: the start-up «ξεκλείδωτα αντίγραφα» dialog finds it
	}
	// context.Background(): this runs inside the session end itself (one file, and it
	// must be in the journal before Zzip exits), so it is never the thing to cancel
	tr.Track(context.Background(), core.TrackedFile{Path: s.path, Archive: s.arc, Entry: s.name, ArchiveID: s.id,
		Size: s.size, SHA256: s.sha, Added: time.Now(), Root: s.dir})
}

// pendingNotice (start-up, once): files an earlier run could not lock are listed. With a
// session they can be locked at once (the confirmation dialog); without one Zzip says
// what is pending and where «Κλείδωσέ τα τώρα» is (Επισκόπηση).
func (a *app) pendingNotice() {
	tr := a.sess.tracker
	if tr == nil || tr.Len() == 0 || a.sess.offered {
		return
	}
	a.sess.offered = true
	if a.sessionActive() {
		a.offerLeftoverRelock()
		return
	}
	walk.MsgBox(a.mw, appName, pendingNoticeText(pendingPaths(tr.Pending())), walk.MsgBoxIconWarning)
}

func pendingPaths(fs []core.TrackedFile) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Path
	}
	return out
}

// ---- «Κλειδώνω N αρχεία…»: a small window while Zzip closes ----

type progressNote struct {
	dlg *walk.Dialog
	lbl *walk.Label
	mw  *walk.MainWindow
}

// showProgressNote shows the small «Κλειδώνω όλα…» note. Everything in it is styling:
// it runs inside safely(), so a panic here (a font, a panel, owner-drawing) only costs
// the note (nil, or the note unstyled) and never stops the exit lock that follows.
func (a *app) showProgressNote(text string) *progressNote {
	n := &progressNote{mw: a.mw}
	safely(func() { a.buildProgressNote(n, text) })
	if n.dlg == nil || n.dlg.IsDisposed() {
		return nil
	}
	safely(func() { uiFlush() })
	safely(func() { n.dlg.Show() })
	return n
}

func (a *app) buildProgressNote(n *progressNote, text string) {
	icon := newPanel(func(w int, sc, fs float64) *uiScene {
		b := newUIB(w, uiCard, sc, fs, uiM())
		d := math.Round(44 * sc)
		b.iconTile(iconLock, d/2, d/2, d, toneGrey, true)
		return b.done(d)
	}, nil)
	iw := icon.widget()
	iw.MinSize, iw.MaxSize = Size{Width: 48, Height: 44}, Size{Width: 48}
	if err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 11}, AssignTo: &n.dlg,
		Title:   appName,
		MinSize: Size{Width: 420, Height: 130},
		Layout:  VBox{Margins: Margins{Left: 16, Top: 16, Right: 16, Bottom: 16}},
		Children: []Widget{
			asCard(Composite{
				Layout: HBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 16, Alignment: AlignHNearVNear},
				Children: []Widget{
					iw,
					Composite{Layout: VBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
						secLabel(T("Συνεδρία · κλείδωμα")),
						Label{AssignTo: &n.lbl, Text: text, Font: Font{Family: fontSemibold, PointSize: 11}},
						TextLabel{Text: T("Χωρίς ερωτήσεις: ό,τι δεν κλειδώσει τώρα θα σου το δείξει το Zzip την επόμενη φορά."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 280}},
					}},
				},
			}),
		},
	}).Create(a.mw); err != nil {
		n.dlg = nil
	}
}

// set changes the text (any goroutine).
func (n *progressNote) set(s string) {
	if n == nil {
		return
	}
	n.mw.Synchronize(func() {
		if n.lbl != nil && !n.lbl.IsDisposed() {
			n.lbl.SetText(s)
		}
	})
}

func (n *progressNote) close() {
	if n != nil && n.dlg != nil {
		safely(func() { n.dlg.Close(0) })
		n.dlg = nil
	}
}

// trackedPath: path is in the relock journal.
func (a *app) trackedPath(path string) bool {
	if a.sess.tracker == nil {
		return false
	}
	for _, f := range a.sess.tracker.Pending() {
		if strings.EqualFold(filepath.Clean(f.Path), filepath.Clean(path)) {
			return true
		}
	}
	return false
}

// ---- «Νέα αρχεία στον φάκελο εξαγωγής» ----

// newFilesSetting keeps the list between runs, sealed with DPAPI (paths are private).
const newFilesSetting = "NewFilesPending"

// newFilesLoad (start): the list an earlier session end left, checked again: only files
// still there, unchanged and not links are kept. Shown at the start or the next opening.
func (a *app) newFilesLoad() {
	files, more, err := decodeNewFiles(getSetting(newFilesSetting), core.DPAPIJournal)
	if err != nil { // another user's or damaged: it cannot be shown, so it is dropped
		setSetting(newFilesSetting, "")
		return
	}
	a.newFilesKeep(stillNewFiles(files), more)
	a.sess.newFilesArmed = len(a.sess.newFiles) > 0
}

// newFilesKeep sets the waiting list and seals it into the setting (empty: removed).
func (a *app) newFilesKeep(files []core.NewFile, more bool) {
	if len(files) == 0 {
		files, more = nil, false
	}
	a.sess.newFiles, a.sess.newFilesMore = files, more
	v, err := encodeNewFiles(files, more, core.DPAPIJournal)
	if err != nil {
		v = "" // never kept unsealed
	}
	setSetting(newFilesSetting, v)
	if len(files) == 0 {
		a.sess.newFilesArmed = false
	}
}

// newFilesAdd adds what a relock found to the waiting list.
func (a *app) newFilesAdd(files []core.NewFile, more bool) {
	list, dropped := mergeNewFiles(a.sess.newFiles, files)
	a.newFilesKeep(list, more || dropped || a.sess.newFilesMore)
}

// newFilesWhenOpen shows the waiting list once the window is open and free (after a
// quiet session end: exit, idle, Win+L, Panic). Never while a dialog or a job runs.
func (a *app) newFilesWhenOpen() {
	if !a.sess.newFilesArmed || a.panicking || a.busy || a.sess.newFilesAsking ||
		!a.mw.Visible() || !win.IsWindowEnabled(a.mw.Handle()) {
		return
	}
	a.sess.newFilesArmed = false
	a.offerNewFiles()
}

// offerNewFiles shows the waiting new files (checked again) with «Κλείδωσέ τα»,
// «Σβήσ' τα» and «Άφησέ τα». Nothing is done to them without one of the first two.
func (a *app) offerNewFiles() {
	if a.sess.newFilesAsking || a.panicking {
		return
	}
	files := stillNewFiles(a.sess.newFiles)
	more := a.sess.newFilesMore
	a.newFilesKeep(files, more)
	if len(files) == 0 {
		return
	}
	a.sess.newFilesAsking = true
	choice := a.newFilesDialog(files, more)
	a.sess.newFilesAsking = false
	if choice != 0 && a.busy {
		a.warn(T("Περίμενε να τελειώσει η τρέχουσα εργασία· τα αρχεία θα τα βρεις στην Επισκόπηση («Χρειάζεσαι εσύ»)."))
		return
	}
	switch choice {
	case 1:
		a.lockNewFiles(files)
	case 2:
		a.shredNewFiles(files)
	default:
		a.setStatus(T("Τα νέα αρχεία έμειναν ως έχουν (ξεκλείδωτα)· θα τα βρεις στην Επισκόπηση («Χρειάζεσαι εσύ»)."))
	}
	a.dashRefresh(false)
}

// newFilesDialog: 1 «Κλείδωσέ τα», 2 «Σβήσ' τα», 0 «Άφησέ τα» (or closed).
func (a *app) newFilesDialog(files []core.NewFile, more bool) int {
	var dlg *walk.Dialog
	var leaveBtn *walk.PushButton
	choice := 0
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:        Tf("Zzip — %s", T(core.NewFilesTitle)),
		CancelButton: &leaveBtn, DefaultButton: &leaveBtn,
		MinSize: Size{Width: 640, Height: 360},
		Layout:  VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: Tf("%s: %s", T(core.NewFilesTitle), Tn(len(files), "%d ξεκλείδωτο αρχείο", "%d ξεκλείδωτα αρχεία")), Font: Font{Family: fontSemibold, PointSize: 12}},
			TextLabel{MinSize: Size{Width: 600}, MaxSize: Size{Width: 600}, Text: T("Κάποιο πρόγραμμα αποθήκευσε αυτά τα αρχεία εκεί που είχες ξεκλειδώσει αρχεία από .zzip (π.χ. «Αποθήκευση ως» με νέο όνομα, αντίγραφο αυτόματης αποθήκευσης). Το Zzip δεν τα άνοιξε, γι' αυτό δεν τα κλείδωσε. Αν δεν αναγνωρίζεις κάποιο, πάτα «Άφησέ τα»: δεν αγγίζεται τίποτα.")},
			TextEdit{ReadOnly: true, VScroll: true, HScroll: true, MinSize: Size{Height: 160}, Text: newFilesListText(files, more)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("Κλείδωσέ τα"), OnClicked: func() { choice = 1; dlg.Accept() }},
				PushButton{Text: T("Σβήσ' τα"), OnClicked: func() { choice = 2; dlg.Accept() }},
				HSpacer{},
				PushButton{AssignTo: &leaveBtn, Text: T("Άφησέ τα"), OnClicked: func() { choice = 0; dlg.Cancel() }},
			}},
		},
	}.Run(a.mw)
	if err != nil {
		return 0
	}
	return choice
}

// lockNewFiles is «Κλείδωσέ τα»: each file into a new .zzip next to it, with a password
// asked now (the session's keys are gone after a session end).
func (a *app) lockNewFiles(files []core.NewFile) {
	pw, ok := a.askNewPassword(T("Κλείδωμα νέων αρχείων"),
		Tn(len(files), "Γράψε τον κωδικό για το %d νέο .zzip (το αρχείο κλειδώνεται δίπλα του, ελέγχεται και μετά το ξεκλείδωτο σβήνεται οριστικά).",
			"Γράψε τον κωδικό για τα %d νέα .zzip (κάθε αρχείο κλειδώνεται δίπλα του, ελέγχεται και μετά το ξεκλείδωτο σβήνεται οριστικά)."))
	if !ok {
		return // still waiting
	}
	env := core.RelockEnv{Params: lockParams(), WithMainPassword: func(f func(string) error) error { return f(pw) }}
	var locked []string
	var kept []core.KeptFile
	a.runThen(Tn(len(files), "Κλειδώνω %d νέο αρχείο…", "Κλειδώνω %d νέα αρχεία…"), func(ctx context.Context, prog core.Progress) (string, error) {
		locked, kept = core.LockNewFiles(ctx, env, files)
		if len(locked) > 0 {
			actRecord(actLock, areaSession)
		}
		return newFilesResult(true, locked, kept), nil
	}, func() {
		a.newFilesKeep(stillNewFiles(keptNewFiles(files, kept)), false)
		a.dashRefresh(false)
	})
}

// shredNewFiles is «Σβήσ' τα», after a confirmation (default «Όχι»).
func (a *app) shredNewFiles(files []core.NewFile) {
	list := ""
	for i, f := range files {
		if i == 10 {
			list += "\n" + Tn(len(files)-10, "… και άλλο %d", "… και άλλα %d")
			break
		}
		list += "\n• " + f.Path
	}
	msg := Tf("%s%s", Tn(len(files), "Να σβηστεί ΟΡΙΣΤΙΚΑ %d αρχείο; Δεν ανακτάται ποτέ ξανά, ούτε από τον Κάδο.",
		"Να σβηστούν ΟΡΙΣΤΙΚΑ %d αρχεία; Δεν ανακτώνται ποτέ ξανά, ούτε από τον Κάδο."), list)
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return // still waiting
	}
	var shredded []string
	var kept []core.KeptFile
	a.runThen(Tn(len(files), "Σβήνω οριστικά %d αρχείο…", "Σβήνω οριστικά %d αρχεία…"), func(ctx context.Context, prog core.Progress) (string, error) {
		shredded, kept = core.ShredNewFiles(files, nil)
		return newFilesResult(false, shredded, kept), nil
	}, func() {
		a.newFilesKeep(stillNewFiles(keptNewFiles(files, kept)), false)
		a.dashRefresh(false)
	})
}

// askNewPassword asks for a new password twice, with the strength line and check of
// every new archive. ok false: cancelled.
func (a *app) askNewPassword(title, why string) (pw string, ok bool) {
	var dlg *walk.Dialog
	var p1, p2 *walk.LineEdit
	var str *walk.Label
	var okBtn, cancelBtn *walk.PushButton
	update := func() { str.SetText(strengthText(p1.Text(), p2.Text())) }
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: Tf("Zzip — %s", title),
		DefaultButton: &okBtn, CancelButton: &cancelBtn, MinSize: Size{Width: 500},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 8},
		Children: []Widget{
			TextLabel{Text: why, MinSize: Size{Width: 460}, MaxSize: Size{Width: 460}},
			LineEdit{AssignTo: &p1, PasswordMode: true, CueBanner: Tf("Κωδικός (%d+ χαρακτήρες)", core.MinPasswordLen), OnTextChanged: func() { update() }},
			LineEdit{AssignTo: &p2, PasswordMode: true, CueBanner: T("Ξανά ο κωδικός"), OnTextChanged: func() { update() }},
			Label{AssignTo: &str, TextColor: gdiColor(cMuted)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &okBtn, Text: T("Κλείδωσε"), OnClicked: func() {
					a1, a2 := p1.Text(), p2.Text()
					switch {
					case core.PasswordLen(a1) < core.MinPasswordLen:
						walk.MsgBox(dlg, appName, errText(core.ErrShortPassword)+".", walk.MsgBoxIconWarning)
					case core.StrengthBits(a1) < core.MinStrengthBits:
						walk.MsgBox(dlg, appName, T("Ο κωδικός είναι μακρύς αλλά εύκολος να μαντευτεί (λέξεις, ονόματα, σειρές πλήκτρων ή επαναλήψεις).\n\nΠρόσθεσε τυχαίους χαρακτήρες."), walk.MsgBoxIconWarning)
					case a1 != a2:
						walk.MsgBox(dlg, appName, T("Οι δύο κωδικοί δεν ταιριάζουν."), walk.MsgBoxIconWarning)
					default:
						pw, ok = a1, true
						p1.SetText("")
						p2.SetText("")
						dlg.Accept()
					}
				}},
				PushButton{AssignTo: &cancelBtn, Text: T("Ακύρωση"), OnClicked: func() { p1.SetText(""); p2.SetText(""); dlg.Cancel() }},
			}},
		},
	}.Run(a.mw)
	if err != nil {
		return "", false
	}
	return pw, ok
}
