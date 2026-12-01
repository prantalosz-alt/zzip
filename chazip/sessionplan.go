package main

// The «Συνεδρία εργασίας» decisions, kept apart from the Windows code so they can be
// tested: where a password comes from, when the session expires, what ending it does.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"chazip/core"
)

// unlockChoice says where the password for an archive comes from.
type unlockChoice int

const (
	useTyped     unlockChoice = iota // the user typed one: it wins
	useSession                       // the session already knows which of its passwords opens it
	probeSession                     // try the session's passwords first, silently, in the background
	askPassword                      // nothing to try: ask (with «Κράτα τον στη συνεδρία»)
)

// chooseUnlock: typed is the password box, sessionPws how many passwords the session
// keeps, known whether one of them is known to open this archive, probed whether they
// were all tried already and none did.
func chooseUnlock(typed string, sessionPws int, known, probed bool) unlockChoice {
	switch {
	case typed != "":
		return useTyped
	case sessionPws > 0 && known:
		return useSession
	case sessionPws > 0 && !probed:
		return probeSession
	}
	return askPassword
}

// findSessionPassword tries try(i) for i = 0…n-1 and returns the first i that opens.
// A wrong password goes on to the next; any other error (not an archive, damaged,
// missing) stops at once and is returned. -1, nil: none of them opens it.
func findSessionPassword(n int, try func(i int) error) (int, error) {
	for i := 0; i < n; i++ {
		err := try(i)
		if err == nil {
			return i, nil
		}
		if !errors.Is(err, core.ErrWrongPassword) {
			return -1, err
		}
	}
	return -1, nil
}

// sessionTimeouts are the choices of «Πόσο να μείνει ξεκλείδωτη η συνεδρία;», asked
// when a session starts and again shortly before it ends, and the remembered default
// in the settings (0 = «μέχρι να κλείσω το Zzip»: no expiry, the old «ποτέ»).
var sessionTimeouts = []struct {
	label string
	d     time.Duration
}{
	{sessTO10Min, 10 * time.Minute},
	{sessTO30Min, 30 * time.Minute},
	{sessTO1Hour, 60 * time.Minute},
	{sessTO2Hours, 120 * time.Minute},
	{sessTOUntilExit, 0},
}

// The labels of sessionTimeouts. They are catalogue keys and stay Greek here: the slice
// above is built when the package loads, long before setLang has run, so the
// translation has to happen where a label is shown — the call sites wrap it in T
// (sessiondur_windows.go, settings_windows.go). i18n_en_3.go holds the English,
// keyed by these constants.
const (
	sessTO10Min     = "10 λεπτά"
	sessTO30Min     = "30 λεπτά"
	sessTO1Hour     = "1 ώρα"
	sessTO2Hours    = "2 ώρες"
	sessTOUntilExit = "μέχρι να κλείσω το Zzip"
)

// sessionTimeoutIndex reads the setting (minutes as text); default 30 minutes.
func sessionTimeoutIndex(setting string) int {
	for i, t := range sessionTimeouts {
		if setting == fmt.Sprint(int(t.d/time.Minute)) {
			return i
		}
	}
	return 1
}

// sessionTimeoutSetting is what sessionTimeoutIndex reads back for the chosen duration.
func sessionTimeoutSetting(i int) string {
	if i < 0 || i >= len(sessionTimeouts) {
		i = 1
	}
	return fmt.Sprint(int(sessionTimeouts[i].d / time.Minute))
}

// sessionRemaining: how long until the session ends after idle time without input.
// timeout 0 = never.
func sessionRemaining(idle, timeout time.Duration) (left time.Duration, expired bool) {
	if timeout <= 0 {
		return 0, false
	}
	if idle >= timeout {
		return 0, true
	}
	return timeout - idle, false
}

// sessionFooter is the sidebar text: «Συνεδρία ενεργή» + «λήγει σε 27′», or «Κλειδωμένο».
func sessionFooter(active bool, left time.Duration, never bool) (title, sub string) {
	if !active {
		return T("Κλειδωμένο"), T("πάτα για συνεδρία")
	}
	if never {
		return T("Συνεδρία ενεργή"), T("χωρίς λήξη")
	}
	m := int((left + time.Minute - 1) / time.Minute) // rounded up: never shows 0′ before it ends
	return T("Συνεδρία ενεργή"), Tf("λήγει σε %d′", m)
}

// ---- how long the session stays unlocked (asked at its start, extended near its end) ----
//
// The duration the user picks is an absolute budget counted from the moment they
// answered, not an idle timeout: «πόσο ακόμα;» has no meaning if typing resets it (a
// session in constant use would never end and the «λήγει σε 2′» question would never
// come). The idle rule of the settings still applies as a second rule, so nothing is
// ever unlocked for longer than before: the session ends at whichever comes first.
// «μέχρι να κλείσω το Zzip» keeps the old «ποτέ» semantics: neither rule applies.

// sessionWarnBefore: how long before the end «Θες κι άλλη ώρα;» is asked.
const sessionWarnBefore = 2 * time.Minute

// sessionPlan is how long the running session stays unlocked.
type sessionPlan struct {
	start  time.Time     // when the budget started (the moment of the answer)
	budget time.Duration // 0 = no budget at all («μέχρι να κλείσω το Zzip»)
	idle   time.Duration // the settings' idle limit, still in force (0 = no idle limit)
}

// newSessionPlan: the plan for a session that starts (or is extended) now. choice is
// the duration the user picked (0 = «μέχρι να κλείσω το Zzip»), idleLimit the
// remembered idle setting, which goes on applying unless there is no expiry at all.
func newSessionPlan(choice, idleLimit time.Duration, now time.Time) sessionPlan {
	if choice <= 0 {
		return sessionPlan{start: now} // nothing expires, exactly as «ποτέ» did
	}
	if idleLimit < 0 {
		idleLimit = 0
	}
	return sessionPlan{start: now, budget: choice, idle: idleLimit}
}

// limited: the session expires by itself at all.
func (p sessionPlan) limited() bool { return p.budget > 0 || p.idle > 0 }

// sessionPlanLeft: how long the session has left under both rules, and whether it has
// run out. left is the smaller of what the budget and the idle rule leave.
func sessionPlanLeft(p sessionPlan, now time.Time, idle time.Duration) (left time.Duration, expired bool) {
	have := false
	if p.budget > 0 {
		b := p.budget - now.Sub(p.start)
		if b <= 0 {
			return 0, true
		}
		left, have = b, true
	}
	if p.idle > 0 {
		i, out := sessionRemaining(idle, p.idle)
		if out {
			return 0, true
		}
		if !have || i < left {
			left = i
		}
		have = true
	}
	if !have {
		return 0, false // «μέχρι να κλείσω το Zzip»
	}
	return left, false
}

// extendAsk is what the «λήγει σε 2′» question should do right now.
type extendAsk int

const (
	extendAskNo   extendAsk = iota // nothing to ask (too early, no limit, already asked)
	extendAskWait                  // it is time, but not now: asked again at a later tick
	extendAskNow
)

// extendAskIn is everything planExtendAsk looks at.
type extendAskIn struct {
	active     bool          // a session is running
	limited    bool          // it expires by itself (sessionPlan.limited)
	left       time.Duration // sessionPlanLeft
	expired    bool          // it has already run out: it is ending, nothing is asked
	asked      bool          // the question was already asked for this plan
	screenLock bool          // the Windows screen is locked
	busy       bool          // a job is running
	pwFocus    bool          // the keyboard is in a password box
	dialogUp   bool          // one of Zzip's own dialogs is already open
	ending     bool          // a session end is running (Panic…)
}

// planExtendAsk: the question comes up only in the last sessionWarnBefore of a session
// that really expires, once, and never over a password box, a running job, another
// dialog or the locked screen. A bad moment is only postponed: with no answer at all
// the session expires exactly as it does today.
func planExtendAsk(in extendAskIn) extendAsk {
	switch {
	case !in.active, !in.limited, in.asked, in.expired, in.ending:
		return extendAskNo
	case in.left <= 0, in.left > sessionWarnBefore:
		return extendAskNo
	case in.screenLock, in.busy, in.pwFocus, in.dialogUp:
		return extendAskWait
	}
	return extendAskNow
}

// planStartAsk: the «πόσο να μείνει ξεκλείδωτη;» question at the start of a session
// waits for a good moment the same way, and is dropped once it has been asked (or when
// there is no session left to ask about). It has no time condition of its own.
func planStartAsk(in extendAskIn) extendAsk {
	switch {
	case !in.active, in.asked, in.ending:
		return extendAskNo
	case in.screenLock, in.busy, in.pwFocus, in.dialogUp:
		return extendAskWait
	}
	return extendAskNow
}

// extendAnswer is what the user answered.
type extendAnswer struct {
	choice time.Duration // the duration picked (0 = «μέχρι να κλείσω το Zzip»)
	picked bool          // a duration was picked (false = no answer, or «Όχι, κλείδωσε»)
	lock   bool          // «Όχι, κλείδωσε»
}

// applyExtend: the plan after the answer, and whether the session must lock now.
// Without an answer (picked and lock both false) the plan is returned unchanged, so
// the session expires at the very moment it would have: no answer changes nothing.
func applyExtend(p sessionPlan, ans extendAnswer, idleLimit time.Duration, now time.Time) (sessionPlan, bool) {
	switch {
	case ans.lock:
		return p, true
	case ans.picked:
		return newSessionPlan(ans.choice, idleLimit, now), false
	}
	return p, false
}

// sessionExpiringText is the question itself: «Η συνεδρία λήγει σε 2′. Θες κι άλλη ώρα;».
func sessionExpiringText(left time.Duration) string {
	m := int((left + time.Minute - 1) / time.Minute)
	if m < 1 {
		m = 1
	}
	return Tf("Η συνεδρία λήγει σε %d′. Θες κι άλλη ώρα;", m)
}

// sessionEndWhy is the «γιατί» of an expiry: the idle rule or the chosen duration.
func sessionEndWhy(p sessionPlan, idle time.Duration) string {
	if p.idle > 0 && idle >= p.idle {
		return T("η συνεδρία έληξε λόγω αδράνειας")
	}
	return T("η συνεδρία έληξε: τελείωσε η ώρα που διάλεξες")
}

// sessionAskDurSetting: ask how long a session should last when it starts
// («Να μη ρωτάς ξανά» stores "0" here and the chosen duration in SessionIdleMin).
const sessionAskDurSetting = "SessionAskDuration"

// the texts of the two duration questions (shared with the preview tests)
const (
	sessionAskWinTitle = "Zzip — διάρκεια συνεδρίας"
	sessionAskHead     = "Πόσο να μείνει ξεκλείδωτη η συνεδρία;"
	sessionAskNote     = "Μετά από τόση ώρα όλα κλειδώνουν ξανά μόνα τους — και πιο πριν με «Κλείδωμα όλων», Πανικό, Win+L, αναστολή, κλείσιμο του Zzip ή αδράνεια, όπως και πριν."
	sessionAskRemember = "Να μη ρωτάς ξανά"
	sessionAskOK       = "Εντάξει"
	sessionEndWinTitle = "Zzip — η συνεδρία λήγει"
	sessionEndNote     = "Χωρίς απάντηση, η συνεδρία λήγει κανονικά και όλα κλειδώνουν."
	sessionEndLockNow  = "Όχι, κλείδωσε"
)

// endReason is what ends the session.
type endReason int

const (
	endButton     endReason = iota // «Κλείδωμα όλων»
	endExit                        // Zzip closes (window or tray «Έξοδος»)
	endPanic                       // Ctrl+Alt+Z / Πανικός
	endScreenLock                  // Win+L, sleep
	endIdle                        // «Λήξη συνεδρίας μετά από αδράνεια»
	// endEmergency: a bug in Zzip (a recovered panic in a background job). Everything
	// it can is relocked and the keys wiped, but nothing that may hold the user's
	// unsaved work is thrown away: unsaved text is saved first (and a window whose save
	// failed stays open), programs are never force-closed, the screen is not locked.
	endEmergency
)

// endSteps is how a session end behaves. No session end ever asks a question (2.4):
// «Κλείδωμα όλων» and exit save unsaved in-memory edits first, as Ctrl+S would.
type endSteps struct {
	autoSave    bool // unsaved text in Zzip's own viewers is saved into its archive first
	hideWindow  bool // Zzip disappears at once
	progress    bool // shows «Κλειδώνω N αρχεία…»
	quit        bool // Zzip exits when done
	lockWindows bool // locks the Windows screen when done
	quiet       bool // no message box afterwards (tray note / status line only)
}

func planEnd(r endReason, panicLocksWindows bool) endSteps {
	switch r {
	case endPanic:
		return endSteps{hideWindow: true, lockWindows: panicLocksWindows, quiet: true}
	case endExit:
		return endSteps{autoSave: true, progress: true, quit: true, quiet: true}
	case endScreenLock, endIdle:
		return endSteps{quiet: true} // nobody is there: viewers close as before
	case endEmergency:
		return endSteps{autoSave: true, quiet: true}
	}
	return endSteps{autoSave: true, progress: true}
}

// viewerExit is what closing Zzip does with one in-memory viewer before it locks.
type viewerExit int

const (
	viewerJustClose viewerExit = iota // nothing unsaved: closed with everything else
	viewerSaveNow                     // unsaved edits: saved into the archive now (Ctrl+S)
	viewerWaitSave                    // a save is running: wait for it (and save again if edited since)
)

// planViewerExit: gone = already closed, readOnly = cannot be saved (nothing was
// editable), dirty = unsaved edits, saving = a save is running now.
func planViewerExit(gone, readOnly, dirty, saving bool) viewerExit {
	switch {
	case gone || readOnly:
		return viewerJustClose
	case saving:
		return viewerWaitSave
	case dirty:
		return viewerSaveNow
	}
	return viewerJustClose
}

// autoSaveChoices: an automatic save never asks. Mixed line ends become CRLF (as
// «Ναι» would) and text the old Greek code page cannot hold is saved as UTF-8:
// both keep every character; refusing would lose the edits.
func autoSaveChoices(mixed, fitsEncoding bool) (toCRLF, toUTF8 bool) {
	return mixed, !fitsEncoding
}

// exitAfterSaves: may Zzip go on closing after the automatic saves? Not if one failed
// (the text exists only in that window; it stays open and says why), except when
// Windows is shutting down: then Windows does not wait.
func exitAfterSaves(failed int, shuttingDown bool) bool { return failed == 0 || shuttingDown }

// lockAfterSaves: does the session end go on after the automatic saves? Not if one
// failed (the window stays open and says why), except while Windows shuts down, and
// after a bug in Zzip (endEmergency): then the rest is locked at once and the windows
// whose save failed stay open (keepUnsavedViewers).
func lockAfterSaves(r endReason, failed int, shuttingDown bool) bool {
	return r == endEmergency || exitAfterSaves(failed, shuttingDown)
}

// forceClose: a session end that may force-close programs Zzip started even while they
// show windows. Only the panic key: never a bug in Zzip or a normal end.
func forceClose(r endReason) bool { return r == endPanic }

// emergencyText is what the user is told after a bug made Zzip lock everything.
const emergencyText = "Σφάλμα στο Zzip: κλείδωσα ό,τι μπορούσα."

// closeToTray: closing the window only hides Zzip when the user chose
// «Ελαχιστοποίηση στην περιοχή ειδοποιήσεων»; otherwise (the default) closing the
// window is exit: everything is locked. «Έξοδος», updates and shutdown always exit.
func closeToTray(setting, explicitExit bool) bool { return setting && !explicitExit }

// relockSummary is the Greek report of a session end ("" when there was nothing to do).
func relockSummary(rep core.RelockReport, sessionFailed int) string {
	var s string
	if n := len(rep.Shredded) + len(rep.WrittenBack) + len(rep.NewArchives); n > 0 {
		switch w := len(rep.WrittenBack); {
		case w > 0 && n == 1:
			s = T("Ξανακλειδώθηκε 1 αρχείο που είχε ξεκλειδώσει το Zzip (με αλλαγές, γράφτηκε πίσω στο .zzip του).")
		case w > 0:
			s = Tf("Ξανακλειδώθηκαν %d αρχεία που είχε ξεκλειδώσει το Zzip (%d με αλλαγές, γράφτηκαν πίσω στο .zzip τους).", n, w)
		default:
			s = Tn(n, "Ξανακλειδώθηκε %d αρχείο που είχε ξεκλειδώσει το Zzip.",
				"Ξανακλειδώθηκαν %d αρχεία που είχε ξεκλειδώσει το Zzip.")
		}
	}
	if n := len(rep.NewArchives); n > 0 {
		s += " " + Tn(n, "%d αρχείο με αλλαγές κλειδώθηκε σε νέο .zzip δίπλα του (το αρχικό .zzip λείπει ή άλλαξε).",
			"%d αρχεία με αλλαγές κλειδώθηκαν σε νέο .zzip δίπλα τους (το αρχικό .zzip λείπει ή άλλαξε).")
	}
	if n := len(rep.Kept); n > 0 {
		s += " " + Tn(n, "⚠ %d αρχείο ΔΕΝ κλειδώθηκε ακόμα και έμεινε ως έχει:",
			"⚠ %d αρχεία ΔΕΝ κλειδώθηκαν ακόμα και έμειναν ως έχουν:")
		for i, k := range rep.Kept {
			if i == 5 {
				s += Tf(" … και άλλα %d", n-5)
				break
			}
			s += "\n• " + k.Path + ": " + k.Reason
		}
		s += "\n" + T("Θα ξαναδοκιμαστούν στο τέλος της επόμενης συνεδρίας και όταν ξανανοίξει το Zzip.")
	}
	if n := len(rep.Moved); n > 0 {
		s += " " + Tn(n, "%d αρχείο είχε μετονομαστεί ή μετακινηθεί μέσα στον φάκελο εξαγωγής· βρέθηκε και κλειδώθηκε κι αυτό.",
			"%d αρχεία είχαν μετονομαστεί ή μετακινηθεί μέσα στον φάκελο εξαγωγής· βρέθηκαν και κλειδώθηκαν κι αυτά.")
	}
	if n := len(rep.Gone); n > 0 {
		s += " " + Tn(n, "⚠ %d αρχείο δεν βρέθηκε (σβήστηκε, ή μετακινήθηκε έξω από τον φάκελο εξαγωγής: τότε είναι ακόμα ΞΕΚΛΕΙΔΩΤΟ εκεί). Ήταν στο:",
			"⚠ %d αρχεία δεν βρέθηκαν (σβήστηκαν, ή μετακινήθηκαν έξω από τον φάκελο εξαγωγής: τότε είναι ακόμα ΞΕΚΛΕΙΔΩΤΑ εκεί). Ήταν στο:")
		for i, g := range rep.Gone {
			if i == 5 {
				s += Tf(" … και άλλα %d", n-5)
				break
			}
			s += "\n• " + g
		}
	}
	if t := rep.NewFilesText(); t != "" {
		s += " " + t
	}
	if n := rep.Waiting; n > 0 {
		s += " " + Tn(n, "%d ξεκλείδωτο αρχείο από προηγούμενη φορά δεν αγγίχτηκε: θα σε ρωτήσει το Zzip στην επόμενη συνεδρία.",
			"%d ξεκλείδωτα αρχεία από προηγούμενη φορά δεν αγγίχτηκαν: θα σε ρωτήσει το Zzip στην επόμενη συνεδρία.")
	}
	if n := sessionFailed; n > 0 {
		s += " " + Tn(n, "⚠ %d ανοιχτό αρχείο δεν ξανακλειδώθηκε (το πρόγραμμά του δεν έκλεισε)· το αντίγραφο κρατήθηκε.",
			"⚠ %d ανοιχτά αρχεία δεν ξανακλειδώθηκαν (το πρόγραμμά τους δεν έκλεισε)· τα αντίγραφα κρατήθηκαν.")
	}
	return s
}

// pendingNoticeText is the start-up notice about files an earlier run left unlocked
// (another program kept them open when Zzip closed, a crash, a power cut).
func pendingNoticeText(paths []string) string {
	s := Tn(len(paths), "Την προηγούμενη φορά δεν κλείδωσε %d αρχείο που είχε ξεκλειδώσει το Zzip (κάποιο πρόγραμμα το κρατούσε ανοιχτό, ή διακοπή ρεύματος). Είναι ακόμα ξεκλείδωτο:",
		"Την προηγούμενη φορά δεν κλείδωσαν %d αρχεία που είχε ξεκλειδώσει το Zzip (κάποιο πρόγραμμα τα κρατούσε ανοιχτά, ή διακοπή ρεύματος). Είναι ακόμα ξεκλείδωτα:")
	for i, p := range paths {
		if i == 10 {
			s += Tf("\n… και άλλα %d", len(paths)-10)
			break
		}
		s += "\n• " + p
	}
	return s + "\n\n" + T("Για να κλειδωθούν: ξεκίνα τη συνεδρία με τον κωδικό σου, ή πάτα «Κλείδωσέ τα τώρα» στην Επισκόπηση. Δεν αγγίζεται τίποτα χωρίς να το επιβεβαιώσεις.")
}

// trayStillRunning is said when the window is hidden in the notification area.
const trayStillRunning = "Το Zzip τρέχει ακόμα· τα αρχεία μένουν ξεκλείδωτα μέχρι να το κλείσεις ή να πατήσεις Κλείδωμα όλων."

// trayMinimizedTip is the first-time balloon from the notification area, shown once per
// install when the minimize button hides the window next to the clock.
const trayMinimizedTip = "Το Zzip συνεχίζει εδώ, δίπλα στο ρολόι"

// trayTipSetting remembers that trayMinimizedTip was shown.
const trayTipSetting = "TrayMinTipShown"

// trayOpenText is the first and default item of the notification-area menu.
const trayOpenText = "Άνοιγμα Zzip"

// trayToolTip (at most 127 characters, Windows' limit).
func trayToolTip(version string) string {
	return Tf("Zzip %s · τρέχει ακόμα· τα αρχεία μένουν ξεκλείδωτα μέχρι να το κλείσεις ή να πατήσεις Κλείδωμα όλων", version)
}

// ---- «Νέα αρχεία στον φάκελο εξαγωγής» (RelockReport.NewFiles) ----

// onlyNewFilesLeft: the session end locked everything it tracked and the only thing left
// is new, untracked files in an extraction folder (the short «Έμειναν νέα αρχεία» text).
func onlyNewFilesLeft(rep core.RelockReport, sessionFailed int) bool {
	if len(rep.NewFiles) == 0 && !rep.NewFilesMore {
		return false
	}
	rest := rep
	rest.NewFiles, rest.NewFilesMore = nil, false
	return rest.AllLocked() && sessionFailed == 0
}

// maxPendingNewFiles: at most this many are kept for the next opening.
const maxPendingNewFiles = 200

// mergeNewFiles adds b to a (the newer entry wins for the same path), at most
// maxPendingNewFiles; more: some were dropped.
func mergeNewFiles(a, b []core.NewFile) (out []core.NewFile, more bool) {
	idx := map[string]int{}
	for _, list := range [][]core.NewFile{a, b} {
		for _, f := range list {
			k := strings.ToLower(f.Path)
			if i, ok := idx[k]; ok {
				out[i] = f
				continue
			}
			if len(out) == maxPendingNewFiles {
				more = true
				continue
			}
			idx[k] = len(out)
			out = append(out, f)
		}
	}
	return out, more
}

// pendingNewFiles is what is kept (sealed) between runs.
type pendingNewFiles struct {
	Version int            `json:"version"`
	Files   []core.NewFile `json:"files"`
	More    bool           `json:"more"`
}

// encodeNewFiles seals the list for a setting ("" for an empty list).
func encodeNewFiles(files []core.NewFile, more bool, prot core.JournalProtector) (string, error) {
	if len(files) == 0 && !more {
		return "", nil
	}
	b, err := json.Marshal(pendingNewFiles{Version: 1, Files: files, More: more})
	if err != nil {
		return "", err
	}
	sealed, err := prot.Protect(b)
	clear(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// decodeNewFiles opens a list sealed by encodeNewFiles. It only says what was reported:
// check each entry (stillNewFiles) before showing it.
func decodeNewFiles(s string, prot core.JournalProtector) ([]core.NewFile, bool, error) {
	if s == "" {
		return nil, false, nil
	}
	sealed, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, false, err
	}
	b, err := prot.Unprotect(sealed)
	if err != nil {
		return nil, false, err
	}
	defer clear(b)
	var p pendingNewFiles
	if err := json.Unmarshal(b, &p); err != nil || p.Version != 1 {
		return nil, false, errors.New(T("η λίστα νέων αρχείων είναι κατεστραμμένη"))
	}
	if len(p.Files) > maxPendingNewFiles {
		p.Files, p.More = p.Files[:maxPendingNewFiles], true
	}
	return p.Files, p.More, nil
}

// stillNewFiles keeps the entries that are still exactly the reported file (exists, not
// a link, same size and time, inside its extraction folder).
func stillNewFiles(files []core.NewFile) []core.NewFile {
	var out []core.NewFile
	for _, f := range files {
		if core.StillNewFile(f) {
			out = append(out, f)
		}
	}
	return out
}

// keptNewFiles: the entries of files whose path is in kept (left as they were).
func keptNewFiles(files []core.NewFile, kept []core.KeptFile) []core.NewFile {
	k := map[string]bool{}
	for _, f := range kept {
		k[strings.ToLower(f.Path)] = true
	}
	var out []core.NewFile
	for _, f := range files {
		if k[strings.ToLower(f.Path)] {
			out = append(out, f)
		}
	}
	return out
}

// newFilesListText lists the files for the «Κλείδωσέ τα / Σβήσ' τα / Άφησέ τα» dialog.
func newFilesListText(files []core.NewFile, more bool) string {
	var b strings.Builder
	for _, f := range files {
		fmt.Fprintf(&b, "%s   (%s)\r\n", f.Path, sizeGR(f.Size))
	}
	if more {
		b.WriteString(T("… και ίσως κι άλλα (ο φάκελος είναι πολύ μεγάλος για πλήρη έλεγχο).") + "\r\n")
	}
	return b.String()
}

// newFilesResult reports «Κλείδωσέ τα» (lock true: done are the new .zzip files) or
// «Σβήσ' τα» (done are the shredded files), and what was kept and why.
func newFilesResult(lock bool, done []string, kept []core.KeptFile) string {
	var s string
	switch n := len(done); {
	case lock && n > 0:
		s = Tn(n, "Κλειδώθηκε %d νέο αρχείο σε .zzip δίπλα του (το ξεκλείδωτο σβήστηκε οριστικά):",
			"Κλειδώθηκαν %d νέα αρχεία σε .zzip δίπλα τους (τα ξεκλείδωτα σβήστηκαν οριστικά):")
	case n > 0:
		s = Tn(n, "Σβήστηκε οριστικά %d νέο αρχείο:", "Σβήστηκαν οριστικά %d νέα αρχεία:")
	case lock:
		s = T("Δεν κλειδώθηκε κανένα αρχείο.")
	default:
		s = T("Δεν σβήστηκε κανένα αρχείο.")
	}
	for i, p := range done {
		if i == 5 {
			s += Tf("\n… και άλλα %d", len(done)-5)
			break
		}
		s += "\n• " + p
	}
	if n := len(kept); n > 0 {
		s += "\n\n" + Tn(n, "⚠ %d αρχείο έμεινε ως έχει (ξεκλείδωτο):", "⚠ %d αρχεία έμειναν ως έχουν (ξεκλείδωτα):")
		for i, k := range kept {
			if i == 5 {
				s += Tf("\n… και άλλα %d", n-5)
				break
			}
			s += "\n• " + k.Path + ": " + k.Reason
		}
		s += "\n" + T("Θα τα ξαναδείς στην Επισκόπηση («Χρειάζεσαι εσύ»).")
	}
	return s
}

// ---- the automatic saves when Zzip closes («Κλείδωμα όλων», exit) ----

// exitSaver is one viewer's automatic save (memViewer.exitSave).
type exitSaver struct {
	name  string // shown in the report
	group string // the archive it writes to: saves of one group run one after another ("": alone)
	// start begins the save; false = nothing to save. done is called once (UI thread).
	start func(done func(err error)) bool
}

// runExitSaves runs the saves: one archive's viewers one at a time, each starting from
// the version the previous one wrote; different archives side by side. next gets the
// names whose save failed. expire (the time limit) ends the wait: a save still running
// then counts as failed (its window stays open) and later results are ignored.
// UI thread only. left: how many saves are still running or waiting their turn.
func runExitSaves(items []exitSaver, next func(failed []string)) (expire func(), left func() int) {
	var queues [][]int
	byGroup := map[string]int{}
	for i, it := range items {
		if q, ok := byGroup[it.group]; ok && it.group != "" {
			queues[q] = append(queues[q], i)
			continue
		}
		if it.group != "" {
			byGroup[it.group] = len(queues)
		}
		queues = append(queues, []int{i})
	}
	var failed []string
	running := map[int]bool{}
	waiting := 0
	for _, q := range queues {
		waiting += len(q)
	}
	finished := false
	active := len(queues)
	finish := func() {
		if !finished {
			finished = true
			next(failed)
		}
	}
	var run func(q []int)
	run = func(q []int) {
		for len(q) > 0 {
			i, rest := q[0], q[1:]
			q = rest
			waiting--
			called, started := false, false
			func() {
				defer func() { recover() }() // a viewer bug never stops the locking
				started = items[i].start(func(err error) {
					if called {
						return
					}
					called = true
					if finished {
						return
					}
					delete(running, i)
					if err != nil {
						failed = append(failed, items[i].name)
					}
					run(rest)
				})
			}()
			if called {
				return // done at once: the callback went on with the rest
			}
			if started {
				running[i] = true
				return
			}
		}
		if active--; active == 0 {
			finish()
		}
	}
	if active == 0 {
		finish()
	}
	for _, q := range queues {
		if finished {
			break
		}
		run(q)
	}
	expire = func() {
		if finished {
			return
		}
		for i := range items { // still saving at the limit: failed, kept open
			if running[i] {
				failed = append(failed, items[i].name)
			}
		}
		finish()
	}
	left = func() int { return len(running) + waiting }
	return expire, left
}

// partialLeftoversText is the start-up notice about half-written extraction folders.
func partialLeftoversText(wiped, kept []string) string {
	var s string
	if n := len(wiped); n > 0 {
		s = Tn(n, "Σβήστηκε οριστικά %d μισοτελειωμένος φάκελος εξαγωγής που είχε μείνει από την προηγούμενη φορά (το Zzip σταμάτησε στη μέση του «Ξεκλείδωμα σε φάκελο»):",
			"Σβήστηκαν οριστικά %d μισοτελειωμένοι φάκελοι εξαγωγής που είχαν μείνει από την προηγούμενη φορά (το Zzip σταμάτησε στη μέση του «Ξεκλείδωμα σε φάκελο»):")
		for i, p := range wiped {
			if i == 5 {
				s += Tf("\n… και άλλοι %d", n-5)
				break
			}
			s += "\n• " + p
		}
	}
	if n := len(kept); n > 0 {
		if s != "" {
			s += "\n\n"
		}
		s += Tn(n, "⚠ %d μισοτελειωμένος φάκελος εξαγωγής δεν σβήστηκε (θα ξαναδοκιμαστεί στην επόμενη εκκίνηση ή δεν είναι πια φάκελος του Zzip):",
			"⚠ %d μισοτελειωμένοι φάκελοι εξαγωγής δεν σβήστηκαν (θα ξαναδοκιμαστούν στην επόμενη εκκίνηση ή δεν είναι πια φάκελοι του Zzip):")
		for i, p := range kept {
			if i == 5 {
				s += Tf("\n… και άλλοι %d", n-5)
				break
			}
			s += "\n• " + p
		}
	}
	return s
}

// ---- programs Zzip started for a temporary copy (rev24 #8) ----

// closeOurs: may the session end force-close a program Zzip started? Only on Panic
// (force), or when it shows no visible window at all: one that still shows a window,
// even only a dialog («Save changes?»), may hold unsaved work.
func closeOurs(force bool, visibleWindows int) bool { return force || visibleWindows == 0 }

// programDisplayName: «Word» for …\WINWORD.EXE, «Excel», «PowerPoint», otherwise the
// file name without .exe ("" when unknown).
func programDisplayName(image string) string {
	base := image
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	switch strings.ToLower(base) {
	case "winword.exe":
		return "Word"
	case "excel.exe":
		return "Excel"
	case "powerpnt.exe":
		return "PowerPoint"
	case "":
		return ""
	}
	if strings.EqualFold(filepath.Ext(base), ".exe") {
		base = base[:len(base)-4]
	}
	return base
}

// askingText: the programs left running because they still show a window (Word asking
// whether to save): their files stay in the relock journal.
func askingText(programs []string) string {
	seen := map[string]bool{}
	var names []string
	for _, p := range programs {
		if p == "" {
			p = T("πρόγραμμα")
		}
		if !seen[p] {
			seen[p] = true
			names = append(names, p)
		}
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return Tf("Το %s ρωτά αν θα αποθηκεύσεις· απάντησε και το Zzip θα το κλειδώσει την επόμενη φορά.", names[0])
	}
	return Tf("Τα %s ρωτούν αν θα αποθηκεύσεις· απάντησε και το Zzip θα τα κλειδώσει την επόμενη φορά.", strings.Join(names, ", "))
}
