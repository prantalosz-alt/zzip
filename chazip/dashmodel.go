package main

// «Επισκόπηση»: what the overview page shows, decided from what Zzip already knows
// (dashInputs). Pure Go so it is tested; the Windows side fills dashInputs
// (dash_windows.go) and dashlayout.go draws it.
//
// The big number is a protection score 0–100 rather than the count of protected
// files: a count only grows and says nothing about what is still exposed (it stays
// high with 50 unencrypted documents on the desktop and an unlocked Chrome), while
// the score moves with exactly the checks listed under it, and every «Χρειάζεσαι
// εσύ» item says how many points it gives back. The count is still shown, in the
// key/value list.

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"chazip/core"
)

type dashStatus int

const (
	stOK   dashStatus = iota // «Εντάξει»
	stWarn                   // «Προσοχή»
	stYou                    // «Χρειάζεται εσένα»
	stOff                    // «Ανενεργό»
	stBad                    // «Σε κίνδυνο» (red): e.g. no backup for a month
)

// The five status words. Consts, so they stay catalogue keys: the table is built
// before the language is known, and dashlayout.go draws T(dashStatusText[st]).
const (
	stTextOK   = "Εντάξει"
	stTextWarn = "Προσοχή"
	stTextYou  = "Χρειάζεται εσένα"
	stTextOff  = "Ανενεργό"
	stTextBad  = "Σε κίνδυνο"
)

var dashStatusText = [...]string{stOK: stTextOK, stWarn: stTextWarn, stYou: stTextYou, stOff: stTextOff, stBad: stTextBad}

// dashTarget is where a click on the overview goes.
type dashTarget int

const (
	goNone dashTarget = iota
	goSession
	goBrowsers
	goBrowserSetup // the «Browsers» page with the browser of the item selected
	goCloud
	goFolders
	goPasswords
	goSchedule
	goUpdates
	goCheckUpdate
	goScan
	goKit
	goRelock
	goRestart
	goSettings   // «Ρυθμίσεις»
	goRecall     // Windows privacy settings (Recall)
	goRecycleBin // «Κάδος (ασφαλής)»
	goNewFiles   // «Νέα αρχεία στον φάκελο εξαγωγής»: the lock / shred / leave dialog
	goProt       // a «Διόρθωσε» of a score card: Arg is "<fix>|<drive or browser>"
	goBackup     // «Αντίγραφα ασφαλείας»
	goBackupTest // «Αντίγραφα ασφαλείας» → the restore wizard (a test restore)
)

// Browser vault states for dashInputs.
const (
	brNone     = iota // not installed / not set up
	brLocked          // set up and locked
	brRunning         // unlocked: Zzip runs it and locks it when it closes
	brLeftover        // unlocked profile left on the disk (crash): must be locked
)

// dashInputs is everything the overview is computed from.
type dashInputs struct {
	Now time.Time

	SessionActive bool
	SessionLeft   time.Duration
	SessionNever  bool // «Λήξη συνεδρίας»: ποτέ
	Unlocked      int  // files Zzip unlocked onto the disk, still tracked for relocking
	OpenFiles     int  // files opened from archives, still open

	Scanned, Scanning bool
	Unencrypted       int

	Browsers []dashBrowser // installed browsers

	CloudDetected, CloudConfigured, CloudOpen bool

	Folders, FoldersOpen int

	PwVault, PwKnown          bool // a password vault exists; its health is known (unlocked in this run)
	PwOpen                    bool
	PwTotal, PwWeak, PwReused int
	PwPwned                   int

	SchedEnabled bool
	SchedLast    time.Time // last run ("" = never)
	SchedFailed  bool      // the last run had errors
	SchedError   string
	SchedNext    time.Time

	UpdateOn     bool
	UpdateOK     bool   // a check succeeded in this run
	UpdateFailed bool   // the last check failed and none succeeded yet
	UpdateReady  string // a newer version is installed, starts at the next opening
	// UpdateStale: updates may be blocked (no fresh signed manifest for too long, or a
	// rollback / stale one was refused); UpdateStaleMsg says why (Greek)
	UpdateStale    bool
	UpdateStaleMsg string

	// NewFiles: untracked files a session end found in an extraction folder, still
	// waiting for «Κλείδωσέ τα» / «Σβήσ' τα» (NewFilesMore: the list was cut short)
	NewFiles     int
	NewFilesMore bool

	Kit int // 0 none, 1 made but not confirmed (or unreadable), 2 confirmed

	Archives         int
	ArchivesCounting bool

	LastShred       time.Time
	LastShredApprox bool // from the hourly log: only the day is known
	LogOn           bool

	Version string // this Zzip (the header shows it with the update state)

	// security-relevant settings, shown so a silent change (malware, another user) is seen
	RelockOff   bool          // «Κλείδωσε ξανά τα αρχεία που ξεκλείδωσα…» is off
	LockEndsOff bool          // «Κλείδωμα συνεδρίας με Win+L / αναστολή» is off
	Idle        time.Duration // «Λήξη συνεδρίας μετά από αδράνεια» (0 = never)
	PanicOn     bool          // the panic key
	CloseToTray bool          // ✕ only hides Zzip (files stay unlocked)

	Recall bool // Windows Recall may be taking snapshots of the screen

	BinItems int // files in the Recycle Bin (easily recoverable)
	BinBytes int64

	// «Αντίγραφα ασφαλείας»: only dates and a flag (no names)
	BackupSetup   bool      // a disk and sources are chosen
	BackupLast    time.Time // the last complete backup
	BackupBad     bool      // the last check found damaged / missing data
	BackupRestore time.Time // the last restore (a test restore counts)

	// the three score cards (dashprot.go); left empty, a card is not shown and its
	// part of the overall score is not counted
	DocsOn      bool
	Docs        core.DocInputs
	Drives      []core.DriveInputs
	BrowserInfo []core.BrowserInputs
	SelDrive    string // the drive / browser the cards show ("" = the first)
	SelBrowser  string
	HowOpen     bool // «Πώς υπολογίζεται» is open
}

type dashBrowser struct {
	ID, Name string
	State    int
}

// dashRow is one line of «Προστασία».
type dashRow struct {
	ID, Title, Sub string
	Status         dashStatus
	Icon           int
	Areas          []actArea // its sparkline
	Go             dashTarget
	weight, credit float64 // credit < 0: not counted in the score
}

type dashFactor struct {
	id             string
	weight, credit float64
}

// dashNeed is one item of «Χρειάζεσαι εσύ».
type dashNeed struct {
	ID          string
	Count       int // what it was about when snoozed (it comes back if it grows)
	Title, Sub  string
	Button, Arg string
	Go          dashTarget
	Gain        int // points it gives back
}

// dashAlert is a strip under the hero card.
type dashAlert struct {
	ID, Text, Sub, Button string
	Go                    dashTarget
	Tone                  dashStatus
}

const scoreUnencrypted, scoreKit = "scan", "kit"

func browserNamed(bs []dashBrowser) (setup bool, missing dashBrowser, leftover bool, running bool) {
	missing.State = -1
	for _, b := range bs {
		switch b.State {
		case brNone:
			if missing.State < 0 {
				missing = b
			}
		case brLeftover:
			setup, leftover = true, true
		case brRunning:
			setup, running = true, true
		default:
			setup = true
		}
	}
	return
}

// dashRows: the «Προστασία» list, each with its share of the score.
func dashRows(in dashInputs) []dashRow {
	var rows []dashRow
	// Συνεδρία
	r := dashRow{ID: "session", Title: T("Συνεδρία"), Icon: iconLock, Areas: []actArea{areaSession, areaArchive}, Go: goSession, weight: 10}
	switch {
	case in.Unlocked > 0 && !in.SessionActive:
		r.Status, r.credit = stYou, 0
		r.Sub = Tn(in.Unlocked, "%d αρχείο έμεινε ξεκλείδωτο", "%d αρχεία έμειναν ξεκλείδωτα")
	case in.SessionActive && in.SessionNever:
		r.Status, r.credit, r.Icon = stWarn, 0.5, iconUnlock
		r.Sub = T("ενεργή · χωρίς λήξη με αδράνεια")
	case in.SessionActive:
		r.Status, r.credit, r.Icon = stOK, 1, iconUnlock
		r.Sub = Tf("ενεργή · λήγει σε %s", minutesGR(in.SessionLeft))
	default:
		r.Status, r.credit = stOK, 1
		r.Sub = T("κλειδωμένη · όλα κλειστά")
	}
	if in.SessionActive && in.Unlocked > 0 {
		r.Sub += " · " + Tn(in.Unlocked, "%d ξεκλείδωτο", "%d ξεκλείδωτα")
	}
	rows = append(rows, r)

	// Κλειδωμένα browsers
	r = dashRow{ID: "browsers", Title: T("Κλειδωμένα browsers"), Icon: iconGlobe, Areas: []actArea{areaBrowser}, Go: goBrowsers, weight: 15}
	setup, missing, leftover, running := browserNamed(in.Browsers)
	switch {
	case len(in.Browsers) == 0:
		r.Status, r.credit, r.Sub = stOff, -1, T("δεν βρέθηκε Chrome, Edge ή Brave")
	case leftover:
		r.Status, r.credit, r.Sub = stWarn, 0.5, T("έμεινε ξεκλείδωτο από διακοπή · κλείδωσέ το")
	case running:
		r.Status, r.credit, r.Sub = stOK, 1, T("ανοιχτό τώρα · κλειδώνει όταν κλείσει")
	case setup:
		r.Status, r.credit, r.Sub = stOK, 1, T("κωδικοί, ιστορικό, cookies κρυπτογραφημένα")
	default:
		r.Status, r.credit, r.Go = stYou, 0, goBrowserSetup
		r.Sub = Tf("το %s δεν είναι κλειδωμένο", missing.Name)
	}
	rows = append(rows, r)

	// Φάκελος cloud (optional: counted only once it exists)
	r = dashRow{ID: "cloud", Title: T(pgCloud), Icon: iconCloud, Areas: []actArea{areaCloud}, Go: goCloud, weight: 10, credit: 1}
	switch {
	case !in.CloudConfigured && in.CloudDetected:
		r.Status, r.credit, r.Sub = stOff, -1, T("δεν έχει ρυθμιστεί · το cloud βλέπει ό,τι ανεβάζεις")
	case !in.CloudConfigured:
		r.Status, r.credit, r.Sub = stOff, -1, T("δεν έχει ρυθμιστεί")
	case in.CloudOpen:
		r.Status, r.Sub = stOK, T("ξεκλείδωτος τώρα · το cloud βλέπει μόνο κρυπτογραφημένα")
	default:
		r.Status, r.Sub = stOK, T("κλειδωμένος")
	}
	rows = append(rows, r)

	// Κλειδωμένοι φάκελοι (optional)
	r = dashRow{ID: "folders", Title: T(lfPageName), Icon: iconFolder, Areas: []actArea{areaFolder}, Go: goFolders, weight: 10, credit: 1}
	switch {
	case in.Folders == 0:
		r.Status, r.credit, r.Sub = stOff, -1, T("κανένας ακόμα · π.χ. Φωτογραφίες, Λήψεις")
	case in.FoldersOpen > 0 && !in.SessionActive:
		r.Status, r.credit = stWarn, 0.5
		r.Sub = Tf("%d από %d ξεκλείδωτοι χωρίς συνεδρία", in.FoldersOpen, in.Folders)
	case in.FoldersOpen > 0:
		r.Status, r.Sub = stOK, Tf("%d από %d ξεκλείδωτοι · κλειδώνουν με τη συνεδρία", in.FoldersOpen, in.Folders)
	default:
		r.Status, r.Sub = stOK, Tn(in.Folders, "%d φάκελος κλειδωμένος", "%d φάκελοι κλειδωμένοι")
	}
	rows = append(rows, r)

	// Κωδικοί (optional)
	r = dashRow{ID: "passwords", Title: T(pgPw), Icon: iconKey, Areas: []actArea{areaPasswords}, Go: goPasswords, weight: 15, credit: 1}
	bad := in.PwWeak + in.PwReused
	switch {
	case !in.PwVault:
		r.Status, r.credit, r.Sub = stOff, -1, T("δεν χρησιμοποιείς ακόμα τους Κωδικούς")
	case !in.PwKnown:
		r.Status, r.Sub = stOK, T("κλειδωμένοι · ο έλεγχος υγείας γίνεται όταν τους ξεκλειδώσεις")
	case in.PwPwned > 0:
		r.Status, r.credit, r.Sub = stYou, 0, pwSummaryGR(in)
	case bad > 0:
		r.Status, r.credit, r.Sub = stWarn, 0.5, pwSummaryGR(in)
	default:
		r.Status, r.Sub = stOK, Tf("%s · κανένας αδύναμος", Tn(in.PwTotal, "%d κωδικός", "%d κωδικοί"))
	}
	rows = append(rows, r)

	// Προγραμματισμένος καθαρισμός
	r = dashRow{ID: "schedule", Title: T("Προγραμματισμένος καθαρισμός"), Icon: iconClock, Areas: []actArea{areaSchedule}, Go: goSchedule, weight: 10}
	switch {
	case !in.SchedEnabled:
		r.Status, r.credit, r.Sub = stOff, 0.3, T("ίχνη και υπολείμματα μένουν μέχρι να τα σβήσεις")
	case in.SchedFailed:
		r.Status, r.credit, r.Sub = stWarn, 0.5, Tf("η τελευταία εκτέλεση απέτυχε · %s", agoGR(in.SchedLast, in.Now, false))
	case !in.SchedLast.IsZero():
		r.Status, r.credit, r.Sub = stOK, 1, Tf("τελευταία: %s", agoGR(in.SchedLast, in.Now, false))
	default:
		r.Status, r.credit, r.Sub = stOK, 1, T("δεν έχει τρέξει ακόμα")
	}
	if in.SchedEnabled && !in.SchedNext.IsZero() {
		r.Sub += Tf(" · επόμενη %s", nextGR(in.SchedNext, in.Now))
	}
	rows = append(rows, r)

	// Αντίγραφα ασφαλείας
	rows = append(rows, backupRow(in))

	// Ρυθμίσεις ασφαλείας
	rows = append(rows, safetyRow(in))

	// Αυτόματες ενημερώσεις
	r = dashRow{ID: "updates", Title: T("Αυτόματες ενημερώσεις"), Icon: iconRefresh, Go: goUpdates, weight: 10}
	switch {
	case !in.UpdateOn:
		r.Status, r.credit, r.Sub = stOff, 0, T("οι διορθώσεις ασφαλείας δεν έρχονται μόνες τους")
	case in.UpdateReady != "":
		r.Status, r.credit, r.Sub = stOK, 1, Tf("η %s ξεκινά στο επόμενο άνοιγμα", in.UpdateReady)
	case in.UpdateFailed:
		r.Status, r.credit, r.Sub = stWarn, 0.5, T("ο έλεγχος δεν συνδέθηκε · θα ξαναδοκιμάσει")
	case in.UpdateOK:
		r.Status, r.credit, r.Sub = stOK, 1, T("έχεις την πιο πρόσφατη έκδοση")
	default:
		r.Status, r.credit, r.Sub = stOK, 1, T("ενεργές · μόνο υπογεγραμμένες εκδόσεις")
	}
	rows = append(rows, r)
	return rows
}

// backupRow: no backup is a real risk (a disk dies, ransomware), so it counts even when
// not set up; 14 days without one is amber, 30 red.
func backupRow(in dashInputs) dashRow {
	r := dashRow{ID: "backup", Title: T("Αντίγραφα ασφαλείας"), Icon: iconBackup, Areas: []actArea{areaBackup}, Go: goBackup, weight: 10}
	days := backupDays(in.BackupLast, in.Now)
	switch {
	case !in.BackupSetup:
		r.Status, r.credit, r.Sub = stOff, 0.3, T("κανένα αντίγραφο σε εξωτερικό δίσκο")
	case in.BackupBad:
		r.Status, r.credit, r.Sub = stBad, 0, T("ο έλεγχος βρήκε αλλοιωμένα δεδομένα · κάνε νέο αντίγραφο")
	case days < 0:
		r.Status, r.credit, r.Sub = stYou, 0, T("δεν έχει γίνει ακόμα το πρώτο αντίγραφο")
	case days >= bkRedDays:
		r.Status, r.credit, r.Sub = stBad, 0, Tf("τελευταίο: %s", backupAgeGR(in.BackupLast, in.Now))
	case days >= bkAmberDays:
		r.Status, r.credit, r.Sub = stWarn, 0.5, Tf("τελευταίο: %s", backupAgeGR(in.BackupLast, in.Now))
	default:
		r.Status, r.credit, r.Sub = stOK, 1, Tf("τελευταίο: %s", backupAgeGR(in.BackupLast, in.Now))
	}
	return r
}

// safetyRow shows the settings a silent change would weaken.
func safetyRow(in dashInputs) dashRow {
	r := dashRow{ID: "safety", Title: T("Ρυθμίσεις ασφαλείας"), Icon: iconKey, Go: goSettings, weight: 10}
	var off, on []string
	if in.RelockOff {
		off = append(off, T("ξανακλείδωμα αρχείων"))
	} else {
		on = append(on, T("ξανακλείδωμα ✓"))
	}
	if in.LockEndsOff {
		off = append(off, T("κλείδωμα με Win+L"))
	} else {
		on = append(on, "Win+L ✓")
	}
	if in.Idle == 0 { // already counted by «Συνεδρία» (χωρίς λήξη): shown, not scored twice
		on = append(on, T("αδράνεια: ποτέ"))
	} else {
		on = append(on, Tf("αδράνεια %s", minutesGR(in.Idle)))
	}
	if in.PanicOn {
		on = append(on, T("πανικός ✓"))
	}
	if in.CloseToTray {
		on = append(on, T("✕ = κρύψιμο"))
	}
	switch {
	case len(off) > 0:
		r.Status, r.credit = stWarn, 1-0.3*float64(len(off))
		r.Sub = Tf("⚠ κλειστά: %s", strings.Join(off, ", "))
		if len(on) > 0 {
			r.Sub += " · " + strings.Join(on, " · ")
		}
	default:
		r.Status, r.credit, r.Sub = stOK, 1, strings.Join(on, " · ")
	}
	return r
}

func pwSummaryGR(in dashInputs) string {
	var p []string
	if in.PwPwned > 0 {
		p = append(p, Tf("%d σε διαρροή", in.PwPwned))
	}
	if in.PwWeak > 0 {
		p = append(p, Tn(in.PwWeak, "%d αδύναμος", "%d αδύναμοι"))
	}
	if in.PwReused > 0 {
		p = append(p, Tn(in.PwReused, "%d ίδιος σε πολλές σελίδες", "%d ίδιοι σε πολλές σελίδες"))
	}
	return strings.Join(p, " · ")
}

// dashFactors: the rows plus what is not a row (unencrypted files, the recovery kit).
func dashFactors(in dashInputs) []dashFactor {
	var fs []dashFactor
	for _, r := range dashRows(in) {
		fs = append(fs, dashFactor{r.ID, r.weight, r.credit})
	}
	if in.Scanned {
		c := 1.0
		switch {
		case in.Unencrypted > 20:
			c = 0
		case in.Unencrypted > 5:
			c = 0.25
		case in.Unencrypted > 0:
			c = 0.5
		}
		fs = append(fs, dashFactor{scoreUnencrypted, 20, c})
	}
	fs = append(fs, dashFactor{scoreKit, 10, []float64{0, 0.5, 1}[max(0, min(2, in.Kit))]})
	return fs
}

func scoreOf(fs []dashFactor) int {
	var got, all float64
	for _, f := range fs {
		if f.credit < 0 {
			continue
		}
		got += f.weight * f.credit
		all += f.weight
	}
	if all == 0 {
		return 100
	}
	return int(math.Round(100 * got / all))
}

// baseFactors: the factors of the «Προστασία» part; what a card measures better
// (plaintext documents, the browsers) is left to the card when the card is shown.
func baseFactors(in dashInputs) []dashFactor {
	var out []dashFactor
	for _, f := range dashFactors(in) {
		if (f.id == scoreUnencrypted && in.DocsOn) || (f.id == "browsers" && len(in.BrowserInfo) > 0) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// dashScore is the big number: the weighted combination of the parts.
func dashScore(in dashInputs) int { return core.Overall(dashParts(in, scoreOf(baseFactors(in)))) }

// dashGain: points the score gains when factor id is fully fixed.
func dashGain(in dashInputs, id string) int {
	fs := baseFactors(in)
	for i := range fs {
		if fs[i].id == id && fs[i].credit >= 0 {
			fs[i].credit = 1
		}
	}
	return core.Overall(dashParts(in, scoreOf(fs))) - dashScore(in)
}

func scoreVerdict(s int) string {
	switch {
	case s >= 85:
		return T("Καλά προστατευμένο")
	case s >= 60:
		return T("Θέλει λίγη δουλειά")
	}
	return T("Εκτεθειμένο: δες τι χρειάζεται από σένα")
}

// dashNeeds: «Χρειάζεσαι εσύ», without what is snoozed.
func dashNeeds(in dashInputs, sn snoozes) []dashNeed {
	var out []dashNeed
	add := func(n dashNeed, factor string) {
		if sn.hidden(n.ID, n.Count, in.Now) {
			return
		}
		if factor != "" {
			n.Gain = dashGain(in, factor)
		}
		out = append(out, n)
	}
	if in.Scanned && in.Unencrypted > 0 && !in.DocsOn {
		add(dashNeed{ID: "scan", Count: in.Unencrypted, Go: goScan, Button: T(ctaCheck),
			Title: Tn(in.Unencrypted, "Βρέθηκε %d ακρυπτογράφητο αρχείο", "Βρέθηκαν %d ακρυπτογράφητα αρχεία"),
			Sub:   T("Έγγραφα ή φωτογραφίες που όποιος πάρει τον δίσκο (ή το cloud) τα διαβάζει. Κλείδωσέ τα με ένα κλικ.")}, scoreUnencrypted)
	}
	if in.PwVault && in.PwKnown && in.PwPwned+in.PwWeak+in.PwReused > 0 {
		n := in.PwPwned + in.PwWeak + in.PwReused
		t := Tn(n, "%d κωδικός αδύναμος / σε διαρροή", "%d κωδικοί αδύναμοι / σε διαρροή")
		add(dashNeed{ID: "passwords", Count: n, Go: goPasswords, Button: T(pgPw), Title: t,
			Sub: Tf("%s. Άλλαξέ τους στις σελίδες τους και αποθήκευσε τους νέους.", capFirst(pwSummaryGR(in)))}, "passwords")
	}
	if in.Kit < 2 {
		n := dashNeed{ID: "kit", Go: goKit, Button: T("Κιτ"), Title: T("Δεν έχεις κιτ ανάκτησης"),
			Sub: T("Αν ξεχάσεις τον κύριο κωδικό, κανείς δεν ανοίγει τα αρχεία σου, ούτε εμείς. Ένα χαρτί σε συρτάρι το λύνει.")}
		if in.Kit == 1 {
			n.ID, n.Title = "kitconfirm", T("Το κιτ ανάκτησης δεν επιβεβαιώθηκε")
			n.Sub = T("Επιβεβαίωσε ότι το τυπωμένο κιτ διαβάζεται, πριν το χρειαστείς.")
		}
		add(n, scoreKit)
	}
	if setup, missing, _, _ := browserNamed(in.Browsers); !setup && missing.State == brNone && len(in.BrowserInfo) == 0 {
		add(dashNeed{ID: "browser-" + missing.ID, Go: goBrowserSetup, Arg: missing.ID, Button: T(ctaSetUp),
			Title: Tf("Το %s δεν είναι κλειδωμένο", missing.Name),
			Sub:   Tf("Κωδικοί, ιστορικό και cookies μένουν ανοιχτά στον δίσκο. Το Zzip τα μεταφέρει σε κλειδωμένο %s.", missing.Name)}, "browsers")
	}
	switch days := backupDays(in.BackupLast, in.Now); {
	case !in.BackupSetup:
		add(dashNeed{ID: "backup", Go: goBackup, Button: T(ctaSetUp),
			Title: T("Δεν έχεις αντίγραφο ασφαλείας"),
			Sub:   T("Ένας δίσκος που χαλάει, ένα ransomware ή μια κλοπή, και τα αρχεία χάνονται. Το Zzip κρατά κρυπτογραφημένο αντίγραφο σε εξωτερικό δίσκο.")}, "backup")
	case in.BackupBad:
		add(dashNeed{ID: "backup", Go: goBackup, Button: T("Λεπτομέρειες"),
			Title: T("Το αντίγραφο ασφαλείας έχει αλλοιωμένα δεδομένα"),
			Sub:   T("Ο έλεγχος βρήκε κομμάτια που λείπουν ή άλλαξαν. Κάνε νέο αντίγραφο τώρα· αν ξαναγίνει, άλλαξε δίσκο.")}, "backup")
	case days < 0 || days >= bkAmberDays:
		t := T("Δεν έχει γίνει ακόμα αντίγραφο ασφαλείας")
		if days >= 0 {
			t = Tf("Το τελευταίο αντίγραφο ασφαλείας είναι %s", backupAgeGR(in.BackupLast, in.Now))
		}
		add(dashNeed{ID: "backupold", Count: max(days, 0) / 7, Go: goBackup, Button: T("Αντίγραφο"), Title: t,
			Sub: T("Σύνδεσε τον δίσκο: γράφεται μόνο ό,τι άλλαξε, και μετά τον αποσυνδέεις με ασφάλεια.")}, "backup")
	case backupDays(in.BackupRestore, in.Now) < 0 || backupDays(in.BackupRestore, in.Now) >= 30:
		add(dashNeed{ID: "backuptest", Count: backupDays(in.BackupRestore, in.Now) / 30, Go: goBackupTest, Button: T("Δοκιμή"),
			Title: T("Δοκίμασε μια επαναφορά από το αντίγραφο"),
			Sub:   T("Μία φορά τον μήνα: διάλεξε ένα αρχείο και δες το (στη μνήμη, χωρίς να γραφτεί). Έτσι ξέρεις ότι το αντίγραφο δουλεύει.")}, "")
	}
	if in.Recall {
		add(dashNeed{ID: "recall", Go: goRecall, Button: T("Απόρρητο"),
			Title: T("Το Windows Recall μπορεί να κρατά στιγμιότυπα της οθόνης"),
			Sub:   T("Τα παράθυρα του Zzip εξαιρούνται, όχι όμως το Word, το LibreOffice ή ό,τι άλλο ανοίγει ξεκλείδωτο. Κλείσε το Recall στις Ρυθμίσεις → Απόρρητο.")}, "")
	}
	if in.BinItems > 0 {
		add(dashNeed{ID: "recyclebin", Go: goRecycleBin, Button: T("Άδειασμα με Zzip"),
			Title: Tf("Ο κάδος έχει %s (%s) που ανακτώνται εύκολα", Tn(in.BinItems, "%d αρχείο", "%d αρχεία"), sizeGR(in.BinBytes)),
			Sub:   T("Τα αρχεία στον Κάδο ανακύκλωσης δεν έχουν σβηστεί. Δες τα με ασφάλεια και άδειασέ τον οριστικά (Gutmann 35).")}, "")
	}
	switch {
	case !in.UpdateOn || in.UpdateReady != "":
	case in.UpdateStale: // includes "not connected" for a long time: one item, not two
		sub := in.UpdateStaleMsg
		if sub == "" {
			sub = T("Δεν ήρθε πρόσφατη υπογεγραμμένη ενημέρωση. Οι διορθώσεις ασφαλείας ίσως δεν φτάνουν ως εσένα.")
		}
		add(dashNeed{ID: "update", Go: goCheckUpdate, Button: T("Έλεγξε τώρα"),
			Title: T("Οι ενημερώσεις έχουν παγώσει"), Sub: sub}, "updates")
	case in.UpdateFailed:
		add(dashNeed{ID: "update", Go: goCheckUpdate, Button: T("Δοκίμασε τώρα"),
			Title: T("Η αυτόματη ενημέρωση δεν έχει συνδεθεί"),
			Sub:   T("Ο τελευταίος έλεγχος απέτυχε (χωρίς σύνδεση ή μπλοκαρισμένος). Οι διορθώσεις ασφαλείας δεν φτάνουν ως εσένα.")}, "updates")
	}
	if in.NewFiles > 0 || in.NewFilesMore {
		t := Tn(in.NewFiles, "%d νέο ξεκλείδωτο αρχείο στον φάκελο εξαγωγής", "%d νέα ξεκλείδωτα αρχεία στον φάκελο εξαγωγής")
		if in.NewFilesMore {
			t += T(" (ίσως κι άλλα)")
		}
		add(dashNeed{ID: "newfiles", Count: in.NewFiles, Go: goNewFiles, Button: T("Δες τα"), Title: t,
			Sub: T("Ένα πρόγραμμα αποθήκευσε αντίγραφο με νέο όνομα (π.χ. «Αποθήκευση ως») εκεί που είχες ξεκλειδώσει αρχεία. Κλείδωσέ τα ή σβήσ' τα.")}, "")
	}
	out = append(out, protNeeds(in, sn)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Gain > out[j].Gain }) // most points first
	if len(out) > maxNeeds {
		out = out[:maxNeeds]
	}
	return out
}

// maxNeeds: «Χρειάζεσαι εσύ» shows the most rewarding ones.
const maxNeeds = 8

// dashAlerts: the strips, only when relevant.
func dashAlerts(in dashInputs) []dashAlert {
	var out []dashAlert
	if in.Unlocked > 0 {
		out = append(out, dashAlert{ID: "unlocked", Tone: stWarn, Go: goRelock, Button: T("Κλείδωσέ τα τώρα"),
			Text: Tn(in.Unlocked, "%d αρχείο είναι ακόμα ξεκλείδωτο από τη συνεδρία", "%d αρχεία είναι ακόμα ξεκλείδωτα από τη συνεδρία"),
			Sub:  T("Όσα δεν άλλαξαν σβήνονται οριστικά· όσα άλλαξαν γράφονται πίσω στο .zzip τους.")})
	}
	if in.UpdateReady != "" {
		out = append(out, dashAlert{ID: "update", Tone: stOK, Go: goRestart, Button: T("Επανεκκίνηση"),
			Text: T("Νέα έκδοση διαθέσιμη"), Sub: Tf("Η %s εγκαταστάθηκε και ξεκινά στο επόμενο άνοιγμα του Zzip.", in.UpdateReady)})
	}
	if in.SchedEnabled && in.SchedFailed {
		s := Tf("Τελευταία εκτέλεση %s", agoGR(in.SchedLast, in.Now, false))
		if in.SchedError != "" {
			s += ": " + in.SchedError
		}
		out = append(out, dashAlert{ID: "schedule", Tone: stYou, Go: goSchedule, Button: T("Λεπτομέρειες"),
			Text: T("Ο προγραμματισμένος καθαρισμός απέτυχε"), Sub: s})
	}
	return out
}

// ---- «Αργότερα»: snoozed for 7 days ----

const snoozeFor = 7 * 24 * time.Hour

type snoozeEntry struct {
	until time.Time
	n     int
}

// snoozes: item ID -> until when it is hidden, and its count then.
type snoozes map[string]snoozeEntry

func parseSnoozes(s string) snoozes {
	out := snoozes{}
	for _, p := range strings.Split(s, ";") {
		f := strings.Split(p, ":")
		if len(f) != 3 || f[0] == "" {
			continue
		}
		u, err1 := strconv.ParseInt(f[1], 10, 64)
		n, err2 := strconv.Atoi(f[2])
		if err1 == nil && err2 == nil {
			out[f[0]] = snoozeEntry{time.Unix(u, 0), n}
		}
	}
	return out
}

func (s snoozes) String() string {
	ids := make([]string, 0, len(s))
	for id := range s {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var p []string
	for _, id := range ids {
		p = append(p, fmt.Sprintf("%s:%d:%d", id, s[id].until.Unix(), s[id].n))
	}
	return strings.Join(p, ";")
}

// snooze hides id for 7 days; n is its count now (it comes back sooner if it grows).
func (s snoozes) snooze(id string, n int, now time.Time) {
	s[id] = snoozeEntry{now.Add(snoozeFor), n}
	s.prune(now)
}

// hidden: snoozed, not expired, and not grown since (more unencrypted files, more
// weak passwords).
func (s snoozes) hidden(id string, n int, now time.Time) bool {
	e, ok := s[id]
	if !ok || !now.Before(e.until) {
		return false
	}
	if e.until.Sub(now) > snoozeFor+time.Hour { // a clock set back: never hidden for weeks
		return false
	}
	return n <= e.n
}

func (s snoozes) prune(now time.Time) {
	for id, e := range s {
		if !now.Before(e.until) {
			delete(s, id)
		}
	}
}

// ---- Greek text ----

// The day and month names are functions, not tables: a table is filled while the
// package's variables are initialised, which is before initLang has decided the
// language, so the names have to go through T at the moment they are drawn.
func grWeekday(d time.Weekday) string {
	return [...]string{T("Κυριακή"), T("Δευτέρα"), T("Τρίτη"), T("Τετάρτη"), T("Πέμπτη"), T("Παρασκευή"), T("Σάββατο")}[d]
}

func grWeekdayShort(d time.Weekday) string {
	return [...]string{T("Κυ"), T("Δε"), T("Τρ"), T("Τε"), T("Πε"), T("Πα"), T("Σα")}[d]
}

// grMonthGen: the genitive the Greek date line needs («21 Νοεμβρίου»).
func grMonthGen(m time.Month) string {
	return [...]string{T("Ιανουαρίου"), T("Φεβρουαρίου"), T("Μαρτίου"), T("Απριλίου"), T("Μαΐου"), T("Ιουνίου"),
		T("Ιουλίου"), T("Αυγούστου"), T("Σεπτεμβρίου"), T("Οκτωβρίου"), T("Νοεμβρίου"), T("Δεκεμβρίου")}[m-1]
}

func grMonthShort(m time.Month) string {
	return [...]string{T("Ιαν"), T("Φεβ"), T("Μαρ"), T("Απρ"), T("Μαΐ"), T("Ιουν"),
		T("Ιουλ"), T("Αυγ"), T("Σεπ"), T("Οκτ"), T("Νοε"), T("Δεκ")}[m-1]
}

// dateLineGR: «Σάββατο, 21 Νοεμβρίου · 05:20».
func dateLineGR(t time.Time) string {
	return fmt.Sprintf("%s, %d %s · %02d:%02d", grWeekday(t.Weekday()), t.Day(), grMonthGen(t.Month()), t.Hour(), t.Minute())
}

// agoGR: «σήμερα 14:02», «χθες 09:10», «πριν 3 ημέρες», «12 Νοε»; approx: only the day.
func agoGR(t, now time.Time, approx bool) string {
	if t.IsZero() {
		return "—"
	}
	days := wallDay(now) - wallDay(t)
	hm := fmt.Sprintf("%02d:%02d", t.Hour(), t.Minute())
	switch {
	case days < 0:
		return fmt.Sprintf("%d %s", t.Day(), grMonthShort(t.Month()))
	case days == 0:
		if approx {
			return T("σήμερα")
		}
		return Tf("σήμερα %s", hm)
	case days == 1:
		if approx {
			return T("χθες")
		}
		return Tf("χθες %s", hm)
	case days < 7:
		return Tf("πριν %d ημέρες", days)
	}
	return fmt.Sprintf("%d %s", t.Day(), grMonthShort(t.Month()))
}

// nextGR: «σήμερα 21:00», «αύριο 21:00», «Δευτέρα 21:00».
func nextGR(t, now time.Time) string {
	hm := fmt.Sprintf("%02d:%02d", t.Hour(), t.Minute())
	switch wallDay(t) - wallDay(now) {
	case 0:
		return Tf("σήμερα %s", hm)
	case 1:
		return Tf("αύριο %s", hm)
	}
	return grWeekday(t.Weekday()) + " " + hm
}

// countGR: «1 αρχείο», «3 αρχεία».
func countGR(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// capFirst: the first letter in capitals.
func capFirst(s string) string {
	for i, r := range s {
		return strings.ToUpper(string(r)) + s[i+len(string(r)):]
	}
	return s
}

func minutesGR(d time.Duration) string {
	return fmt.Sprintf("%d′", int((d+time.Minute-1)/time.Minute))
}

// grCapsAccents pairs each accented Greek capital with its plain one: a character
// map, not text (nothing here is translated).
const grCapsAccents = "ΆΑΈΕΉΗΊΙΌΟΎΥΏΩΐΪΰΫ"

var grCapsRepl = func() *strings.Replacer {
	r := []rune(grCapsAccents)
	pairs := make([]string, 0, len(r))
	for i := 0; i+1 < len(r); i += 2 {
		pairs = append(pairs, string(r[i]), string(r[i+1]))
	}
	return strings.NewReplacer(pairs...)
}()

// grCaps: Greek capitals without accents (as in signs and labels): «Τώρα» → «ΤΩΡΑ».
func grCaps(s string) string {
	return grCapsRepl.Replace(strings.ToUpper(s))
}

// ---- what the page shows ----

// dashKV is one line of the key/value list.
type dashKV struct{ Key, Value string }

type dashView struct {
	Now           time.Time
	SessionActive bool
	Score         int
	Verdict       string
	Delta         int
	DeltaText     string
	DeltaKnown    bool
	KV            []dashKV
	Range         int
	Buckets       []actBucket
	NowPos        float64
	Totals        [3]int // lock, unlock, shred in the range
	Rows          []dashRow
	Sparks        map[string][]int
	Needs         []dashNeed
	Alerts        []dashAlert
	VersionLine   string // «Zzip 2.4.0 · ενημερωμένο»
	LogOn         bool
	Cards         []protCard // the score cards (dashprot.go)
	Parts         []partLine // «Πώς υπολογίζεται»
	HowOpen       bool
}

const sparkDays = 14

// the range switch: keys again (see dashStatusText), drawn through T in dashlayout.go
const (
	rngToday = "Σήμερα"
	rng7Days = "7 ημέρες"
	rng30Day = "30 ημέρες"
)

var rangeNames = [rangeCount]string{rngToday, rng7Days, rng30Day}

// makeDashView puts it together. log may be nil (logging off).
func makeDashView(in dashInputs, log *actLog, sn snoozes, rng int) dashView {
	v := dashView{Now: in.Now, SessionActive: in.SessionActive, Range: rng, LogOn: in.LogOn && log != nil}
	v.Score = dashScore(in)
	v.Verdict = scoreVerdict(v.Score)
	v.Rows = dashRows(in)
	v.Needs = dashNeeds(in, sn)
	v.Cards = protCards(in, log, rng)
	v.Parts, v.HowOpen = protPartLines(in), in.HowOpen
	v.Alerts = dashAlerts(in)
	v.VersionLine = versionLineGR(in.Version, in)
	if log == nil {
		log = newActLog()
	}
	today := wallDay(in.Now)
	back := map[int]int64{rangeToday: 1, range7: 7, range30: 30}[rng]
	if prev, _, ok := log.scoreBefore(today-back, today); ok && v.LogOn {
		v.Delta, v.DeltaKnown = v.Score-prev, true
		since := map[int]string{rangeToday: T("από χθες"), range7: T("από πριν 7 ημέρες"), range30: T("από πριν 30 ημέρες")}[rng]
		switch {
		case v.Delta > 0:
			v.DeltaText = fmt.Sprintf("%d %s", v.Delta, since)
		case v.Delta < 0:
			v.DeltaText = fmt.Sprintf("%d %s", -v.Delta, since)
		default:
			v.DeltaText = map[int]string{rangeToday: T("ίδιο με χθες"), range7: T("ίδιο με πριν 7 ημέρες"), range30: T("ίδιο με πριν 30 ημέρες")}[rng]
		}
	}
	arch := countGR(in.Archives, ".zzip", ".zzip")
	if in.ArchivesCounting {
		arch += T(" · μετρώ…")
	}
	open := in.Unlocked + in.OpenFiles
	openText := T("κανένα")
	if open > 0 {
		openText = Tn(open, "%d αρχείο", "%d αρχεία")
	}
	sess := T("κλειδωμένη")
	if in.SessionActive {
		sess = Tf("λήγει σε %s", minutesGR(in.SessionLeft))
		if in.SessionNever {
			sess = T("ενεργή · χωρίς λήξη")
		}
	}
	v.KV = []dashKV{
		{T("Κλειδωμένα αρχεία"), arch},
		{T("Ξεκλείδωτα τώρα"), openText},
		{T("Τελευταία διαγραφή"), agoGR(in.LastShred, in.Now, in.LastShredApprox)},
		{T("Συνεδρία"), sess},
	}
	v.Buckets, v.NowPos = log.buckets(rng, in.Now)
	for _, b := range v.Buckets {
		v.Totals[0] += b.lock
		v.Totals[1] += b.unlock
		v.Totals[2] += b.shred
	}
	v.Sparks = map[string][]int{}
	for _, r := range v.Rows {
		if len(r.Areas) > 0 {
			v.Sparks[r.ID] = log.spark(r.Areas, sparkDays, in.Now)
		}
	}
	return v
}

// bucketLabel is the tooltip title of a chart column.
func bucketLabel(b actBucket, rng int) string {
	t := wallTime(b.start, time.UTC)
	if rng == rangeToday {
		return fmt.Sprintf("%02d:00–%02d:00", t.Hour(), (t.Hour()+1)%24)
	}
	return fmt.Sprintf("%s %d %s", grWeekday(t.Weekday()), t.Day(), grMonthGen(t.Month()))
}

// bucketDetail: «3 κλειδώματα · 1 διαγραφή» (or «καμία δραστηριότητα»).
func bucketDetail(b actBucket) string {
	var p []string
	if b.lock > 0 {
		p = append(p, Tn(b.lock, "%d κλείδωμα", "%d κλειδώματα"))
	}
	if b.unlock > 0 {
		p = append(p, Tn(b.unlock, "%d ξεκλείδωμα", "%d ξεκλειδώματα"))
	}
	if b.shred > 0 {
		p = append(p, Tn(b.shred, "%d διαγραφή", "%d διαγραφές"))
	}
	if len(p) == 0 {
		return T("καμία δραστηριότητα")
	}
	return strings.Join(p, " · ")
}
