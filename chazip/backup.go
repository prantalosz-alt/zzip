package main

// «Αντίγραφα ασφαλείας»: what the page shows and what this PC remembers, as pure Go
// (the previews and tests use it too). The engine is core/backup*.go; the Windows page,
// dialogs and triggers are backupui_windows.go. See docs/backup-design.md.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"chazip/core"
)

const bkPageName = "Αντίγραφα ασφαλείας"
const bkPageSub = "Κρυπτογραφημένα αντίγραφα σε εξωτερικό δίσκο, με ιστορικό ανά ημέρα και επαναφορά."

// backupPresets are the folders offered with one tick.
var backupPresets = []struct{ ID, Label string }{
	{"docs", bkPresetDocs}, {"desktop", bkPresetDesktop}, {"pictures", bkPresetPictures}, {"downloads", bkPresetDownloads}, {"videos", bkPresetVideos},
	{"zzip", bkPresetZzip},
}

// The preset labels. They are catalogue keys, not text: the list is built at init,
// before the language is known, so the page translates Label with T where it draws it.
const (
	bkPresetDocs      = "Έγγραφα"
	bkPresetDesktop   = "Επιφάνεια εργασίας"
	bkPresetPictures  = "Φωτογραφίες"
	bkPresetDownloads = "Λήψεις"
	bkPresetVideos    = "Βίντεο"
	bkPresetZzip      = "Κωδικοί και ταυτότητα του Zzip"
)

// coreDrivePrefixEL: core.DriveName names a disk with no label «Δίσκος E:». That Greek
// is data here, matched to trim it, so the line does not say «Δίσκος» twice.
const coreDrivePrefixEL = "Δίσκος "

// When the chosen disk is plugged in.
const (
	bkConnectAsk  = "ask"  // ask (default)
	bkConnectAuto = "auto" // back up silently
	bkConnectOff  = "off"
)

// backupConfig is what the user chose (HKCU\Software\Zzip\BackupConfig, JSON).
type backupConfig struct {
	Dest      core.BackupDest      `json:"dest"`
	Presets   []string             `json:"presets"`
	Folders   []string             `json:"folders"`
	Exclude   []string             `json:"exclude"`
	Remember  bool                 `json:"remember"` // the key is kept DPAPI-sealed for automatic runs (off unless chosen)
	OnConnect string               `json:"onconnect"`
	Periodic  string               `json:"periodic"` // core.PeriodicOff / Daily / Weekly
	Weekday   time.Weekday         `json:"weekday"`
	Hour      int                  `json:"hour"`
	Minute    int                  `json:"minute"`
	Keep      core.BackupRetention `json:"keep"`
	Since     time.Time            `json:"since"` // when the schedule was set (no catch-up before)
}

func defaultBackupConfig() backupConfig {
	return backupConfig{Presets: []string{"docs", "desktop", "pictures"}, OnConnect: bkConnectAsk,
		Weekday: time.Sunday, Hour: 20, Minute: 37, Keep: core.DefaultRetention}
}

// parseBackupConfig reads the saved JSON; anything invalid gives the defaults (and ok
// false: unattended runs then do nothing).
func parseBackupConfig(s string) (backupConfig, bool) {
	c := defaultBackupConfig()
	if s == "" || len(s) > 64<<10 || json.Unmarshal([]byte(s), &c) != nil {
		return defaultBackupConfig(), false
	}
	if c.OnConnect != bkConnectAsk && c.OnConnect != bkConnectAuto && c.OnConnect != bkConnectOff {
		c.OnConnect = bkConnectAsk
	}
	sc := c.schedule()
	if sc.Validate() != nil {
		c.Periodic = core.PeriodicOff
	}
	k := &c.Keep
	if k.Daily < 1 || k.Daily > 365 || k.Weekly < 0 || k.Weekly > 520 || k.Monthly < 0 || k.Monthly > 240 {
		c.Keep = core.DefaultRetention
	}
	known := map[string]bool{}
	for _, p := range backupPresets {
		known[p.ID] = true
	}
	var ps []string
	for _, p := range c.Presets {
		if known[p] {
			ps = append(ps, p)
		}
	}
	c.Presets = ps
	return c, true
}

func (c backupConfig) marshal() string {
	b, _ := json.Marshal(c)
	return string(b)
}

// schedule is the timing part as a core.ScheduleConfig (its slot logic and task XML).
func (c backupConfig) schedule() core.ScheduleConfig {
	return core.ScheduleConfig{Periodic: c.Periodic, Weekday: c.Weekday, Hour: c.Hour, Minute: c.Minute, Leftovers: true, Since: c.Since}
}

// configured: a disk and something to back up were chosen.
func (c backupConfig) configured() bool {
	return c.Dest.RepoID != "" && (len(c.Presets) > 0 || len(c.Folders) > 0)
}

// backupRunLog is one run in the local log: counts only, never names.
type backupRunLog struct {
	Start     time.Time `json:"start"`
	Secs      int64     `json:"secs"`
	Kind      string    `json:"kind"` // manual, connect, schedule, restore, check
	Files     int       `json:"files"`
	Bytes     int64     `json:"bytes"`
	New       int64     `json:"new"`
	Skipped   int       `json:"skipped,omitempty"`
	Problems  int       `json:"problems,omitempty"`
	Cancelled bool      `json:"cancelled,omitempty"`
	Err       string    `json:"err,omitempty"` // core.SafeErrText
}

// backupState is what happened (HKCU\Software\Zzip\BackupState, JSON).
type backupState struct {
	Repo        string         `json:"repo"`     // the repository the fields below are about (forRepo)
	LastOK      time.Time      `json:"lastok"`   // the last complete backup
	LastSeq     uint64         `json:"lastseq"`  // the highest snapshot number this PC wrote (rollback)
	LastSnap    string         `json:"lastsnap"` // the id of the newest complete snapshot it wrote (random, says nothing)
	Protected   int64          `json:"protected"`
	Files       int            `json:"files"`
	DiskName    string         `json:"disk"`
	DiskFS      string         `json:"fs"`
	LastCheck   time.Time      `json:"lastcheck"`
	CheckBad    int            `json:"checkbad"` // damaged / missing chunks + snapshots at the last check
	LastRestore time.Time      `json:"lastrestore"`
	LastSlot    time.Time      `json:"lastslot"` // the scheduled time last served
	Due         bool           `json:"due"`      // a scheduled time came while the disk was not connected
	Runs        []backupRunLog `json:"runs"`
}

func parseBackupState(s string) backupState {
	var st backupState
	if s == "" || len(s) > 256<<10 || json.Unmarshal([]byte(s), &st) != nil {
		return backupState{}
	}
	return st
}

// forRepo ties the state to repository id: the times, counts and rollback numbers of
// another repository (a disk chosen before) are forgotten, so a new disk shows neither a
// false «Ενημερωμένο» nor a false rollback. The run log and the schedule stay. A state
// saved before the field existed is taken as the current repository's.
func (s *backupState) forRepo(id string) {
	if s.Repo == id {
		return
	}
	if s.Repo != "" {
		*s = backupState{LastSlot: s.LastSlot, Due: s.Due, Runs: s.Runs}
	}
	s.Repo = id
}

func (s backupState) marshal() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s *backupState) addRun(r backupRunLog) {
	s.Runs = append([]backupRunLog{r}, s.Runs...)
	if len(s.Runs) > 10 {
		s.Runs = s.Runs[:10]
	}
}

// fixClock forgets times in the future (a clock that was wrong).
func (s *backupState) fixClock(now time.Time) {
	lim := now.Add(time.Hour)
	for _, t := range []*time.Time{&s.LastOK, &s.LastCheck, &s.LastRestore, &s.LastSlot} {
		if t.After(lim) {
			*t = time.Time{}
		}
	}
}

// scheduleDue: the scheduled time came since it was last served (and since it was set).
func (c backupConfig) scheduleDue(s backupState, now time.Time) (time.Time, bool) {
	if c.Periodic == core.PeriodicOff {
		return time.Time{}, false
	}
	slot := c.schedule().LastSlotAtOrBefore(now.Add(core.PeriodicSlack))
	if slot.IsZero() || !slot.After(s.LastSlot) || slot.Before(c.Since) {
		return slot, false
	}
	return slot, true
}

// ---- the age of the last backup ----

const (
	bkAmberDays = 14
	bkRedDays   = 30
)

func backupDays(last, now time.Time) int {
	if last.IsZero() {
		return -1
	}
	return int(wallDay(now) - wallDay(last))
}

// backupAgeGR: «σήμερα 14:02», «χθες», «πριν 2 ημέρες», «πριν 3 μήνες».
func backupAgeGR(last, now time.Time) string {
	d := backupDays(last, now)
	switch {
	case d < 0:
		return T("ποτέ")
	case d == 0:
		return Tf("σήμερα %02d:%02d", last.Hour(), last.Minute())
	case d == 1:
		return T("χθες")
	case d < 60:
		return Tf("πριν %d ημέρες", d) // d ≥ 2 here: 0 and 1 are the two cases above
	}
	return Tf("πριν %d μήνες", d/30) // d ≥ 60, so the count is ≥ 2
}

// backupView is what the hero is made from.
type backupView struct {
	Now        time.Time
	Configured bool
	Connected  bool // the chosen disk is plugged in
	DiskName   string
	Running    bool
	State      backupState
}

// backupHero: the status card at the top of the page.
func backupHero(v backupView) heroSpec {
	h := heroSpec{Icon: iconBackup, Label: bkPageName}
	st := v.State
	disk := v.DiskName
	if disk == "" {
		disk = st.DiskName
	}
	line := Tf("Τελευταίο αντίγραφο: %s", backupAgeGR(st.LastOK, v.Now))
	age := capFirst(backupAgeGR(st.LastOK, v.Now)) // the title: «Πριν 2 ημέρες» under «ΤΕΛΕΥΤΑΙΟ ΑΝΤΙΓΡΑΦΟ»
	where := ""                                    // «Δίσκος WD 1TB (E:) · 128,0 GB»
	if disk != "" {
		where = Tf("Δίσκος %s", strings.TrimPrefix(disk, coreDrivePrefixEL))
	}
	if st.Protected > 0 {
		if where != "" {
			where += " · "
		}
		where += sizeGR(st.Protected)
	}
	lead := ""
	if where != "" {
		lead = where + ". "
	}
	days := backupDays(st.LastOK, v.Now)
	switch {
	case !v.Configured:
		h.Tone, h.Chip, h.Title = toneGrey, T("Δεν έχει ρυθμιστεί"), T("Δεν κρατάς αντίγραφο ασφαλείας")
		h.Text = T("Διάλεξε έναν εξωτερικό δίσκο και τι θα μπαίνει στο αντίγραφο. Κρυπτογραφείται με δικό του κωδικό· ό,τι δεν άλλαξε δεν ξαναγράφεται.")
	case v.Running:
		h.Tone, h.Chip, h.Title = toneLime, T("Σε εξέλιξη"), T("Γίνεται αντίγραφο…")
		h.Text = lead + line + "."
	case st.CheckBad > 0:
		h.Icon, h.Tone, h.Chip, h.Title = iconAlert, toneDanger, T("Πρόβλημα"), T("Ο έλεγχος βρήκε προβλήματα")
		h.Text = lead + line + ". " + T("Κάποια αρχεία δεν επανέρχονται από παλιά αντίγραφα: κάνε νέο αντίγραφο τώρα και, αν ξαναγίνει, άλλαξε δίσκο.")
	case days < 0:
		h.Tone, h.Chip, h.Title = toneWarn, T("Χωρίς αντίγραφο"), T("Δεν έχει γίνει ακόμα αντίγραφο")
		h.Text = lead + T("Ο δίσκος είναι έτοιμος. Πάτα «Αντίγραφο τώρα»· το πρώτο αργεί, τα επόμενα γράφουν μόνο ό,τι άλλαξε.")
	case days >= bkRedDays:
		h.Tone, h.Chip, h.Title = toneDanger, T("Παλιό"), age
		h.Text = lead + T("Πάνω από έναν μήνα χωρίς αντίγραφο. Σύνδεσε τον δίσκο και πάτα «Αντίγραφο τώρα».")
	case days >= bkAmberDays:
		h.Tone, h.Chip, h.Title = toneWarn, T("Θέλει ανανέωση"), age
		h.Text = lead + T("Δύο εβδομάδες χωρίς αντίγραφο. Σύνδεσε τον δίσκο: το Zzip σε ρωτά και κάνει μόνο ό,τι άλλαξε.")
	default:
		h.Tone, h.Chip, h.Title = toneOK, T("Ενημερωμένο"), age
		h.Text = lead + T("Κράτα τον δίσκο αποσυνδεδεμένο ανάμεσα στα αντίγραφα: έτσι δεν τον φτάνει ένα ransomware.")
	}
	if v.Configured && !v.Running && days >= 0 && st.CheckBad == 0 {
		h.Label = T("Τελευταίο αντίγραφο")
	}
	if v.Configured && !v.Running {
		if v.Connected {
			h.KV = append(h.KV, uiKV{T("Δίσκος"), T("συνδεδεμένος")})
		} else {
			h.KV = append(h.KV, uiKV{T("Δίσκος"), T("αποσυνδεδεμένος")})
		}
		if st.Files > 0 {
			h.KV = append(h.KV, uiKV{T("Αρχεία"), groupGR(st.Files)})
		}
		if !st.LastCheck.IsZero() {
			h.KV = append(h.KV, uiKV{T("Τελευταίος έλεγχος"), backupAgeGR(st.LastCheck, v.Now)})
		}
	}
	return h
}

// groupGR: 12345 → «12.345».
func groupGR(n int) string {
	s := fmt.Sprint(n)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte('.')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// durGR: «12′», «1 ώρα 5′», «40″».
func durGR(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d″", int(d.Seconds()+0.5))
	case d < time.Hour:
		return fmt.Sprintf("%d′", int(d.Minutes()+0.5))
	}
	return Tf("%d ώρ. %d′", int(d.Hours()), int(d.Minutes())%60)
}

// backupProgressText: «1.234 από 5.678 αρχεία · 2,1 GB νέα · 48,0 MB/s · απομένουν ~12′».
func backupProgressText(p core.BackupProgress) string {
	switch p.Phase {
	case core.BackupScanning:
		return T("Βρίσκω τι άλλαξε…")
	case core.BackupFinishing:
		return T("Ολοκληρώνω το αντίγραφο…")
	}
	s := Tf("%s από %s αρχεία · %s νέα", groupGR(p.Files), groupGR(p.FilesTotal), sizeGR(p.NewBytes))
	if p.Speed > 0 {
		s += " · " + sizeGR(int64(p.Speed)) + "/s"
	}
	if p.ETA >= 0 {
		s += " · " + Tf("απομένουν ~%s", durGR(p.ETA))
	}
	return s
}

// backupSummary is the result window of a run.
func backupSummary(rep core.BackupReport, disk string) string {
	st := rep.Snapshot.Stats
	var b strings.Builder
	if rep.Cancelled {
		b.WriteString(T("Το αντίγραφο διακόπηκε. Ό,τι γράφτηκε κρατήθηκε: την επόμενη φορά συνεχίζει από εκεί.") + "\n\n")
	} else {
		b.WriteString(Tf("Το αντίγραφο ολοκληρώθηκε στον δίσκο %s.", disk) + "\n\n")
	}
	if rep.RolledBack {
		b.WriteString(T(bkRolledBackWarn) + "\n\n")
	}
	b.WriteString(Tf("• %s αρχεία (%s) · %s δεν είχαν αλλάξει", groupGR(st.Files), sizeGR(st.Bytes), groupGR(st.Unchanged)) + "\n")
	b.WriteString(Tf("• Νέα δεδομένα στον δίσκο: %s", sizeGR(st.NewBytes)))
	if st.DurationSec > 0 {
		b.WriteString(" · " + Tf("σε %s", durGR(time.Duration(st.DurationSec)*time.Second)))
	}
	b.WriteString("\n")
	if st.Locked == 1 {
		b.WriteString(T("• 1 αρχείο ανοιχτό αποκλειστικά από άλλο πρόγραμμα: κρατήθηκε η προηγούμενη εκδοχή του (κλείσ' το και ξανακάνε αντίγραφο)") + "\n")
	} else if st.Locked > 1 {
		b.WriteString(Tf("• %s αρχεία ανοιχτά αποκλειστικά από άλλο πρόγραμμα: κρατήθηκε η προηγούμενη εκδοχή τους (κλείσ' τα και ξανακάνε αντίγραφο)", groupGR(st.Locked)) + "\n")
	}
	if st.Locked > 0 {
		for _, n := range rep.LockedNames {
			b.WriteString("   " + displayPath(n) + "\n")
		}
	}
	if st.Placeholders > 0 {
		b.WriteString(Tf("• %s αρχεία cloud δεν είναι σε αυτόν τον υπολογιστή (OneDrive: «Μόνο online») και παραλείφθηκαν· κάνε τα «Διατήρηση πάντα σε αυτήν τη συσκευή» αν τα θέλεις στο αντίγραφο", groupGR(st.Placeholders)) + "\n")
	}
	if st.Links > 0 {
		b.WriteString(Tf("• %s συντομεύσεις φακέλων (junctions/links) δεν ακολουθήθηκαν", groupGR(st.Links)) + "\n")
	}
	if st.ChangedWhileRead > 0 {
		b.WriteString(Tf("• %s άλλαζαν την ώρα του αντιγράφου: γράφτηκαν όπως διαβάστηκαν και ξαναδιαβάζονται στο επόμενο αντίγραφο", groupGR(st.ChangedWhileRead)) + "\n")
	}
	if rep.Vanished > 0 {
		b.WriteString(Tf("• %s διαγράφηκαν στο μεταξύ (πριν διαβαστούν)", groupGR(rep.Vanished)) + "\n")
	}
	if st.Unreadable > 0 {
		b.WriteString(Tf("• %s δεν διαβάστηκαν", groupGR(st.Unreadable)) + "\n")
	}
	for _, e := range rep.Errors {
		b.WriteString("   " + e + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// bkRolledBackWarn: the disk went back in time (BackupRolledBack), said during a backup.
const bkRolledBackWarn = "ΠΡΟΣΟΧΗ: ο δίσκος έχει ΠΑΛΙΟΤΕΡΑ αντίγραφα από όσα έγραψε αυτός ο υπολογιστής (ίσως αντικαταστάθηκε με παλιό αντίγραφό του ή σβήστηκαν αντίγραφα). Το νέο αντίγραφο γράφτηκε κανονικά· κάνε «Έλεγχος αντιγράφου» και κράτα τον δίσκο κάπου ασφαλές."

// backupCheckSummary is the result of «Έλεγχος αντιγράφου».
func backupCheckSummary(c core.BackupCheckReport, rolledBack bool) string {
	var b strings.Builder
	kind := T("Γρήγορος έλεγχος")
	if c.Full {
		kind = T("Πλήρης έλεγχος")
	}
	if c.OK() && !rolledBack {
		b.WriteString(Tf("%s: όλα εντάξει.\n\n• %d αντίγραφα διαβάζονται\n• %s κομμάτια δεδομένων υπάρχουν, %s ελέγχθηκαν ένα ένα (%s)",
			kind, c.Snapshots, groupGR(c.Chunks), groupGR(c.Checked), sizeGR(c.CheckedBytes)))
	} else {
		b.WriteString(Tf("%s: ΒΡΕΘΗΚΑΝ ΠΡΟΒΛΗΜΑΤΑ.", kind) + "\n")
		if rolledBack {
			b.WriteString("\n• " + T("Ο δίσκος έχει ΠΑΛΙΟΤΕΡΑ αντίγραφα από όσα έγραψε αυτός ο υπολογιστής: ίσως αντικαταστάθηκε με παλιό αντίγραφο του ή σβήστηκαν αντίγραφα."))
		}
		if n := len(c.BadSnapshots); n > 0 {
			b.WriteString("\n• " + Tf("%s (αλλοιωμένα): από αυτά δεν επανέρχεται τίποτα, και όσο είναι στον δίσκο ο καθαρισμός παλιών δεν τρέχει. Μετά από αυτό το μήνυμα μπορείς να τα αφαιρέσεις.",
				Tn(n, "%d αντίγραφο δεν διαβάζεται", "%d αντίγραφα δεν διαβάζονται")))
		}
		if c.Missing > 0 {
			b.WriteString("\n• " + Tn(c.Missing, "%d κομμάτι δεδομένων λείπει", "%d κομμάτια δεδομένων λείπουν"))
		}
		if c.Corrupt > 0 {
			b.WriteString("\n• " + Tn(c.Corrupt, "%d κομμάτι δεδομένων είναι αλλοιωμένο", "%d κομμάτια δεδομένων είναι αλλοιωμένα"))
		}
		if c.AffectedTotal > 0 {
			b.WriteString("\n\n" + Tf("Αρχεία που δεν επανέρχονται (%s):", groupGR(c.AffectedTotal)))
			for i, a := range c.Affected {
				if i == 12 {
					b.WriteString("\n   " + Tf("… και %s ακόμα", groupGR(c.AffectedTotal-12)))
					break
				}
				fmt.Fprintf(&b, "\n   %s · %s/%s (%s)", a.Snapshot.Local().Format("02/01/2006 15:04"), a.Root, a.Path, a.Problem)
			}
		}
		if c.Missing+c.Corrupt > 0 {
			b.WriteString("\n\n" + T("Κάνε τώρα νέο αντίγραφο: τα χαλασμένα κομμάτια βγήκαν από τη μέση, και ό,τι λείπει ξαναγράφεται από τα αρχεία σου, όσα τα έχουν ακόμα ίδια. Παλιές εκδοχές που δεν υπάρχουν πια στον υπολογιστή δεν επανέρχονται."))
		}
		b.WriteString("\n\n" + T("Αν ο έλεγχος ξαναβρεί λάθη, άλλαξε δίσκο."))
	}
	if c.Unused > 0 {
		b.WriteString("\n\n" + Tf("%s κομμάτια δεν τα χρειάζεται κανένα αντίγραφο· σβήνονται στον επόμενο καθαρισμό.", groupGR(c.Unused)))
	}
	return b.String()
}

// backupRestoreSummary is the result of a restore.
func backupRestoreSummary(r core.BackupRestoreReport) string {
	var b strings.Builder
	b.WriteString(Tf("Επανήλθαν %s αρχεία (%s), το καθένα ελεγμένο ότι είναι ίδιο με το αντίγραφο.", groupGR(r.Files), sizeGR(r.Bytes)))
	if r.Skipped > 0 {
		b.WriteString("\n• " + Tf("%s υπήρχαν ήδη και παραλείφθηκαν", groupGR(r.Skipped)))
	}
	if r.Replaced > 0 {
		b.WriteString("\n• " + Tf("%s αντικαταστάθηκαν", groupGR(r.Replaced)))
	}
	if r.Renamed > 0 {
		b.WriteString("\n• " + Tf("%s γράφτηκαν με νέο όνομα, π.χ. %s", groupGR(r.Renamed), displayPath(r.FirstRenamedTarget)))
	}
	if n := len(r.Failed); n > 0 {
		b.WriteString("\n\n" + Tf("%s ΔΕΝ επανήλθαν:", groupGR(n)))
		for i, f := range r.Failed {
			if i == 10 {
				b.WriteString("\n   " + Tf("… και %d ακόμα", n-10))
				break
			}
			fmt.Fprintf(&b, "\n   %s: %s", displayPath(f.Path), core.SafeErrText(f.Err))
		}
	}
	return b.String()
}

// backupHonest: the notes on the page.
const backupHonest = `Τι να ξέρεις:
• Κανόνας 3-2-1: τρία αντίγραφα, σε δύο διαφορετικά μέσα, ένα σε άλλο μέρος. Ένας δίσκος δίπλα στον υπολογιστή δεν σε σώζει από φωτιά, κλοπή ή πλημμύρα.
• Αν ξεχάσεις τον κωδικό του αντιγράφου και δεν έχεις κιτ ανάκτησης, τα αρχεία ΔΕΝ ανακτώνται, από κανέναν.
• Οι δίσκοι χαλάνε: κάνε «Έλεγχος αντιγράφου» κάθε τόσο και άλλαξε δίσκο αν βρει λάθη.
• Κράτα τον δίσκο αποσυνδεδεμένο ανάμεσα στα αντίγραφα: ένα ransomware κρυπτογραφεί ό,τι δίσκο βρει συνδεδεμένο.
• Δοκίμασε μια επαναφορά μία φορά τον μήνα: ένα αντίγραφο που δεν δοκιμάστηκε δεν είναι σίγουρο ότι δουλεύει.
• Αρχεία ανοιχτά αποκλειστικά από άλλο πρόγραμμα (π.χ. Outlook .pst) δεν διαβάζονται χωρίς δικαιώματα διαχειριστή (VSS)· κρατιέται η προηγούμενη εκδοχή τους και σου λέγεται.
• Ο κωδικός προστατεύει τον δίσκο αν χαθεί ή κλαπεί. Για τα αυτόματα αντίγραφα ο υπολογιστής μπορεί να θυμάται το κλειδί, κλειδωμένο στον λογαριασμό σου των Windows· χωρίς BitLocker στον δίσκο των Windows αυτό είναι κλειστό αρχικά.
• Η αλλαγή κωδικού δεν αλλάζει το κλειδί των δεδομένων: ένα παλιό αντίγραφο του repo.json ανοίγει ακόμα με τον παλιό κωδικό. Αν ο παλιός κωδικός διέρρευσε, ξεκίνα νέο αντίγραφο σε άλλον δίσκο.`

// bkRememberWarn: the user turns on «remember the key» and the Windows drive has no
// BitLocker (or its state is not known).
const bkRememberWarn = "Ο δίσκος των Windows δεν είναι κρυπτογραφημένος με BitLocker (ή δεν φαίνεται αν είναι). Το κλειδί θα φυλάγεται μόνο με τον κωδικό σύνδεσής σου στα Windows: όποιος πάρει τον υπολογιστή και σπάσει αυτόν τον κωδικό ανοίγει και τα αντίγραφα.\n\nΝα το θυμάται παρ' όλα αυτά;"

// bkNoBitLockerNote: under the «remember» box when the Windows drive has no BitLocker.
const bkNoBitLockerNote = "Ο δίσκος των Windows δεν έχει BitLocker: γι' αυτό ο υπολογιστής δεν θυμάται το κλειδί αρχικά και τα αυτόματα αντίγραφα θα ζητούν τον κωδικό."

// bkChangePwNote: in «Αλλαγή κωδικού»: what a password change does and does not do.
const bkChangePwNote = "Ξανακλειδώνεται μόνο το κύριο κλειδί (σε δευτερόλεπτα)· το κλειδί των δεδομένων ΔΕΝ αλλάζει. Όποιος κράτησε αντίγραφο του παλιού repo.json (ή όλου του δίσκου) και ξέρει τον παλιό κωδικό ανοίγει ακόμα ΟΛΑ τα αντίγραφα, και όσα γίνουν από εδώ και πέρα. Αν ο παλιός κωδικός διέρρευσε, η αλλαγή δεν αρκεί: ξεκίνα νέο αντίγραφο σε άλλον (ή άδειο) δίσκο με «Επιλογή δίσκου…»."

// bkConnectNotSureNote: the disk was recognised by its serial number or only by the
// repository on it, not as the same volume: an automatic run asks instead.
const bkConnectNotSureNote = "Ο δίσκος αναγνωρίστηκε από το αντίγραφο που έχει, όχι ως ο ίδιος δίσκος που διάλεξες, γι' αυτό ρωτώ πριν γράψω. Αν είναι δικός σου και θέλεις αυτόματα αντίγραφα, διάλεξέ τον ξανά στο «Επιλογή δίσκου…»."

// backupEjectAdvice follows a safe removal.
const backupEjectAdvice = "Μπορείς να αποσυνδέσεις τον δίσκο.\n\nΚράτα τον αποσυνδεδεμένο μέχρι το επόμενο αντίγραφο (ένα ransomware κρυπτογραφεί ό,τι δίσκο βρει συνδεδεμένο) και, αν μπορείς, σε άλλο δωμάτιο ή σπίτι από τον υπολογιστή."

// backupRunMode reads «--backup-run [--now <token>]»: now (the dialog started it with a
// one-time token, which must match), or the scheduled run. ok false: refuse, do nothing.
func backupRunMode(args []string, stored string, now time.Time) (manual, ok bool) {
	switch {
	case len(args) == 0:
		return false, true
	case len(args) == 2 && args[0] == "--now":
		return true, core.CheckRunToken(stored, args[1], now)
	}
	return false, false
}

// backupSnapRow: one line of the snapshots list.
func backupSnapRow(s core.BackupSnapInfo) []string {
	when := s.Time.Local().Format("02/01/2006 15:04")
	if s.Partial {
		when += " " + T("(ημιτελές)")
	}
	return []string{when, groupGR(s.Stats.Files), sizeGR(s.Stats.Bytes), sizeGR(s.Stats.NewBytes)}
}
