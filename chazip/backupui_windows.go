package main

// «Αντίγραφα ασφαλείας» on Windows: the page, the disk setup, «Αντίγραφο τώρα», the
// restore wizard, the check, the disk-connected trigger (WM_DEVICECHANGE), the
// Task Scheduler task and the headless `--backup-run`. See docs/backup-design.md.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// pageBackup is the page index (main_windows.go adds bkPageName/bkPageSub).
const pageBackup = 13

const (
	bkConfigSetting = "BackupConfig"
	bkStateSetting  = "BackupState"
	bkTokenSetting  = "BackupNowToken"
)

var bk struct {
	page    *walk.Composite
	hero    *uiPanel
	view    backupView
	presets []*walk.CheckBox
	folders *walk.ListBox
	exclude *walk.LineEdit
	dest    *walk.TextLabel
	remem   *walk.CheckBox
	remNote *walk.TextLabel
	sched   *walk.ComboBox
	day     *walk.ComboBox
	hour    *walk.ComboBox
	conn    *walk.ComboBox
	keepD   *walk.NumberEdit
	keepW   *walk.NumberEdit
	keepM   *walk.NumberEdit
	snapTV  *walk.TableView
	snapLbl *walk.TextLabel
	model   *bkSnapModel
	check   *walk.TextLabel
	prog    *walk.TextLabel
	stopBtn *walk.PushButton
	nowBtn  *walk.PushButton
	filling bool
	remSet  bool // the page sets the «remember» box itself (no question, no message)

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	asked   time.Time // the last «disk connected» question
}

func loadBackupConfig() (backupConfig, bool) { return parseBackupConfig(getSetting(bkConfigSetting)) }
func saveBackupConfig(c backupConfig)        { setSetting(bkConfigSetting, c.marshal()) }

// loadBackupState: the saved state, about the repository chosen now (backupState.forRepo).
func loadBackupState() backupState {
	st := parseBackupState(getSetting(bkStateSetting))
	if cfg, _ := loadBackupConfig(); cfg.Dest.RepoID != "" {
		st.forRepo(cfg.Dest.RepoID)
	}
	return st
}

// updateBackupState changes the saved state (fresh from the settings).
func updateBackupState(f func(*backupState)) {
	bk.mu.Lock()
	defer bk.mu.Unlock()
	st := loadBackupState()
	st.fixClock(time.Now())
	f(&st)
	setSetting(bkStateSetting, st.marshal())
}

// ---- where things are ----

func bkKnown(id string) string {
	var fid *windows.KNOWNFOLDERID
	switch id {
	case "docs":
		fid = windows.FOLDERID_Documents
	case "desktop":
		fid = windows.FOLDERID_Desktop
	case "pictures":
		fid = windows.FOLDERID_Pictures
	case "downloads":
		fid = windows.FOLDERID_Downloads
	case "videos":
		fid = windows.FOLDERID_Videos
	case "zzip":
		if p, err := windows.KnownFolderPath(windows.FOLDERID_RoamingAppData, 0); err == nil {
			return filepath.Join(p, "Zzip")
		}
		return ""
	default:
		return ""
	}
	p, err := windows.KnownFolderPath(fid, 0)
	if err != nil {
		return ""
	}
	return p
}

// bkSources: the folders of c, without duplicates or folders inside others.
func bkSources(c backupConfig) []core.BackupSource {
	var out []core.BackupSource
	add := func(label, p string) {
		if p == "" {
			return
		}
		p = filepath.Clean(p)
		for _, s := range out {
			if strings.EqualFold(s.Path, p) || strings.HasPrefix(strings.ToLower(p), strings.ToLower(s.Path)+`\`) {
				return
			}
		}
		out = append(out, core.BackupSource{Label: label, Path: p})
	}
	for _, p := range backupPresets {
		for _, id := range c.Presets {
			if id == p.ID {
				add(p.Label, bkKnown(p.ID))
			}
		}
	}
	for _, f := range c.Folders {
		add(filepath.Base(f), f)
	}
	return out
}

// bkExcludePaths: Zzip's own working folders, never backed up.
func bkExcludePaths() []string {
	var out []string
	if p, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0); err == nil {
		out = append(out, filepath.Join(p, "Zzip"), filepath.Join(p, "Temp"))
	}
	if t := os.TempDir(); t != "" {
		out = append(out, t)
	}
	return out
}

func bkHasRepo(root, id string) bool {
	_, err := os.Stat(filepath.Join(core.BackupRepoDir(root, id), "repo.json"))
	return err == nil
}

// bkDisk: the chosen disk, if it is plugged in (recognised in any way: the user is there).
func bkDisk(c backupConfig) (core.BackupDrive, bool) {
	d, how := core.MatchBackupDrive(c.Dest, core.BackupDrives(), bkHasRepo)
	return d, how != core.DriveNotFound
}

// bkSystemEncrypted: the Windows drive is BitLocker-encrypted. Unknown (or no answer
// within 3 seconds) counts as not. The answer is kept for 10 minutes.
func bkSystemEncrypted() bool {
	bkEnc.mu.Lock()
	defer bkEnc.mu.Unlock()
	if !bkEnc.at.IsZero() && time.Since(bkEnc.at) < 10*time.Minute {
		return bkEnc.on
	}
	sys := strings.ToUpper(strings.TrimSuffix(os.Getenv("SystemDrive"), `\`))
	if len(sys) != 2 || sys[1] != ':' {
		return false
	}
	ch := make(chan bool, 1)
	safeGo("bitlocker state", func() { ch <- core.BitLockerStatuses([]string{sys})[sys].Encrypted() })
	select {
	case on := <-ch:
		bkEnc.on, bkEnc.at = on, time.Now()
		return on
	case <-time.After(3 * time.Second):
		return false
	}
}

var bkEnc struct {
	mu sync.Mutex
	on bool
	at time.Time
}

// ---- the remembered key (DPAPI, this Windows account) ----

func bkKeyPath(id string) string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return ""
	}
	return filepath.Join(base, "Zzip", "backup", id+".key")
}

// bkRememberKey keeps the master key sealed for this Windows account (DPAPI with entropy
// bound to the repo id: core.SealBackupKey).
func bkRememberKey(r *core.BackupRepo) error {
	mk, err := r.MasterKey()
	if err != nil {
		return err
	}
	defer clear(mk)
	return bkWriteKey(r.ID(), mk)
}

func bkWriteKey(id string, mk []byte) error {
	sealed, err := core.SealBackupKey(id, mk)
	if err != nil {
		return err
	}
	p := bkKeyPath(id)
	if p == "" {
		return errors.New(T("δεν βρέθηκε ο φάκελος της εφαρμογής"))
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, sealed, 0o600)
}

func bkForgetKey(id string) {
	if p := bkKeyPath(id); p != "" {
		if _, err := os.Stat(p); err == nil {
			core.ShredFile(p)
		}
	}
}

// bkOpenRemembered opens the repo with the remembered key (no password), or nil. A key
// remembered by Zzip 2.6.0 (sealed without the backup entropy) is read once and sealed
// again the new way.
func bkOpenRemembered(dir, id string) *core.BackupRepo {
	b, err := os.ReadFile(bkKeyPath(id))
	if err != nil {
		return nil
	}
	mk, err := core.OpenBackupKey(id, b)
	legacy := false
	if err != nil {
		if mk, err = core.DPAPIJournal.Unprotect(b); err != nil {
			return nil
		}
		legacy = true
	}
	defer clear(mk)
	r, err := core.OpenBackupRepoKey(dir, mk)
	if err != nil {
		return nil
	}
	if legacy {
		bkWriteKey(id, mk)
	}
	return r
}

// ---- the page ----

type bkSnapModel struct {
	walk.TableModelBase
	rows []core.BackupSnapInfo
}

func (m *bkSnapModel) RowCount() int { return len(m.rows) }

func (m *bkSnapModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	r := backupSnapRow(m.rows[row])
	if col < len(r) {
		return r[col]
	}
	return ""
}

// bkSchedNames / bkConnNames are functions, not vars: they are translated when the
// page is built, not when the package loads (setLang runs after that).
func bkSchedNames() []string {
	return []string{T("Όχι"), T("Κάθε μέρα"), T("Κάθε εβδομάδα")}
}

var bkSchedVals = []string{core.PeriodicOff, core.PeriodicDaily, core.PeriodicWeekly}

func bkConnNames() []string {
	return []string{T("με ρωτά πρώτα"), T("κάνει αντίγραφο χωρίς ερώτηση"), T("δεν κάνει τίποτα")}
}

var bkConnVals = []string{bkConnectAsk, bkConnectAuto, bkConnectOff}

func bkHours() []string {
	var out []string
	for h := 0; h < 24; h++ {
		out = append(out, fmt.Sprintf("%02d:00", h))
	}
	return out
}

func (a *app) backupPage(section Font, muted walk.Color) Composite {
	cfg, _ := loadBackupConfig()
	a.onSessionEnd(func(bool) { bkLockViewers() })
	bk.model = &bkSnapModel{}
	bk.hero = newPanel(func(w int, sc, fs float64) *uiScene { return uiHeroScene(backupHero(bk.view), w, sc, fs, uiM()) },
		func() string { h := backupHero(bk.view); return h.Title + ". " + h.Text })
	tb := func(text string, f func()) PushButton {
		return PushButton{Text: text, OnClicked: func() { safely(f) }}
	}
	var presets []Widget
	bk.presets = make([]*walk.CheckBox, len(backupPresets))
	for i, p := range backupPresets {
		i, p := i, p
		on := false
		for _, id := range cfg.Presets {
			on = on || id == p.ID
		}
		presets = append(presets, CheckBox{AssignTo: &bk.presets[i], Text: p.Label, Checked: on, OnCheckedChanged: func() { safely(a.bkSaveFromPage) }})
	}
	dayIdx := 0
	for i, d := range schedDays {
		if d == cfg.Weekday {
			dayIdx = i
		}
	}
	return uiPageBox(&bk.page,
		uiCardBox(nil,
			bk.hero.widget(),
			pillRow(
				primary(PushButton{AssignTo: &bk.nowBtn, Text: T("Αντίγραφο τώρα"), OnClicked: func() { safely(func() { a.bkBackupNow("manual") }) }}),
				tb(T("Επαναφορά…"), func() { a.bkRestoreWizard(false) }),
				tb(T("Αποσύνδεσε τον δίσκο με ασφάλεια"), a.bkEject),
				PushButton{AssignTo: &bk.stopBtn, Text: T("Διακοπή"), Visible: false, OnClicked: func() { safely(a.bkStop) }},
			),
			TextLabel{AssignTo: &bk.prog, TextColor: muted, MinSize: Size{Width: 480}},
		),
		uiCardBox(nil,
			secLabel(T("Τι μπαίνει στο αντίγραφο")),
			Composite{Layout: Flow{MarginsZero: true, Spacing: 12}, Children: presets},
			ListBox{AssignTo: &bk.folders, Model: append([]string{}, cfg.Folders...), MinSize: Size{Height: 64}},
			pillRow(tb(T("+ Φάκελος…"), a.bkAddFolder), tb(T("Αφαίρεση"), a.bkRemoveFolder)),
			LineEdit{AssignTo: &bk.exclude, Text: strings.Join(cfg.Exclude, "; "), CueBanner: T("Εξαιρέσεις, π.χ. *.iso; Παλιά"), OnEditingFinished: func() { safely(a.bkSaveFromPage) }},
			TextLabel{TextColor: muted, MinSize: Size{Width: 480}, Text: T("Δεν μπαίνουν ποτέ: προσωρινά (*.tmp, Temp), caches, node_modules, κλειδώματα του Office (~$…), ο φάκελος εργασίας του Zzip. Τα .zzip και οι κλειδωμένοι φάκελοι μπαίνουν όπως είναι (ήδη κρυπτογραφημένα).")},
		),
		uiCardBox(nil,
			secLabel(T("Δίσκος")),
			TextLabel{AssignTo: &bk.dest, MinSize: Size{Width: 480}},
			pillRow(tb(T("Επιλογή δίσκου…"), a.bkSetupDisk), tb(T("Αλλαγή κωδικού…"), a.bkChangePassword)),
			CheckBox{AssignTo: &bk.remem, Text: T("Θυμήσου το κλειδί για τα αυτόματα αντίγραφα"), Checked: cfg.Remember,
				OnCheckedChanged: func() { safely(a.bkRememberChanged) }},
			TextLabel{AssignTo: &bk.remNote, TextColor: muted, MinSize: Size{Width: 480}, Visible: false, Text: T(bkNoBitLockerNote)},
		),
		uiCardBox(nil,
			secLabel(T("Πότε")),
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: T("Πρόγραμμα")},
				ComboBox{AssignTo: &bk.sched, Model: bkSchedNames(), CurrentIndex: indexOf(bkSchedVals, cfg.Periodic), OnCurrentIndexChanged: func() { safely(a.bkSaveFromPage) }},
				ComboBox{AssignTo: &bk.day, Model: schedDayNames, CurrentIndex: dayIdx, OnCurrentIndexChanged: func() { safely(a.bkSaveFromPage) }},
				ComboBox{AssignTo: &bk.hour, Model: bkHours(), CurrentIndex: cfg.Hour, OnCurrentIndexChanged: func() { safely(a.bkSaveFromPage) }},
				HSpacer{},
			}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: T("Όταν συνδέεις τον δίσκο, το Zzip")},
				ComboBox{AssignTo: &bk.conn, Model: bkConnNames(), CurrentIndex: indexOf(bkConnVals, cfg.OnConnect), OnCurrentIndexChanged: func() { safely(a.bkSaveFromPage) }},
				HSpacer{},
			}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: T("Κρατά")},
				NumberEdit{AssignTo: &bk.keepD, Value: float64(cfg.Keep.Daily), MinValue: 1, MaxValue: 365, Decimals: 0, MaxSize: Size{Width: 56}, OnValueChanged: func() { safely(a.bkSaveFromPage) }},
				Label{Text: T("ημερήσια ·")},
				NumberEdit{AssignTo: &bk.keepW, Value: float64(cfg.Keep.Weekly), MinValue: 0, MaxValue: 520, Decimals: 0, MaxSize: Size{Width: 56}, OnValueChanged: func() { safely(a.bkSaveFromPage) }},
				Label{Text: T("εβδομαδιαία ·")},
				NumberEdit{AssignTo: &bk.keepM, Value: float64(cfg.Keep.Monthly), MinValue: 0, MaxValue: 240, Decimals: 0, MaxSize: Size{Width: 56}, OnValueChanged: func() { safely(a.bkSaveFromPage) }},
				Label{Text: T("μηνιαία αντίγραφα")},
				HSpacer{},
			}},
			pillRow(tb(T("Δοκιμή αυτόματου αντιγράφου"), a.bkTestUnattended)),
		),
		uiCardBox(nil,
			secLabel(T("Αντίγραφα στον δίσκο")),
			TableView{AssignTo: &bk.snapTV, Model: bk.model, AlternatingRowBG: true, LastColumnStretched: true, MinSize: Size{Height: 150},
				Columns:         []TableViewColumn{{Title: T("Ημερομηνία"), Width: 150}, {Title: T("Αρχεία"), Width: 90, Alignment: AlignFar}, {Title: T("Μέγεθος"), Width: 100, Alignment: AlignFar}, {Title: T("Νέα"), Width: 90}},
				OnItemActivated: func() { safely(func() { a.bkRestoreWizard(false) }) }},
			TextLabel{AssignTo: &bk.snapLbl, TextColor: muted, MinSize: Size{Width: 480}},
			pillRow(tb(T("Ανανέωση λίστας"), a.bkRefreshSnaps), tb(T("Επαναφορά από το επιλεγμένο…"), func() { a.bkRestoreWizard(false) })),
		),
		uiCardBox(nil,
			secLabel(T("Έλεγχος αντιγράφου")),
			TextLabel{AssignTo: &bk.check, MinSize: Size{Width: 480}},
			pillRow(tb(T("Γρήγορος έλεγχος"), func() { a.bkCheck(false) }), tb(T("Πλήρης έλεγχος (διαβάζει τα πάντα)"), func() { a.bkCheck(true) }), tb(T("Καθαρισμός παλιών"), a.bkPruneNow)),
		),
		uiCardBox(nil, TextLabel{TextColor: muted, MinSize: Size{Width: 480}, Text: T(backupHonest)}),
	)
}

// showBackupPage: the page was shown or hidden.
func (a *app) showBackupPage(show bool) {
	if bk.page == nil {
		return
	}
	bk.page.SetVisible(show)
	if show {
		a.bkRefresh()
		a.bkRefreshSnaps()
	}
}

// bkRefresh updates the hero and the texts from the saved state.
func (a *app) bkRefresh() {
	cfg, _ := loadBackupConfig()
	st := loadBackupState()
	d, ok := bkDisk(cfg)
	bk.mu.Lock()
	running := bk.running
	bk.mu.Unlock()
	bk.view = backupView{Now: time.Now(), Configured: cfg.configured(), Connected: ok, Running: running, State: st}
	if ok {
		bk.view.DiskName = core.DriveName(d)
	}
	if bk.hero != nil {
		bk.hero.relayout()
	}
	if bk.dest != nil {
		switch {
		case cfg.Dest.RepoID == "":
			bk.dest.SetText(T("Δεν έχεις διαλέξει δίσκο. Σύνδεσε έναν εξωτερικό δίσκο ή στικάκι και πάτα «Επιλογή δίσκου…»."))
		case !ok:
			name := st.DiskName
			if name == "" {
				name = T("ο δίσκος του αντιγράφου")
			}
			bk.dest.SetText(Tf("%s · αποσυνδεδεμένος. Το Zzip τον αναγνωρίζει όταν τον συνδέσεις, όποιο γράμμα κι αν πάρει.", name))
		default:
			s := Tf("%s · %s · %s ελεύθερα από %s", core.DriveName(d), d.FS, sizeGR(int64(d.Free)), sizeGR(int64(d.Size)))
			if strings.EqualFold(d.FS, "exFAT") || strings.HasPrefix(strings.ToUpper(d.FS), "FAT") {
				s += "\n" + Tf("Σε %s κάθε μικρό αρχείο πιάνει ολόκληρο «cluster»: με πολλά μικρά αρχεία το αντίγραφο πιάνει περισσότερο χώρο. Το NTFS είναι καλύτερο.", d.FS)
			}
			bk.dest.SetText(s)
		}
	}
	if bk.check != nil {
		switch {
		case st.LastCheck.IsZero():
			bk.check.SetText(T("Δεν έχει γίνει έλεγχος. Ο γρήγορος διαβάζει δείγμα· ο πλήρης διαβάζει κάθε κομμάτι και βρίσκει ό,τι χάλασε στον δίσκο."))
		case st.CheckBad > 0:
			if pluralIsOne(curLang(), st.CheckBad) {
				bk.check.SetText(Tf("Τελευταίος έλεγχος %s: 1 πρόβλημα. Κάνε νέο αντίγραφο και ξαναέλεγξε.", backupAgeGR(st.LastCheck, time.Now())))
			} else {
				bk.check.SetText(Tf("Τελευταίος έλεγχος %s: %d προβλήματα. Κάνε νέο αντίγραφο και ξαναέλεγξε.", backupAgeGR(st.LastCheck, time.Now()), st.CheckBad))
			}
		default:
			bk.check.SetText(Tf("Τελευταίος έλεγχος %s: όλα εντάξει.", backupAgeGR(st.LastCheck, time.Now())))
		}
	}
	if bk.remNote != nil && !bk.remNote.Visible() {
		safeGo("bitlocker note", func() {
			if !bkSystemEncrypted() {
				a.mw.Synchronize(func() { bk.remNote.SetVisible(true) })
			}
		})
	}
	if bk.day != nil {
		bk.day.SetEnabled(cfg.Periodic == core.PeriodicWeekly)
		bk.hour.SetEnabled(cfg.Periodic != core.PeriodicOff)
	}
}

// bkSaveFromPage stores what the page shows.
func (a *app) bkSaveFromPage() {
	if bk.filling || bk.sched == nil || bk.keepM == nil {
		return
	}
	cfg, _ := loadBackupConfig()
	cfg.Presets = nil
	for i, cb := range bk.presets {
		if cb != nil && cb.Checked() {
			cfg.Presets = append(cfg.Presets, backupPresets[i].ID)
		}
	}
	cfg.Exclude = nil
	for _, p := range strings.FieldsFunc(bk.exclude.Text(), func(r rune) bool { return r == ';' || r == ',' }) {
		if p = strings.TrimSpace(p); p != "" {
			cfg.Exclude = append(cfg.Exclude, p)
		}
	}
	oldSched := cfg.schedule()
	cfg.Periodic = bkSchedVals[max(0, bk.sched.CurrentIndex())]
	cfg.Weekday = schedDays[max(0, bk.day.CurrentIndex())]
	cfg.Hour, cfg.Minute = max(0, bk.hour.CurrentIndex()), 0
	cfg.OnConnect = bkConnVals[max(0, bk.conn.CurrentIndex())]
	cfg.Keep = core.BackupRetention{Daily: int(bk.keepD.Value()), Weekly: int(bk.keepW.Value()), Monthly: int(bk.keepM.Value())}
	ns := cfg.schedule()
	if ns.Periodic != oldSched.Periodic || ns.Weekday != oldSched.Weekday || ns.Hour != oldSched.Hour {
		cfg.Since = time.Now()
		if err := bkSyncTask(cfg); err != nil {
			a.setStatus(Tf("Πρόγραμμα αντιγράφων: %s", errText(err)))
		}
	}
	saveBackupConfig(cfg)
	a.bkRefresh()
}

// bkSyncTask registers or removes the Task Scheduler task.
func bkSyncTask(c backupConfig) error {
	if c.Periodic == core.PeriodicOff {
		if schtasks("/Query", "/TN", core.BackupTaskName) == nil {
			return schtasks("/Delete", "/TN", core.BackupTaskName, "/F")
		}
		return nil
	}
	exe, err := schedInstalledExe()
	if err != nil {
		return err
	}
	user, err := schedUserID()
	if err != nil {
		return err
	}
	x, err := core.BackupTaskXML(c.schedule(), core.TaskOptions{Exe: exe, UserID: user, Now: time.Now()})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "zzip-task-*.xml")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	_, werr := f.Write(core.UTF16File(x))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	return schtasks("/Create", "/TN", core.BackupTaskName, "/XML", name, "/F")
}

// removeBackupTask: the uninstaller (--unregister-quiet).
func removeBackupTask() {
	if schtasks("/Query", "/TN", core.BackupTaskName) == nil {
		schtasks("/Delete", "/TN", core.BackupTaskName, "/F")
	}
}

func (a *app) bkAddFolder() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Ποιον φάκελο να βάλω στο αντίγραφο;")}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	cfg, _ := loadBackupConfig()
	p := filepath.Clean(dlg.FilePath)
	if d, ok := bkDisk(cfg); ok && strings.HasPrefix(strings.ToLower(p), strings.ToLower(d.Root)) {
		a.warn(T("Αυτός ο φάκελος είναι στον δίσκο του αντιγράφου. Διάλεξε φάκελο του υπολογιστή."))
		return
	}
	for _, f := range cfg.Folders {
		if strings.EqualFold(f, p) {
			return
		}
	}
	cfg.Folders = append(cfg.Folders, p)
	saveBackupConfig(cfg)
	bk.folders.SetModel(append([]string{}, cfg.Folders...))
	a.bkRefresh()
}

func (a *app) bkRemoveFolder() {
	i := bk.folders.CurrentIndex()
	cfg, _ := loadBackupConfig()
	if i < 0 || i >= len(cfg.Folders) {
		return
	}
	cfg.Folders = append(cfg.Folders[:i], cfg.Folders[i+1:]...)
	saveBackupConfig(cfg)
	bk.folders.SetModel(append([]string{}, cfg.Folders...))
	a.bkRefresh()
}

func (a *app) bkRememberChanged() {
	if bk.remSet {
		return
	}
	if bk.remem.Checked() && !bkSystemEncrypted() &&
		walk.MsgBox(a.mw, appName, T(bkRememberWarn), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		bk.remSet = true
		bk.remem.SetChecked(false)
		bk.remSet = false
		return
	}
	cfg, _ := loadBackupConfig()
	cfg.Remember = bk.remem.Checked()
	saveBackupConfig(cfg)
	if !cfg.Remember && cfg.Dest.RepoID != "" {
		bkForgetKey(cfg.Dest.RepoID)
		a.setStatus(T("Το κλειδί του αντιγράφου σβήστηκε από αυτόν τον υπολογιστή: κάθε αντίγραφο θα ζητά τον κωδικό."))
	}
}

// ---- unlocking ----

// bkAskPassword asks for the repository's password.
func (a *app) bkAskPassword(owner walk.Form, why string) (string, bool) {
	var dlg *walk.Dialog
	var pw *walk.LineEdit
	ok := false
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, Title: T("Κωδικός αντιγράφου ασφαλείας"), Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 440},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			TextLabel{Text: why, MinSize: Size{Width: 400}, MaxSize: Size{Width: 400}},
			LineEdit{AssignTo: &pw, PasswordMode: true, CueBanner: T("Ο κωδικός του αντιγράφου")},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("Ξέχασα τον κωδικό…"), OnClicked: func() { dlg.Cancel(); a.showRecoverWithKitDialog(a.mw) }},
				HSpacer{},
				primary(PushButton{Text: T("Συνέχεια"), OnClicked: func() { ok = true; dlg.Accept() }}),
				PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		}}).Run(owner); err != nil || !ok {
		return "", false
	}
	s := pw.Text()
	pw.SetText("")
	return s, s != ""
}

// bkWithRepo opens the repository on the connected disk (remembered key, or the
// password asked first) and runs job with it in the background; the repo is locked
// at the end.
func (a *app) bkWithRepo(msg string, job func(ctx context.Context, r *core.BackupRepo, d core.BackupDrive, prog core.Progress) (string, error), after func()) {
	cfg, _ := loadBackupConfig()
	if cfg.Dest.RepoID == "" {
		a.bkSetupDisk()
		return
	}
	d, ok := bkDisk(cfg)
	if !ok {
		a.warn(T("Σύνδεσε τον δίσκο του αντιγράφου ασφαλείας και ξαναδοκίμασε."))
		return
	}
	if !a.idle() {
		return
	}
	dir := core.BackupRepoDir(d.Root, cfg.Dest.RepoID)
	pw := ""
	r := bkOpenRemembered(dir, cfg.Dest.RepoID)
	if r == nil {
		var got bool
		if pw, got = a.bkAskPassword(a.mw, Tf("Γράψε τον κωδικό του αντιγράφου ασφαλείας στον δίσκο %s.", core.DriveName(d))); !got {
			return
		}
	}
	a.runThen(msg, func(ctx context.Context, prog core.Progress) (string, error) {
		if r == nil {
			var err error
			if r, err = core.OpenBackupRepo(dir, pw); err != nil {
				return "", err
			}
			if cfg.Remember {
				bkRememberKey(r)
			}
		}
		defer r.Lock()
		a.bkReseal(r)
		return job(ctx, r, d, prog)
	}, after)
}

// bkReseal writes the repository's recovery slot when the kit changed (or it is missing).
func (a *app) bkReseal(r *core.BackupRepo) {
	cfg, err := core.LoadRecoveryConfig(recoveryConfigPath())
	if err != nil || cfg == nil {
		return
	}
	slot := filepath.Join(r.Dir, core.BackupRecoveryName)
	if core.RecoverySlotState(slot, cfg, core.StoreBind(core.PurposeBackup, r.IDBytes())) != core.SlotCurrent {
		r.SealBackupRecovery(cfg.Public())
	}
}

// ---- setting up the disk ----

func (a *app) bkSetupDisk() {
	drives := core.BackupDrives()
	if len(drives) == 0 {
		a.warn(T("Δεν βρέθηκε εξωτερικός δίσκος ή στικάκι. Σύνδεσέ τον και ξαναπάτα «Επιλογή δίσκου…».\n\n(Ο δίσκος των Windows δεν προσφέρεται: ένα αντίγραφο στον ίδιο δίσκο χάνεται μαζί του.)"))
		return
	}
	var names []string
	for _, d := range drives {
		n := Tf("%s · %s · %s ελεύθερα", core.DriveName(d), d.FS, sizeGR(int64(d.Free)))
		if len(core.FindBackupRepos(d.Root)) > 0 {
			n += T(" · έχει αντίγραφο Zzip")
		}
		names = append(names, n)
	}
	var dlg *walk.Dialog
	var box *walk.ComboBox
	var pw1, pw2 *walk.LineEdit
	var useSess, remem *walk.CheckBox
	var note *walk.TextLabel
	sessPw, hasSess := a.sessionPassword()
	encrypted := bkSystemEncrypted()
	remNote := T("Ο κωδικός προστατεύει τον δίσκο αν χαθεί ή κλαπεί. Με τον κωδικό της συνεδρίας: αν τον αλλάξεις αργότερα, το αντίγραφο κρατά τον παλιό μέχρι να τον αλλάξεις κι εδώ.")
	if !encrypted {
		remNote += "\n" + T(bkNoBitLockerNote)
	}
	remSet := false
	ok := false
	existing := func() []string {
		if i := box.CurrentIndex(); i >= 0 && i < len(drives) {
			return core.FindBackupRepos(drives[i].Root)
		}
		return nil
	}
	update := func() {
		if box == nil || note == nil {
			return
		}
		if len(existing()) > 0 {
			note.SetText(T("Σε αυτόν τον δίσκο υπάρχει ήδη αντίγραφο ασφαλείας του Zzip: θα συνεχίσει εκεί. Γράψε τον κωδικό του."))
			pw2.SetVisible(false)
		} else {
			note.SetText(Tf("Νέο κρυπτογραφημένο αντίγραφο στον φάκελο %s του δίσκου. Κωδικός τουλάχιστον %d χαρακτήρων· γράψ' τον στο κιτ ανάκτησης: χωρίς κωδικό και κιτ, τίποτα δεν ανακτάται.", core.BackupDirName, core.MinPasswordLen))
			pw2.SetVisible(!useSess.Checked())
		}
		pw1.SetVisible(!useSess.Checked())
	}
	if err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, Title: T("Δίσκος για τα αντίγραφα ασφαλείας"), Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 540},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			secLabel(T("Δίσκος")),
			ComboBox{AssignTo: &box, Model: names, CurrentIndex: 0, OnCurrentIndexChanged: func() { safely(update) }},
			TextLabel{AssignTo: &note, MinSize: Size{Width: 500}, MaxSize: Size{Width: 500}},
			secLabel(T("Κωδικός")),
			CheckBox{AssignTo: &useSess, Text: T("Ίδιος με τον κωδικό της συνεδρίας"), Enabled: hasSess, OnCheckedChanged: func() { safely(update) }},
			LineEdit{AssignTo: &pw1, PasswordMode: true, CueBanner: T("Κωδικός του αντιγράφου")},
			LineEdit{AssignTo: &pw2, PasswordMode: true, CueBanner: T("Ξανά ο κωδικός")},
			CheckBox{AssignTo: &remem, Text: T("Ο υπολογιστής θυμάται το κλειδί (για τα αυτόματα αντίγραφα)"), Checked: encrypted, OnCheckedChanged: func() {
				safely(func() {
					if remSet || !remem.Checked() || encrypted {
						return
					}
					if walk.MsgBox(dlg, appName, T(bkRememberWarn), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
						remSet = true
						remem.SetChecked(false)
						remSet = false
					}
				})
			}},
			TextLabel{TextColor: gdiColor(uiMuted), MinSize: Size{Width: 500}, MaxSize: Size{Width: 500}, Text: remNote},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				primary(PushButton{Text: T("Συνέχεια"), OnClicked: func() { ok = true; dlg.Accept() }}),
				PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		}}).Create(a.mw); err != nil {
		return
	}
	update()
	dlg.Run()
	if !ok {
		return
	}
	d := drives[max(0, box.CurrentIndex())]
	repos := existing()
	p1, p2 := pw1.Text(), pw2.Text()
	if useSess.Checked() {
		p1, p2 = sessPw, sessPw
	}
	if len(repos) == 0 {
		if p1 != p2 {
			a.warn(T("Οι δύο κωδικοί δεν είναι ίδιοι."))
			return
		}
		if !a.strongEnough(p1) {
			return
		}
	}
	remember := remem.Checked()
	a.runThen(T("Ετοιμάζω το αντίγραφο ασφαλείας…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var r *core.BackupRepo
		var err error
		if len(repos) > 0 {
			r, err = core.OpenBackupRepo(repos[0], p1)
		} else {
			r, err = core.CreateBackupRepo(d.Root, p1, core.MaxParams)
		}
		if err != nil {
			return "", err
		}
		defer r.Lock()
		cfg, _ := loadBackupConfig()
		if cfg.Dest.RepoID != "" && cfg.Dest.RepoID != r.ID() {
			bkForgetKey(cfg.Dest.RepoID)
		}
		cfg.Dest, cfg.Remember = core.DestOf(d, r.ID()), remember
		saveBackupConfig(cfg)
		if remember {
			bkRememberKey(r)
		}
		a.bkReseal(r)
		updateBackupState(func(s *backupState) { s.DiskName, s.DiskFS = core.DriveName(d), d.FS })
		return Tf("Ο δίσκος %s είναι έτοιμος για τα αντίγραφα ασφαλείας.\n\nΠάτα «Αντίγραφο τώρα». Το πρώτο αργεί· τα επόμενα γράφουν μόνο ό,τι άλλαξε.", core.DriveName(d)), nil
	}, func() {
		if bk.remem != nil {
			bk.remSet = true
			bk.remem.SetChecked(remember)
			bk.remSet = false
		}
		a.bkRefresh()
		a.bkRefreshSnaps()
	})
}

func (a *app) bkChangePassword() {
	cfg, _ := loadBackupConfig()
	d, ok := bkDisk(cfg)
	if !ok {
		a.warn(T("Σύνδεσε τον δίσκο του αντιγράφου ασφαλείας και ξαναδοκίμασε."))
		return
	}
	var dlg *walk.Dialog
	var oldE, n1, n2 *walk.LineEdit
	go1 := false
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, Title: T("Αλλαγή κωδικού αντιγράφου"), Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 440},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			LineEdit{AssignTo: &oldE, PasswordMode: true, CueBanner: T("Ο τωρινός κωδικός")},
			LineEdit{AssignTo: &n1, PasswordMode: true, CueBanner: T("Νέος κωδικός")},
			LineEdit{AssignTo: &n2, PasswordMode: true, CueBanner: T("Ξανά ο νέος κωδικός")},
			TextLabel{TextColor: gdiColor(uiMuted), MinSize: Size{Width: 400}, MaxSize: Size{Width: 400}, Text: T(bkChangePwNote)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{HSpacer{},
				primary(PushButton{Text: T("Αλλαγή"), OnClicked: func() { go1 = true; dlg.Accept() }}), PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }}}},
		}}).Run(a.mw); err != nil || !go1 {
		return
	}
	op, p1, p2 := oldE.Text(), n1.Text(), n2.Text()
	if p1 != p2 {
		a.warn(T("Οι δύο νέοι κωδικοί δεν είναι ίδιοι."))
		return
	}
	if !a.strongEnough(p1) {
		return
	}
	dir := core.BackupRepoDir(d.Root, cfg.Dest.RepoID)
	a.run(T("Αλλαγή κωδικού…"), func(ctx context.Context, prog core.Progress) (string, error) {
		r, err := core.OpenBackupRepo(dir, op)
		if err != nil {
			return "", errors.New(T("Ο τωρινός κωδικός δεν είναι σωστός. Ο κωδικός ΔΕΝ άλλαξε."))
		}
		defer r.Lock()
		if err := r.ChangePassword(op, p1, core.MaxParams); err != nil {
			return "", err
		}
		return T("Ο κωδικός του αντιγράφου ασφαλείας άλλαξε.\n\nΤο κλειδί των δεδομένων έμεινε το ίδιο: ένα παλιό αντίγραφο του repo.json ανοίγει ακόμα με τον παλιό κωδικό. Αν ο παλιός κωδικός διέρρευσε, ξεκίνα νέο αντίγραφο σε άλλον δίσκο."), nil
	})
}

// ---- «Αντίγραφο τώρα» ----

func (a *app) bkStop() {
	bk.mu.Lock()
	c := bk.cancel
	bk.mu.Unlock()
	if c != nil {
		c()
	}
}

func bkSetRunning(on bool, cancel context.CancelFunc) {
	bk.mu.Lock()
	bk.running, bk.cancel = on, cancel
	bk.mu.Unlock()
}

// bkBackupNow runs a backup (kind: manual, connect, schedule).
func (a *app) bkBackupNow(kind string) {
	cfg, _ := loadBackupConfig()
	if !cfg.configured() {
		if cfg.Dest.RepoID == "" {
			a.bkSetupDisk()
		} else {
			a.warn(T("Διάλεξε τι θα μπαίνει στο αντίγραφο (π.χ. Έγγραφα, Φωτογραφίες)."))
		}
		return
	}
	srcs := bkSources(cfg)
	if len(srcs) == 0 {
		a.warn(T("Δεν βρέθηκε κανένας από τους φακέλους που διάλεξες."))
		return
	}
	host, _ := os.Hostname()
	var rep core.BackupReport
	var diskName, summary string
	var ejectRoot string
	a.bkWithRepo(T("Αντίγραφο ασφαλείας…"), func(ctx context.Context, r *core.BackupRepo, d core.BackupDrive, prog core.Progress) (string, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		bkSetRunning(true, cancel)
		defer bkSetRunning(false, nil)
		diskName, ejectRoot = core.DriveName(d), d.Root
		a.mw.Synchronize(func() {
			if bk.stopBtn != nil {
				bk.stopBtn.SetVisible(true)
			}
			a.bkRefresh()
		})
		defer a.mw.Synchronize(func() {
			if bk.stopBtn != nil {
				bk.stopBtn.SetVisible(false)
			}
			if bk.prog != nil {
				bk.prog.SetText("")
			}
		})
		var last time.Time
		start := time.Now()
		var err error
		known := loadBackupState()
		rep, err = r.Backup(ctx, core.BackupOptions{Sources: srcs, Exclude: cfg.Exclude, ExcludePaths: bkExcludePaths(), Host: host,
			KnownSeq: known.LastSeq, KnownSnap: known.LastSnap}, func(p core.BackupProgress) {
			if time.Since(last) < 300*time.Millisecond && p.Phase == core.BackupCopying {
				return
			}
			last = time.Now()
			prog(p.Bytes, max(p.BytesTotal, 1))
			txt := backupProgressText(p)
			a.mw.Synchronize(func() {
				if bk.prog != nil {
					bk.prog.SetText(txt)
				}
				a.setStatus(txt)
			})
		})
		st := rep.Snapshot.Stats
		logRun := backupRunLog{Start: start, Secs: int64(time.Since(start) / time.Second), Kind: kind, Files: st.Files, Bytes: st.Bytes, New: st.NewBytes,
			Skipped: st.Locked + st.Unreadable + st.Placeholders, Cancelled: rep.Cancelled}
		if err != nil && !rep.Cancelled {
			logRun.Err = core.SafeErrText(err)
			updateBackupState(func(s *backupState) { s.addRun(logRun) })
			return "", err
		}
		var prune core.PruneReport
		var perr error
		if err == nil {
			prune, perr = r.Prune(context.Background(), cfg.Keep, time.Local)
		}
		updateBackupState(func(s *backupState) {
			s.addRun(logRun)
			if s.Repo != r.ID() { // the user chose another disk meanwhile
				return
			}
			s.DiskName, s.DiskFS = core.DriveName(d), d.FS
			if err == nil {
				s.LastOK, s.Protected, s.Files, s.Due = time.Now(), st.Bytes, st.Files, false
				s.LastSeq, s.LastSnap = max(s.LastSeq, rep.Snapshot.Seq), rep.Snapshot.ID
			}
		})
		if err == nil {
			actRecord(actLock, areaBackup)
		}
		msg := backupSummary(rep, diskName)
		if prune.Forgotten > 0 {
			msg += "\n" + Tf("• Παλιά αντίγραφα που έφυγαν (κανόνας %d/%d/%d): %d · ελευθερώθηκαν %s", cfg.Keep.Daily, cfg.Keep.Weekly, cfg.Keep.Monthly, prune.Forgotten, sizeGR(prune.Freed))
		}
		if perr != nil {
			msg += "\n" + Tf("• Ο καθαρισμός παλιών δεν έγινε: %s", core.SafeErrText(perr))
		}
		summary = msg
		if rep.Cancelled {
			return msg, nil
		}
		return quietPrefix + msg, nil
	}, func() {
		a.bkRefresh()
		a.bkRefreshSnaps()
		a.dashRefresh(false)
		if rep.Cancelled {
			return
		}
		if walk.MsgBox(a.mw, appName, summary+"\n\n"+T("Να αποσυνδεθεί τώρα ο δίσκος με ασφάλεια; (Συνιστάται: ένα ransomware δεν φτάνει δίσκο που δεν είναι συνδεδεμένος.)"),
			walk.MsgBoxYesNo|walk.MsgBoxIconInformation) == walk.DlgCmdYes {
			a.bkEjectRoot(ejectRoot)
		}
	})
}

func (a *app) bkEject() {
	cfg, _ := loadBackupConfig()
	d, ok := bkDisk(cfg)
	if !ok {
		a.warn(T("Ο δίσκος του αντιγράφου δεν είναι συνδεδεμένος."))
		return
	}
	a.bkEjectRoot(d.Root)
}

func (a *app) bkEjectRoot(root string) {
	bk.mu.Lock()
	running := bk.running
	bk.mu.Unlock()
	if running || root == "" {
		a.warn(T("Περίμενε να τελειώσει το αντίγραφο."))
		return
	}
	if err := core.EjectBackupDrive(root); err != nil {
		a.fail(err)
		return
	}
	walk.MsgBox(a.mw, appName, backupEjectAdvice, walk.MsgBoxIconInformation)
	a.bkRefresh()
}

// ---- snapshots ----

func (a *app) bkRefreshSnaps() {
	if bk.model == nil || bk.snapLbl == nil {
		return
	}
	cfg, _ := loadBackupConfig()
	d, ok := bkDisk(cfg)
	if !ok || cfg.Dest.RepoID == "" {
		bk.model.rows = nil
		bk.model.PublishRowsReset()
		bk.snapLbl.SetText(T("Η λίστα φαίνεται όταν ο δίσκος είναι συνδεδεμένος."))
		return
	}
	dir := core.BackupRepoDir(d.Root, cfg.Dest.RepoID)
	safeGo("backup snapshots", func() {
		r := bkOpenRemembered(dir, cfg.Dest.RepoID)
		if r == nil {
			a.mw.Synchronize(func() {
				bk.snapLbl.SetText(T("Τα αντίγραφα είναι κρυπτογραφημένα: η λίστα φαίνεται στην «Επαναφορά…», με τον κωδικό."))
			})
			return
		}
		defer r.Lock()
		snaps, bad, err := r.Snapshots()
		st := loadBackupState()
		a.mw.Synchronize(func() {
			bk.model.rows = snaps
			bk.model.PublishRowsReset()
			switch {
			case err != nil:
				bk.snapLbl.SetText(Tf("Η λίστα δεν διαβάστηκε: %s", core.SafeErrText(err)))
			case len(bad) > 0:
				bk.snapLbl.SetText(Tn(len(bad), "%d αντίγραφο δεν διαβάζεται (αλλοιωμένο): τρέξε «Έλεγχος αντιγράφου».", "%d αντίγραφα δεν διαβάζονται (αλλοιωμένα): τρέξε «Έλεγχος αντιγράφου»."))
			case core.BackupRolledBack(snaps, st.LastSeq, st.LastSnap):
				bk.snapLbl.SetText(T("ΠΡΟΣΟΧΗ: ο δίσκος έχει παλιότερα αντίγραφα από όσα έγραψε αυτός ο υπολογιστής (αντικαταστάθηκε με παλιό αντίγραφο ή σβήστηκαν αντίγραφα)."))
			default:
				bk.snapLbl.SetText(Tn(len(snaps), "%d αντίγραφο · διπλό κλικ για επαναφορά", "%d αντίγραφα · διπλό κλικ για επαναφορά"))
			}
		})
	})
}

// ---- «Έλεγχος αντιγράφου» and prune ----

func (a *app) bkCheck(full bool) {
	var rep core.BackupCheckReport
	rolled := false
	a.bkWithRepo(T("Έλεγχος αντιγράφου…"), func(ctx context.Context, r *core.BackupRepo, d core.BackupDrive, prog core.Progress) (string, error) {
		var err error
		rep, err = r.Check(ctx, full, prog)
		if err != nil {
			return "", err
		}
		st := loadBackupState()
		snaps, _, err := r.Snapshots()
		if err != nil {
			return "", err
		}
		rolled = core.BackupRolledBack(snaps, st.LastSeq, st.LastSnap)
		bad := len(rep.BadSnapshots) + rep.Missing + rep.Corrupt
		if rolled {
			bad++
		}
		updateBackupState(func(s *backupState) {
			s.addRun(backupRunLog{Start: time.Now(), Kind: "check", Problems: bad})
			if s.Repo == r.ID() {
				s.LastCheck, s.CheckBad = time.Now(), bad
			}
		})
		return backupCheckSummary(rep, rolled), nil
	}, func() {
		a.bkRefresh()
		a.dashRefresh(false)
		a.bkOfferRemoveDamaged(rep.BadSnapshots)
	})
}

// bkOfferRemoveDamaged: «Αφαίρεση χαλασμένων αντιγράφων», asked after a check that found
// snapshots that do not read (nothing comes back from them, and they stop the prune).
func (a *app) bkOfferRemoveDamaged(bad []core.BackupProblem) {
	if len(bad) == 0 {
		return
	}
	var names []string
	for _, b := range bad {
		names = append(names, b.Name)
	}
	q := Tn(len(names), "%d αντίγραφο δεν διαβάζεται (αλλοιωμένο): δεν επανέρχεται τίποτα από αυτό, και όσο είναι στον δίσκο ο καθαρισμός παλιών δεν τρέχει.",
		"%d αντίγραφα δεν διαβάζονται (αλλοιωμένα): δεν επανέρχεται τίποτα από αυτά, και όσο είναι στον δίσκο ο καθαρισμός παλιών δεν τρέχει.") +
		"\n\n" + T("Να αφαιρεθούν; Τα άλλα αντίγραφα δεν πειράζονται, και αφαιρείται μόνο ό,τι ξαναελεγχθεί και βρεθεί πάλι χαλασμένο.")
	if walk.MsgBox(a.mw, appName, q, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	a.bkWithRepo(T("Αφαίρεση χαλασμένων αντιγράφων…"), func(ctx context.Context, r *core.BackupRepo, d core.BackupDrive, prog core.Progress) (string, error) {
		n, err := r.RemoveDamagedSnapshots(names)
		if err != nil {
			return "", err
		}
		updateBackupState(func(s *backupState) {
			if s.Repo == r.ID() {
				s.CheckBad = max(0, s.CheckBad-n)
			}
		})
		return Tn(n, "Αφαιρέθηκε %d χαλασμένο αντίγραφο. Ο καθαρισμός παλιών τρέχει ξανά μετά το επόμενο αντίγραφο (ή πάτα «Καθαρισμός παλιών»).", "Αφαιρέθηκαν %d χαλασμένα αντίγραφα. Ο καθαρισμός παλιών τρέχει ξανά μετά το επόμενο αντίγραφο (ή πάτα «Καθαρισμός παλιών»)."), nil
	}, func() {
		a.bkRefresh()
		a.bkRefreshSnaps()
		a.dashRefresh(false)
	})
}

func (a *app) bkPruneNow() {
	cfg, _ := loadBackupConfig()
	a.bkWithRepo(T("Καθαρισμός παλιών αντιγράφων…"), func(ctx context.Context, r *core.BackupRepo, d core.BackupDrive, prog core.Progress) (string, error) {
		p, err := r.Prune(ctx, cfg.Keep, time.Local)
		if err != nil {
			return "", err
		}
		if pluralIsOne(curLang(), p.Kept) {
			return Tf("Έμεινε %d αντίγραφο (κανόνας %d ημερήσια, %d εβδομαδιαία, %d μηνιαία). Έφυγαν %d· ελευθερώθηκαν %s.",
				p.Kept, cfg.Keep.Daily, cfg.Keep.Weekly, cfg.Keep.Monthly, p.Forgotten, sizeGR(p.Freed)), nil
		}
		return Tf("Έμειναν %d αντίγραφα (κανόνας %d ημερήσια, %d εβδομαδιαία, %d μηνιαία). Έφυγαν %d· ελευθερώθηκαν %s.",
			p.Kept, cfg.Keep.Daily, cfg.Keep.Weekly, cfg.Keep.Monthly, p.Forgotten, sizeGR(p.Freed)), nil
	}, a.bkRefreshSnaps)
}

// ---- the restore wizard ----

type bkEntryModel struct {
	walk.TableModelBase
	rows []*core.BackupEntry
	root []string // at the top: the sources
}

func (m *bkEntryModel) RowCount() int {
	if m.root != nil {
		return len(m.root)
	}
	return len(m.rows)
}

func (m *bkEntryModel) Value(row, col int) interface{} {
	if m.root != nil {
		if row >= len(m.root) {
			return ""
		}
		if col == 0 {
			return "📁 " + m.root[row]
		}
		return ""
	}
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	e := m.rows[row]
	switch col {
	case 0:
		if e.IsDir() {
			return "📁 " + e.Name()
		}
		return e.Name()
	case 1:
		if e.IsDir() {
			return ""
		}
		return sizeGR(e.Size)
	case 2:
		return time.Unix(0, e.MTime).Local().Format("02/01/2006 15:04")
	case 3:
		return e.Path
	}
	return ""
}

// bkRestoreWizard: pick a snapshot by date, browse or search it, then restore or view.
func (a *app) bkRestoreWizard(test bool) {
	var snaps []core.BackupSnapInfo
	var repo *core.BackupRepo
	a.bkWithRepo(T("Διαβάζω τα αντίγραφα…"), func(ctx context.Context, r *core.BackupRepo, d core.BackupDrive, prog core.Progress) (string, error) {
		s, _, err := r.Snapshots()
		if err != nil {
			return "", err
		}
		if len(s) == 0 {
			return "", errors.New(T("Δεν υπάρχει ακόμα αντίγραφο στον δίσκο. Πάτα πρώτα «Αντίγραφο τώρα»."))
		}
		mk, err := r.MasterKey()
		if err != nil {
			return "", err
		}
		defer clear(mk)
		if repo, err = core.OpenBackupRepoKey(r.Dir, mk); err != nil { // the wizard's own (locked when it closes)
			return "", err
		}
		snaps = s
		return quietPrefix + Tn(len(s), "%d αντίγραφο στον δίσκο.", "%d αντίγραφα στον δίσκο."), nil
	}, func() {
		if repo != nil {
			defer repo.Lock()
			a.bkRestoreDialog(repo, snaps, test)
		}
	})
}

func (a *app) bkRestoreDialog(repo *core.BackupRepo, snaps []core.BackupSnapInfo, test bool) {
	var dlg *walk.Dialog
	var snapCB, destCB, confCB *walk.ComboBox
	var search *walk.LineEdit
	var crumb *walk.Label
	var tv *walk.TableView
	var info *walk.TextLabel
	model := &bkEntryModel{}
	var cur *core.BackupSnapshot
	root, dir := -1, ""
	var names []string
	sel := 0
	selID := ""
	if i := bk.snapTV; i != nil && i.CurrentIndex() >= 0 && i.CurrentIndex() < len(bk.model.rows) {
		selID = bk.model.rows[i.CurrentIndex()].ID
	}
	for i, s := range snaps {
		files := Tf("%s αρχεία", groupGR(s.Stats.Files))
		if pluralIsOne(curLang(), s.Stats.Files) {
			files = Tf("%s αρχείο", groupGR(s.Stats.Files))
		}
		names = append(names, Tf("%s · %s · %s", strings.Join(backupSnapRow(s)[:1], ""), files, sizeGR(s.Stats.Bytes)))
		if s.ID == selID {
			sel = i
		}
	}
	show := func() {
		if cur == nil {
			return
		}
		model.root, model.rows = nil, nil
		switch {
		case strings.TrimSpace(search.Text()) != "":
			model.rows = cur.Search(search.Text(), 500)
			crumb.SetText(Tn(len(model.rows), "Αναζήτηση: %d αποτέλεσμα", "Αναζήτηση: %d αποτελέσματα"))
		case root < 0:
			for _, r := range cur.Roots {
				model.root = append(model.root, r.Label)
			}
			crumb.SetText(T("Όλα τα αρχεία του αντιγράφου"))
		default:
			model.rows = cur.Children(root, dir)
			crumb.SetText(cur.Roots[root].Label + " › " + strings.ReplaceAll(dir, "/", " › "))
		}
		model.PublishRowsReset()
	}
	load := func() {
		i := snapCB.CurrentIndex()
		if i < 0 || i >= len(snaps) {
			return
		}
		s, err := repo.LoadSnapshot(snaps[i].ID)
		if err != nil {
			info.SetText(T("Αυτό το αντίγραφο δεν διαβάζεται (αλλοιωμένο): διάλεξε άλλη ημερομηνία."))
			cur = nil
			return
		}
		cur, root, dir = s, -1, ""
		if pluralIsOne(curLang(), s.Stats.Files) {
			info.SetText(Tf("Από %s (%s) · %s αρχείο · %s", s.Host, s.Time.Local().Format("02/01/2006 15:04"), groupGR(s.Stats.Files), sizeGR(s.Stats.Bytes)))
		} else {
			info.SetText(Tf("Από %s (%s) · %s αρχεία · %s", s.Host, s.Time.Local().Format("02/01/2006 15:04"), groupGR(s.Stats.Files), sizeGR(s.Stats.Bytes)))
		}
		show()
	}
	selected := func() []core.BackupSel {
		var out []core.BackupSel
		for _, i := range tv.SelectedIndexes() {
			if model.root != nil {
				out = append(out, core.BackupSel{Root: i})
			} else if i < len(model.rows) {
				out = append(out, core.BackupSel{Root: model.rows[i].Root, Path: model.rows[i].Path})
			}
		}
		return out
	}
	open := func() {
		i := tv.CurrentIndex()
		if cur == nil || i < 0 {
			return
		}
		if model.root != nil {
			root, dir = i, ""
			search.SetText("")
			show()
			return
		}
		if i >= len(model.rows) {
			return
		}
		e := model.rows[i]
		if e.IsDir() {
			root, dir = e.Root, e.Path
			search.SetText("")
			show()
			return
		}
		a.bkView(dlg, repo, cur, e)
	}
	up := func() {
		switch {
		case root < 0:
		case dir == "":
			root = -1
		case strings.Contains(dir, "/"):
			dir = dir[:strings.LastIndexByte(dir, '/')]
		default:
			dir = ""
		}
		show()
	}
	var choice struct {
		sel  []core.BackupSel
		to   string
		conf int
		ok   bool
	}
	restore := func(all bool) {
		if cur == nil {
			return
		}
		s := selected()
		if all {
			s = nil
		} else if len(s) == 0 {
			walk.MsgBox(dlg, appName, T("Διάλεξε αρχεία ή φακέλους (ή πάτα «Επαναφορά όλων…»)."), walk.MsgBoxIconInformation)
			return
		}
		to := ""
		if destCB.CurrentIndex() == 1 {
			fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Σε ποιον φάκελο να επανέλθουν;")}
			if ok, _ := fd.ShowBrowseFolder(dlg); !ok {
				return
			}
			to = fd.FilePath
		}
		choice.sel, choice.to, choice.conf, choice.ok = s, to, []int{core.RestoreSkip, core.RestoreReplace, core.RestoreKeepBoth}[max(0, confCB.CurrentIndex())], true
		dlg.Accept()
	}
	title := T("Επαναφορά από αντίγραφο ασφαλείας")
	intro := T("Διάλεξε ημερομηνία, βρες τα αρχεία (διπλό κλικ ανοίγει φάκελο ή δείχνει το αρχείο στη μνήμη) και πάτα «Επαναφορά».")
	if test {
		intro = T("Δοκιμή επαναφοράς: διάλεξε ένα αρχείο και πάτα «Προβολή». Ανοίγει μέσα στο Zzip από τη μνήμη, χωρίς να γραφτεί τίποτα στον δίσκο. Αν το δεις σωστό, το αντίγραφο δουλεύει.")
	}
	if err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, Title: title, Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 720, Height: 560},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			TextLabel{Text: intro, MinSize: Size{Width: 680}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: T("Αντίγραφο της")},
				ComboBox{AssignTo: &snapCB, Model: names, CurrentIndex: sel, MinSize: Size{Width: 320}, OnCurrentIndexChanged: func() { safely(load) }},
				LineEdit{AssignTo: &search, CueBanner: T("Αναζήτηση ονόματος…"), OnTextChanged: func() { safely(show) }},
			}},
			TextLabel{AssignTo: &info, TextColor: gdiColor(uiMuted)},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				PushButton{Text: T("↑ Πάνω"), OnClicked: func() { safely(up) }},
				Label{AssignTo: &crumb, EllipsisMode: EllipsisEnd},
				HSpacer{},
			}},
			TableView{AssignTo: &tv, Model: model, MultiSelection: true, AlternatingRowBG: true, LastColumnStretched: true, MinSize: Size{Height: 260},
				Columns:         []TableViewColumn{{Title: T("Όνομα"), Width: 280}, {Title: T("Μέγεθος"), Width: 90, Alignment: AlignFar}, {Title: T("Τροποποίηση"), Width: 130}, {Title: T("Διαδρομή"), Width: 200}},
				OnItemActivated: func() { safely(open) }},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: T("Πού")},
				ComboBox{AssignTo: &destCB, Model: []string{T("Στην αρχική θέση"), T("Σε άλλο φάκελο…")}, CurrentIndex: 0},
				Label{Text: T("Αν υπάρχει ήδη")},
				ComboBox{AssignTo: &confCB, Model: []string{T("Παράλειψη"), T("Αντικατάσταση"), T("Κράτα και τα δύο (2)")}, CurrentIndex: 0},
				HSpacer{},
			}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				PushButton{Text: T("Προβολή"), OnClicked: func() { safely(open) }},
				HSpacer{},
				primary(PushButton{Text: T("Επαναφορά επιλεγμένων…"), OnClicked: func() { safely(func() { restore(false) }) }}),
				PushButton{Text: T("Επαναφορά όλων…"), OnClicked: func() { safely(func() { restore(true) }) }},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { dlg.Cancel() }},
			}},
		}}).Create(a.mw); err != nil {
		return
	}
	load()
	dlg.Run()
	if !choice.ok || cur == nil {
		return
	}
	where := T("στην αρχική τους θέση")
	if choice.to != "" {
		where = Tf("στον φάκελο %s", displayPath(choice.to))
	}
	what := T("ΟΛΑ τα αρχεία του αντιγράφου")
	if len(choice.sel) > 0 {
		what = Tn(len(choice.sel), "%d επιλογή", "%d επιλογές")
	}
	conf := []string{T("όσα υπάρχουν ήδη παραλείπονται"), T("όσα υπάρχουν ήδη ΑΝΤΙΚΑΘΙΣΤΑΝΤΑΙ"), T("όσα υπάρχουν ήδη μένουν και τα νέα παίρνουν «(2)»")}[choice.conf]
	if walk.MsgBox(a.mw, appName, Tf("Να επανέλθουν %s της %s %s;\n\n%s. Κάθε αρχείο ελέγχεται ότι είναι ίδιο με το αντίγραφο πριν πάρει τη θέση του.",
		what, cur.Time.Local().Format("02/01/2006 15:04"), where, capFirst(conf)), walk.MsgBoxOKCancel|walk.MsgBoxIconQuestion) != walk.DlgCmdOK {
		return
	}
	mk, err := repo.MasterKey()
	if err != nil {
		a.fail(err)
		return
	}
	snap := cur
	a.run(T("Επαναφορά…"), func(ctx context.Context, prog core.Progress) (string, error) {
		r, err := core.OpenBackupRepoKey(repo.Dir, mk)
		clear(mk)
		if err != nil {
			return "", err
		}
		defer r.Lock()
		start := time.Now()
		rep, err := r.Restore(ctx, snap, core.BackupRestoreOptions{Select: choice.sel, ToDir: choice.to, Conflict: choice.conf}, prog)
		updateBackupState(func(s *backupState) {
			s.LastRestore = time.Now()
			s.addRun(backupRunLog{Start: start, Secs: int64(time.Since(start) / time.Second), Kind: "restore", Files: rep.Files, Bytes: rep.Bytes,
				Skipped: rep.Skipped, Problems: len(rep.Failed), Err: core.SafeErrText(err)})
		})
		actRecord(actUnlock, areaBackup)
		if err != nil {
			return "", err
		}
		return backupRestoreSummary(rep), nil
	})
}

// bkView opens a file of a snapshot in the in-memory viewers (never written to the disk).
func (a *app) bkView(owner walk.Form, repo *core.BackupRepo, s *core.BackupSnapshot, e *core.BackupEntry) {
	name := e.Name()
	record := func() {
		updateBackupState(func(st *backupState) { st.LastRestore = time.Now() }) // a test restore
		actRecord(actUnlock, areaBackup)
	}
	if core.IsViewableImage(name) {
		var list []core.CVEntry
		byPath := map[string]*core.BackupEntry{}
		idx := 0
		for _, c := range s.Children(e.Root, filepath.ToSlash(filepath.Dir(e.Path))) {
			if c.IsDir() || !core.IsViewableImage(c.Name()) {
				continue
			}
			if c == e {
				idx = len(list)
			}
			list = append(list, core.CVEntry{Path: c.Name(), Size: c.Size, File: c.Path})
			byPath[c.Path] = c
		}
		if len(list) == 0 {
			list, byPath[e.Path] = []core.CVEntry{{Path: name, Size: e.Size, File: e.Path}}, e
		}
		mk, err := repo.MasterKey()
		if err != nil {
			a.fail(err)
			return
		}
		r, err := core.OpenBackupRepoKey(repo.Dir, mk) // the viewer outlives the wizard: its own copy (locked with bkLockViewers)
		clear(mk)
		if err != nil {
			a.fail(err)
			return
		}
		bkViewers = append(bkViewers, r)
		record()
		if err := a.openImageViewer(list, idx, func(ctx context.Context, ce core.CVEntry) ([]byte, error) {
			return r.ReadEntry(ctx, byPath[ce.File], core.MaxImageFile)
		}); err != nil {
			a.fail(err)
		}
		return
	}
	kind := memKind(name)
	if kind == "" {
		walk.MsgBox(owner, appName, T("Αυτός ο τύπος αρχείου δεν ανοίγει μέσα στο Zzip (κείμενο, PDF και εικόνες ανοίγουν). Για να το δεις, επανάφερέ το σε έναν φάκελο."), walk.MsgBoxIconInformation)
		return
	}
	if kind == "pdf" && !webView2Available() {
		a.warn(T("Για να ανοίγουν τα PDF μέσα στο Zzip χρειάζεται το Microsoft Edge WebView2, που δεν βρέθηκε. Επανάφερέ το σε φάκελο για να το δεις."))
		return
	}
	limit := int64(core.MaxMemText)
	if kind == "pdf" {
		limit = core.MaxMemPDF
	}
	data, err := repo.ReadEntry(context.Background(), e, limit)
	if err != nil {
		a.fail(err)
		return
	}
	record()
	if kind == "text" {
		err = a.openTextViewer("", "", name, data, nil)
	} else {
		err = a.openPDFViewer(name, data)
	}
	if err != nil {
		core.Zero(data)
		a.fail(err)
	}
}

// bkViewers: repos the image viewers read from; locked at the end of the session, on
// the screen lock and at exit.
var bkViewers []*core.BackupRepo

func bkLockViewers() {
	for _, r := range bkViewers {
		r.Lock()
	}
	bkViewers = nil
}

// ---- the disk is plugged in (WM_DEVICECHANGE in the running Zzip) ----

const (
	dbtDeviceArrival = 0x8000
	dbtDevtypVolume  = 2
)

type devBroadcastVolume struct {
	Size, DeviceType, Reserved uint32
	UnitMask                   uint32
	Flags                      uint16
}

// backupDeviceChange: a volume arrived; if it is the backup disk, ask (or back up).
func backupDeviceChange(a *app, wp, lp uintptr) {
	if wp != dbtDeviceArrival || lp == 0 {
		return
	}
	v := ptrAt[devBroadcastVolume](lp)
	if v.DeviceType != dbtDevtypVolume {
		return
	}
	mask := v.UnitMask
	safeGo("backup disk arrived", func() {
		time.Sleep(2 * time.Second) // the volume finishes mounting
		cfg, saved := loadBackupConfig()
		if !saved || !cfg.configured() || cfg.OnConnect == bkConnectOff {
			return
		}
		var drives []core.BackupDrive
		for i := 0; i < 26; i++ {
			if mask&(1<<i) != 0 {
				if d, ok := core.BackupDriveInfo(string(rune('A'+i)) + `:\`); ok {
					drives = append(drives, d)
				}
			}
		}
		d, how := core.MatchBackupDrive(cfg.Dest, drives, bkHasRepo)
		if how == core.DriveNotFound {
			return
		}
		st := loadBackupState()
		a.mw.Synchronize(func() { a.bkConnected(cfg, st, d, how) })
	})
}

// bkConnected: the backup disk was plugged in. A silent run needs the remembered key and
// the very volume the user chose (volume GUID); a disk recognised only by its serial
// number or by the repository folder on it gets the question instead.
func (a *app) bkConnected(cfg backupConfig, st backupState, d core.BackupDrive, how int) {
	a.bkRefresh()
	a.bkRefreshSnaps()
	bk.mu.Lock()
	running := bk.running
	recent := time.Since(bk.asked) < time.Hour
	bk.mu.Unlock()
	if running || a.busy || recent {
		return
	}
	fresh := !st.LastOK.IsZero() && time.Since(st.LastOK) < 12*time.Hour && !st.Due
	if fresh {
		return // backed up today already: no question every time the disk is plugged in
	}
	bk.mu.Lock()
	bk.asked = time.Now()
	bk.mu.Unlock()
	if cfg.OnConnect == bkConnectAuto && how == core.DriveByGUID {
		if r := bkOpenRemembered(core.BackupRepoDir(d.Root, cfg.Dest.RepoID), cfg.Dest.RepoID); r != nil {
			r.Lock()
			a.bkBackupNow("connect")
			return
		}
	}
	msg := Tf("Συνδέθηκε ο δίσκος %s. Τελευταίο αντίγραφο: %s.\n\nΝα γίνει αντίγραφο τώρα; Γράφεται μόνο ό,τι άλλαξε.", core.DriveName(d), backupAgeGR(st.LastOK, time.Now()))
	if how != core.DriveByGUID {
		msg += "\n\n" + T(bkConnectNotSureNote)
	}
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
		a.bkBackupNow("connect")
	}
}

// bkTestUnattended starts `--backup-run --now <token>`: the same path as the Task
// Scheduler (no window, the remembered key), so the user sees that it works.
func (a *app) bkTestUnattended() {
	cfg, saved := loadBackupConfig()
	if !saved || !cfg.configured() {
		a.warn(T("Διάλεξε πρώτα δίσκο και φακέλους."))
		return
	}
	if !cfg.Remember {
		a.warn(T("Τα αυτόματα αντίγραφα θέλουν ο υπολογιστής να θυμάται το κλειδί (το κουτάκι στην κάρτα «Δίσκος»)."))
		return
	}
	exe := exePath()
	stored, arg, err := core.MakeRunToken(time.Now())
	if err != nil || exe == "" {
		a.warn(T("Δεν ξεκίνησε το αντίγραφο."))
		return
	}
	setSetting(bkTokenSetting, stored)
	if exec.Command(exe, core.BackupArg, "--now", arg).Start() != nil {
		a.warn(T("Δεν ξεκίνησε το αντίγραφο."))
		return
	}
	a.setStatus(T("Το αυτόματο αντίγραφο τρέχει στο παρασκήνιο· στο τέλος βγαίνει ειδοποίηση."))
}

// ---- `--backup-run` (Task Scheduler, or the page's test through the same path) ----

func takeBackupToken() string {
	v := getSetting(bkTokenSetting)
	setSetting(bkTokenSetting, "")
	return v
}

// runBackupHeadless is the `--backup-run [--now <token>]` mode: no window, never asks.
// Only what the page saved runs; without a remembered key or the disk it waits (Due)
// and says so; the running Zzip does it when the disk is plugged in.
func runBackupHeadless(args []string) int {
	manual, ok := backupRunMode(args, takeBackupToken(), time.Now())
	if !ok {
		return 2
	}
	cfg, saved := loadBackupConfig()
	if !saved || !cfg.configured() {
		return 0
	}
	now := time.Now()
	st := loadBackupState()
	st.fixClock(now)
	if !manual {
		slot, due := cfg.scheduleDue(st, now)
		if !due {
			return 0
		}
		updateBackupState(func(s *backupState) { s.LastSlot = slot }) // served (a crashing run does not loop)
	}
	d, how := core.MatchBackupDrive(cfg.Dest, core.BackupDrives(), bkHasRepo)
	if how == core.DriveNotFound {
		updateBackupState(func(s *backupState) { s.Due = true })
		schedNotify(Tf("Ώρα για αντίγραφο ασφαλείας: σύνδεσε τον δίσκο %s και το Zzip θα το κάνει.", st.DiskName), true, nil)
		return 0
	}
	if how != core.DriveByGUID { // never written silently to a disk that is not surely the chosen one
		updateBackupState(func(s *backupState) { s.Due = true })
		schedNotify(Tf("Ώρα για αντίγραφο ασφαλείας: ο δίσκος %s δεν αναγνωρίστηκε με βεβαιότητα ως ο δικός σου. Άνοιξε το Zzip → «Αντίγραφα ασφαλείας» → «Αντίγραφο τώρα».", core.DriveName(d)), true, nil)
		return 0
	}
	dir := core.BackupRepoDir(d.Root, cfg.Dest.RepoID)
	r := bkOpenRemembered(dir, cfg.Dest.RepoID)
	if r == nil {
		updateBackupState(func(s *backupState) { s.Due = true })
		schedNotify(T("Ώρα για αντίγραφο ασφαλείας: άνοιξε το Zzip → «Αντίγραφα ασφαλείας» → «Αντίγραφο τώρα» (θέλει τον κωδικό)."), true, nil)
		return 0
	}
	defer r.Lock()
	host, _ := os.Hostname()
	kind := "schedule"
	if manual {
		kind = "manual"
	}
	trayNotify(T("Zzip — αντίγραφο ασφαλείας"), T("Το αντίγραφο ασφαλείας σταμάτησε από σφάλμα του Zzip."), "", false, func() (string, bool) {
		start := time.Now()
		rep, err := r.Backup(context.Background(), core.BackupOptions{Sources: bkSources(cfg), Exclude: cfg.Exclude, ExcludePaths: bkExcludePaths(), Host: host,
			KnownSeq: st.LastSeq, KnownSnap: st.LastSnap}, nil)
		bst := rep.Snapshot.Stats
		l := backupRunLog{Start: start, Secs: int64(time.Since(start) / time.Second), Kind: kind, Files: bst.Files, Bytes: bst.Bytes, New: bst.NewBytes, Skipped: bst.Locked + bst.Unreadable + bst.Placeholders}
		var perr error
		if err != nil {
			l.Err = core.SafeErrText(err)
		} else {
			_, perr = r.Prune(context.Background(), cfg.Keep, time.Local)
			actRecord(actLock, areaBackup)
		}
		updateBackupState(func(s *backupState) {
			s.addRun(l)
			if err == nil && s.Repo == r.ID() {
				s.LastOK, s.Protected, s.Files, s.Due = time.Now(), bst.Bytes, bst.Files, false
				s.LastSeq, s.LastSnap = max(s.LastSeq, rep.Snapshot.Seq), rep.Snapshot.ID
				s.DiskName = core.DriveName(d)
			}
		})
		if err != nil {
			return Tf("Το αντίγραφο ασφαλείας δεν έγινε: %s", l.Err), true
		}
		text := Tf("Αντίγραφο ασφαλείας: %s αρχεία, %s νέα. Αποσύνδεσε τον δίσκο όταν θέλεις (Ασφαλής κατάργηση).", groupGR(bst.Files), sizeGR(bst.NewBytes))
		if pluralIsOne(curLang(), bst.Files) {
			text = Tf("Αντίγραφο ασφαλείας: %s αρχείο, %s νέα. Αποσύνδεσε τον δίσκο όταν θέλεις (Ασφαλής κατάργηση).", groupGR(bst.Files), sizeGR(bst.NewBytes))
		}
		if rep.RolledBack {
			return T(bkRolledBackWarn), true
		}
		if perr != nil && !errors.Is(perr, core.ErrBKReading) {
			return text + " " + Tf("Ο καθαρισμός παλιών δεν έγινε: %s", core.SafeErrText(perr)), true
		}
		return text, bst.Locked+bst.Unreadable > 0
	})
	return 0
}

// The backup repository joins the recovery kit (docs/recovery-design.md): its slot is
// recovery.zzrk inside the repository folder on the external disk.
func init() {
	extraRecoveryStores = append(extraRecoveryStores, func(a *app) *recoveryStore {
		cfg, _ := loadBackupConfig()
		if cfg.Dest.RepoID == "" {
			return nil
		}
		d, ok := bkDisk(cfg)
		if !ok {
			return nil
		}
		id, err := hex.DecodeString(cfg.Dest.RepoID)
		if err != nil {
			return nil
		}
		dir := core.BackupRepoDir(d.Root, cfg.Dest.RepoID)
		slot := filepath.Join(dir, core.BackupRecoveryName)
		s := &recoveryStore{Name: Tf("Αντίγραφα ασφαλείας (%s)", core.DriveName(d)), Slot: slot, Bind: core.StoreBind(core.PurposeBackup, id)}
		if r := bkOpenRemembered(dir, cfg.Dest.RepoID); r != nil {
			r.Lock()
			s.Seal = func(pub core.RecoveryPublic) error {
				r := bkOpenRemembered(dir, cfg.Dest.RepoID)
				if r == nil {
					return errors.New(T("το κλειδί δεν είναι διαθέσιμο"))
				}
				defer r.Lock()
				return r.SealBackupRecovery(pub)
			}
		}
		s.Recover = func(rk core.RecoveryKey, pw string, pub core.RecoveryPublic) (string, error) {
			r, err := core.RecoverBackupRepo(dir, rk, pw, core.MaxParams)
			if err != nil {
				return "", err
			}
			defer r.Lock()
			if cfg.Remember {
				bkRememberKey(r)
			}
			r.SealBackupRecovery(pub)
			return T("νέος κωδικός για τα αντίγραφα ασφαλείας ορίστηκε"), nil
		}
		return s
	})
}
