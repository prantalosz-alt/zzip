package core

// Scheduled cleaning («Προγραμματισμένος καθαρισμός»): the pure logic. What to run and
// when (ScheduleConfig), what happened (ScheduleState with the log of the last runs),
// when the next run is due, and the Task Scheduler XML. The app (schedclean_windows.go)
// stores both as JSON in its settings, registers the task and runs the cleaning.

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Periodic schedules.
const (
	PeriodicOff    = ""
	PeriodicDaily  = "daily"
	PeriodicWeekly = "weekly"
)

// Kinds of run, in the run log.
const (
	RunShutdown = "shutdown" // at Windows shutdown / logoff, by the running Zzip
	RunPeriodic = "periodic" // daily / weekly (Task Scheduler, or caught up at logon)
	RunCatchUp  = "catchup"  // at logon: the shutdown cleaning of the last session was missed
	RunManual   = "manual"   // «Εκτέλεση τώρα»
)

// ScheduleTaskName is the Task Scheduler task (folder Zzip, task «Καθαρισμός»).
const ScheduleTaskName = `Zzip\Καθαρισμός`

// ScheduleArg is the command-line argument the task runs Zzip with.
const ScheduleArg = "--scheduled-clean"

// PeriodicSlack: a run started this much before its time counts for that time (the
// logon trigger may come a little before the daily/weekly time).
const PeriodicSlack = 30 * time.Minute

// RunLogMax is how many runs the log keeps.
const RunLogMax = 10

// ScheduleConfig is what the user chose. Zero value: nothing scheduled.
type ScheduleConfig struct {
	OnShutdown bool         `json:"shutdown"`
	Periodic   string       `json:"periodic"` // PeriodicOff / PeriodicDaily / PeriodicWeekly
	Weekday    time.Weekday `json:"weekday"`  // weekly: 0 = Sunday … 6 = Saturday
	Hour       int          `json:"hour"`
	Minute     int          `json:"minute"`
	Traces     []string     `json:"traces"`    // trace category IDs (TraceCategoryList)
	Leftovers  bool         `json:"leftovers"` // periodic only: wipe the sure (Default) leftovers
	FreeSpace  []string     `json:"freespace"` // weekly only: drives "D:" whose free space is wiped
	NoBattery  bool         `json:"nobattery"` // periodic: postponed while on battery
	// Since is when the periodic schedule was last changed: times before it are not
	// caught up.
	Since time.Time `json:"since"`
}

// Enabled: something is scheduled.
func (c ScheduleConfig) Enabled() bool { return c.OnShutdown || c.Periodic != PeriodicOff }

// TraceCategoryInfo describes a trace category for the schedule dialog (no scan).
type TraceCategoryInfo struct {
	ID, Name, Note string
	Default        bool // ticked by default (the traces page's safe defaults)
}

// TraceCategoryList lists the trace categories that can be scheduled (not the
// information-only page file).
func TraceCategoryList() []TraceCategoryInfo {
	var out []TraceCategoryInfo
	for _, c := range traceCats {
		if c.id == "pagefile" {
			continue
		}
		out = append(out, TraceCategoryInfo{ID: c.id, Name: c.name, Note: c.note, Default: !c.off})
	}
	return out
}

// DefaultScheduleConfig: nothing scheduled yet, the safe default categories ticked.
func DefaultScheduleConfig() ScheduleConfig {
	c := ScheduleConfig{Periodic: PeriodicOff, Weekday: time.Sunday, Hour: 21}
	for _, t := range TraceCategoryList() {
		if t.Default {
			c.Traces = append(c.Traces, t.ID)
		}
	}
	return c
}

var driveRe = regexp.MustCompile(`^[A-Z]:$`)

// Validate checks c and normalizes it (category order, drive letters upper case,
// no duplicates). The free-space wipe is weekly only (never daily, never at shutdown).
func (c *ScheduleConfig) Validate() error {
	switch c.Periodic {
	case PeriodicOff, PeriodicDaily, PeriodicWeekly:
	default:
		return errors.New(msgf("άγνωστο πρόγραμμα: %s", c.Periodic))
	}
	if c.Weekday < time.Sunday || c.Weekday > time.Saturday {
		return errors.New("μη έγκυρη ημέρα")
	}
	if c.Hour < 0 || c.Hour > 23 || c.Minute < 0 || c.Minute > 59 {
		return errors.New("μη έγκυρη ώρα")
	}
	want := map[string]bool{}
	for _, id := range c.Traces {
		want[id] = true
	}
	var traces []string
	for _, t := range TraceCategoryList() { // known IDs only, in the page's order
		if want[t.ID] {
			traces = append(traces, t.ID)
			delete(want, t.ID)
		}
	}
	for id := range want {
		return errors.New(msgf("άγνωστη κατηγορία ιχνών: %s", id))
	}
	c.Traces = traces
	seen := map[string]bool{}
	var drives []string
	for _, d := range c.FreeSpace {
		d = strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(d), `\`))
		if !driveRe.MatchString(d) {
			return errors.New(msgf("μη έγκυρος δίσκος: %s", d))
		}
		if !seen[d] {
			seen[d] = true
			drives = append(drives, d)
		}
	}
	c.FreeSpace = drives
	if len(c.FreeSpace) > 0 && c.Periodic != PeriodicWeekly {
		return errors.New("ο καθαρισμός ελεύθερου χώρου γίνεται μόνο με το εβδομαδιαίο πρόγραμμα")
	}
	if c.OnShutdown && len(c.Traces) == 0 {
		return errors.New("για τον καθαρισμό στον τερματισμό τσέκαρε τουλάχιστον μία κατηγορία ιχνών")
	}
	if c.Periodic != PeriodicOff && len(c.Traces) == 0 && !c.Leftovers && len(c.FreeSpace) == 0 {
		return errors.New("δεν διάλεξες τι να καθαρίζεται")
	}
	return nil
}

// maxScheduleJSON caps what is read back from the settings.
const maxScheduleJSON = 64 << 10

// MarshalScheduleConfig validates c and encodes it for the settings.
func MarshalScheduleConfig(c ScheduleConfig) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(c)
	return string(b), err
}

// ParseScheduleConfig reads the settings value; "" gives DefaultScheduleConfig. Anything
// invalid is an error (the caller then falls back to nothing scheduled).
func ParseScheduleConfig(s string) (ScheduleConfig, error) {
	if strings.TrimSpace(s) == "" {
		return DefaultScheduleConfig(), nil
	}
	if len(s) > maxScheduleJSON {
		return DefaultScheduleConfig(), errors.New("πολύ μεγάλη ρύθμιση")
	}
	var c ScheduleConfig
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		return DefaultScheduleConfig(), err
	}
	if err := c.Validate(); err != nil {
		return DefaultScheduleConfig(), err
	}
	return c, nil
}

// slotOn is the scheduled time on the day y-m-d (local time). A time skipped by a
// daylight-saving change is moved forward by time.Date. A time that happens twice (the
// clocks go back) is always the EARLIER instant, whatever time.Date picked: Task
// Scheduler may fire at either, and both then count for this one slot (Plan), so the
// day is neither skipped nor run twice.
func (c ScheduleConfig) slotOn(t time.Time, dayOffset int) time.Time {
	y, m, d := t.Date()
	s := time.Date(y, m, d+dayOffset, c.Hour, c.Minute, 0, 0, t.Location())
	for _, back := range []time.Duration{30 * time.Minute, time.Hour, 2 * time.Hour} { // the shifts in use
		e := s.Add(-back)
		ey, em, ed := e.Date()
		sy, sm, sd := s.Date()
		if ey == sy && em == sm && ed == sd && e.Hour() == s.Hour() && e.Minute() == s.Minute() {
			return e // the same wall-clock time, earlier: the first occurrence
		}
	}
	return s
}

// LastSlotAtOrBefore is the latest scheduled time not after t (zero if no periodic
// schedule).
func (c ScheduleConfig) LastSlotAtOrBefore(t time.Time) time.Time {
	switch c.Periodic {
	case PeriodicDaily:
		s := c.slotOn(t, 0)
		if s.After(t) {
			s = c.slotOn(t, -1)
		}
		return s
	case PeriodicWeekly:
		back := (int(t.Weekday()) - int(c.Weekday) + 7) % 7
		s := c.slotOn(t, -back)
		if s.After(t) {
			s = c.slotOn(t, -back-7)
		}
		return s
	}
	return time.Time{}
}

// NextRunAfter is the first scheduled time strictly after t (zero if no periodic
// schedule).
func (c ScheduleConfig) NextRunAfter(t time.Time) time.Time {
	switch c.Periodic {
	case PeriodicDaily:
		for i := 0; i <= 2; i++ {
			if s := c.slotOn(t, i); s.After(t) {
				return s
			}
		}
	case PeriodicWeekly:
		ahead := (int(c.Weekday) - int(t.Weekday()) + 7) % 7
		for _, i := range []int{ahead, ahead + 7, ahead + 14} {
			if s := c.slotOn(t, i); s.After(t) {
				return s
			}
		}
	}
	return time.Time{}
}

// RunLogEntry is one run in the log: dates and counts only, never names of files.
type RunLogEntry struct {
	Start     time.Time `json:"start"`
	Seconds   int       `json:"secs"`
	Kind      string    `json:"kind"`
	Items     int       `json:"items"`               // trace items + leftover files destroyed
	FreeBytes int64     `json:"free,omitempty"`      // free space overwritten
	Drives    int       `json:"drives,omitempty"`    // drives whose free space was wiped
	Skipped   int       `json:"skipped,omitempty"`   // in use, links, no permission
	Partial   bool      `json:"partial,omitempty"`   // stopped early (time budget, shutdown)
	Errors    []string  `json:"errors,omitempty"`    // short, without paths (SafeErrText)
	Postponed bool      `json:"postponed,omitempty"` // on battery: not run
	Deferred  bool      `json:"deferred,omitempty"`  // shutdown: some categories left for the logon
}

// ScheduleState is what the scheduled runs remember.
type ScheduleState struct {
	LastSlot       time.Time     `json:"lastslot"`     // the latest daily/weekly time already served
	SessionLogon   time.Time     `json:"sessionlogon"` // logon time of the session seen last
	SessionStart   time.Time     `json:"sessionstart"` // when that session was first seen
	LastShutdownOK time.Time     `json:"lastshutdown"` // last shutdown cleaning that finished whole
	Runs           []RunLogEntry `json:"runs"`         // newest first, at most RunLogMax
}

// AddRun puts e first in the log and keeps the last RunLogMax runs.
func (s *ScheduleState) AddRun(e RunLogEntry) {
	if len(e.Errors) > 5 {
		e.Errors = e.Errors[:5]
	}
	s.Runs = append([]RunLogEntry{e}, s.Runs...)
	if len(s.Runs) > RunLogMax {
		s.Runs = s.Runs[:RunLogMax]
	}
}

// MarshalScheduleState encodes s for the settings.
func MarshalScheduleState(s ScheduleState) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ParseScheduleState reads the settings value; anything unreadable is a fresh state.
func ParseScheduleState(v string) ScheduleState {
	var s ScheduleState
	if len(v) > maxScheduleJSON || json.Unmarshal([]byte(v), &s) != nil {
		return ScheduleState{}
	}
	if len(s.Runs) > RunLogMax {
		s.Runs = s.Runs[:RunLogMax]
	}
	return s
}

// ClockWrongText is logged when times saved earlier lie in the future.
const ClockWrongText = "το ρολόι είχε λάθος ώρα"

// FixClock forgets saved times that lie after now+PeriodicSlack: they were written
// while the clock was wrong and would stop the schedule until that date. true if any.
func (s *ScheduleState) FixClock(now time.Time) bool {
	limit := now.Add(PeriodicSlack)
	fixed := false
	for _, t := range []*time.Time{&s.LastSlot, &s.SessionStart, &s.LastShutdownOK, &s.SessionLogon} {
		if t.After(limit) {
			*t = time.Time{}
			fixed = true
		}
	}
	return fixed
}

// SchedulePlan is what a "--scheduled-clean" start must do now.
type SchedulePlan struct {
	Periodic   bool      // the full daily/weekly job (traces, leftovers, free space)
	Slot       time.Time // the scheduled time that job serves (LastSlot after it)
	CatchUp    bool      // only the traces: the last session ended without its shutdown cleaning
	NewSession bool      // a new logon: remember it (SessionLogon/SessionStart)
	ClockWrong bool      // saved times in the future were ignored (see FixClock)
}

// Plan decides what to run at now. logon is the logon time of the current Windows
// session (zero if unknown: then no shutdown catch-up is ever made, to avoid false
// ones). A run is due for the latest scheduled time up to now+PeriodicSlack that is
// after the last one served and not before the schedule was set.
func (c ScheduleConfig) Plan(s ScheduleState, now, logon time.Time) SchedulePlan {
	var p SchedulePlan
	p.ClockWrong = s.FixClock(now) // s is a copy: the caller persists with FixClock itself
	if c.Since.After(now.Add(PeriodicSlack)) {
		c.Since, p.ClockWrong = time.Time{}, true
	}
	if c.Periodic != PeriodicOff {
		slot := c.LastSlotAtOrBefore(now.Add(PeriodicSlack))
		if !slot.IsZero() && slot.After(s.LastSlot) && !slot.Before(c.Since) {
			p.Periodic, p.Slot = true, slot
		}
	}
	if !logon.IsZero() && !logon.Equal(s.SessionLogon) && !logon.After(now) {
		p.NewSession = true
		// the session seen before ended (logoff/shutdown) without a whole shutdown cleaning
		if c.OnShutdown && !s.SessionStart.IsZero() && s.LastShutdownOK.Before(s.SessionStart) && len(c.Traces) > 0 {
			p.CatchUp = !p.Periodic // the full job cleans the traces anyway
		}
	}
	return p
}

// ---------- the shutdown set ----------

// shutdownNever are categories never cleaned at shutdown: Office's unsaved documents and
// AutoRecover copies and Notepad's tabs may still be needed if the shutdown is cancelled
// or an app is still saving. They are left to the logon catch-up.
var shutdownNever = map[string]bool{"office": true, "officecache": true, "notepad": true}

// shutdownApps hold unsaved work in Temp: while one runs, Temp waits for the logon.
var shutdownApps = []string{"WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "notepad.exe"}

// ShutdownTraces is the part of traces cleaned at shutdown (running reports whether a
// process with that exe name runs) and whether something was left for the logon
// catch-up.
func ShutdownTraces(traces []string, running func(exe string) bool) (now []string, deferred bool) {
	busy := false
	for _, a := range shutdownApps {
		if running(a) {
			busy = true
			break
		}
	}
	for _, id := range traces {
		if shutdownNever[id] || (id == "temp" && busy) {
			deferred = true
			continue
		}
		now = append(now, id)
	}
	return now, deferred
}

// UnattendedTraces is the part of traces cleaned by a run nobody watches (periodic,
// logon catch-up): while Word, Excel, PowerPoint or Notepad run, their unsaved copies,
// AutoRecover files, tabs and Temp are left for a later run (deferred).
func UnattendedTraces(traces []string, running func(exe string) bool) (now []string, deferred bool) {
	busy := false
	for _, a := range shutdownApps {
		if running(a) {
			busy = true
			break
		}
	}
	for _, id := range traces {
		if busy && (shutdownNever[id] || id == "temp") {
			deferred = true
			continue
		}
		now = append(now, id)
	}
	return now, deferred
}

// ---------- the «Εκτέλεση τώρα» token ----------

// RunTokenTTL: a token is valid this long after the dialog made it.
const RunTokenTTL = 2 * time.Minute

// MakeRunToken makes a one-time token for one «Εκτέλεση τώρα»: stored goes to the
// settings just before the run is started, arg on its command line.
func MakeRunToken(now time.Time) (stored, arg string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	arg = hex.EncodeToString(b)
	return arg + "|" + strconv.FormatInt(now.Unix(), 10), arg, nil
}

// CheckRunToken: arg matches stored (constant time) and stored is not older than
// RunTokenTTL. The caller deletes stored before checking (one use only).
func CheckRunToken(stored, arg string, now time.Time) bool {
	tok, ts, ok := strings.Cut(stored, "|")
	if !ok || len(tok) != 64 || len(arg) != 64 {
		return false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	made := time.Unix(sec, 0)
	if now.Before(made.Add(-time.Minute)) || now.After(made.Add(RunTokenTTL)) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(arg)) == 1
}

// ---------- Task Scheduler ----------

// TaskOptions are the inputs of TaskXML.
type TaskOptions struct {
	Exe    string    // absolute path of the installed Zzip.exe
	UserID string    // DOMAIN\user of the current user
	Now    time.Time // for the start boundary
}

var badExeRunes = "\"%<>|*?\x7f"

// ValidTaskExe checks the program path put in the task: an absolute local Windows path
// ("C:\…\Zzip.exe"), no quotes, no environment variables (Task Scheduler expands %…%),
// no control characters, no "." / ".." elements.
func ValidTaskExe(p string) error {
	if len(p) < 7 || len(p) > 1024 || p[1] != ':' || p[2] != '\\' {
		return errors.New("η διαδρομή του Zzip δεν είναι πλήρης τοπική διαδρομή")
	}
	if c := p[0] | 0x20; c < 'a' || c > 'z' {
		return errors.New("η διαδρομή του Zzip δεν είναι πλήρης τοπική διαδρομή")
	}
	if !utf8.ValidString(p) || strings.ContainsAny(p, badExeRunes) || strings.Contains(p, "/") {
		return errors.New("η διαδρομή του Zzip έχει μη επιτρεπτούς χαρακτήρες")
	}
	for _, r := range p {
		if r < 0x20 {
			return errors.New("η διαδρομή του Zzip έχει μη επιτρεπτούς χαρακτήρες")
		}
	}
	for _, part := range strings.Split(p[3:], `\`) {
		if part == "" || part == "." || part == ".." {
			return errors.New("η διαδρομή του Zzip δεν είναι κανονική")
		}
	}
	if !strings.EqualFold(p[len(p)-4:], ".exe") {
		return errors.New("η διαδρομή δεν είναι πρόγραμμα .exe")
	}
	return nil
}

func xmlText(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

var weekdayXML = [7]string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// TaskXML is the Task Scheduler definition for c: a user-level task that runs only
// while the user is logged on (interactive token, no elevation), with a calendar
// trigger for the daily/weekly time (StartWhenAvailable: a missed time runs as soon
// as possible) and a logon trigger (2 minutes after logon) for the catch-up. It runs
// `"<exe>" --scheduled-clean`; Zzip itself decides what is due (ScheduleConfig.Plan).
// The battery is checked by Zzip (NoBattery), not by the task, so the logon
// catch-up still runs on battery. Error if nothing is scheduled.
func TaskXML(c ScheduleConfig, o TaskOptions) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	if !c.Enabled() {
		return "", errors.New("δεν υπάρχει πρόγραμμα")
	}
	return taskXML(c, o, ScheduleTaskName, msg("Προγραμματισμένος καθαρισμός ιχνών του Zzip. Αλλάζει από το Zzip: Έλεγχος & διαγραφή → Προγραμματισμένος καθαρισμός."), ScheduleArg)
}

// BackupTaskName is the Task Scheduler task of «Αντίγραφα ασφαλείας».
const BackupTaskName = `Zzip\Αντίγραφα ασφαλείας`

// BackupArg is the command-line argument of the scheduled backup.
const BackupArg = "--backup-run"

// BackupTaskXML is the task of the scheduled backup: the daily / weekly time of c
// (Periodic, Weekday, Hour, Minute; the cleaning fields are ignored) plus the logon
// trigger for a missed time, running `"<exe>" --backup-run`.
func BackupTaskXML(c ScheduleConfig, o TaskOptions) (string, error) {
	t := ScheduleConfig{Periodic: c.Periodic, Weekday: c.Weekday, Hour: c.Hour, Minute: c.Minute, Leftovers: true}
	if err := t.Validate(); err != nil {
		return "", err
	}
	if t.Periodic == PeriodicOff {
		return "", errors.New("δεν υπάρχει πρόγραμμα")
	}
	return taskXML(t, o, BackupTaskName, msg("Αντίγραφα ασφαλείας του Zzip στον εξωτερικό δίσκο. Αλλάζει από το Zzip: Αντίγραφα ασφαλείας."), BackupArg)
}

func taskXML(c ScheduleConfig, o TaskOptions, name, desc, arg string) (string, error) {
	if err := ValidTaskExe(o.Exe); err != nil {
		return "", err
	}
	if o.UserID == "" || strings.ContainsFunc(o.UserID, func(r rune) bool { return r < 0x20 }) {
		return "", errors.New("άγνωστος χρήστης")
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	user := xmlText(o.UserID)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\r\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\r\n")
	b.WriteString("  <RegistrationInfo>\r\n")
	b.WriteString("    <Author>Zzip</Author>\r\n")
	b.WriteString("    <Description>" + xmlText(desc) + "</Description>\r\n")
	b.WriteString("    <URI>" + xmlText(`\`+name) + "</URI>\r\n")
	b.WriteString("  </RegistrationInfo>\r\n")
	b.WriteString("  <Triggers>\r\n")
	if c.Periodic != PeriodicOff {
		start := time.Date(now.Year(), now.Month(), now.Day(), c.Hour, c.Minute, 0, 0, now.Location())
		b.WriteString("    <CalendarTrigger>\r\n")
		b.WriteString("      <StartBoundary>" + start.Format("2006-01-02T15:04:05") + "</StartBoundary>\r\n")
		b.WriteString("      <Enabled>true</Enabled>\r\n")
		if c.Periodic == PeriodicDaily {
			b.WriteString("      <ScheduleByDay>\r\n        <DaysInterval>1</DaysInterval>\r\n      </ScheduleByDay>\r\n")
		} else {
			b.WriteString("      <ScheduleByWeek>\r\n        <DaysOfWeek>\r\n          <" + weekdayXML[c.Weekday] + " />\r\n        </DaysOfWeek>\r\n        <WeeksInterval>1</WeeksInterval>\r\n      </ScheduleByWeek>\r\n")
		}
		b.WriteString("    </CalendarTrigger>\r\n")
	}
	b.WriteString("    <LogonTrigger>\r\n")
	b.WriteString("      <Enabled>true</Enabled>\r\n")
	b.WriteString("      <UserId>" + user + "</UserId>\r\n")
	b.WriteString("      <Delay>PT2M</Delay>\r\n")
	b.WriteString("    </LogonTrigger>\r\n")
	b.WriteString("  </Triggers>\r\n")
	b.WriteString("  <Principals>\r\n")
	b.WriteString(`    <Principal id="Author">` + "\r\n")
	b.WriteString("      <UserId>" + user + "</UserId>\r\n")
	b.WriteString("      <LogonType>InteractiveToken</LogonType>\r\n")
	b.WriteString("      <RunLevel>LeastPrivilege</RunLevel>\r\n")
	b.WriteString("    </Principal>\r\n")
	b.WriteString("  </Principals>\r\n")
	b.WriteString("  <Settings>\r\n")
	b.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n")
	b.WriteString("    <AllowHardTerminate>true</AllowHardTerminate>\r\n")
	b.WriteString("    <StartWhenAvailable>true</StartWhenAvailable>\r\n")
	b.WriteString("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n")
	b.WriteString("    <IdleSettings>\r\n      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n      <RestartOnIdle>false</RestartOnIdle>\r\n    </IdleSettings>\r\n")
	b.WriteString("    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n")
	b.WriteString("    <Enabled>true</Enabled>\r\n")
	b.WriteString("    <Hidden>false</Hidden>\r\n")
	b.WriteString("    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n")
	b.WriteString("    <WakeToRun>false</WakeToRun>\r\n")
	b.WriteString("    <ExecutionTimeLimit>PT24H</ExecutionTimeLimit>\r\n")
	b.WriteString("    <Priority>7</Priority>\r\n")
	b.WriteString("  </Settings>\r\n")
	b.WriteString(`  <Actions Context="Author">` + "\r\n")
	b.WriteString("    <Exec>\r\n")
	b.WriteString("      <Command>" + xmlText(`"`+o.Exe+`"`) + "</Command>\r\n")
	b.WriteString("      <Arguments>" + arg + "</Arguments>\r\n")
	b.WriteString("    </Exec>\r\n")
	b.WriteString("  </Actions>\r\n")
	b.WriteString("</Task>\r\n")
	return b.String(), nil
}

// UTF16File encodes s as UTF-16 LE with a byte-order mark (what schtasks /XML expects).
func UTF16File(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2, 2+2*len(u))
	out[0], out[1] = 0xFF, 0xFE
	for _, c := range u {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

// ---------- errors for the log ----------

var pathLike = regexp.MustCompile(`(?:[A-Za-z]:[\\/]|\\\\|//)[^\s"'<>|]*`)

// SafeErrText is a short error text for the run log, without file names: paths of
// os errors are dropped and anything that looks like a path is replaced by "…".
func SafeErrText(err error) string {
	if err == nil {
		return ""
	}
	var pe *fs.PathError
	var le *os.LinkError
	var s string
	switch {
	case errors.As(err, &pe):
		s = fmt.Sprintf("%s: %v", pe.Op, pe.Err)
	case errors.As(err, &le):
		s = fmt.Sprintf("%s: %v", le.Op, le.Err)
	default:
		s = err.Error()
	}
	s = pathLike.ReplaceAllString(s, "…")
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return s
}
