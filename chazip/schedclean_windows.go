package main

// «Προγραμματισμένος καθαρισμός»: trace cleaning at every Windows shutdown/logoff (by
// the running Zzip, within a hard time budget), daily or weekly through a Task
// Scheduler task "Zzip\Καθαρισμός" that runs `Zzip.exe --scheduled-clean` (no window,
// a tray notification at the end), and a catch-up at logon when a run was missed.
// The pure logic (config, next run, task XML, run log) is in core/schedule.go; the
// design and its limits in docs/schedclean-design.md.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	schedSetting      = "Schedule"      // core.ScheduleConfig as JSON (HKCU\Software\Zzip)
	schedStateSetting = "ScheduleState" // core.ScheduleState as JSON (run log, markers)
	schedShutdownMax  = 20 * time.Second
	schedShutdownWait = 3 * time.Second // after the budget: let the file in hand finish
	schedNowArg       = "--now"         // with --scheduled-clean: «Εκτέλεση τώρα» (+ token)
	schedTokenSetting = "ScheduleNowToken"
)

var (
	schedUser32           = windows.NewLazySystemDLL("user32.dll")
	schedProcBlockCreate  = schedUser32.NewProc("ShutdownBlockReasonCreate")
	schedProcBlockDestroy = schedUser32.NewProc("ShutdownBlockReasonDestroy")
	schedWts              = windows.NewLazySystemDLL("wtsapi32.dll")
	schedProcWtsQuery     = schedWts.NewProc("WTSQuerySessionInformationW")
	schedProcWtsFree      = schedWts.NewProc("WTSFreeMemory")
	schedProcPowerStatus  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus")
)

// ---------- settings ----------

// loadSchedule: the saved schedule for the dialog (the defaults when none is saved
// or it is unreadable; they schedule nothing).
func loadSchedule() core.ScheduleConfig {
	c, err := core.ParseScheduleConfig(getSetting(schedSetting))
	if err != nil {
		return core.DefaultScheduleConfig()
	}
	return c
}

// loadSavedSchedule: the schedule the dialog saved, for runs nobody watches. ok is
// false when none is saved or it is invalid: then nothing at all is cleaned (never the
// defaults).
func loadSavedSchedule() (core.ScheduleConfig, bool) {
	v := getSetting(schedSetting)
	if strings.TrimSpace(v) == "" {
		return core.ScheduleConfig{}, false
	}
	c, err := core.ParseScheduleConfig(v)
	return c, err == nil
}

// takeRunToken reads and deletes the «Εκτέλεση τώρα» token (one use, even if wrong).
func takeRunToken() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Zzip`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue(schedTokenSetting)
	k.DeleteValue(schedTokenSetting)
	return v
}

// schedRunning: a process with this exe name runs in any session we can see (unknown:
// assume it runs, so its files are left alone).
func schedRunning() func(string) bool {
	names := map[string]bool{}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return func(string) bool { return true }
	}
	defer windows.CloseHandle(h)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err := windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		names[strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))] = true
	}
	return func(exe string) bool { return names[strings.ToLower(exe)] }
}

func loadSchedState() core.ScheduleState {
	return core.ParseScheduleState(getSetting(schedStateSetting))
}

func saveSchedState(s core.ScheduleState) {
	setSetting(schedStateSetting, core.MarshalScheduleState(s))
}

// schedLock: one scheduled run at a time across processes (the tray Zzip at shutdown,
// a Task Scheduler start, «Εκτέλεση τώρα»). A lock file opened without sharing and
// deleted on close: a crashed process releases it.
func schedLock() (release func(), ok bool) {
	dir := os.Getenv("LOCALAPPDATA")
	if dir == "" || !filepath.IsAbs(dir) {
		dir = os.TempDir()
	} else {
		dir = filepath.Join(dir, "Zzip")
	}
	os.MkdirAll(dir, 0o700)
	p, err := windows.UTF16PtrFromString(filepath.Join(dir, "schedclean.lock"))
	if err != nil {
		return nil, false
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.DELETE, 0, nil, windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return nil, false
	}
	return func() { windows.CloseHandle(h) }, true
}

// ---------- Windows facts ----------

// schedLogonTime is the logon time of this Windows session (zero if unknown).
func schedLogonTime() time.Time {
	if schedProcWtsQuery.Find() != nil {
		return time.Time{}
	}
	type wtsInfo struct { // WTSINFOW
		State, SessionID                  uint32
		Counters                          [6]uint32
		WinStation                        [32]uint16
		Domain                            [17]uint16
		User                              [21]uint16
		Connect, Disconnect, Input, Logon int64
		Current                           int64
	}
	const wtsSessionInfo = 24
	var info *wtsInfo // allocated by wtsapi32
	var n uint32
	r, _, _ := schedProcWtsQuery.Call(0, 0xFFFFFFFF, wtsSessionInfo, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || info == nil {
		return time.Time{}
	}
	defer schedProcWtsFree.Call(uintptr(unsafe.Pointer(info)))
	if uintptr(n) < unsafe.Sizeof(wtsInfo{}) {
		return time.Time{}
	}
	if info.Logon <= 0 {
		return time.Time{}
	}
	ft := windows.Filetime{LowDateTime: uint32(info.Logon), HighDateTime: uint32(info.Logon >> 32)}
	t := time.Unix(0, ft.Nanoseconds()).Truncate(time.Second)
	if now := time.Now(); t.After(now.Add(time.Minute)) || t.Before(now.AddDate(-2, 0, 0)) {
		return time.Time{} // implausible: treat as unknown
	}
	return t
}

// schedOnBattery: the PC runs on battery right now.
func schedOnBattery() bool {
	var s struct {
		ACLine, BatteryFlag, Percent, SystemStatus byte
		LifeTime, FullLifeTime                     uint32
	}
	if r, _, _ := schedProcPowerStatus.Call(uintptr(unsafe.Pointer(&s))); r == 0 {
		return false
	}
	return s.ACLine == 0
}

// schedUserID is DOMAIN\user of this process (the task's principal and logon trigger).
func schedUserID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	acc, dom, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return "", err
	}
	if dom == "" {
		return acc, nil
	}
	return dom + `\` + acc, nil
}

// schedInstalledExe is the installed Zzip.exe, and only when this process is it: the
// task must never point at a copy in Downloads or Temp.
func schedInstalledExe() (string, error) {
	want, err := installedExe() // the same rule as every other registration (registerguard_windows.go)
	if err != nil {
		return "", err
	}
	if err := core.ValidTaskExe(want); err != nil {
		return "", err
	}
	return want, nil
}

// ---------- Task Scheduler ----------

func schtasks(args ...string) error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, "schtasks.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf(T("ο Χρονοπρογραμματιστής των Windows απάντησε με κωδικό %d"), ee.ExitCode())
		}
		return err
	}
	return nil
}

// registerScheduleTask creates or replaces the task for c (user-level, runs only while
// the user is logged on, no elevation). The XML goes through a temporary file with a
// random name, deleted right after.
func registerScheduleTask(c core.ScheduleConfig) error {
	exe, err := schedInstalledExe()
	if err != nil {
		return err
	}
	user, err := schedUserID()
	if err != nil {
		return err
	}
	x, err := core.TaskXML(c, core.TaskOptions{Exe: exe, UserID: user, Now: time.Now()})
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
	return schtasks("/Create", "/TN", core.ScheduleTaskName, "/XML", name, "/F")
}

// removeScheduleTask deletes the task if it exists (nothing scheduled any more, and
// the uninstaller through --unregister-quiet).
func removeScheduleTask() error {
	if schtasks("/Query", "/TN", core.ScheduleTaskName) != nil {
		return nil // not there
	}
	return schtasks("/Delete", "/TN", core.ScheduleTaskName, "/F")
}

// ---------- the cleaning ----------

type schedJob struct {
	traces    []string
	leftovers bool
	drives    []string // free space ("D:")
}

func schedFullJob(c core.ScheduleConfig) schedJob {
	j := schedJob{traces: c.Traces, leftovers: c.Leftovers}
	if c.Periodic == core.PeriodicWeekly {
		j.drives = c.FreeSpace
	}
	return j
}

// schedFreeDir is the folder on drive d ("D:") where the free-space fillers go, or an
// error if d is not a local fixed/removable drive now.
func schedFreeDir(d string) (string, error) {
	root, _ := windows.UTF16PtrFromString(d + `\`)
	if t := windows.GetDriveType(root); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
		return "", errors.New(Tf("ο δίσκος %s δεν είναι συνδεδεμένος τοπικός δίσκος", d))
	}
	if strings.EqualFold(d, os.Getenv("SystemDrive")) { // the root of C: needs administrator
		dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "Zzip")
		if !filepath.IsAbs(dir) {
			return "", errors.New(Tf("δεν βρέθηκε φάκελος για τον %s", d))
		}
		os.MkdirAll(dir, 0o700)
		return dir, nil
	}
	return d + `\`, nil
}

// runSchedJob runs j with the passes of core.Method. The entry has counts only: no
// names of files (skipped files are counted, errors are stripped of paths).
func runSchedJob(ctx context.Context, j schedJob, kind string) core.RunLogEntry {
	e := core.RunLogEntry{Start: time.Now(), Kind: kind}
	fail := func(err error) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			e.Partial = true
			return
		}
		e.Errors = append(e.Errors, core.SafeErrText(err))
	}
	if len(j.traces) > 0 && ctx.Err() == nil {
		res, err := cleanTraces(ctx, j.traces, nil)
		e.Items += res.Cleaned
		e.Skipped += len(res.Skipped)
		if err != nil {
			fail(err)
		}
	}
	if j.leftovers && ctx.Err() == nil {
		found, err := core.ScanLeftovers(ctx, nil, nil)
		if err != nil {
			fail(err)
		} else {
			var sure []core.Leftover // only the surest finds, as pre-ticked on the page
			for _, l := range found {
				if l.Default {
					sure = append(sure, l)
				}
			}
			if len(sure) > 0 {
				res, err := core.CleanLeftovers(ctx, sure, nil)
				e.Items += res.Cleaned
				e.Skipped += len(res.Skipped)
				if err != nil {
					fail(err)
				}
			}
		}
	}
	for _, d := range j.drives {
		if ctx.Err() != nil {
			break
		}
		dir, err := schedFreeDir(d)
		if err != nil {
			fail(err)
			continue
		}
		n, err := core.WipeFreeSpace(ctx, dir, nil)
		e.FreeBytes += n
		if err != nil {
			fail(err)
			continue
		}
		e.Drives++
	}
	if ctx.Err() != nil {
		e.Partial = true
	}
	e.Seconds = int(time.Since(e.Start).Round(time.Second) / time.Second)
	return e
}

// schedSummary is the notification text of a run.
func schedSummary(e core.RunLogEntry) string {
	items := Tn(e.Items, "%d στοιχείο", "%d στοιχεία")
	msg := Tf("Καθαρισμός ολοκληρώθηκε: %s", items)
	if e.Partial {
		msg = Tf("Ο καθαρισμός διακόπηκε: %s", items)
	}
	if e.Drives > 0 {
		msg += Tf(" · ελεύθερος χώρος %s GB σε %s", decGR(float64(e.FreeBytes)/1e9), Tn(e.Drives, "%d δίσκο", "%d δίσκους"))
	}
	if e.Skipped > 0 {
		msg += " · " + Tn(e.Skipped, "%d παραλείφθηκε (σε χρήση)", "%d παραλείφθηκαν (σε χρήση)")
	}
	if len(e.Errors) > 0 {
		msg += Tf(" · πρόβλημα: %s", e.Errors[0])
	}
	return msg + "."
}

// ---------- at shutdown / logoff (the running Zzip) ----------

var schedShutdownLast time.Time // UI thread only

// runShutdownClean is called by the main window's procedure on WM_ENDSESSION (wp, lp
// = its wParam and lParam). wp == FALSE: the session goes on (a shutdown was cancelled):
// the "already cleaned" guard is re-armed. wp == TRUE: the session ends for sure (every
// app has agreed); if cleaning at shutdown is on, it asks Windows to wait
// (ShutdownBlockReasonCreate «Το Zzip καθαρίζει ίχνη…»), cleans the chosen trace
// categories within schedShutdownMax (then cancels; the file in hand may take
// schedShutdownWait more) and lets Windows go on. Office's unsaved/AutoRecover copies
// and Notepad's tabs are never cleaned here, nor Temp while Word, Excel, PowerPoint or
// Notepad still run: they are left to the logon catch-up, so the run is then not marked
// done. Skipped when the Restart Manager only closes Zzip (an installer), when files
// are open unlocked (re-locking them comes first), when no schedule was saved, and
// when another scheduled run holds the lock. Blocks the UI thread by design.
func runShutdownClean(hwnd win.HWND, wp, lp uintptr) {
	const endSessionCloseApp = 0x00000001
	if wp == 0 {
		schedShutdownLast = time.Time{} // the session did not end: clean again next time
		return
	}
	if lp&endSessionCloseApp != 0 {
		return
	}
	if a := shutdownApp; a != nil && (len(a.sessions) > 0 || a.chrome != nil) {
		return
	}
	if !schedShutdownLast.IsZero() {
		return // already cleaned for this ending session
	}
	c, ok := loadSavedSchedule()
	if !ok || !c.OnShutdown || len(c.Traces) == 0 {
		return
	}
	traces, deferred := core.ShutdownTraces(c.Traces, schedRunning())
	release, ok := schedLock()
	if !ok {
		return
	}
	defer release()
	schedShutdownLast = time.Now()
	var e core.RunLogEntry
	if len(traces) > 0 {
		if schedProcBlockCreate.Find() == nil {
			reason, _ := windows.UTF16PtrFromString(T("Το Zzip καθαρίζει ίχνη…"))
			schedProcBlockCreate.Call(uintptr(hwnd), uintptr(unsafe.Pointer(reason)))
			defer schedProcBlockDestroy.Call(uintptr(hwnd))
		}
		ctx, cancel := context.WithTimeout(context.Background(), schedShutdownMax)
		defer cancel()
		done := make(chan core.RunLogEntry, 1)
		safeGoRecover("sched-shutdown", func() {
			done <- core.RunLogEntry{Start: schedShutdownLast, Kind: core.RunShutdown, Partial: true}
		}, func() { done <- runSchedJob(ctx, schedJob{traces: traces}, core.RunShutdown) })
		select {
		case e = <-done:
		case <-time.After(schedShutdownMax + schedShutdownWait):
			e = core.RunLogEntry{Start: schedShutdownLast, Kind: core.RunShutdown, Partial: true, Seconds: int((schedShutdownMax + schedShutdownWait) / time.Second)}
		}
	} else {
		e = core.RunLogEntry{Start: schedShutdownLast, Kind: core.RunShutdown}
	}
	e.Deferred = deferred
	st := loadSchedState()
	if !e.Partial && !deferred && len(e.Errors) == 0 {
		st.LastShutdownOK = time.Now()
	}
	st.AddRun(e)
	saveSchedState(st)
}

// ---------- `Zzip.exe --scheduled-clean` (no main window) ----------

var (
	schedHeadlessPrev   uintptr
	schedHeadlessCancel context.CancelFunc
	schedHeadlessDone   chan struct{}
)

// schedHeadlessProc: Windows ends the session while a scheduled run is going: stop it
// and give it a moment to remove its free-space fillers.
func schedHeadlessProc(hwnd win.HWND, msg uint32, wp, lp uintptr) uintptr {
	const wmQueryEndSession, wmEndSession = 0x0011, 0x0016
	switch msg {
	case wmQueryEndSession:
		if schedHeadlessCancel != nil {
			schedHeadlessCancel()
		}
		return 1
	case wmEndSession:
		if wp != 0 && schedHeadlessDone != nil {
			select {
			case <-schedHeadlessDone:
			case <-time.After(4 * time.Second):
			}
		}
		return 0
	}
	return win.CallWindowProc(schedHeadlessPrev, hwnd, msg, wp, lp)
}

// runScheduledClean is the `--scheduled-clean` mode (args after it; "--now" =
// «Εκτέλεση τώρα»). It never shows a window or asks anything: it decides what is due
// (core.ScheduleConfig.Plan), runs it, logs it, shows a notification and exits.
// Another Zzip may be running (the tray one): the lock keeps the runs apart.
func runScheduledClean(args []string) int {
	manual := len(args) > 0 && args[0] == schedNowArg
	if manual {
		// only the dialog may start it: a one-time token it wrote just before
		stored := takeRunToken()
		if len(args) != 2 || !core.CheckRunToken(stored, args[1], time.Now()) {
			return 2
		}
	}
	c, saved := loadSavedSchedule()
	if !saved {
		return 0 // never the defaults: only what the dialog saved
	}
	release, ok := schedLock()
	if !ok {
		if manual {
			schedNotify(T("Τρέχει ήδη ένας καθαρισμός· δοκίμασε ξανά όταν τελειώσει."), true, nil)
		}
		return 0
	}
	defer release()
	st := loadSchedState()
	now := time.Now()
	var job schedJob
	clockWrong := false
	kind := core.RunManual
	if manual {
		job = schedFullJob(c)
	} else {
		if !c.Enabled() {
			return 0
		}
		logon := schedLogonTime()
		p := c.Plan(st, now, logon)
		clockWrong = st.FixClock(now) || p.ClockWrong
		if p.NewSession {
			st.SessionLogon, st.SessionStart = logon, now
		}
		switch {
		case p.Periodic && c.NoBattery && schedOnBattery():
			e := core.RunLogEntry{Start: now, Kind: core.RunPeriodic, Postponed: true}
			if clockWrong {
				e.Errors = []string{core.ClockWrongText}
			}
			st.AddRun(e)
			saveSchedState(st) // LastSlot unchanged: the next logon or trigger tries again
			return 0
		case p.Periodic:
			st.LastSlot = p.Slot // before the run: a run that keeps crashing does not loop
			kind, job = core.RunPeriodic, schedFullJob(c)
		case p.CatchUp:
			kind, job = core.RunCatchUp, schedJob{traces: c.Traces}
		default:
			if clockWrong {
				st.AddRun(core.RunLogEntry{Start: now, Kind: core.RunPeriodic, Errors: []string{core.ClockWrongText}})
			}
			if p.NewSession || clockWrong {
				saveSchedState(st)
			}
			return 0
		}
		saveSchedState(st)
	}
	var deferred bool
	if !manual { // nobody watches: Office/Notepad copies wait while those apps run
		job.traces, deferred = core.UnattendedTraces(job.traces, schedRunning())
	}
	applyWipeMethod()
	core.CleanupStaleWipeFillers()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	schedHeadlessCancel = cancel
	schedHeadlessDone = make(chan struct{})
	schedNotify("", false, func() core.RunLogEntry {
		defer close(schedHeadlessDone)
		e := runSchedJob(ctx, job, kind)
		e.Deferred = deferred
		st := loadSchedState() // fresh: keep what others wrote meanwhile
		st.FixClock(time.Now())
		if kind == core.RunCatchUp && !e.Partial && !deferred && len(e.Errors) == 0 {
			st.LastShutdownOK = time.Now() // the missed session is clean now
		}
		if clockWrong {
			e.Errors = append(e.Errors, core.ClockWrongText)
		}
		st.AddRun(e)
		saveSchedState(st)
		return e
	})
	return 0
}

// schedNotify shows a tray icon with a notification. With work, the icon is shown
// while work runs (in the background) and the notification is its summary; else msg.
// Without a window (no desktop) the work still runs.
func schedNotify(msg string, warn bool, work func() core.RunLogEntry) {
	var w func() (string, bool)
	if work != nil {
		w = func() (string, bool) {
			e := work()
			return schedSummary(e), e.Partial || len(e.Errors) > 0
		}
	}
	trayNotify(T("Zzip — προγραμματισμένος καθαρισμός"), T("Ο καθαρισμός σταμάτησε από σφάλμα του Zzip."), msg, warn, w)
}

// trayNotify is schedNotify for any headless job: tip is the icon's tooltip, crashed
// the text if work panics; work returns the notification and whether it is a warning.
func trayNotify(tip, crashed, msg string, warn bool, work func() (string, bool)) {
	mw, err := walk.NewMainWindow()
	if err != nil {
		if work != nil {
			work()
		}
		return
	}
	schedHeadlessPrev = win.SetWindowLongPtr(mw.Handle(), win.GWLP_WNDPROC, windows.NewCallback(schedHeadlessProc))
	ni, err := walk.NewNotifyIcon(mw)
	if err == nil {
		if icon, err := walk.NewIconFromResourceId(2); err == nil {
			ni.SetIcon(icon)
		}
		ni.SetToolTip(tip)
		ni.SetVisible(true)
	}
	finish := func(text string, warn bool) {
		if ni != nil && text != "" {
			if warn {
				ni.ShowWarning(appName, text)
			} else {
				ni.ShowInfo(appName, text)
			}
		}
		time.AfterFunc(10*time.Second, func() {
			mw.Synchronize(func() {
				if ni != nil {
					ni.Dispose()
				}
				mw.Close()
			})
		})
	}
	if work == nil {
		finish(msg, warn)
	} else {
		safeGoRecover("sched-job", func() {
			mw.Synchronize(func() { finish(crashed, true) })
		}, func() {
			text, warn := work()
			mw.Synchronize(func() { finish(text, warn) })
		})
	}
	mw.Run()
}

// ---------- the dialog ----------

// The weekday names. The consts are the catalogue keys; schedDayName translates one and
// schedDayList the whole picker. They cannot be translated once into a package-level
// var: the language is chosen at startup, after the vars are built.
const (
	dayMon = "Δευτέρα"
	dayTue = "Τρίτη"
	dayWed = "Τετάρτη"
	dayThu = "Πέμπτη"
	dayFri = "Παρασκευή"
	daySat = "Σάββατο"
	daySun = "Κυριακή"
)

var (
	schedDays = []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday, time.Saturday, time.Sunday}
	// schedDayNames is the untranslated list, still used by backupui_windows.go; use
	// schedDayList() instead, which is in the UI language.
	schedDayNames = []string{dayMon, dayTue, dayWed, dayThu, dayFri, daySat, daySun}
)

// schedDayList: the days of schedDays, in the UI language, for a picker.
func schedDayList() []string {
	out := make([]string, len(schedDays))
	for i, d := range schedDays {
		out[i] = schedDayName(d)
	}
	return out
}

// schedDayName is one weekday, in the UI language.
func schedDayName(d time.Weekday) string {
	switch d {
	case time.Monday:
		return T(dayMon)
	case time.Tuesday:
		return T(dayTue)
	case time.Wednesday:
		return T(dayWed)
	case time.Thursday:
		return T(dayThu)
	case time.Friday:
		return T(dayFri)
	case time.Saturday:
		return T(daySat)
	}
	return T(daySun)
}

func schedKindName(k string) string {
	switch k {
	case core.RunShutdown:
		return T("Τερματισμός")
	case core.RunPeriodic:
		return T("Προγραμματισμένος")
	case core.RunCatchUp:
		return T("Αναπλήρωση στη σύνδεση")
	case core.RunManual:
		return T("Εκτέλεση τώρα")
	}
	return k
}

// schedRunLine is one line of «Τελευταίες εκτελέσεις».
func schedRunLine(e core.RunLogEntry) string {
	s := e.Start.Local().Format("02/01/2006 15:04") + " · " + schedKindName(e.Kind) + " · "
	if e.Postponed {
		return s + T("αναβλήθηκε (μπαταρία)")
	}
	s += Tn(e.Items, "%d στοιχείο", "%d στοιχεία")
	if e.Drives > 0 {
		s += Tf(" · ελεύθερος χώρος %s GB (%s)", decGR(float64(e.FreeBytes)/1e9), Tn(e.Drives, "%d δίσκος", "%d δίσκοι"))
	}
	if e.Skipped > 0 {
		s += " · " + Tn(e.Skipped, "%d παραλείφθηκε", "%d παραλείφθηκαν")
	}
	if e.Seconds > 0 {
		s += fmt.Sprintf(" · %d″", e.Seconds)
	}
	if e.Partial {
		s += T(" · διακόπηκε")
	}
	if e.Deferred {
		s += T(" · κάποιες κατηγορίες περιμένουν την επόμενη σύνδεση")
	}
	if len(e.Errors) > 0 {
		s += Tf(" · σφάλμα: %s", strings.Join(e.Errors, "; "))
	}
	return s
}

func schedRunLines() []string {
	st := loadSchedState()
	if len(st.Runs) == 0 {
		return []string{T("Δεν έχει γίνει ακόμη καμία εκτέλεση.")}
	}
	out := make([]string, len(st.Runs))
	for i, e := range st.Runs {
		out[i] = schedRunLine(e)
	}
	return out
}

// schedDrives: the local fixed and removable drives now ("C:"…).
func schedDrives() []string {
	var out []string
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		d := string(rune('A'+i)) + ":"
		root, _ := windows.UTF16PtrFromString(d + `\`)
		if t := windows.GetDriveType(root); t == windows.DRIVE_FIXED || t == windows.DRIVE_REMOVABLE {
			out = append(out, d)
		}
	}
	return out
}

// showScheduleDialog is «Προγραμματισμένος καθαρισμός» (button on the wipe card).
func showScheduleDialog(owner walk.Form) {
	old := loadSchedule()
	cats := core.TraceCategoryList()
	muted := gdiColor(cMuted)
	minutes := make([]string, 12)
	for i := range minutes {
		minutes[i] = fmt.Sprintf("%02d", i*5)
	}
	hours := make([]string, 24)
	for i := range hours {
		hours[i] = fmt.Sprintf("%02d", i)
	}
	dayIdx := 6
	for i, d := range schedDays {
		if d == old.Weekday {
			dayIdx = i
		}
	}
	ticked := map[string]bool{}
	for _, id := range old.Traces {
		ticked[id] = true
	}
	drives := schedDrives()
	chosenDrive := map[string]bool{}
	for _, d := range old.FreeSpace {
		chosenDrive[d] = true
	}
	for _, d := range old.FreeSpace { // a saved drive not connected now stays listed
		found := false
		for _, x := range drives {
			found = found || x == d
		}
		if !found {
			drives = append(drives, d)
		}
	}
	sysDrive := strings.ToUpper(os.Getenv("SystemDrive"))

	var dlg *walk.Dialog
	var cShutdown, cPeriodic, cBattery, cLeft, cFree *walk.CheckBox
	var cbFreq, cbDay, cbHour, cbMin *walk.ComboBox
	var lbRuns *walk.ListBox
	var nextLbl *walk.Label
	var saveBtn, cancelBtn *walk.PushButton
	catChecks := make([]*walk.CheckBox, len(cats))
	driveChecks := make([]*walk.CheckBox, len(drives))

	var catRows []Widget
	for i, c := range cats {
		text := c.Name
		if !c.Default {
			text += T(" (προσοχή: δες τη σελίδα ιχνών)")
		}
		catRows = append(catRows, CheckBox{AssignTo: &catChecks[i], Alignment: AlignHNearVCenter, Text: text, Checked: ticked[c.ID]})
	}
	var driveRows []Widget
	for i, d := range drives {
		text := d
		if strings.EqualFold(d, sysDrive) {
			text += T(" (δίσκος των Windows)")
		}
		driveRows = append(driveRows, CheckBox{AssignTo: &driveChecks[i], Text: text, Checked: chosenDrive[d]})
	}
	if len(driveRows) == 0 {
		driveRows = append(driveRows, Label{Text: T("Δεν βρέθηκαν τοπικοί δίσκοι."), TextColor: muted})
	}

	// collect reads the boxes into a config (Since kept unless the time changed)
	collect := func() core.ScheduleConfig {
		c := core.ScheduleConfig{OnShutdown: cShutdown.Checked(), NoBattery: cBattery.Checked(), Leftovers: cLeft.Checked() && cPeriodic.Checked()}
		if cPeriodic.Checked() {
			c.Periodic = core.PeriodicDaily
			if cbFreq.CurrentIndex() == 1 {
				c.Periodic = core.PeriodicWeekly
			}
		}
		if i := cbDay.CurrentIndex(); i >= 0 && i < len(schedDays) {
			c.Weekday = schedDays[i]
		}
		c.Hour, c.Minute = max(cbHour.CurrentIndex(), 0), max(cbMin.CurrentIndex(), 0)*5
		for i, cb := range catChecks {
			if cb.Checked() {
				c.Traces = append(c.Traces, cats[i].ID)
			}
		}
		if c.Periodic == core.PeriodicWeekly && cFree.Checked() {
			for i, cb := range driveChecks {
				if cb != nil && cb.Checked() {
					c.FreeSpace = append(c.FreeSpace, drives[i])
				}
			}
		}
		c.Since = old.Since
		if c.Periodic != old.Periodic || c.Weekday != old.Weekday || c.Hour != old.Hour || c.Minute != old.Minute || c.Since.IsZero() {
			c.Since = time.Now()
		}
		return c
	}
	ready := false // handlers fire while the dialog is being created
	refresh := func() {
		if !ready {
			return
		}
		per := cPeriodic.Checked()
		weekly := per && cbFreq.CurrentIndex() == 1
		cbFreq.SetEnabled(per)
		cbDay.SetEnabled(weekly)
		cbHour.SetEnabled(per)
		cbMin.SetEnabled(per)
		cBattery.SetEnabled(per)
		cLeft.SetEnabled(per)
		cFree.SetEnabled(weekly)
		for _, cb := range driveChecks {
			if cb != nil {
				cb.SetEnabled(weekly && cFree.Checked())
			}
		}
		if nextLbl != nil {
			c := collect()
			if c.Periodic == core.PeriodicOff {
				nextLbl.SetText("")
			} else {
				n := c.NextRunAfter(time.Now())
				nextLbl.SetText(Tf("Επόμενη εκτέλεση: %s %s", schedDayName(n.Weekday()), n.Format(T("02/01 στις 15:04"))))
			}
		}
	}
	// apply validates and saves the boxes, registers or removes the task. false: stay.
	apply := func() bool {
		c := collect()
		if err := c.Validate(); err != nil {
			walk.MsgBox(dlg, appName, Tf("Δεν αποθηκεύτηκε: %s.", errText(err)), walk.MsgBoxIconWarning)
			return false
		}
		if len(c.FreeSpace) > 0 && strings.Join(c.FreeSpace, ",") != strings.Join(old.FreeSpace, ",") {
			msg := Tf("Ο εβδομαδιαίος καθαρισμός ελεύθερου χώρου (%s) κρατά πολύ (σε μεγάλο δίσκο, ώρες) και όσο τρέχει ο δίσκος είναι σχεδόν γεμάτος: άλλα προγράμματα ίσως δεν μπορούν να αποθηκεύσουν.\n\nΔιάλεξε ώρα που ο υπολογιστής είναι ανοιχτός αλλά δεν τον χρησιμοποιείς. Συνέχεια;", strings.Join(c.FreeSpace, ", "))
			if walk.MsgBox(dlg, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
				return false
			}
		}
		s, err := core.MarshalScheduleConfig(c)
		if err != nil {
			walk.MsgBox(dlg, appName, Tf("Δεν αποθηκεύτηκε: %s.", errText(err)), walk.MsgBoxIconWarning)
			return false
		}
		setSetting(schedSetting, s)
		if c.OnShutdown && !old.OnShutdown { // this session counts from now
			st := loadSchedState()
			st.SessionLogon, st.SessionStart = schedLogonTime(), time.Now()
			saveSchedState(st)
		}
		old = c
		if !c.Enabled() {
			removeScheduleTask()
			return true
		}
		if err := registerScheduleTask(c); err != nil {
			msg := Tf("Οι επιλογές αποθηκεύτηκαν, αλλά η εργασία των Windows δεν δημιουργήθηκε:\n\n%s\n\n", errText(err))
			if c.Periodic != core.PeriodicOff {
				msg += T("Ο ημερήσιος/εβδομαδιαίος καθαρισμός ΔΕΝ θα γίνεται. ")
			}
			msg += T("Ο καθαρισμός στον τερματισμό γίνεται μόνο όσο το Zzip τρέχει, και χωρίς την εργασία δεν αναπληρώνεται στην επόμενη σύνδεση.")
			walk.MsgBox(dlg, appName, msg, walk.MsgBoxIconWarning)
		}
		return true
	}

	err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         T("Zzip — Προγραμματισμένος καθαρισμός"),
		DefaultButton: &saveBtn,
		CancelButton:  &cancelBtn,
		MinSize:       Size{Width: 700},
		Layout:        VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Προγραμματισμένος καθαρισμός"), Font: Font{Family: fontSemibold, PointSize: 12}},
			GroupBox{Title: T("Πότε"), Layout: VBox{Spacing: 6}, Children: []Widget{
				CheckBox{AssignTo: &cShutdown, Alignment: AlignHNearVCenter, Checked: old.OnShutdown,
					Text: T("Σε κάθε τερματισμό, επανεκκίνηση ή αποσύνδεση των Windows (γρήγορος καθαρισμός ιχνών)")},
				TextLabel{TextColor: muted, MinSize: Size{Width: 640},
					Text: T("Γίνεται μόνο όταν το Zzip τρέχει (στην περιοχή ειδοποιήσεων· δες «Εκκίνηση μαζί με τα Windows» στις Ρυθμίσεις), για έως 20 δευτερόλεπτα, αφού όλα τα προγράμματα έχουν δεχτεί τον τερματισμό. Τα μη αποθηκευμένα/AutoRecover του Office και οι καρτέλες του Σημειωματαρίου δεν σβήνονται εκεί (ούτε τα Προσωρινά όσο τρέχει Word, Excel, PowerPoint ή Σημειωματάριο): γίνονται στην επόμενη σύνδεση. Τα Windows μπορεί να το διακόψουν νωρίτερα· ό,τι δεν πρόλαβε καθαρίζεται 2 λεπτά μετά την επόμενη σύνδεση. Δεν γίνεται όσο υπάρχουν ανοιχτά ξεκλείδωτα αρχεία (πρώτα ξανακλειδώνονται).")},
				Composite{Layout: HBox{MarginsZero: true, Spacing: 6}, Children: []Widget{
					CheckBox{AssignTo: &cPeriodic, Checked: old.Periodic != core.PeriodicOff, Text: T("Τακτικά:"), OnCheckedChanged: func() { refresh() }},
					ComboBox{AssignTo: &cbFreq, Model: []string{T("Ημερήσια"), T("Εβδομαδιαία")}, CurrentIndex: map[bool]int{true: 1, false: 0}[old.Periodic == core.PeriodicWeekly], OnCurrentIndexChanged: func() { refresh() }},
					ComboBox{AssignTo: &cbDay, Model: schedDayList(), CurrentIndex: dayIdx, OnCurrentIndexChanged: func() { refresh() }},
					Label{Text: T("ώρα")},
					ComboBox{AssignTo: &cbHour, Model: hours, CurrentIndex: old.Hour, OnCurrentIndexChanged: func() { refresh() }},
					Label{Text: ":"},
					ComboBox{AssignTo: &cbMin, Model: minutes, CurrentIndex: min((old.Minute+2)/5, 11), OnCurrentIndexChanged: func() { refresh() }},
					HSpacer{},
				}},
				Label{AssignTo: &nextLbl, TextColor: muted},
				CheckBox{AssignTo: &cBattery, Alignment: AlignHNearVCenter, Checked: old.NoBattery, Text: T("Όχι όταν ο υπολογιστής δουλεύει με μπαταρία (γίνεται στην επόμενη σύνδεση με ρεύμα)")},
				TextLabel{TextColor: muted, MinSize: Size{Width: 640},
					Text: Tf("Εργασία «%s» στον Χρονοπρογραμματιστή των Windows, μόνο για τον λογαριασμό σου, χωρίς δικαιώματα διαχειριστή. Αν ο υπολογιστής ήταν κλειστός την ώρα εκείνη, γίνεται μόλις ξανανοίξει.", core.ScheduleTaskName)},
			}},
			GroupBox{Title: T("Τι"), Layout: VBox{Spacing: 6}, Children: []Widget{
				Composite{Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 4}, Children: catRows},
				CheckBox{AssignTo: &cLeft, Alignment: AlignHNearVCenter, Checked: old.Leftovers,
					Text: T("Υπολείμματα κλειδωμένων αρχείων: μόνο τα σίγουρα (όσα τσεκάρονται από μόνα τους) — όχι στον τερματισμό")},
				CheckBox{AssignTo: &cFree, Alignment: AlignHNearVCenter, Checked: len(old.FreeSpace) > 0, OnCheckedChanged: func() { refresh() },
					Text: T("Καθαρισμός ελεύθερου χώρου — μόνο στον εβδομαδιαίο, ποτέ στον τερματισμό (κρατά ώρες):")},
				Composite{Layout: HBox{Margins: Margins{Left: 24}, Spacing: 10}, Children: append(driveRows, HSpacer{})},
				Label{TextColor: muted, Text: Tf("Μέθοδος: %s (όπως στην «Οριστική διαγραφή»). Χωρίς επαναφορά.", methodLine())},
			}},
			Label{Text: T("Τελευταίες εκτελέσεις"), Font: Font{Family: fontSemibold, PointSize: 10}},
			ListBox{AssignTo: &lbRuns, Model: schedRunLines(), MinSize: Size{Height: 140}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("Εκτέλεση τώρα"), OnClicked: func() {
					if !apply() {
						return
					}
					c := old
					what := []string{}
					if len(c.Traces) > 0 {
						what = append(what, Tn(len(c.Traces), "%d κατηγορία ιχνών", "%d κατηγορίες ιχνών"))
					}
					if c.Leftovers {
						what = append(what, T("τα σίγουρα υπολείμματα"))
					}
					if len(c.FreeSpace) > 0 {
						what = append(what, Tf("ο ελεύθερος χώρος του %s (ώρες)", strings.Join(c.FreeSpace, ", ")))
					}
					if len(what) == 0 {
						walk.MsgBox(dlg, appName, T("Δεν διάλεξες τι να καθαριστεί."), walk.MsgBoxIconWarning)
						return
					}
					if walk.MsgBox(dlg, appName, Tf("Θα σβηστούν ΟΡΙΣΤΙΚΑ, χωρίς επαναφορά: %s.\n\nΜέθοδος: %s. Γίνεται στο παρασκήνιο· στο τέλος βγαίνει ειδοποίηση.\n\nΣυνέχεια;", strings.Join(what, ", "), methodLine()),
						walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
						return
					}
					exe := exePath()
					stored, arg, err := core.MakeRunToken(time.Now())
					if err != nil || exe == "" {
						walk.MsgBox(dlg, appName, T("Δεν ξεκίνησε ο καθαρισμός."), walk.MsgBoxIconWarning)
						return
					}
					setSetting(schedTokenSetting, stored)
					if exec.Command(exe, core.ScheduleArg, schedNowArg, arg).Start() != nil {
						walk.MsgBox(dlg, appName, T("Δεν ξεκίνησε ο καθαρισμός."), walk.MsgBoxIconWarning)
						return
					}
					lbRuns.SetModel([]string{T("Ο καθαρισμός τρέχει στο παρασκήνιο… (πάτα «Ανανέωση» αργότερα)")})
				}},
				PushButton{Text: T("Ανανέωση"), OnClicked: func() { lbRuns.SetModel(schedRunLines()) }},
				HSpacer{},
				PushButton{AssignTo: &saveBtn, Text: T("Αποθήκευση"), OnClicked: func() {
					if apply() {
						dlg.Accept()
					}
				}},
				PushButton{AssignTo: &cancelBtn, Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Create(owner)
	if err != nil {
		return
	}
	ready = true
	refresh()
	dlg.Run()
}
