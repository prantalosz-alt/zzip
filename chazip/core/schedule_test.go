package core

import (
	"encoding/xml"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // Europe/Athens on any test machine
	"unicode/utf16"
)

func TestScheduleDefaultsAndValidate(t *testing.T) {
	c := DefaultScheduleConfig()
	if c.Enabled() {
		t.Fatal("default must schedule nothing")
	}
	for _, id := range c.Traces {
		if id == "officecache" || id == "pagefile" {
			t.Fatalf("default ticks %q", id)
		}
	}
	if len(c.Traces) == 0 {
		t.Fatal("no default categories")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}

	bad := []func(*ScheduleConfig){
		func(c *ScheduleConfig) { c.Periodic = "hourly" },
		func(c *ScheduleConfig) { c.Hour = 24 },
		func(c *ScheduleConfig) { c.Minute = -1 },
		func(c *ScheduleConfig) { c.Weekday = 7 },
		func(c *ScheduleConfig) { c.Traces = []string{"recent", "pagefile"} },
		func(c *ScheduleConfig) { c.Traces = []string{"../x"} },
		func(c *ScheduleConfig) { c.Periodic, c.FreeSpace = PeriodicDaily, []string{"D:"} }, // weekly only
		func(c *ScheduleConfig) { c.FreeSpace = []string{"D:"} },                            // never at shutdown only
		func(c *ScheduleConfig) { c.Periodic, c.FreeSpace = PeriodicWeekly, []string{`\\srv\x`} },
		func(c *ScheduleConfig) { c.Periodic, c.FreeSpace = PeriodicWeekly, []string{"DD:"} },
		func(c *ScheduleConfig) { c.OnShutdown, c.Traces = true, nil },
		func(c *ScheduleConfig) { c.Periodic, c.Traces = PeriodicDaily, nil },
	}
	for i, f := range bad {
		c := DefaultScheduleConfig()
		f(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}

	c = DefaultScheduleConfig()
	c.Periodic, c.Traces, c.FreeSpace = PeriodicWeekly, []string{"temp", "recent", "temp"}, []string{"d:", `E:\`, "D:"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Traces, ",") != "recent,temp" || strings.Join(c.FreeSpace, ",") != "D:,E:" {
		t.Fatalf("not normalized: %v %v", c.Traces, c.FreeSpace)
	}
	c = DefaultScheduleConfig()
	c.Periodic, c.Traces, c.Leftovers = PeriodicDaily, nil, true // leftovers alone is something to do
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestScheduleJSONRoundTrip(t *testing.T) {
	c := DefaultScheduleConfig()
	c.OnShutdown, c.Periodic, c.Weekday, c.Hour, c.Minute = true, PeriodicWeekly, time.Wednesday, 22, 15
	c.FreeSpace, c.Leftovers, c.NoBattery = []string{"D:"}, true, true
	c.Since = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	s, err := MarshalScheduleConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseScheduleConfig(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Weekday != time.Wednesday || got.Hour != 22 || !got.Since.Equal(c.Since) || !got.Leftovers || got.FreeSpace[0] != "D:" {
		t.Fatalf("round trip: %+v", got)
	}
	if _, err := ParseScheduleConfig(`{"periodic":"daily","freespace":["C:"]}`); err == nil {
		t.Fatal("daily free-space accepted")
	}
	if _, err := ParseScheduleConfig(`{not json`); err == nil {
		t.Fatal("garbage accepted")
	}
	if d, err := ParseScheduleConfig(""); err != nil || d.Enabled() {
		t.Fatal("empty must be the default")
	}
	if _, err := ParseScheduleConfig(strings.Repeat(" ", maxScheduleJSON+1) + "{}"); err == nil {
		t.Fatal("huge accepted")
	}
}

func TestScheduleSlots(t *testing.T) {
	loc := time.FixedZone("EET", 2*3600)
	at := func(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, loc) } // 2026-11-20 is a Friday
	daily := ScheduleConfig{Periodic: PeriodicDaily, Hour: 21, Minute: 30}
	if got := daily.NextRunAfter(at(20, 10, 0)); !got.Equal(at(20, 21, 30)) {
		t.Fatal("daily next", got)
	}
	if got := daily.NextRunAfter(at(20, 21, 30)); !got.Equal(at(21, 21, 30)) {
		t.Fatal("daily next is strictly after", got)
	}
	if got := daily.LastSlotAtOrBefore(at(20, 21, 30)); !got.Equal(at(20, 21, 30)) {
		t.Fatal("daily last at", got)
	}
	if got := daily.LastSlotAtOrBefore(at(20, 9, 0)); !got.Equal(at(19, 21, 30)) {
		t.Fatal("daily last before", got)
	}
	weekly := ScheduleConfig{Periodic: PeriodicWeekly, Weekday: time.Sunday, Hour: 20}
	if got := weekly.NextRunAfter(at(20, 10, 0)); !got.Equal(at(22, 20, 0)) {
		t.Fatal("weekly next", got)
	}
	if got := weekly.NextRunAfter(at(22, 20, 0)); !got.Equal(at(29, 20, 0)) {
		t.Fatal("weekly next is strictly after", got)
	}
	if got := weekly.LastSlotAtOrBefore(at(22, 19, 0)); !got.Equal(at(15, 20, 0)) {
		t.Fatal("weekly last", got)
	}
	fri := ScheduleConfig{Periodic: PeriodicWeekly, Weekday: time.Friday, Hour: 8}
	if got := fri.NextRunAfter(at(20, 7, 0)); !got.Equal(at(20, 8, 0)) {
		t.Fatal("same day", got)
	}
	if !(ScheduleConfig{}).NextRunAfter(at(20, 0, 0)).IsZero() {
		t.Fatal("off has no next run")
	}
	// daylight saving: Athens springs forward on 2027-03-28 03:00 -> 04:00
	ath, err := time.LoadLocation("Europe/Athens")
	if err == nil {
		c := ScheduleConfig{Periodic: PeriodicDaily, Hour: 3, Minute: 30}
		n := c.NextRunAfter(time.Date(2027, 3, 28, 1, 0, 0, 0, ath))
		if n.Day() != 28 || !n.After(time.Date(2027, 3, 28, 1, 0, 0, 0, ath)) {
			t.Fatal("dst", n)
		}
	}
}

func TestSchedulePlan(t *testing.T) {
	loc := time.FixedZone("EET", 2*3600)
	at := func(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, loc) }
	c := DefaultScheduleConfig()
	c.Periodic, c.Hour, c.Since = PeriodicDaily, 21, at(18, 12, 0)

	// calendar trigger at the time: due; then served
	p := c.Plan(ScheduleState{}, at(20, 21, 0), time.Time{})
	if !p.Periodic || !p.Slot.Equal(at(20, 21, 0)) || p.CatchUp || p.NewSession {
		t.Fatalf("%+v", p)
	}
	st := ScheduleState{LastSlot: p.Slot}
	if p := c.Plan(st, at(20, 21, 5), time.Time{}); p.Periodic {
		t.Fatal("ran twice for one slot")
	}
	// a little early (logon trigger at 20:40): counts for 21:00, and 21:00 does not run again
	if p := c.Plan(ScheduleState{LastSlot: at(19, 21, 0)}, at(20, 20, 40), time.Time{}); !p.Periodic || !p.Slot.Equal(at(20, 21, 0)) {
		t.Fatalf("slack %+v", p)
	}
	// missed several days: one run, for the latest time
	if p := c.Plan(ScheduleState{LastSlot: at(15, 21, 0)}, at(20, 9, 0), time.Time{}); !p.Periodic || !p.Slot.Equal(at(19, 21, 0)) {
		t.Fatalf("missed %+v", p)
	}
	// times before the schedule was set are not caught up
	c2 := c
	c2.Since = at(20, 21, 10)
	if p := c2.Plan(ScheduleState{}, at(20, 22, 0), time.Time{}); p.Periodic {
		t.Fatal("caught up a time before the schedule")
	}

	// shutdown catch-up
	s := DefaultScheduleConfig()
	s.OnShutdown = true
	logon1, logon2 := at(19, 8, 0), at(20, 8, 0)
	st = ScheduleState{SessionLogon: logon1, SessionStart: at(19, 8, 2)}
	if p := s.Plan(st, at(19, 12, 0), logon1); p.NewSession || p.CatchUp {
		t.Fatalf("same session %+v", p)
	}
	if p := s.Plan(st, at(20, 8, 2), logon2); !p.NewSession || !p.CatchUp {
		t.Fatalf("missed shutdown %+v", p)
	}
	st.LastShutdownOK = at(19, 18, 0)
	if p := s.Plan(st, at(20, 8, 2), logon2); !p.NewSession || p.CatchUp {
		t.Fatalf("cleaned at shutdown %+v", p)
	}
	if p := s.Plan(ScheduleState{}, at(20, 8, 2), logon2); !p.NewSession || p.CatchUp {
		t.Fatalf("first session ever %+v", p)
	}
	if p := s.Plan(ScheduleState{SessionLogon: logon1, SessionStart: at(19, 8, 2)}, at(20, 8, 2), time.Time{}); p.CatchUp || p.NewSession {
		t.Fatal("unknown logon time must not catch up")
	}
	// both due: the full job only
	both := s
	both.Periodic, both.Hour, both.Since = PeriodicDaily, 8, at(1, 0, 0)
	if p := both.Plan(ScheduleState{SessionLogon: logon1, SessionStart: at(19, 8, 2), LastSlot: at(19, 8, 0)}, at(20, 8, 2), logon2); !p.Periodic || p.CatchUp {
		t.Fatalf("both %+v", p)
	}
}

func TestRunLogRing(t *testing.T) {
	var s ScheduleState
	for i := 0; i < 15; i++ {
		s.AddRun(RunLogEntry{Items: i, Errors: []string{"a", "b", "c", "d", "e", "f", "g"}})
	}
	if len(s.Runs) != RunLogMax || s.Runs[0].Items != 14 || s.Runs[RunLogMax-1].Items != 5 {
		t.Fatalf("ring: %d first %d", len(s.Runs), s.Runs[0].Items)
	}
	if len(s.Runs[0].Errors) != 5 {
		t.Fatal("errors not capped")
	}
	got := ParseScheduleState(MarshalScheduleState(s))
	if len(got.Runs) != RunLogMax || got.Runs[0].Items != 14 {
		t.Fatal("state round trip")
	}
	if g := ParseScheduleState("garbage"); len(g.Runs) != 0 {
		t.Fatal("garbage state")
	}
}

func TestValidTaskExe(t *testing.T) {
	good := []string{`C:\Users\Μαρία\AppData\Local\Programs\Zzip\Zzip.exe`, `D:\Apps & Tools\Zzip.EXE`}
	for _, p := range good {
		if err := ValidTaskExe(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	bad := []string{"", `Zzip.exe`, `\\server\share\Zzip.exe`, `C:Zzip.exe`, `C:\a\..\Zzip.exe`, `C:\a\\Zzip.exe`,
		`C:\a\Zzip.exe" --evil "x.exe`, `C:\%TEMP%\Zzip.exe`, `C:\a\Zzip.bat`, "C:\\a\nb\\Zzip.exe", `C:/a/Zzip.exe`, `1:\a\Zzip.exe`}
	for _, p := range bad {
		if ValidTaskExe(p) == nil {
			t.Errorf("accepted %q", p)
		}
	}
}

func TestTaskXML(t *testing.T) {
	c := DefaultScheduleConfig()
	if _, err := TaskXML(c, TaskOptions{Exe: `C:\Z\Zzip.exe`, UserID: `PC\me`}); err == nil {
		t.Fatal("nothing scheduled must not give a task")
	}
	c.Periodic, c.Weekday, c.Hour, c.Minute = PeriodicWeekly, time.Tuesday, 7, 5
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.Local)
	exe := `C:\Users\Α&Β 'x'\Programs\Zzip\Zzip.exe`
	x, err := TaskXML(c, TaskOptions{Exe: exe, UserID: `PC\Ο&Μ`, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	// well-formed, values escaped and read back exactly
	var task struct {
		Triggers struct {
			Cal struct {
				Start string `xml:"StartBoundary"`
				Week  *struct {
					Days struct {
						Tue *struct{} `xml:"Tuesday"`
					} `xml:"DaysOfWeek"`
				} `xml:"ScheduleByWeek"`
			} `xml:"CalendarTrigger"`
			Logon struct {
				User  string `xml:"UserId"`
				Delay string `xml:"Delay"`
			} `xml:"LogonTrigger"`
		} `xml:"Triggers"`
		Principal struct {
			User      string `xml:"UserId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principals>Principal"`
		Settings struct {
			StartWhenAvailable string `xml:"StartWhenAvailable"`
		} `xml:"Settings"`
		Exec struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Actions>Exec"`
	}
	if err := xml.Unmarshal([]byte(strings.Replace(x, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)), &task); err != nil {
		t.Fatal(err)
	}
	if task.Exec.Command != `"`+exe+`"` || task.Exec.Arguments != ScheduleArg {
		t.Fatalf("exec %q %q", task.Exec.Command, task.Exec.Arguments)
	}
	if task.Principal.User != `PC\Ο&Μ` || task.Triggers.Logon.User != `PC\Ο&Μ` || task.Principal.LogonType != "InteractiveToken" || task.Principal.RunLevel != "LeastPrivilege" {
		t.Fatalf("principal %+v", task.Principal)
	}
	if task.Triggers.Cal.Start != "2026-11-20T07:05:00" || task.Triggers.Cal.Week == nil || task.Triggers.Cal.Week.Days.Tue == nil {
		t.Fatalf("calendar %+v", task.Triggers.Cal)
	}
	if task.Settings.StartWhenAvailable != "true" || task.Triggers.Logon.Delay != "PT2M" {
		t.Fatal("settings")
	}
	if strings.Contains(x, "Α&Β 'x'") {
		t.Fatal("not escaped")
	}
	// shutdown only: a logon trigger (catch-up), no calendar trigger
	s := DefaultScheduleConfig()
	s.OnShutdown = true
	x, err = TaskXML(s, TaskOptions{Exe: `C:\Z\Zzip.exe`, UserID: `PC\me`, Now: now})
	if err != nil || strings.Contains(x, "CalendarTrigger") || !strings.Contains(x, "LogonTrigger") {
		t.Fatal("shutdown-only task", err)
	}
	if _, err := TaskXML(c, TaskOptions{Exe: `C:\Z\Zzip.exe`, UserID: "PC\\me\n"}); err == nil {
		t.Fatal("bad user accepted")
	}
	if _, err := TaskXML(c, TaskOptions{Exe: `C:\Z\%x%.exe`, UserID: `PC\me`}); err == nil {
		t.Fatal("bad exe accepted")
	}
}

func TestUTF16File(t *testing.T) {
	b := UTF16File("Aκ😀")
	if b[0] != 0xFF || b[1] != 0xFE || len(b) != 2+2*4 {
		t.Fatalf("% x", b)
	}
	u := make([]uint16, (len(b)-2)/2)
	for i := range u {
		u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
	}
	if string(utf16.Decode(u)) != "Aκ😀" {
		t.Fatal("decode")
	}
}

func TestSafeErrText(t *testing.T) {
	e := &fs.PathError{Op: "open", Path: `C:\Users\me\Secret plan.docx`, Err: errors.New("Access is denied.")}
	if s := SafeErrText(e); strings.Contains(s, "Secret") || !strings.Contains(s, "open") {
		t.Fatal(s)
	}
	if s := SafeErrText(errors.New(`cannot read D:\private\x.txt now`)); strings.Contains(s, "private") {
		t.Fatal(s)
	}
	if s := SafeErrText(errors.New(`at \\srv\share\x`)); strings.Contains(s, "srv") {
		t.Fatal(s)
	}
	if s := SafeErrText(errors.New(strings.Repeat("α", 300))); len([]rune(s)) > 121 {
		t.Fatal("not truncated")
	}
	if SafeErrText(nil) != "" {
		t.Fatal("nil")
	}
}

func TestShutdownTraces(t *testing.T) {
	all := []string{"thumbs", "recent", "officemru", "temp", "office", "officecache", "notepad", "crash", "recycle", "clipboard"}
	none := func(string) bool { return false }
	now, def := ShutdownTraces(all, none)
	if !def || strings.Join(now, ",") != "thumbs,recent,officemru,temp,crash,recycle,clipboard" {
		t.Fatal(now, def)
	}
	word := func(e string) bool { return e == "WINWORD.EXE" }
	now, def = ShutdownTraces([]string{"recent", "temp"}, word)
	if !def || strings.Join(now, ",") != "recent" {
		t.Fatal("temp while Word runs", now)
	}
	now, def = ShutdownTraces([]string{"recent", "temp"}, none)
	if def || len(now) != 2 {
		t.Fatal("nothing to defer", now, def)
	}
}

func TestRunToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	stored, arg, err := MakeRunToken(now)
	if err != nil || len(arg) != 64 {
		t.Fatal(err)
	}
	if !CheckRunToken(stored, arg, now.Add(10*time.Second)) {
		t.Fatal("valid token refused")
	}
	if CheckRunToken(stored, arg, now.Add(RunTokenTTL+time.Second)) {
		t.Fatal("expired token accepted")
	}
	_, other, _ := MakeRunToken(now)
	for _, bad := range []struct{ s, a string }{{stored, other}, {"", arg}, {stored, ""}, {arg, arg}, {arg + "|x", arg}, {stored, arg[:63]}} {
		if CheckRunToken(bad.s, bad.a, now) {
			t.Fatalf("accepted %q %q", bad.s, bad.a)
		}
	}
}

func TestUnattendedTraces(t *testing.T) {
	all := []string{"recent", "temp", "office", "notepad"}
	now, def := UnattendedTraces(all, func(string) bool { return false })
	if def || len(now) != 4 {
		t.Fatal(now, def)
	}
	now, def = UnattendedTraces(all, func(e string) bool { return e == "notepad.exe" })
	if !def || strings.Join(now, ",") != "recent" {
		t.Fatal(now, def)
	}
}

func TestScheduleDSTAutumn(t *testing.T) {
	ath, err := time.LoadLocation("Europe/Athens")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-10-25 04:00 EEST -> 03:00 EET: 03:30 happens at 00:30Z and again at 01:30Z
	first := time.Date(2026, 10, 25, 0, 30, 0, 0, time.UTC)
	second := first.Add(time.Hour)
	c := ScheduleConfig{Periodic: PeriodicDaily, Hour: 3, Minute: 30, Traces: []string{"recent"}, Since: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
	if n := c.NextRunAfter(time.Date(2026, 10, 24, 12, 0, 0, 0, ath)); !n.Equal(first) {
		t.Fatalf("next = %v, want the first 03:30", n.UTC())
	}
	prev := time.Date(2026, 10, 24, 3, 30, 0, 0, ath)
	// Task Scheduler fires at the first 03:30: due, for the first instant
	p := c.Plan(ScheduleState{LastSlot: prev}, first.In(ath), time.Time{})
	if !p.Periodic || !p.Slot.Equal(first) {
		t.Fatalf("first occurrence skipped: %+v", p)
	}
	// ... then at the second 03:30: already served
	if p := c.Plan(ScheduleState{LastSlot: first}, second.In(ath), time.Time{}); p.Periodic {
		t.Fatal("ran twice on the DST night")
	}
	// fired only at the second 03:30: still due, for the same slot
	if p := c.Plan(ScheduleState{LastSlot: prev}, second.In(ath), time.Time{}); !p.Periodic || !p.Slot.Equal(first) {
		t.Fatalf("second occurrence: %+v", p)
	}
	// the next day is normal again
	if n := c.NextRunAfter(second.In(ath)); !n.Equal(time.Date(2026, 10, 26, 3, 30, 0, 0, ath)) {
		t.Fatal("next day", n)
	}
	// spring forward (2027-03-28 03:00 -> 04:00): 03:30 does not exist, the day still runs once
	spring := c.NextRunAfter(time.Date(2027, 3, 27, 12, 0, 0, 0, ath))
	if spring.Day() != 28 {
		t.Fatal("spring", spring)
	}
	if p := c.Plan(ScheduleState{LastSlot: time.Date(2027, 3, 27, 3, 30, 0, 0, ath)}, spring, time.Time{}); !p.Periodic {
		t.Fatal("spring day skipped")
	}
}

func TestScheduleClockWrong(t *testing.T) {
	loc := time.FixedZone("EET", 2*3600)
	now := time.Date(2026, 11, 20, 21, 5, 0, 0, loc)
	c := ScheduleConfig{Periodic: PeriodicDaily, Hour: 21, Traces: []string{"recent"}, Since: now.AddDate(0, -1, 0)}
	future := now.AddDate(1, 0, 0)
	p := c.Plan(ScheduleState{LastSlot: future}, now, time.Time{})
	if !p.Periodic || !p.ClockWrong || !p.Slot.Equal(time.Date(2026, 11, 20, 21, 0, 0, 0, loc)) {
		t.Fatalf("future LastSlot blocked the schedule: %+v", p)
	}
	// Since in the future too
	c2 := c
	c2.Since = future
	if p := c2.Plan(ScheduleState{}, now, time.Time{}); !p.Periodic || !p.ClockWrong {
		t.Fatalf("future Since: %+v", p)
	}
	// within the slack is not "wrong"
	if p := c.Plan(ScheduleState{LastSlot: now.Add(20 * time.Minute)}, now, time.Time{}); p.ClockWrong {
		t.Fatal("slack treated as a wrong clock")
	}
	st := ScheduleState{LastSlot: future, LastShutdownOK: future, SessionStart: now.Add(-time.Hour)}
	if !st.FixClock(now) || !st.LastSlot.IsZero() || !st.LastShutdownOK.IsZero() || st.SessionStart.IsZero() {
		t.Fatalf("FixClock: %+v", st)
	}
	if st.FixClock(now) {
		t.Fatal("FixClock twice")
	}
	// shutdown catch-up works again after a future LastShutdownOK
	s := ScheduleConfig{OnShutdown: true, Traces: []string{"recent"}}
	logon := now.Add(-time.Minute)
	if p := s.Plan(ScheduleState{SessionLogon: now.Add(-24 * time.Hour), SessionStart: now.Add(-24 * time.Hour), LastShutdownOK: future}, now, logon); !p.CatchUp || !p.ClockWrong {
		t.Fatalf("future LastShutdownOK: %+v", p)
	}
}
