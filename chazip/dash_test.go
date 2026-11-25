package main

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 21, 5, 20, 0, 0, time.UTC)

// allGood: everything set up and fine.
func allGood() dashInputs {
	return dashInputs{
		Now: t0, Scanned: true,
		Browsers:        []dashBrowser{{"chrome", "Chrome", brLocked}, {"edge", "Edge", brNone}},
		CloudConfigured: true, Folders: 1, PwVault: true, PwKnown: true, PwTotal: 40,
		SchedEnabled: true, SchedLast: t0.Add(-3 * time.Hour), UpdateOn: true, UpdateOK: true, Kit: 2, LogOn: true,
		BackupSetup: true, BackupLast: t0.Add(-50 * time.Hour), BackupRestore: t0.Add(-10 * 24 * time.Hour),
	}
}

func rowByID(rows []dashRow, id string) dashRow {
	for _, r := range rows {
		if r.ID == id {
			return r
		}
	}
	return dashRow{ID: "missing"}
}

func TestDashScoreAndStatus(t *testing.T) {
	in := allGood()
	if s := dashScore(in); s != 100 {
		t.Fatalf("all good: score %d, want 100", s)
	}
	for _, r := range dashRows(in) {
		if r.Status != stOK {
			t.Errorf("all good: %s is %s", r.ID, dashStatusText[r.Status])
		}
	}
	if n := dashNeeds(in, snoozes{}); len(n) != 0 {
		t.Errorf("all good: needs %+v", n)
	}
	if a := dashAlerts(in); len(a) != 0 {
		t.Errorf("all good: alerts %+v", a)
	}

	// optional features not used: not counted against the score
	in = allGood()
	in.CloudConfigured, in.Folders, in.PwVault, in.Browsers = false, 0, false, nil
	if s := dashScore(in); s != 100 {
		t.Errorf("unused optional features lowered the score to %d", s)
	}
	for _, id := range []string{"cloud", "folders", "passwords", "browsers"} {
		if r := rowByID(dashRows(in), id); r.Status != stOff {
			t.Errorf("%s: %s, want Ανενεργό", id, dashStatusText[r.Status])
		}
	}

	// each problem lowers the score and gets the right status
	cases := []struct {
		name   string
		change func(*dashInputs)
		row    string
		want   dashStatus
	}{
		{"browser not locked", func(i *dashInputs) { i.Browsers[0].State = brNone }, "browsers", stYou},
		{"browser left open", func(i *dashInputs) { i.Browsers[0].State = brLeftover }, "browsers", stWarn},
		{"pwned password", func(i *dashInputs) { i.PwPwned = 1 }, "passwords", stYou},
		{"weak password", func(i *dashInputs) { i.PwWeak = 2 }, "passwords", stWarn},
		{"updates off", func(i *dashInputs) { i.UpdateOn = false }, "updates", stOff},
		{"updates not connected", func(i *dashInputs) { i.UpdateOK, i.UpdateFailed = false, true }, "updates", stWarn},
		{"schedule off", func(i *dashInputs) { i.SchedEnabled = false }, "schedule", stOff},
		{"schedule failed", func(i *dashInputs) { i.SchedFailed = true }, "schedule", stWarn},
		{"files left unlocked", func(i *dashInputs) { i.Unlocked = 3 }, "session", stYou},
		{"session without expiry", func(i *dashInputs) { i.SessionActive, i.SessionNever = true, true }, "session", stWarn},
		{"folder open without session", func(i *dashInputs) { i.FoldersOpen = 1 }, "folders", stWarn},
		{"no backup set up", func(i *dashInputs) { i.BackupSetup = false }, "backup", stOff},
		{"backup 15 days old", func(i *dashInputs) { i.BackupLast = t0.AddDate(0, 0, -15) }, "backup", stWarn},
		{"backup 31 days old", func(i *dashInputs) { i.BackupLast = t0.AddDate(0, 0, -31) }, "backup", stBad},
		{"backup never made", func(i *dashInputs) { i.BackupLast = time.Time{} }, "backup", stYou},
		{"backup damaged", func(i *dashInputs) { i.BackupBad = true }, "backup", stBad},
	}
	for _, c := range cases {
		in := allGood()
		in.Browsers = append([]dashBrowser{}, in.Browsers...)
		c.change(&in)
		if r := rowByID(dashRows(in), c.row); r.Status != c.want {
			t.Errorf("%s: %s is %s, want %s", c.name, c.row, dashStatusText[r.Status], dashStatusText[c.want])
		}
		if s := dashScore(in); s >= 100 {
			t.Errorf("%s: score still %d", c.name, s)
		}
	}

	// active session with expiry and unlocked files during it: fine
	in = allGood()
	in.SessionActive, in.SessionLeft, in.Unlocked = true, 27*time.Minute, 2
	if r := rowByID(dashRows(in), "session"); r.Status != stOK || !strings.Contains(r.Sub, "27′") {
		t.Errorf("session: %+v", r)
	}

	// unencrypted files: more is worse; unknown before the first scan
	prev := 101
	for _, n := range []int{0, 3, 10, 50} {
		in := allGood()
		in.Unencrypted = n
		s := dashScore(in)
		if s > prev || (n > 0 && s == 100) {
			t.Errorf("%d unencrypted: score %d (before %d)", n, s, prev)
		}
		prev = s
	}
	in = allGood()
	in.Scanned, in.Unencrypted = false, 0
	if s := dashScore(in); s != 100 {
		t.Errorf("not scanned yet: score %d", s)
	}

	// the gain of a need is exactly what fixing it gives back
	in = allGood()
	in.Kit, in.Unencrypted = 0, 12
	needs := dashNeeds(in, snoozes{})
	if len(needs) != 2 || needs[0].ID != "scan" || needs[1].ID != "kit" {
		t.Fatalf("needs: %+v", needs)
	}
	fixed := in
	fixed.Kit = 2
	if got, want := needs[1].Gain, dashScore(fixed)-dashScore(in); got != want || got <= 0 {
		t.Errorf("kit gain %d, want %d", got, want)
	}
	if !strings.Contains(needs[0].Title, "12 ακρυπτογράφητα αρχεία") {
		t.Errorf("scan title %q", needs[0].Title)
	}
	if s := scoreVerdict(dashScore(in)); s == "" {
		t.Error("no verdict")
	}

	// alerts only when relevant
	in = allGood()
	in.Unlocked, in.UpdateReady, in.SchedFailed = 2, "2.4.1", true
	al := dashAlerts(in)
	if len(al) != 3 || al[0].Go != goRelock || !strings.Contains(al[0].Text, "2 αρχεία") || al[1].Go != goRestart || al[2].Go != goSchedule {
		t.Errorf("alerts: %+v", al)
	}
	// the browser need names the browser and goes to its setup
	in = allGood()
	in.Browsers = []dashBrowser{{"chrome", "Chrome", brNone}, {"edge", "Edge", brNone}}
	n := dashNeeds(in, snoozes{})
	if len(n) != 1 || n[0].Title != "Το Chrome δεν είναι κλειδωμένο" || n[0].Go != goBrowserSetup || n[0].Arg != "chrome" {
		t.Errorf("browser need: %+v", n)
	}
}

func TestDashBackupNeeds(t *testing.T) {
	ids := func(in dashInputs) string {
		var out []string
		for _, n := range dashNeeds(in, snoozes{}) {
			out = append(out, n.ID)
		}
		return strings.Join(out, ",")
	}
	in := allGood()
	if got := ids(in); got != "" {
		t.Errorf("fresh backup, recent restore test: %q", got)
	}
	in.BackupRestore = t0.AddDate(0, 0, -31)
	if got := ids(in); got != "backuptest" {
		t.Errorf("no restore test for a month: %q", got)
	}
	in.BackupRestore = time.Time{}
	if n := dashNeeds(in, snoozes{}); len(n) != 1 || n[0].Go != goBackupTest || n[0].Gain != 0 {
		t.Errorf("never tested: %+v", n)
	}
	in = allGood()
	in.BackupLast = t0.AddDate(0, 0, -20)
	n := dashNeeds(in, snoozes{})
	if len(n) != 1 || n[0].ID != "backupold" || !strings.Contains(n[0].Title, "πριν 20 ημέρες") || n[0].Gain <= 0 {
		t.Errorf("old backup: %+v", n)
	}
	in = allGood()
	in.BackupSetup = false
	if n := dashNeeds(in, snoozes{}); len(n) != 1 || n[0].ID != "backup" || n[0].Gain <= 0 {
		t.Errorf("not set up: %+v", n)
	}
	if r := backupRow(in); r.credit <= 0 || r.credit >= 1 {
		t.Errorf("not set up counts partly: %v", r.credit)
	}
	if bg, fg, _ := statusColors(stBad); contrast(fg, bg) < 4.5 {
		t.Error("stBad chip contrast")
	}
}

func TestDashSnooze(t *testing.T) {
	in := allGood()
	in.Unencrypted = 5
	sn := snoozes{}
	if len(dashNeeds(in, sn)) != 1 {
		t.Fatal("no need to snooze")
	}
	sn.snooze("scan", 5, t0)
	if got := dashNeeds(in, sn); len(got) != 0 {
		t.Errorf("snoozed still shown: %+v", got)
	}
	// survives the setting round trip
	sn2 := parseSnoozes(sn.String())
	if !sn2.hidden("scan", 5, t0.Add(time.Hour)) {
		t.Errorf("lost in the round trip: %q", sn.String())
	}
	// back after 7 days
	if sn2.hidden("scan", 5, t0.Add(7*24*time.Hour)) {
		t.Error("still hidden after 7 days")
	}
	if !sn2.hidden("scan", 5, t0.Add(7*24*time.Hour-time.Minute)) {
		t.Error("shown before 7 days")
	}
	// back at once when it grows; fewer stays hidden
	if sn2.hidden("scan", 6, t0.Add(time.Hour)) || !sn2.hidden("scan", 2, t0.Add(time.Hour)) {
		t.Error("growth rule")
	}
	// a clock set far back never hides it for weeks
	if sn2.hidden("scan", 5, t0.Add(-30*24*time.Hour)) {
		t.Error("hidden for weeks after a clock change")
	}
	// expired entries are dropped when another is snoozed; junk is ignored
	sn2.snooze("kit", 0, t0.Add(8*24*time.Hour))
	if _, ok := sn2["scan"]; ok {
		t.Error("expired entry kept")
	}
	if len(parseSnoozes("x;;a:b:c;:1:2;ok:1:")) != 0 {
		t.Error("junk parsed")
	}
}

func TestGreekDate(t *testing.T) {
	cases := map[time.Time]string{
		time.Date(2026, 11, 21, 5, 20, 0, 0, time.UTC):  "Σάββατο, 21 Νοεμβρίου · 05:20",
		time.Date(2026, 5, 3, 23, 7, 0, 0, time.UTC):    "Κυριακή, 3 Μαΐου · 23:07",
		time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC):     "Παρασκευή, 1 Ιανουαρίου · 00:00",
		time.Date(2026, 8, 17, 12, 30, 0, 0, time.UTC):  "Δευτέρα, 17 Αυγούστου · 12:30",
		time.Date(2026, 3, 25, 9, 5, 0, 0, time.UTC):    "Τετάρτη, 25 Μαρτίου · 09:05",
		time.Date(2026, 2, 26, 18, 45, 0, 0, time.UTC):  "Πέμπτη, 26 Φεβρουαρίου · 18:45",
		time.Date(2026, 12, 15, 7, 0, 0, 0, time.UTC):   "Τρίτη, 15 Δεκεμβρίου · 07:00",
		time.Date(2026, 10, 28, 10, 10, 0, 0, time.UTC): "Τετάρτη, 28 Οκτωβρίου · 10:10",
	}
	for tm, want := range cases {
		if got := dateLineGR(tm); got != want {
			t.Errorf("%v: %q, want %q", tm, got, want)
		}
	}
	now := time.Date(2026, 11, 21, 15, 0, 0, 0, time.UTC)
	for tm, want := range map[time.Time]string{
		now.Add(-90 * time.Minute):    "σήμερα 13:30",
		now.Add(-20 * time.Hour):      "χθες 19:00",
		now.Add(-3 * 24 * time.Hour):  "πριν 3 ημέρες",
		now.Add(-12 * 24 * time.Hour): "9 Νοε",
		{}:                            "—",
	} {
		if got := agoGR(tm, now, false); got != want {
			t.Errorf("agoGR(%v) = %q, want %q", tm, got, want)
		}
	}
	if got := agoGR(now.Add(-time.Hour), now, true); got != "σήμερα" {
		t.Errorf("approx: %q", got)
	}
	if got := nextGR(now.Add(24*time.Hour), now); got != "αύριο 15:00" {
		t.Errorf("nextGR: %q", got)
	}
	if got := grCaps("Τώρα · 7 ημέρες"); got != "ΤΩΡΑ · 7 ΗΜΕΡΕΣ" {
		t.Errorf("grCaps: %q", got)
	}
}

func TestActivityLog(t *testing.T) {
	loc := time.FixedZone("EET", 2*3600)
	now := time.Date(2026, 11, 21, 15, 20, 0, 0, loc)
	l := newActLog()
	// hour rollover: 14:59 and 15:00 are different buckets, 15:00 and 15:59 the same
	l.add(time.Date(2026, 11, 21, 14, 59, 59, 0, loc), actLock, areaArchive, 1)
	l.add(time.Date(2026, 11, 21, 15, 0, 0, 0, loc), actLock, areaArchive, 1)
	l.add(time.Date(2026, 11, 21, 15, 19, 0, 0, loc), actUnlock, areaSession, 1)
	l.add(time.Date(2026, 11, 21, 15, 19, 0, 0, loc), actShred, areaWipe, 2)
	l.add(time.Date(2026, 11, 21, 15, 19, 0, 0, loc), actRelock, areaSession, 1)
	bs, pos := l.buckets(rangeToday, now)
	if len(bs) != 24 || bs[14].lock != 1 || bs[15].lock != 2 || bs[15].unlock != 1 || bs[15].shred != 2 {
		t.Fatalf("hour buckets: 14=%+v 15=%+v", bs[14], bs[15])
	}
	if !bs[16].future || bs[15].future || pos < 15.3 || pos > 15.4 {
		t.Errorf("future / now: %v %v %.2f", bs[16].future, bs[15].future, pos)
	}
	// day rollover: 23:59 yesterday is yesterday's column
	l.add(time.Date(2026, 11, 20, 23, 59, 0, 0, loc), actLock, areaArchive, 3)
	b7, _ := l.buckets(range7, now)
	if len(b7) != 7 || b7[5].lock != 3 || b7[6].lock != 3 || b7[6].unlock != 1 {
		t.Errorf("day buckets: %+v / %+v", b7[5], b7[6])
	}
	// 30-day retention: day -29 is kept, day -30 is dropped
	l.add(now.AddDate(0, 0, -29), actLock, areaFolder, 4)
	l.add(now.AddDate(0, 0, -30), actLock, areaFolder, 5)
	l.add(now.AddDate(0, 0, -45), actLock, areaFolder, 6)
	l.prune(now)
	b30, _ := l.buckets(range30, now)
	if len(b30) != 30 || b30[0].lock != 4 {
		t.Errorf("30 days: first column %+v", b30[0])
	}
	if n := l.count(-1<<40, 1<<40, nil, []actArea{areaFolder}); n != 4 {
		t.Errorf("after pruning %d folder events, want 4", n)
	}
	// scores: kept 31 days (the 30-day delta), compared with the last one on or before
	l.setScore(now.AddDate(0, 0, -30), 50)
	l.setScore(now.AddDate(0, 0, -31), 40)
	l.setScore(now.AddDate(0, 0, -1), 70)
	l.setScore(now, 90)
	l.prune(now)
	if s, _, ok := l.scoreBefore(wallDay(now)-30, wallDay(now)); !ok || s != 50 {
		t.Errorf("30-day score %d %v", s, ok)
	}
	if s, _, ok := l.scoreBefore(wallDay(now)-1, wallDay(now)); !ok || s != 70 {
		t.Errorf("yesterday's score %d %v", s, ok)
	}
	if s, _, ok := l.scoreBefore(wallDay(now)-7, wallDay(now)); !ok || s != 50 {
		t.Errorf("7-day score falls back to the last earlier one: %d %v", s, ok)
	}
	if l.setScore(now, 90) {
		t.Error("an unchanged score is reported as changed")
	}
	// round trip; only counts and the fixed alphabet are stored, never names
	enc := l.encode()
	if !regexp.MustCompile(`^a1\|[0-9a-z|;:=,-]*$`).MatchString(enc) {
		t.Errorf("unexpected characters: %q", enc)
	}
	l2 := decodeActLog(enc)
	if l2.encode() != enc {
		t.Errorf("round trip:\n%s\n%s", enc, l2.encode())
	}
	for _, bad := range []string{"", "zz|h1:00=1", "a1|h1:99=1;h!:00=z;s5=101;h2:00=-3", "a1|;;;"} {
		if d := decodeActLog(bad); len(d.hours) != 0 || len(d.scores) != 0 {
			t.Errorf("%q decoded to %v %v", bad, d.hours, d.scores)
		}
	}
	// counters saturate instead of wrapping
	l.add(now, actShred, areaWipe, 70000)
	if c := l.hours[wallHour(now)][actShred][areaWipe]; c != 0xFFFF {
		t.Errorf("saturation: %d", c)
	}
	// the last shred, sparklines
	if h, ok := l.last(actShred); !ok || h != wallHour(now) {
		t.Error("last shred")
	}
	sp := l.spark([]actArea{areaArchive}, 14, now)
	if len(sp) != 14 || sp[13] != 2 || sp[12] != 3 {
		t.Errorf("spark %v", sp)
	}
}

func TestDotSplit(t *testing.T) {
	bs := []actBucket{{lock: 30, unlock: 5, shred: 1}, {lock: 1}}
	u := dotUnit(bs, 7)
	l, un, s := dotSplit(bs[0], u, 7)
	if l+un+s > 7 || un < 1 || s < 1 || l < un {
		t.Errorf("split %d %d %d (unit %d)", l, un, s, u)
	}
	if l, _, _ := dotSplit(bs[1], u, 7); l != 1 {
		t.Error("a single event gets no dot")
	}
}

func TestDashViewDelta(t *testing.T) {
	in := allGood()
	in.Kit = 0
	l := newActLog()
	l.setScore(t0.AddDate(0, 0, -1), 100)
	v := makeDashView(in, l, snoozes{}, rangeToday)
	if !v.DeltaKnown || v.Delta >= 0 || !strings.Contains(v.DeltaText, "από χθες") {
		t.Errorf("delta %+v %q", v.Delta, v.DeltaText)
	}
	v = makeDashView(in, newActLog(), snoozes{}, range7)
	if v.DeltaKnown {
		t.Error("delta without history")
	}
	in.LogOn = false
	v = makeDashView(in, l, snoozes{}, rangeToday)
	if v.DeltaKnown || v.LogOn {
		t.Error("delta with logging off")
	}
}

// «Οι ενημερώσεις έχουν παγώσει» replaces «δεν έχει συνδεθεί» (one item, never both);
// new files left in an extraction folder are a need of their own.
func TestDashStaleUpdatesAndNewFiles(t *testing.T) {
	in := allGood()
	in.UpdateOK, in.UpdateFailed = false, true
	if n := dashNeeds(in, snoozes{}); len(n) != 1 || n[0].Title != "Η αυτόματη ενημέρωση δεν έχει συνδεθεί" {
		t.Fatalf("not connected: %+v", n)
	}
	in.UpdateStale, in.UpdateStaleMsg = true, "Καμία υπογεγραμμένη ενημέρωση εδώ και 30 ημέρες."
	n := dashNeeds(in, snoozes{})
	if len(n) != 1 || n[0].Title != "Οι ενημερώσεις έχουν παγώσει" || n[0].Sub != in.UpdateStaleMsg || n[0].Go != goCheckUpdate || n[0].Button != "Έλεγξε τώρα" {
		t.Fatalf("stale: %+v", n)
	}
	in.UpdateOn = false
	if n := dashNeeds(in, snoozes{}); len(n) != 0 {
		t.Fatalf("updates off: %+v", n)
	}
	in = allGood()
	in.NewFiles = 3
	n = dashNeeds(in, snoozes{})
	if len(n) != 1 || n[0].ID != "newfiles" || n[0].Go != goNewFiles || !strings.Contains(n[0].Title, "3 νέα ξεκλείδωτα αρχεία") {
		t.Fatalf("new files: %+v", n)
	}
}
