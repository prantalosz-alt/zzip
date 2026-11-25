package main

import (
	"strings"
	"testing"
	"time"

	"chazip/core"
)

func TestBackupRunToken(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	stored, arg, err := core.MakeRunToken(now)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := backupRunMode(nil, "", now); m || !ok {
		t.Error("scheduled run refused")
	}
	if m, ok := backupRunMode([]string{"--now", arg}, stored, now.Add(time.Minute)); !m || !ok {
		t.Error("valid token refused")
	}
	for _, c := range []struct {
		args   []string
		stored string
		at     time.Time
	}{
		{[]string{"--now", arg}, "", now},                          // already taken (one use)
		{[]string{"--now", arg}, stored, now.Add(3 * time.Minute)}, // too old
		{[]string{"--now", strings.Repeat("0", 64)}, stored, now},  // wrong
		{[]string{"--now"}, stored, now},
		{[]string{"--other", arg}, stored, now},
		{[]string{"--now", arg, "x"}, stored, now},
	} {
		if _, ok := backupRunMode(c.args, c.stored, c.at); ok {
			t.Errorf("accepted %v", c.args)
		}
	}
}

func TestBackupConfigAndSchedule(t *testing.T) {
	if _, ok := parseBackupConfig(""); ok {
		t.Error("nothing saved is not a config")
	}
	if _, ok := parseBackupConfig("{bad"); ok {
		t.Error("bad json")
	}
	c := defaultBackupConfig()
	c.Presets = append(c.Presets, "evil")
	c.Periodic, c.Hour, c.Keep = core.PeriodicDaily, 99, core.BackupRetention{Daily: 0}
	got, ok := parseBackupConfig(c.marshal())
	if !ok || got.Periodic != core.PeriodicOff || got.Keep != core.DefaultRetention || len(got.Presets) != 3 {
		t.Errorf("sanitised %+v", got)
	}
	if got.configured() {
		t.Error("configured without a disk")
	}
	loc := time.UTC
	c = defaultBackupConfig()
	c.Dest.RepoID = "r"
	c.Periodic, c.Hour, c.Since = core.PeriodicDaily, 20, time.Date(2026, 11, 1, 0, 0, 0, 0, loc)
	now := time.Date(2026, 11, 22, 21, 0, 0, 0, loc)
	slot, due := c.scheduleDue(backupState{}, now)
	if !due || slot.Hour() != 20 || slot.Day() != 22 {
		t.Fatalf("due %v %v", slot, due)
	}
	if _, due := c.scheduleDue(backupState{LastSlot: slot}, now); due {
		t.Error("served twice")
	}
	c.Since = now
	if _, due := c.scheduleDue(backupState{}, now); due {
		t.Error("caught up a time before the schedule was set")
	}
	st := backupState{LastOK: now.Add(48 * time.Hour)}
	st.fixClock(now)
	if !st.LastOK.IsZero() {
		t.Error("future time kept")
	}
	for i := 0; i < 15; i++ {
		st.addRun(backupRunLog{Files: i})
	}
	if len(st.Runs) != 10 || st.Runs[0].Files != 14 {
		t.Error("run log")
	}
	if strings.Contains(st.marshal(), `\\`) {
		t.Error("a path in the state")
	}
}

func TestBackupTexts(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.Local)
	for _, c := range []struct {
		d    time.Time
		want string
	}{{time.Time{}, "ποτέ"}, {now.Add(-time.Hour), "σήμερα 09:00"}, {now.AddDate(0, 0, -1), "χθες"}, {now.AddDate(0, 0, -2), "πριν 2 ημέρες"}, {now.AddDate(0, 0, -90), "πριν 3 μήνες"}} {
		if g := backupAgeGR(c.d, now); g != c.want {
			t.Errorf("%v: %q", c.d, g)
		}
	}
	h := backupHero(backupView{Now: now, Configured: true, DiskName: "WD 1TB (E:)", State: backupState{LastOK: now.AddDate(0, 0, -2), Protected: 128 << 30}})
	if h.Tone != toneOK || h.Title != "Πριν 2 ημέρες" || !strings.Contains(h.Text, "Δίσκος WD 1TB (E:) · 128,0 GB") {
		t.Errorf("hero %+v", h)
	}
	if h := backupHero(backupView{Now: now, Configured: true, State: backupState{LastOK: now.AddDate(0, 0, -31)}}); h.Tone != toneDanger {
		t.Error("31 days not red")
	}
	if h := backupHero(backupView{Now: now, Configured: true, State: backupState{LastOK: now.AddDate(0, 0, -15)}}); h.Tone != toneWarn {
		t.Error("15 days not amber")
	}
	p := core.BackupProgress{Phase: core.BackupCopying, Files: 1234, FilesTotal: 5678, NewBytes: 2 << 30, Speed: 48 << 20, ETA: 12 * time.Minute}
	if g := backupProgressText(p); g != "1.234 από 5.678 αρχεία · 2,0 GB νέα · 48,0 MB/s · απομένουν ~12′" {
		t.Errorf("progress %q", g)
	}
	rep := core.BackupReport{}
	rep.Snapshot.Stats = core.BackupStats{Files: 3, Locked: 1, Placeholders: 2}
	if s := backupSummary(rep, "E"); !strings.Contains(s, "OneDrive") || !strings.Contains(s, "προηγούμενη εκδοχή") {
		t.Errorf("summary %q", s)
	}
	if s := backupCheckSummary(core.BackupCheckReport{Missing: 1}, true); !strings.Contains(s, "1 κομμάτι δεδομένων λείπει") || !strings.Contains(s, "ΠΑΛΙΟΤΕΡΑ") {
		t.Errorf("check %q", s)
	}
}

func TestBackupSecurityTexts(t *testing.T) {
	if defaultBackupConfig().Remember {
		t.Error("the key is remembered by default")
	}
	if c, _ := parseBackupConfig(`{"dest":{"repo":"r"},"presets":["docs"]}`); c.Remember {
		t.Error("remember on when it was never chosen")
	}
	st := backupState{LastSeq: 7, LastSnap: "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
	if got := parseBackupState(st.marshal()); got.LastSeq != 7 || got.LastSnap != st.LastSnap {
		t.Errorf("state %+v", got)
	}
	rep := core.BackupReport{RolledBack: true}
	if s := backupSummary(rep, "E"); !strings.Contains(s, "ΠΑΛΙΟΤΕΡΑ") || !strings.Contains(s, "Έλεγχος αντιγράφου") {
		t.Errorf("summary without the rollback warning: %q", s)
	}
	if s := backupSummary(core.BackupReport{}, "E"); strings.Contains(s, "ΠΑΛΙΟΤΕΡΑ") {
		t.Error("rollback warning without a rollback")
	}
	for name, txt := range map[string]string{"change": bkChangePwNote, "honest": backupHonest} {
		if !strings.Contains(txt, "repo.json") || !strings.Contains(txt, "παλιό κωδικό") {
			t.Errorf("%s: does not say that old copies of repo.json still open with the old password", name)
		}
	}
	if !strings.Contains(bkRememberWarn, "BitLocker") || !strings.Contains(bkConnectNotSureNote, "Επιλογή δίσκου") {
		t.Error("warning texts")
	}
}

func TestBackupStatePerRepo(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	st := backupState{LastOK: now, LastSeq: 40, LastSnap: "X", Protected: 1 << 30, Files: 9, LastCheck: now, CheckBad: 2, LastSlot: now, Due: true}
	st.addRun(backupRunLog{Files: 3})
	old := st
	old.forRepo("aaaa") // saved before the field existed: the current repository's
	if old.Repo != "aaaa" || old.LastSeq != 40 || old.LastOK != now {
		t.Fatalf("adopted %+v", old)
	}
	old.forRepo("aaaa")
	if old.LastSeq != 40 {
		t.Fatal("same repo reset")
	}
	old.forRepo("bbbb") // another disk: no rollback numbers, no «Ενημερωμένο»
	if old.Repo != "bbbb" || old.LastSeq != 0 || old.LastSnap != "" || !old.LastOK.IsZero() || old.Protected != 0 || old.Files != 0 || old.CheckBad != 0 || !old.LastCheck.IsZero() {
		t.Fatalf("kept another repo's state %+v", old)
	}
	if len(old.Runs) != 1 || old.LastSlot != now || !old.Due {
		t.Errorf("lost the log or the schedule %+v", old)
	}
	if h := backupHero(backupView{Now: now, Configured: true, State: old}); h.Tone == toneOK {
		t.Error("a new disk shows «Ενημερωμένο»")
	}
	if got := parseBackupState(old.marshal()); got.Repo != "bbbb" {
		t.Error("repo not saved")
	}
}

func TestBackupQAWording(t *testing.T) {
	one := core.BackupReport{}
	one.Snapshot.Stats = core.BackupStats{Files: 3, Locked: 1}
	if s := backupSummary(one, "E"); !strings.Contains(s, "1 αρχείο ανοιχτό αποκλειστικά") || strings.Contains(s, "1 ανοιχτά") {
		t.Errorf("singular: %q", s)
	}
	two := core.BackupReport{Vanished: 2}
	two.Snapshot.Stats = core.BackupStats{Files: 3, Locked: 2, NewBytes: 412 << 20}
	s := backupSummary(two, "E")
	if !strings.Contains(s, "2 αρχεία ανοιχτά αποκλειστικά") || !strings.Contains(s, "2 διαγράφηκαν στο μεταξύ") || !strings.Contains(s, "412,0 MB") {
		t.Errorf("plural/vanished/comma: %q", s)
	}
	si := core.BackupSnapInfo{Partial: true, Time: time.Date(2026, 11, 22, 10, 0, 0, 0, time.Local)}
	if r := backupSnapRow(si); !strings.Contains(r[0], "(ημιτελές)") {
		t.Errorf("partial %q", r[0])
	}
	c := backupCheckSummary(core.BackupCheckReport{Corrupt: 1, BadSnapshots: []core.BackupProblem{{Name: "x.zzs"}}}, false)
	if !strings.Contains(c, "βγήκαν από τη μέση") || !strings.Contains(c, "να τα αφαιρέσεις") || !strings.Contains(c, "1 αντίγραφο δεν διαβάζεται") {
		t.Errorf("check advice %q", c)
	}
	if c := backupCheckSummary(core.BackupCheckReport{BadSnapshots: []core.BackupProblem{{Name: "x.zzs"}}}, false); strings.Contains(c, "βγήκαν από τη μέση") {
		t.Errorf("advice about chunks without damaged chunks: %q", c)
	}
}
