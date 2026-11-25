package main

// Previews of «Αντίγραφα ασφαλείας» (/tmp/screen-backup*.png, /tmp/page-backup*.png),
// drawn with the real hero, pills and cards (backup.go), like ui_screens_test.go.

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"chazip/core"
)

const tpBackup = 13

func bkPreviewState() backupState {
	return backupState{LastOK: previewNow.Add(-50 * time.Hour), Protected: 128 << 30, Files: 48213, DiskName: "WD 1TB (E:)", DiskFS: "NTFS",
		LastCheck: previewNow.AddDate(0, 0, -9), LastSeq: 31}
}

func bkPreviewSnaps() []core.BackupSnapInfo {
	var out []core.BackupSnapInfo
	for i, d := range []int{2, 5, 9, 16, 23, 40, 71} {
		s := core.BackupSnapInfo{Time: previewNow.Add(-time.Duration(d) * 24 * time.Hour).Add(-time.Duration(i*37) * time.Minute)}
		s.Stats.Files, s.Stats.Bytes, s.Stats.NewBytes = 48213-i*120, 128<<30-int64(i)*900<<20, int64(310-i*30)<<20
		out = append(out, s)
	}
	out[0].Stats.NewBytes = 412 << 20
	return out
}

func backupPageMock(v backupView) pageMock {
	return pageMock{"backup", tpBackup, nil, func(p *mockPage, y float64) float64 {
		y = p.card(y, func(x, y, w float64) float64 {
			h := uiHeroScene(backupHero(v), int(w), p.sc(), p.b.fs, p.b.m)
			p.embed(h, x, y)
			y += float64(h.H) + p.gap()
			return p.pills([]pl{{"Αντίγραφο τώρα", rolePrimary}, {"Επαναφορά…", 0}, {"Αποσύνδεσε τον δίσκο με ασφάλεια", 0}}, x, y, w, false)
		}) + 16*p.sc()
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Τι μπαίνει στο αντίγραφο", x, y, w) + p.gap()
			cx := x
			for i, pr := range backupPresets {
				cw := p.b.tw(dfBody, pr.Label) + 40*p.sc()
				if cx+cw > x+w {
					cx, y = x, y+p.b.lh(dfBody)+p.gap()
				}
				p.check(pr.Label, i < 3 || i == 5, cx, y, cw)
				cx += cw
			}
			y += p.b.lh(dfBody) + p.gap()
			y = p.list([]string{`D:\Εργασία\Πελάτες`, `C:\Users\Μαρία\Music`}, -1, x, y, w, 56*p.sc()) + p.gap()
			y = p.pills([]pl{{"+ Φάκελος…", 0}, {"Αφαίρεση", 0}}, x, y, w, false) + p.gap()
			y = p.field("Εξαιρέσεις, π.χ. *.iso; Παλιά", "*.iso; Παλιά βίντεο", x, y, w) + p.gap()
			return p.muted("Δεν μπαίνουν ποτέ: προσωρινά (*.tmp, Temp), caches, node_modules, κλειδώματα του Office (~$…), ο φάκελος εργασίας του Zzip. Τα .zzip και οι κλειδωμένοι φάκελοι μπαίνουν όπως είναι (ήδη κρυπτογραφημένα).", x, y, w, 4)
		}) + 16*p.sc()
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Δίσκος", x, y, w) + p.gap()
			y += p.b.text("WD 1TB (E:) · NTFS · 702,4 GB ελεύθερα από 931,5 GB", dfBody, uiInk, x, y, w, alignLeft) + p.gap()
			y = p.pills([]pl{{"Επιλογή δίσκου…", 0}, {"Αλλαγή κωδικού…", 0}}, x, y, w, false) + p.gap()
			_, y = p.check("Θυμήσου το κλειδί για τα αυτόματα αντίγραφα", true, x, y, w)
			return y
		}) + 16*p.sc()
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Πότε", x, y, w) + p.gap()
			lw := p.b.tw(dfBody, "Πρόγραμμα") + 8*p.sc()
			p.b.text("Πρόγραμμα", dfBody, uiInk, x, y+(p.fieldH()-p.b.lh(dfBody))/2, lw, alignLeft)
			cw := math.Min(150*p.sc(), (w-lw-16*p.sc())/3)
			p.combo("Κάθε εβδομάδα", x+lw, y, cw)
			p.combo("Κυριακή", x+lw+cw+8*p.sc(), y, cw)
			y = p.combo("20:00", x+lw+2*cw+16*p.sc(), y, math.Min(90*p.sc(), cw)) + p.gap()
			lw = p.b.tw(dfBody, "Όταν συνδέεις τον δίσκο, το Zzip") + 8*p.sc()
			if lw+180*p.sc() > w {
				y += p.b.text("Όταν συνδέεις τον δίσκο, το Zzip", dfBody, uiInk, x, y, w, alignLeft) + 4*p.sc()
				y = p.combo("με ρωτά πρώτα", x, y, math.Min(260*p.sc(), w)) + p.gap()
			} else {
				p.b.text("Όταν συνδέεις τον δίσκο, το Zzip", dfBody, uiInk, x, y+(p.fieldH()-p.b.lh(dfBody))/2, lw, alignLeft)
				y = p.combo("με ρωτά πρώτα", x+lw, y, math.Min(260*p.sc(), w-lw)) + p.gap()
			}
			y += p.b.text("Κρατά 7 ημερήσια · 4 εβδομαδιαία · 12 μηνιαία αντίγραφα", dfBody, uiInk, x, y, w, alignLeft) + p.gap()
			y = p.pills([]pl{{"Δοκιμή αυτόματου αντιγράφου", 0}}, x, y, w, false) + p.gap()
			return p.muted("Επόμενο: Κυριακή 20:00 (αν ο δίσκος δεν είναι συνδεδεμένος, μόλις τον συνδέσεις).", x, y, w, 2)
		}) + 16*p.sc()
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Αντίγραφα στον δίσκο", x, y, w) + p.gap()
			var rows [][]string
			for _, s := range bkPreviewSnaps() {
				rows = append(rows, backupSnapRow(s))
			}
			y = p.table([]string{"Ημερομηνία", "Αρχεία", "Μέγεθος", "Νέα"}, []float64{150, 90, 100, 90}, rows, x, y, w, 210*p.sc()) + p.gap()
			y = p.muted(fmt.Sprintf("%d αντίγραφα · διπλό κλικ για επαναφορά", len(rows)), x, y, w, 1) + p.gap()
			return p.pills([]pl{{"Ανανέωση λίστας", 0}, {"Επαναφορά από το επιλεγμένο…", 0}}, x, y, w, false)
		}) + 16*p.sc()
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Έλεγχος αντιγράφου", x, y, w) + p.gap()
			y += p.b.text("Τελευταίος έλεγχος 13 Νοε: όλα εντάξει.", dfBody, uiInk, x, y, w, alignLeft) + p.gap()
			return p.pills([]pl{{"Γρήγορος έλεγχος", 0}, {"Πλήρης έλεγχος (διαβάζει τα πάντα)", 0}, {"Καθαρισμός παλιών", 0}}, x, y, w, false)
		}) + 16*p.sc()
		return p.card(y, func(x, y, w float64) float64 {
			return p.muted(backupHonest, x, y, w, 30)
		})
	}}
}

func bkViews() map[string]backupView {
	st := bkPreviewState()
	old := st
	old.LastOK = previewNow.AddDate(0, 0, -34)
	amber := st
	amber.LastOK = previewNow.AddDate(0, 0, -16)
	bad := st
	bad.CheckBad = 3
	return map[string]backupView{
		"":       {Now: previewNow, Configured: true, Connected: true, DiskName: "WD 1TB (E:)", State: st},
		"-new":   {Now: previewNow},
		"-old":   {Now: previewNow, Configured: true, State: old},
		"-amber": {Now: previewNow, Configured: true, Connected: true, DiskName: "WD 1TB (E:)", State: amber},
		"-bad":   {Now: previewNow, Configured: true, Connected: true, DiskName: "WD 1TB (E:)", State: bad},
		"-run":   {Now: previewNow, Configured: true, Connected: true, DiskName: "WD 1TB (E:)", Running: true, State: st},
	}
}

func TestPreviewBackup(t *testing.T) {
	m := newTextMeasure()
	views := bkViews()
	renderScene(t, screen(backupPageMock(views[""]), 1100, 1, m), m, "/tmp/screen-backup.png")
	renderScene(t, pageOnly(backupPageMock(views[""]), 586, 1, m), m, "/tmp/page-backup.png")
	renderScene(t, pageOnly(backupPageMock(views[""]), 586, 1.75, m), m, "/tmp/page-backup-175.png")
	// the heroes of every state, one under the other
	s := window("Αντίγραφα ασφαλείας — καταστάσεις", 640, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		for _, k := range []string{"", "-amber", "-old", "-bad", "-run", "-new"} {
			y = p.card(y, func(x, y, w float64) float64 {
				h := uiHeroScene(backupHero(views[k]), int(w), 1, 1, m)
				p.embed(h, x, y)
				return y + float64(h.H)
			}) + 12
		}
		return y - 12
	})
	renderScene(t, s, m, "/tmp/screen-backup-states.png")

	// the restore wizard
	s = window("Επαναφορά από αντίγραφο ασφαλείας", 760, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		x, w := p.x, p.w
		y = p.muted("Διάλεξε ημερομηνία, βρες τα αρχεία (διπλό κλικ ανοίγει φάκελο ή δείχνει το αρχείο στη μνήμη) και πάτα «Επαναφορά».", x, y, w, 2) + p.gap()
		lw := p.b.tw(dfBody, "Αντίγραφο της") + 8
		p.b.text("Αντίγραφο της", dfBody, uiInk, x, y+(p.fieldH()-p.b.lh(dfBody))/2, lw, alignLeft)
		snap := bkPreviewSnaps()[0]
		p.combo(backupSnapRow(snap)[0]+" · 48.213 αρχεία · 128,0 GB", x+lw, y, 360)
		y = p.field("Αναζήτηση ονόματος…", "", x+lw+368, y, w-lw-368) + p.gap()
		y = p.muted("Από ΜΑΡΙΑ-PC ("+snap.Time.Local().Format("02/01/2006 15:04")+") · 48.213 αρχεία · 128,0 GB", x, y, w, 1) + p.gap()
		bw := p.pill("↑ Πάνω", 0, btnState{}, x, y)
		p.b.text("Έγγραφα › Φορολογικά › 2025", dfSemi, uiInk, x+bw+8, y+(p.pillH()-p.b.lh(dfSemi))/2, w-bw-8, alignLeft)
		y += p.pillH() + p.gap()
		y = p.table([]string{"Όνομα", "Μέγεθος", "Τροποποίηση", "Διαδρομή"}, []float64{280, 90, 130, 200}, [][]string{
			{"📁 Αποδείξεις", "", "18/11/2026 10:02", "Φορολογικά/2025/Αποδείξεις"},
			{"Ε1 2025.pdf", "312,0 KB", "19/11/2026 10:30", "Φορολογικά/2025/Ε1 2025.pdf"},
			{"Εκκαθαριστικό.pdf", "220,0 KB", "14/11/2026 18:04", "Φορολογικά/2025/Εκκαθαριστικό.pdf"},
			{"ΕΝΦΙΑ.pdf", "96,0 KB", "02/09/2026 09:12", "Φορολογικά/2025/ΕΝΦΙΑ.pdf"},
			{"σημειώσεις λογίστριας.txt", "4,0 KB", "28/10/2026 21:14", "Φορολογικά/2025/σημειώσεις λογίστριας.txt"},
		}, x, y, w, 190) + p.gap()
		lw = p.b.tw(dfBody, "Πού") + 8
		p.b.text("Πού", dfBody, uiInk, x, y+(p.fieldH()-p.b.lh(dfBody))/2, lw, alignLeft)
		p.combo("Στην αρχική θέση", x+lw, y, 200)
		l2 := p.b.tw(dfBody, "Αν υπάρχει ήδη") + 8
		p.b.text("Αν υπάρχει ήδη", dfBody, uiInk, x+lw+216, y+(p.fieldH()-p.b.lh(dfBody))/2, l2, alignLeft)
		y = p.combo("Κράτα και τα δύο (2)", x+lw+216+l2, y, 210) + 12
		p.pill("Προβολή", 0, btnState{}, x, y)
		return p.pills([]pl{{"Επαναφορά επιλεγμένων…", rolePrimary}, {"Επαναφορά όλων…", 0}, {"Κλείσιμο", 0}}, x, y, w, true)
	})
	renderScene(t, s, m, "/tmp/screen-backup-restore.png")

	// the disk setup
	s = window("Δίσκος για τα αντίγραφα ασφαλείας", 580, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		x, w := p.x, p.w
		y = p.sec("Δίσκος", x, y, w) + p.gap()
		y = p.combo("WD 1TB (E:) · NTFS · 931,5 GB ελεύθερα", x, y, w) + p.gap()
		y = p.muted(fmt.Sprintf("Νέο κρυπτογραφημένο αντίγραφο στον φάκελο %s του δίσκου. Κωδικός τουλάχιστον %d χαρακτήρων· γράψ' τον στο κιτ ανάκτησης: χωρίς κωδικό και κιτ, τίποτα δεν ανακτάται.", core.BackupDirName, core.MinPasswordLen), x, y, w, 3) + p.gap()
		y = p.sec("Κωδικός", x, y, w) + p.gap()
		_, y = p.check("Ίδιος με τον κωδικό της συνεδρίας", false, x, y, w)
		y += p.gap()
		y = p.field("", "••••••••••••••••••••••••", x, y, w) + p.gap()
		y = p.field("", "••••••••••••••••••••••••", x, y, w) + p.gap()
		_, y = p.check("Ο υπολογιστής θυμάται το κλειδί (για τα αυτόματα αντίγραφα)", false, x, y, w)
		y += p.gap()
		y = p.muted("Ο κωδικός προστατεύει τον δίσκο αν χαθεί ή κλαπεί. Με τον κωδικό της συνεδρίας: αν τον αλλάξεις αργότερα, το αντίγραφο κρατά τον παλιό μέχρι να τον αλλάξεις κι εδώ.", x, y, w, 3) + p.gap()
		y = p.muted(bkNoBitLockerNote, x, y, w, 3) + 12
		return p.pills([]pl{{"Συνέχεια", rolePrimary}, {"Άκυρο", 0}}, x, y, w, true)
	})
	renderScene(t, s, m, "/tmp/screen-backup-setup.png")

	// «Αλλαγή κωδικού…»: what a change does not do
	s = window("Αλλαγή κωδικού αντιγράφου", 480, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		x, w := p.x, p.w
		for _, cue := range []string{"Ο τωρινός κωδικός", "Νέος κωδικός", "Ξανά ο νέος κωδικός"} {
			y = p.field(cue, "", x, y, w) + p.gap()
		}
		y = p.muted(bkChangePwNote, x, y, w, 8) + 12
		return p.pills([]pl{{"Αλλαγή", rolePrimary}, {"Άκυρο", 0}}, x, y, w, true)
	})
	renderScene(t, s, m, "/tmp/screen-backup-password.png")

	// the warnings: «remember» turned on without BitLocker, a disk not surely the chosen one
	for i, txt := range []string{bkRememberWarn, "Συνδέθηκε ο δίσκος WD 1TB (F:). Τελευταίο αντίγραφο: πριν 2 ημέρες.\n\nΝα γίνει αντίγραφο τώρα; Γράφεται μόνο ό,τι άλλαξε.\n\n" + bkConnectNotSureNote} {
		s = window(appName, 560, 1, m, uiWhite, func(p *mockPage, y float64) float64 {
			for _, para := range strings.Split(txt, "\n") {
				if para == "" {
					y += p.gap()
					continue
				}
				y += p.b.lines(para, dfBody, uiInk, p.x, y, p.w, 6, alignLeft)
			}
			return p.pills([]pl{{"Ναι", 0}, {"Όχι", rolePrimary}}, p.x, y+12, p.w, true)
		})
		renderScene(t, s, m, []string{"/tmp/screen-backup-remember.png", "/tmp/screen-backup-connect.png"}[i])
	}

	// the results: a backup, a check that found damage
	rep := core.BackupReport{LockedNames: []string{`C:\Users\Μαρία\Documents\Outlook\maria.pst`}}
	rep.Snapshot.Stats = core.BackupStats{Files: 48213, Bytes: 128 << 30, Unchanged: 48100, NewBytes: 412 << 20, Locked: 1, Placeholders: 37, DurationSec: 194}
	chk := core.BackupCheckReport{Full: true, Snapshots: 12, Chunks: 131072, Checked: 131072, Corrupt: 1, Missing: 1, AffectedTotal: 2,
		Affected: []core.BackupAffected{{Snapshot: previewNow.AddDate(0, 0, -2), Root: "Έγγραφα", Path: "Φορολογικά/2025/Ε1 2025.pdf", Problem: "αλλοιωμένο"},
			{Snapshot: previewNow.AddDate(0, 0, -9), Root: "Φωτογραφίες", Path: "2026/Νάξος/IMG_0412.jpg", Problem: "λείπει"}}}
	rolled := rep
	rolled.RolledBack = true
	for i, txt := range []string{backupSummary(rolled, "WD 1TB (E:)") + "\n\nΝα αποσυνδεθεί τώρα ο δίσκος με ασφάλεια; (Συνιστάται: ένα ransomware δεν φτάνει δίσκο που δεν είναι συνδεδεμένος.)", backupCheckSummary(chk, false)} {
		s = window(appName, 620, 1, m, uiWhite, func(p *mockPage, y float64) float64 {
			for _, para := range strings.Split(txt, "\n") {
				if para == "" {
					y += p.gap()
					continue
				}
				y += p.b.lines(para, dfBody, uiInk, p.x, y, p.w, 6, alignLeft)
			}
			y += 12
			if i == 0 {
				return p.pills([]pl{{"Ναι", rolePrimary}, {"Όχι", 0}}, p.x, y, p.w, true)
			}
			return p.pills([]pl{{"OK", rolePrimary}}, p.x, y, p.w, true)
		})
		renderScene(t, s, m, []string{"/tmp/screen-backup-done.png", "/tmp/screen-backup-check.png"}[i])
	}
}

// TestBackupPageFits: the page and every hero fit at the minimum width and at A+.
func TestBackupPageFits(t *testing.T) {
	m := newTextMeasure()
	for name, v := range bkViews() {
		for _, fs := range []float64{1, 1.3, 1.75} {
			sceneFits(t, fmt.Sprintf("backup%s fs=%.2f", name, fs), pageOnly(backupPageMock(v), 586, fs, m), m)
			for _, w := range []int{546, 900} {
				sceneFits(t, fmt.Sprintf("hero%s %d fs=%.2f", name, w, fs), uiHeroScene(backupHero(v), w, 1, fs, m), m)
			}
		}
	}
}
