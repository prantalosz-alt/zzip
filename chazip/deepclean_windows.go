package main

// «Βαθύς καθαρισμός…»: what on this PC can keep copies of deleted files, and the steps
// that limit it — user-level traces, optional administrator steps, journals and free
// space — ending with an honest report of what may still remain.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"
)

// privacyDiskKindTitle is core.PrivacyInfo's own title for the disk-type row, matched
// here, never shown: core speaks Greek across the package boundary.
const privacyDiskKindTitle = "Τύπος δίσκου"

// deepAdminOtherAccount is part of the message the elevated helper prints
// (deepclean_helper_windows.go); it is matched, not shown.
const deepAdminOtherAccount = "άλλος λογαριασμός διαχειριστή"

var procWerAddExcludedApplication = windows.NewLazySystemDLL("wer.dll").NewProc("WerAddExcludedApplication")

// startupPrivacy (when Zzip starts): crash reports never include Zzip's memory (it may
// hold decrypted data), and traces of copies opened in an earlier run are removed.
func startupPrivacy() {
	if exe := exePath(); exe != "" && procWerAddExcludedApplication.Find() == nil {
		p, _ := windows.UTF16PtrFromString(exe)
		procWerAddExcludedApplication.Call(uintptr(unsafe.Pointer(p)), 0) // FALSE: this user only
	}
	go scrubOpenTraces()
	go wipePendingAll() // printed recovery-kit PDFs left from an earlier run
}

// deepCleanHint: after originals were destroyed, a short note if they lived where
// Windows Search indexes them or a cloud app syncs them (copies may remain there).
func deepCleanHint(files []string, clouds []cloudTarget) string {
	home, _ := windows.KnownFolderPath(windows.FOLDERID_Profile, 0)
	home = strings.ToLower(filepath.Clean(home))
	for _, f := range files {
		if _, ok := insideCloud(f, clouds); ok {
			return "\n\n" + T("Τα αρχικά ήταν σε φάκελο cloud: το cloud κρατά παλιές εκδόσεις και κάδο στο web. Προτείνεται και «Βαθύς καθαρισμός» (καρτέλα «Έλεγχος & διαγραφή»).")
		}
		lf := strings.ToLower(filepath.Clean(f))
		if home == "" || home == "." || !strings.HasPrefix(lf, home+`\`) {
			continue
		}
		p, _ := windows.UTF16PtrFromString(filepath.Dir(f))
		if a, err := windows.GetFileAttributes(p); err == nil && a&windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED == 0 {
			return "\n\n" + T("Τα αρχικά ήταν σε φάκελο που ευρετηριάζει η Αναζήτηση των Windows: το ευρετήριο ίσως κρατά λέξεις και ονόματά τους. Προτείνεται «Βαθύς καθαρισμός» (καρτέλα «Έλεγχος & διαγραφή»).")
		}
	}
	return ""
}

// localVolumes: drive letters of local fixed and removable disks ("C:").
func localVolumes() []string {
	var out []string
	mask, _ := windows.GetLogicalDrives()
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		v := string(rune('A'+i)) + ":"
		p, _ := windows.UTF16PtrFromString(v + `\`)
		if t := windows.GetDriveType(p); t == windows.DRIVE_FIXED || t == windows.DRIVE_REMOVABLE {
			out = append(out, v)
		}
	}
	return out
}

func volumeFS(v string) string {
	root, _ := windows.UTF16PtrFromString(v + `\`)
	fs := make([]uint16, 64)
	if windows.GetVolumeInformation(root, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil {
		return ""
	}
	return windows.UTF16ToString(fs)
}

// volInfo is one local volume with its privacy report.
type volInfo struct {
	vol    string
	ssd    bool
	ntfs   bool
	report core.PrivacyInfo
}

func (v volInfo) label() string {
	kind := T("HDD/στικάκι")
	if v.ssd {
		kind = "SSD"
	}
	fs := volumeFS(v.vol)
	if fs == "" {
		fs = T("άγνωστο σύστημα αρχείων")
	}
	return Tf("%s  (%s, %s)", v.vol, kind, fs)
}

// deepClean is the «Βαθύς καθαρισμός…» wizard.
func (a *app) deepClean() {
	if !a.idle() {
		return
	}
	var vols []volInfo
	a.keepPw = true
	a.runThen(T("Έλεγχος των δίσκων…"), func(ctx context.Context, prog core.Progress) (string, error) {
		for _, v := range localVolumes() {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			r := core.PrivacyReport(v)
			vi := volInfo{vol: v, report: r, ntfs: strings.EqualFold(volumeFS(v), "NTFS")}
			for _, it := range r.Items {
				if it.Title == privacyDiskKindTitle && strings.HasPrefix(it.State, "SSD") {
					vi.ssd = true
				}
			}
			vols = append(vols, vi)
		}
		return quietPrefix + T("Ο έλεγχος των δίσκων τελείωσε."), nil
	}, func() { safely(func() { a.deepCleanReport(vols) }) })
}

// Step 1: the report.
func (a *app) deepCleanReport(vols []volInfo) {
	var b strings.Builder
	for _, v := range vols {
		b.WriteString(Tf("■ Δίσκος %s", v.label()) + "\r\n")
		for _, it := range v.report.Items {
			mark := "  •"
			if it.Risk {
				mark = "  ⚠"
			}
			fmt.Fprintf(&b, "%s %s: %s\r\n", mark, it.Title, it.State)
			if it.Advice != "" {
				fmt.Fprintf(&b, "      → %s\r\n", it.Advice)
			}
		}
		b.WriteString("\r\n")
	}
	var dlg *walk.Dialog
	var next, cancel *walk.PushButton
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         T("Zzip — βαθύς καθαρισμός · 1. Τι κρατά αντίγραφα σε αυτόν τον υπολογιστή"),
		DefaultButton: &next,
		CancelButton:  &cancel,
		MinSize:       Size{Width: 760, Height: 520},
		Layout:        VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: T("Τι μπορεί να κρατά αντίγραφα σβησμένων αρχείων"), Font: Font{Family: fontSemibold, PointSize: 12}},
			Label{Text: T("⚠ = κρατά αντίγραφα ή αδυνατίζει τη διαγραφή. Δεν έχει αλλάξει τίποτα ακόμα."), TextColor: gdiColor(cMuted)},
			TextEdit{Text: b.String(), ReadOnly: true, VScroll: true, MinSize: Size{Height: 360}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &next, Text: T("Συνέχεια…"), OnClicked: func() { dlg.Accept() }},
					PushButton{AssignTo: &cancel, Text: T("Κλείσιμο"), OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK {
		return
	}
	a.deepCleanOptions(vols)
}

// deepPlan is what the user chose in step 2–4.
type deepPlan struct {
	openTraces, windowsTraces, recycle bool
	admin                              core.DeepCleanAdmin
	free                               []volInfo             // journals + free space
	cert                               *core.WipeCertificate // shared by all the steps
}

// step records one step in the certificate.
func (p deepPlan) step(name, result, reason string, size int64) {
	if p.cert != nil {
		p.cert.Add(core.CertItem{Name: name, Size: size, Result: result, Reason: reason})
	}
}

// Steps 2–4: the choices. The administrator steps and the free space start unticked.
func (a *app) deepCleanOptions(vols []volInfo) {
	muted := gdiColor(cMuted)
	var dlg *walk.Dialog
	var start, cancel *walk.PushButton
	var cOpen, cWin, cRecycle, cShadows, cUSN, cHiber, cPF, cTrim, cFree *walk.CheckBox
	volChecks := make([]*walk.CheckBox, len(vols))
	row := func(cb **walk.CheckBox, text, note string, on bool) []Widget {
		return []Widget{
			CheckBox{AssignTo: cb, Alignment: AlignHNearVCenter, Text: text, Checked: on},
			Label{Text: note, TextColor: muted},
		}
	}
	section := Font{Family: fontSemibold, PointSize: 11}
	var grid []Widget
	add := func(w ...Widget) { grid = append(grid, w...) }
	add(Label{Text: T("2. Χωρίς δικαιώματα διαχειριστή"), Font: section, ColumnSpan: 2})
	add(row(&cOpen, T("Ίχνη ανοιγμένων και κλειδωμένων αρχείων"), T("πρόσφατα, λίστες, Office, υπολείμματα"), true)...)
	add(row(&cWin, T("Ίχνη των Windows"), T("προσωρινά, αντίγραφα Office, πρόχειρο"), true)...)
	add(row(&cRecycle, T("Και άδειασμα του Κάδου ανακύκλωσης"), T("ό,τι είναι στον Κάδο σβήνεται οριστικά"), false)...)
	add(Label{Text: T("3. Ως διαχειριστής (θα ζητηθεί άδεια) · στους δίσκους που τσεκάρεις παρακάτω"), Font: section, ColumnSpan: 2})
	add(row(&cShadows, T("Σβήσιμο σημείων επαναφοράς"), T("χάνονται οι «Προηγούμενες εκδόσεις» και τα σημεία επαναφοράς"), false)...)
	add(row(&cUSN, T("Διαγραφή ημερολογίου αλλαγών (USN)"), T("κρατά ονόματα πρόσφατων αρχείων· τα Windows το ξαναφτιάχνουν"), false)...)
	add(row(&cHiber, T("Απενεργοποίηση αδρανοποίησης"), T("σβήνει το hiberfil.sys, αντίγραφο της μνήμης"), false)...)
	add(row(&cPF, T("Άδειασμα σελιδοποίησης σε κάθε τερματισμό"), T("ο τερματισμός αργεί λίγο"), false)...)
	add(row(&cTrim, T("Retrim (μόνο SSD)"), T("λέει στον SSD ποια μπλοκ είναι ελεύθερα"), false)...)
	add(Label{Text: T("4. Δίσκοι"), Font: section, ColumnSpan: 2})
	for i, v := range vols {
		add(CheckBox{AssignTo: &volChecks[i], Alignment: AlignHNearVCenter, Text: v.label(), ColumnSpan: 2})
	}
	add(row(&cFree, T("Ημερολόγια και ελεύθερος χώρος"), T("στους δίσκους που τσεκάρεις· κρατά ώρες"), false)...)
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:        T("Zzip — βαθύς καθαρισμός · 2–4. Τι να γίνει"),
		CancelButton: &cancel,
		MinSize:      Size{Width: 760},
		Layout:       VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 8},
		Children: []Widget{
			Composite{Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 6}, Children: grid},
			TextLabel{Text: Tf("Ο ελεύθερος χώρος γράφεται με τη μέθοδο %s, %s, μαζί με τις ελεύθερες εγγραφές MFT (ονόματα, μικρά αρχεία) και τα ημερολόγια του NTFS. Σε SSD ένα πέρασμα θα αρκούσε, αλλά κρατιέται η μέθοδος που διάλεξες.", methodLine(), verifyLine()), TextColor: muted, MinSize: Size{Width: 700}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &start, Text: T("Έναρξη…"), OnClicked: func() { dlg.Accept() }},
					PushButton{AssignTo: &cancel, Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK {
		return
	}
	p := deepPlan{openTraces: cOpen.Checked(), windowsTraces: cWin.Checked(), recycle: cRecycle.Checked()}
	p.admin = core.DeepCleanAdmin{DeleteShadows: cShadows.Checked(), DeleteUSN: cUSN.Checked(),
		HibernateOff: cHiber.Checked(), ClearPagefile: cPF.Checked(), Retrim: cTrim.Checked()}
	var chosen []volInfo
	for i, cb := range volChecks {
		if cb.Checked() {
			chosen = append(chosen, vols[i])
			p.admin.Volumes = append(p.admin.Volumes, vols[i].vol)
		}
	}
	perVol := p.admin.DeleteShadows || p.admin.DeleteUSN || p.admin.Retrim || cFree.Checked()
	if perVol && len(chosen) == 0 {
		a.warn(T("Τσέκαρε στο βήμα 4 σε ποιους δίσκους να γίνουν τα βήματα που αφορούν δίσκο."))
		return
	}
	if !p.admin.DeleteShadows && !p.admin.DeleteUSN && !p.admin.Retrim {
		p.admin.Volumes = nil
	}
	if cFree.Checked() {
		p.free = chosen
	}
	// the question (default No)
	var lines []string
	if p.openTraces {
		lines = append(lines, "• "+T("Ίχνη ανοιγμένων και κλειδωμένων αρχείων"))
	}
	if p.windowsTraces {
		var names []string
		for _, c := range core.DefaultTraces() {
			names = append(names, c.Name)
		}
		lines = append(lines, "• "+Tf("Ίχνη των Windows: %s (όχι οι καρτέλες του Σημειωματαρίου ούτε η προσωρινή μνήμη αρχείων του Office: αυτά μόνο από τον «Καθαρισμό ιχνών των Windows…»)", strings.Join(names, ", ")))
	}
	if p.recycle {
		lines = append(lines, "• "+T("Άδειασμα του Κάδου ανακύκλωσης"))
	}
	if p.admin.DeleteShadows {
		lines = append(lines, "• "+T("Σβήσιμο σημείων επαναφοράς (χάνονται οι «Προηγούμενες εκδόσεις»)"))
	}
	if p.admin.DeleteUSN {
		lines = append(lines, "• "+T("Διαγραφή ημερολογίου αλλαγών (USN)"))
	}
	if p.admin.HibernateOff {
		lines = append(lines, "• "+T("Απενεργοποίηση αδρανοποίησης"))
	}
	if p.admin.ClearPagefile {
		lines = append(lines, "• "+T("Άδειασμα σελιδοποίησης σε κάθε τερματισμό"))
	}
	if p.admin.Retrim {
		lines = append(lines, "• Retrim")
	}
	for _, v := range p.free {
		lines = append(lines, "• "+Tf("Ημερολόγια και ελεύθερος χώρος του %s", v.vol))
	}
	if len(lines) == 0 {
		return
	}
	if len(p.admin.Volumes) > 0 {
		lines = append(lines, "", Tf("Δίσκοι για τα βήματα διαχειριστή: %s", strings.Join(p.admin.Volumes, ", ")))
	}
	if walk.MsgBox(a.mw, appName, Tf("Θα γίνουν, με αυτή τη σειρά:\n\n%s\n\nΌσα σβηστούν δεν επαναφέρονται. Μπορείς να σταματήσεις με «Ακύρωση» (ένα βήμα διαχειριστή που έχει ξεκινήσει τελειώνει πρώτα).\n\nΣυνέχεια;", strings.Join(lines, "\n")),
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	p.cert = newCert(core.CertDeepClean, core.Method)
	a.deepRunUser(p, nil)
}

// Step 2 (user level). Each step is one job; the next one starts when it ends.
func (a *app) deepRunUser(p deepPlan, rep []string) {
	if !p.openTraces && !p.windowsTraces && !p.recycle {
		a.deepRunAdmin(p, rep)
		return
	}
	if !a.idle() {
		return
	}
	stopped := false
	a.keepPw = true
	a.runThen(T("Βαθύς καθαρισμός: ίχνη και υπολείμματα…"), func(ctx context.Context, prog core.Progress) (string, error) {
		if p.openTraces {
			n, err := func() (int, error) { scrubMu.Lock(); defer scrubMu.Unlock(); return core.ScrubOpenTraces(openRoot()) }()
			if err != nil {
				rep = append(rep, Tf("Ίχνη ανοιγμένων αρχείων: %s", errText(err)))
				p.step(T("Ίχνη ανοιγμένων αρχείων"), core.ResFailed, errText(err), 0)
			} else {
				rep = append(rep, Tn(n, "Ίχνη ανοιγμένων αρχείων: σβήστηκε %d στοιχείο.", "Ίχνη ανοιγμένων αρχείων: σβήστηκαν %d στοιχεία."))
				p.step(T("Ίχνη ανοιγμένων αρχείων"), core.ResDone, Tn(n, "σβήστηκε %d στοιχείο", "σβήστηκαν %d στοιχεία"), 0)
			}
			found, err := core.ScanLeftovers(ctx, nil, nil)
			if err == nil {
				dashLeftoversFound(len(found))
			}
			if errors.Is(err, context.Canceled) {
				stopped = true
				return quietPrefix + T("Σταμάτησε με «Ακύρωση»."), nil
			}
			var sure []core.Leftover
			for _, l := range found {
				if l.Default { // only the surest finds, as the leftovers dialog pre-ticks
					sure = append(sure, l)
				}
			}
			if err == nil && len(sure) > 0 {
				res, cerr := core.CleanLeftovers(ctx, sure, prog)
				rep = append(rep, Tf("Υπολείμματα κλειδωμένων αρχείων: σβήστηκαν %d, παραλείφθηκαν %d.", res.Cleaned, len(res.Skipped)))
				p.step(T("Υπολείμματα κλειδωμένων αρχείων"), core.ResDone, Tf("σβήστηκαν %d, παραλείφθηκαν %d, χωρίς αντικατάσταση %d", res.Cleaned, len(res.Skipped), res.DeletedOnly), 0)
				if errors.Is(cerr, context.Canceled) {
					stopped = true
					return quietPrefix + T("Σταμάτησε με «Ακύρωση»."), nil
				}
			} else if err != nil {
				rep = append(rep, Tf("Υπολείμματα κλειδωμένων αρχείων: ο έλεγχος απέτυχε (%s).", errText(err)))
			} else {
				rep = append(rep, T("Υπολείμματα κλειδωμένων αρχείων: δεν βρέθηκαν σίγουρα υπολείμματα (τα αμφίβολα θέλουν έλεγχο στο «Υπολείμματα κλειδωμένων αρχείων…»)."))
			}
		}
		if p.windowsTraces || p.recycle {
			cats, err := core.ScanTraces(ctx)
			if errors.Is(err, context.Canceled) {
				stopped = true
				return quietPrefix + T("Σταμάτησε με «Ακύρωση»."), nil
			}
			if err != nil {
				return "", err
			}
			var ids []string
			for _, c := range cats {
				switch {
				case c.ID == tracePagefile:
				case c.ID == "recycle":
					if p.recycle {
						ids = append(ids, c.ID)
					}
				case p.windowsTraces && c.Default: // only the pre-checked ones (never e.g. Notepad's tabs)
					ids = append(ids, c.ID)
				}
			}
			res, err := cleanTraces(ctx, ids, prog)
			rep = append(rep, Tf("Ίχνη των Windows: καθαρίστηκαν %d, παραλείφθηκαν %d (σε χρήση ή χωρίς άδεια).", res.Cleaned, len(res.Skipped)))
			name := T("Ίχνη των Windows")
			if !p.windowsTraces {
				name = T("Άδειασμα του Κάδου ανακύκλωσης")
			} else if p.recycle {
				name = T("Ίχνη των Windows και Κάδος ανακύκλωσης")
			}
			p.step(name, core.ResDone, Tf("καθαρίστηκαν %d, παραλείφθηκαν %d, χωρίς αντικατάσταση %d", res.Cleaned, len(res.Skipped), res.DeletedOnly), 0)
			if res.DeletedOnly > 0 {
				rep = append(rep, Tf("  Διαγράφηκαν χωρίς αντικατάσταση (συνδεδεμένα, συμπιεσμένα ή αρχεία cloud): %d", res.DeletedOnly))
			}
			if errors.Is(err, context.Canceled) {
				stopped = true
				return quietPrefix + T("Σταμάτησε με «Ακύρωση»."), nil
			}
		}
		return quietPrefix + T("Βαθύς καθαρισμός: τα ίχνη τελείωσαν."), nil
	}, func() {
		if stopped {
			a.deepReport(append(rep, T("Σταμάτησε με «Ακύρωση».")), p, true)
			return
		}
		a.deepRunAdmin(p, rep)
	})
}

// Step 3 (administrator, UAC), followed like a disk wipe.
func (a *app) deepRunAdmin(p deepPlan, rep []string) {
	o := p.admin
	if len(o.Volumes) == 0 && !o.HibernateOff && !o.ClearPagefile {
		a.deepRunFree(p, rep)
		return
	}
	if !a.idle() {
		return
	}
	run, err := startDeepCleanElevated(o)
	if err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			rep = append(rep, T("Βήματα διαχειριστή: δεν δόθηκε άδεια· δεν έγιναν."))
			p.step(T("Βήματα διαχειριστή"), core.ResSkipped, T("δεν δόθηκε άδεια διαχειριστή"), 0)
		} else {
			rep = append(rep, Tf("Βήματα διαχειριστή: δεν ξεκίνησαν (%s).", errText(err)))
			p.step(T("Βήματα διαχειριστή"), core.ResFailed, errText(err), 0)
		}
		a.deepRunFree(p, rep)
		return
	}
	stopped := false
	a.keepPw = true
	a.runThen(T("Βαθύς καθαρισμός: βήματα διαχειριστή…"), func(ctx context.Context, prog core.Progress) (string, error) {
		defer run.Close()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		cancelled := ctx.Done()
		for {
			select {
			case <-cancelled:
				cancelled = nil
				run.Stop()
				continue
			case <-tick.C:
			}
			done, total, state, errMsg, finished := run.Poll()
			if total > 0 {
				prog(done, total)
			}
			if !finished {
				continue
			}
			steps := adminSteps(o)
			switch {
			case state == "done":
				rep = append(rep, T("Βήματα διαχειριστή: έγιναν όλα."))
				p.step(Tf("Βήματα διαχειριστή: %s", steps), core.ResDone, "", 0)
			case state == "stopped":
				stopped = true
				rep = append(rep, Tf("Βήματα διαχειριστή: σταμάτησαν με «Ακύρωση» (έγιναν %d από %d).", done, total))
				p.step(Tf("Βήματα διαχειριστή: %s", steps), core.ResSkipped, Tf("σταμάτησαν με «Ακύρωση» (έγιναν %d από %d)", done, total), 0)
			case strings.Contains(errMsg, deepAdminOtherAccount):
				rep = append(rep, T("Βήματα διαχειριστή: τα Windows ζήτησαν άλλον λογαριασμό διαχειριστή· γίνονται μόνο όταν είσαι συνδεδεμένος με λογαριασμό διαχειριστή. Δεν έγινε τίποτα."))
				p.step(Tf("Βήματα διαχειριστή: %s", steps), core.ResSkipped, T("άλλος λογαριασμός διαχειριστή: δεν έγινε τίποτα"), 0)
			default:
				rep = append(rep, Tf("Βήματα διαχειριστή: κάποια απέτυχαν: %s", errMsg))
				p.step(Tf("Βήματα διαχειριστή: %s", steps), core.ResFailed, errMsg, 0)
			}
			return quietPrefix + T("Βαθύς καθαρισμός: τα βήματα διαχειριστή τελείωσαν."), nil
		}
	}, func() {
		if stopped {
			a.deepReport(rep, p, true)
			return
		}
		a.deepRunFree(p, rep)
	})
}

// Step 4: journals and free space, one volume after the other.
func (a *app) deepRunFree(p deepPlan, rep []string) {
	if len(p.free) == 0 {
		a.deepReport(rep, p, false)
		return
	}
	if !a.idle() {
		return
	}
	v := p.free[0]
	rest := p
	rest.free = p.free[1:]
	dir := v.vol + `\`
	if strings.EqualFold(v.vol, os.Getenv("SystemDrive")) { // the root of C: needs administrator
		dir = filepath.Join(os.Getenv("LOCALAPPDATA"), "Zzip")
		os.MkdirAll(dir, 0o700)
	}
	method := core.Method
	stopped := false
	a.keepPw = true
	a.runThen(Tf("Βαθύς καθαρισμός: ημερολόγια και ελεύθερος χώρος του %s…", v.vol), func(ctx context.Context, prog core.Progress) (string, error) {
		r, err := core.WipeFreeSpaceOpts(ctx, dir, prog, core.FreeSpaceOptions{MFT: v.ntfs, Churn: v.ntfs, NoCaps: true})
		switch {
		case errors.Is(err, context.Canceled):
			stopped = true
			rep = append(rep, Tf("Ελεύθερος χώρος του %s: σταμάτησε με «Ακύρωση»· τα αρχεία γεμίσματος σβήστηκαν.", v.vol))
			p.step(Tf("Ημερολόγια και ελεύθερος χώρος του %s", v.vol), core.ResSkipped, T("σταμάτησε με «Ακύρωση» πριν τελειώσει"), 0)
		case err != nil:
			rep = append(rep, Tf("Ελεύθερος χώρος του %s: απέτυχε (%s).", v.vol, errText(err)))
			p.step(Tf("Ημερολόγια και ελεύθερος χώρος του %s", v.vol), core.ResFailed, errText(err), 0)
		default:
			line := Tf("Ελεύθερος χώρος του %s: %s GB γράφτηκαν από πάνω (μέθοδος «%s», %s)", v.vol, decGR(float64(r.Bytes)/1e9), method.Name(), verifiedLine())
			if v.ntfs {
				line += Tn(r.MFTFiles, ", μαζί με %d ελεύθερη εγγραφή MFT και τα ημερολόγια", ", μαζί με %d ελεύθερες εγγραφές MFT και τα ημερολόγια")
				if r.MFTPartial {
					line += T(" (το MFT δεν καλύφθηκε ολόκληρο)")
				}
			}
			rep = append(rep, line+".")
			reason := ""
			if v.ntfs {
				reason = Tn(r.MFTFiles, "μαζί με %d ελεύθερη εγγραφή MFT και τα ημερολόγια του NTFS", "μαζί με %d ελεύθερες εγγραφές MFT και τα ημερολόγια του NTFS")
				if r.MFTPartial {
					reason += T(" (το MFT δεν καλύφθηκε ολόκληρο)")
				}
			}
			p.step(Tf("Ημερολόγια και ελεύθερος χώρος του %s", v.vol), core.ResDone, reason, r.Bytes)
		}
		return quietPrefix + Tf("Ο ελεύθερος χώρος του %s τελείωσε.", v.vol), nil
	}, func() {
		if stopped {
			a.deepReport(rep, rest, true)
			return
		}
		a.deepRunFree(rest, rep)
	})
}

// Step 5: what was done, and honestly what may remain.
func (a *app) deepReport(rep []string, p deepPlan, stopped bool) {
	var b strings.Builder
	b.WriteString(T("Τι έγινε:") + "\r\n")
	for _, l := range rep {
		b.WriteString("  " + l + "\r\n")
	}
	b.WriteString("\r\n" + T("Τι μπορεί να έχει μείνει (το Zzip δεν το φτάνει):") + "\r\n")
	for _, l := range []string{
		T("Αντίγραφα στο cloud (OneDrive, Google Drive, Dropbox): παλιές εκδόσεις και κάδος στο web. Σβήσ' τα από τη σελίδα του cloud."),
		T("Αντίγραφα ασφαλείας (Ιστορικό αρχείων, εξωτερικοί δίσκοι, backup εταιρείας)."),
		T("Εφεδρική μνήμη SSD και στικακιών: η αντικατάσταση δεν φτάνει με βεβαιότητα σε όλα τα κελιά. Η προστασία εκεί είναι το BitLocker."),
		T("Αντίγραφα που έστειλες αλλού (email, μηνύματα, συνημμένα)."),
	} {
		b.WriteString("  • " + l + "\r\n")
	}
	if !p.admin.DeleteShadows {
		b.WriteString("  • " + T("Σημεία επαναφοράς / «Προηγούμενες εκδόσεις»: δεν σβήστηκαν σε αυτή την εκτέλεση.") + "\r\n")
	}
	if len(p.free) > 0 && stopped {
		b.WriteString("  • " + T("Ο ελεύθερος χώρος δεν καλύφθηκε σε όλους τους δίσκους που διάλεξες.") + "\r\n")
	}
	title := T("Ο βαθύς καθαρισμός τελείωσε")
	if stopped {
		title = T("Ο βαθύς καθαρισμός σταμάτησε")
	}
	if hint := keepCertUI(p.cert, stopped); hint != "" {
		b.WriteString(strings.ReplaceAll(hint, "\n", "\r\n"))
	}
	a.setStatus(Tf("%s.", title))
	var dlg *walk.Dialog
	var ok *walk.PushButton
	Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         T("Zzip — βαθύς καθαρισμός · 5. Αναφορά"),
		DefaultButton: &ok,
		CancelButton:  &ok,
		MinSize:       Size{Width: 760, Height: 480},
		Layout:        VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: title, Font: Font{Family: fontSemibold, PointSize: 12}},
			TextEdit{Text: b.String(), ReadOnly: true, VScroll: true, MinSize: Size{Height: 340}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &ok, Text: T("Κλείσιμο"), OnClicked: func() { dlg.Accept() }},
				},
			},
		},
	}.Run(a.mw)
}

// adminSteps names the administrator steps of a plan, for the certificate.
func adminSteps(o core.DeepCleanAdmin) string {
	var l []string
	if o.DeleteShadows {
		l = append(l, T("σημεία επαναφοράς"))
	}
	if o.DeleteUSN {
		l = append(l, T("ημερολόγιο αλλαγών (USN)"))
	}
	if o.HibernateOff {
		l = append(l, T("αδρανοποίηση"))
	}
	if o.ClearPagefile {
		l = append(l, T("σελιδοποίηση σε κάθε τερματισμό"))
	}
	if o.Retrim {
		l = append(l, "retrim")
	}
	s := strings.Join(l, ", ")
	if len(o.Volumes) > 0 {
		s += " (" + strings.Join(o.Volumes, ", ") + ")"
	}
	return s
}
