package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// scanPage is the «Έλεγχος & διαγραφή» page: unencrypted Word/Excel/PDF files on this
// PC (white card), and the «Οριστική διαγραφή» card below it (wipeui_windows.go).
func (a *app) scanPage(section Font, muted walk.Color) Composite {
	return Composite{
		AssignTo: &a.pageScan,
		Visible:  false,
		Layout:   VBox{MarginsZero: true},
		// scrolls at large font sizes (A+); the page fills the free height of the window
		Children: []Widget{ScrollView{
			HorizontalFixed: true,
			Background:      bgBrush{Color: gdiColor(cBg)},
			Layout:          VBox{MarginsZero: true, Spacing: 10},
			Children: []Widget{Composite{
				Background: bgBrush{Color: gdiColor(cCard)},
				Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
				Children: []Widget{
					Label{AssignTo: &a.scanLbl, Text: T("Έλεγχος για ακρυπτογράφητα Word, Excel, PDF, κείμενα και φωτογραφίες…"), Font: section, MinSize: Size{Width: 560}},
					TextLabel{Text: T("Έγγραφα, Επιφάνεια εργασίας, Λήψεις και φάκελοι cloud. Κάθε αρχείο κλειδώνεται δίπλα του ως «όνομα.pdf.zzip»."), TextColor: muted, MinSize: Size{Width: 500}},
					Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
						CheckBox{Text: T("Φωτογραφίες"), Checked: settingOn("ScanPhotos", true), OnCheckedChanged: func() { boolSetting("ScanPhotos", !settingOn("ScanPhotos", true)) }},
						CheckBox{Text: T("Βίντεο"), Checked: settingOn("ScanVideos", false), OnCheckedChanged: func() { boolSetting("ScanVideos", !settingOn("ScanVideos", false)) }},
						HSpacer{},
					}},
					ListBox{AssignTo: &a.lbScan, MultiSelection: true, MinSize: Size{Height: 90},
						OnItemActivated: func() {
							if i := a.lbScan.CurrentIndex(); i >= 0 && i < len(a.findings) {
								exec.Command(explorerExe(), "/select,", a.findings[i].Path).Start()
							}
						}},
					pillRow(
						PushButton{Text: T("Επιλογή όλων"), OnClicked: func() {
							all := make([]int, len(a.findings))
							for i := range all {
								all[i] = i
							}
							a.lbScan.SetSelectedIndexes(all)
						}},
						PushButton{Text: T("Να μην ξαναρωτήσεις"), OnClicked: a.ignoreSelected},
						PushButton{Text: T("Σάρωση τώρα"), OnClicked: func() { a.startScan(true) }},
						PushButton{Text: T("Φάκελος / στικάκι…"), OnClicked: a.lockWholeFolder},
						PushButton{Text: T("Στις κλειδωμένες Φωτογραφίες"), OnClicked: func() {
							var p []string
							for _, f := range a.selectedFindings() {
								p = append(p, f.Path)
							}
							if len(p) > 0 {
								a.lfImportFindings(p)
							}
						}},
					),
					secLabel(T("Κωδικός για το κλείδωμα (ίδιος για όλα τα επιλεγμένα)")),
					Composite{
						Layout: HBox{MarginsZero: true},
						Children: []Widget{
							LineEdit{AssignTo: &a.pwS, PasswordMode: true, CueBanner: T("Τουλάχιστον 20 χαρακτήρες")},
							PushButton{Text: T("Ίδιος με «Κλείδωμα»"), OnClicked: func() { a.pwS.SetText(a.pw1.Text()) }},
						},
					},
					CheckBox{Alignment: AlignHNearVCenter, AssignTo: &a.chkDelete, Text: T("Διαγραφή των ξεκλείδωτων πρωτοτύπων αφού επαληθευτεί το κλείδωμα"), Checked: true},
					Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
						primary(PushButton{Text: T("Κλείδωμα επιλεγμένων"), OnClicked: a.lockFindings}),
						PushButton{Text: T("🔓 Κλείδωμα με τον κωδικό της συνεδρίας"), OnClicked: a.lockFindingsSession},
					}},
				},
			}, a.wipeCard(section, muted)},
		}},
	}
}

func (a *app) showFindings() {
	items := make([]string, len(a.findings))
	for i, f := range a.findings {
		items[i] = fmt.Sprintf("[%s]  %s   (%s, %s)", f.Kind, displayPath(f.Path), human(f.Size), f.Mod.Format("02/01/2006"))
	}
	a.lbScan.SetModel(items)
	switch {
	case a.scanning && a.folderRoot == "", a.listingFolder:
		a.scanLbl.SetText(T("Γίνεται έλεγχος…"))
	case a.folderRoot != "":
		a.scanLbl.SetText(Tf("%s στο %s (όχι ο «Έλεγχος»: «Σάρωση τώρα» τον ξαναδείχνει)",
			Tn(len(a.findings), "%d ακλείδωτο αρχείο", "%d ακλείδωτα αρχεία"), displayPath(a.folderRoot)))
	case len(a.findings) == 0:
		a.scanLbl.SetText(T("Δεν βρέθηκαν ακρυπτογράφητα Word, Excel, PDF ή κείμενα."))
	default:
		a.scanLbl.SetText(Tn(len(a.findings), "%d αρχείο ΧΩΡΙΣ κρυπτογράφηση", "%d αρχεία ΧΩΡΙΣ κρυπτογράφηση"))
	}
}

// startScan scans in the background. interactive=true means the user asked for it.
func (a *app) startScan(interactive bool) {
	if a.scanning {
		return
	}
	a.scanning = true
	a.showFindings()
	roots := defaultScanRoots(os.Getenv, a.clouds)
	ign := loadIgnore(ignorePath(os.Getenv))
	safeGoRecover("scan", func() { a.mw.Synchronize(func() { a.scanning = false }) }, func() {
		found := scanRootsOpt(roots, ign, func() bool { return a.mw.IsDisposed() }, scanOptions{Docs: true, Photos: settingOn("ScanPhotos", true), Videos: settingOn("ScanVideos", false)})
		a.mw.Synchronize(func() {
			a.scanning = false
			newOnes := 0
			for _, f := range found {
				k := strings.ToLower(f.Path)
				if !a.notified[k] {
					a.notified[k] = true
					newOnes++
				}
			}
			first := !a.scannedOnce
			a.scannedOnce = true
			a.scanFindings = found
			if a.folderRoot == "" || interactive { // a folder's listing stays until the user asks for the scan
				a.folderRoot, a.findings = "", found
			}
			dashScanFinished(found, a.clouds) // counts per kind and folder category only
			a.showFindings()
			if len(found) == 0 {
				return
			}
			switch {
			case interactive:
				a.showPage(3)
			case first && a.mw.Visible():
				msg := Tf("%s\n\nΘέλεις να τα δεις τώρα για να τα κλειδώσεις;",
					Tn(len(found), "Βρέθηκε %d αρχείο (Word, Excel, PDF, κείμενα, φωτογραφίες) στον δίσκο ΧΩΡΙΣ κρυπτογράφηση.",
						"Βρέθηκαν %d αρχεία (Word, Excel, PDF, κείμενα, φωτογραφίες) στον δίσκο ΧΩΡΙΣ κρυπτογράφηση."))
				if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning) == walk.DlgCmdYes {
					a.showPage(3)
				}
			case newOnes > 0:
				a.notifyNew(newOnes)
			}
		})
	})
}

func (a *app) notifyNew(n int) {
	a.flash.set(1)
	msg := Tn(n, "Βρέθηκε %d νέο αρχείο χωρίς κρυπτογράφηση", "Βρέθηκαν %d νέα αρχεία χωρίς κρυπτογράφηση")
	a.setStatus(Tf("%s · δες την καρτέλα «Έλεγχος & διαγραφή».", msg))
	if a.tray != nil {
		a.tray.ShowWarning(appName, Tf("%s. Πάτα για προβολή.", msg))
	}
}

func (a *app) selectedFindings() []finding {
	var out []finding
	for _, i := range a.lbScan.SelectedIndexes() {
		if i >= 0 && i < len(a.findings) {
			out = append(out, a.findings[i])
		}
	}
	return out
}

func (a *app) ignoreSelected() {
	sel := a.selectedFindings()
	if len(sel) == 0 {
		return
	}
	paths := make([]string, len(sel))
	for i, f := range sel {
		paths[i] = f.Path
	}
	if err := addIgnore(ignorePath(os.Getenv), paths); err != nil {
		a.fail(err)
		return
	}
	a.dropFindings(paths)
	a.setStatus(Tn(len(paths), "%d αρχείο δεν θα ξαναεμφανιστεί.", "%d αρχεία δεν θα ξαναεμφανιστούν."))
}

func (a *app) dropFindings(paths []string) {
	gone := map[string]bool{}
	for _, p := range paths {
		gone[strings.ToLower(p)] = true
	}
	drop := func(list []finding) []finding {
		var keep []finding
		for _, f := range list {
			if !gone[strings.ToLower(f.Path)] {
				keep = append(keep, f)
			}
		}
		return keep
	}
	a.findings, a.scanFindings = drop(a.findings), drop(a.scanFindings)
	a.showFindings()
}

func (a *app) lockFindings() {
	if !a.requirePro() {
		return
	}
	sel := a.selectedFindings()
	if len(sel) == 0 {
		a.warn(T("Διάλεξε αρχεία από τη λίστα (ή «Επιλογή όλων»)."))
		return
	}
	pw := a.pwS.Text()
	if !a.strongEnough(pw) {
		return
	}
	a.lockFindingsWith(sel, func(f func(string) error) error { return f(pw) })
}

// lockFindingsSession is «Κλείδωμα με τον κωδικό της συνεδρίας»: the first password of
// the session (the one typed when Zzip opened), never shown or copied anywhere.
func (a *app) lockFindingsSession() {
	if !a.requirePro() {
		return
	}
	kr := a.sess.kr
	if !a.sessionActive() {
		a.warn(T("Δεν υπάρχει ενεργή συνεδρία. Πάτα «Συνεδρία» κάτω αριστερά και γράψε τον κωδικό σου."))
		return
	}
	sel := a.selectedFindings()
	if len(sel) == 0 {
		a.warn(T("Διάλεξε αρχεία από τη λίστα (ή «Επιλογή όλων»)."))
		return
	}
	strong := false
	kr.Use(0, func(p string) error {
		strong = core.PasswordLen(p) >= core.MinPasswordLen && core.StrengthBits(p) >= core.MinStrengthBits
		return nil
	})
	if !strong {
		a.warn(T("Ο κωδικός της συνεδρίας είναι πολύ μικρός ή εύκολος για νέα αρχεία. Γράψε έναν ισχυρό κωδικό στο πεδίο και πάτα «Κλείδωμα επιλεγμένων»."))
		return
	}
	a.lockFindingsWith(sel, func(f func(string) error) error { return kr.Use(0, f) })
}

// lockFindingsWith locks sel with the password withPw hands over.
func (a *app) lockFindingsWith(sel []finding, withPw func(f func(pw string) error) error) {
	del := a.chkDelete.Checked()
	inCloud := 0
	for _, f := range sel {
		if _, ok := insideCloud(f.Path, a.clouds); ok {
			inCloud++
		}
	}
	paths := make([]string, len(sel))
	for i, f := range sel {
		paths[i] = f.Path
	}
	if !a.askLockFiles(paths, inCloud, del) {
		return
	}
	a.run(T("Κλείδωμα αρχείων…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var ok []string
		var failed []string
		start := time.Now()
		if err := withPw(func(pw string) error {
			ok, failed = a.lockFindingsJob(ctx, prog, sel, pw, del)
			return nil
		}); err != nil {
			return "", err
		}
		prog(int64(len(sel)), int64(len(sel)))
		a.mw.Synchronize(func() { a.dropFindings(ok) })
		msg := Tf("Κλειδώθηκαν %d από %s σε %s.", len(ok),
			Tn(len(sel), "%d αρχείο", "%d αρχεία"), time.Since(start).Round(time.Second))
		if del {
			msg += deepCleanHint(ok, a.clouds)
		}
		if len(failed) > 0 {
			msg += Tf("\n\nΑπέτυχαν:\n%s", strings.Join(failed[:min(len(failed), 8)], "\n"))
		}
		return msg, nil
	})
}

// lockFindingsJob locks each of sel with pw (worker goroutine).
func (a *app) lockFindingsJob(ctx context.Context, prog core.Progress, sel []finding, pw string, del bool) (ok, failed []string) {
	for i, f := range sel {
		if ctx.Err() != nil {
			break
		}
		prog(int64(i), int64(len(sel)))
		if isLocked(f.Path) {
			failed = append(failed, Tf("%s: είναι ανοιχτό σε άλλο πρόγραμμα, κλείσ' το πρώτα", filepath.Base(f.Path)))
			continue
		}
		out := ""
		if _, ok := insideCloud(f.Path, a.clouds); ok {
			out = filepath.Join(filepath.Dir(f.Path), "zzip-"+randomName()+".zzip")
		}
		if _, err := core.EncryptFileInPlaceAs(ctx, f.Path, out, pw, lockParams(), del); err != nil {
			failed = append(failed, filepath.Base(f.Path)+": "+errText(err))
			continue
		}
		ok = append(ok, f.Path)
	}
	// once per batch, not per file (each save re-encrypts and rewrites the log)
	actRecordN(actLock, areaArchive, len(ok))
	if del {
		protNoteDeleted(ok...) // only their drive letters: for «Καθαρισμός ελεύθερου χώρου»
	}
	return ok, failed
}

// lockWholeFolder: pick any folder (a USB stick too) and list everything in it for
// locking. The listing only replaces what the list shows: the last «Έλεγχος» results
// (scanFindings) stay as they were, for the dashboard and «Κλείδωσέ τα».
func (a *app) lockWholeFolder() {
	if a.listingFolder {
		return
	}
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Ποιον φάκελο (ή στικάκι) να κλειδώσω ολόκληρο;")}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	root := dlg.FilePath
	a.listingFolder = true
	a.showFindings()
	safeGoRecover("scan-folder", func() {
		a.mw.Synchronize(func() { a.listingFolder = false; a.showFindings() })
	}, func() {
		found := scanFolderAll(root, func() bool { return a.mw.IsDisposed() })
		a.mw.Synchronize(func() {
			a.listingFolder = false
			a.folderRoot, a.findings = root, found
			a.showFindings()
			all := make([]int, len(found))
			for i := range all {
				all[i] = i
			}
			a.lbScan.SetSelectedIndexes(all)
			a.showPage(3)
			if len(found) > 0 {
				a.setStatus(T("Όλα επιλεγμένα. Βάλε κωδικό και πάτα «Κλείδωμα επιλεγμένων»."))
			}
		})
	})
}

// showScanList puts the last «Έλεγχος» results back in the list (after a folder's listing).
func (a *app) showScanList() {
	if a.folderRoot != "" {
		a.folderRoot, a.findings = "", a.scanFindings
		a.showFindings()
	}
}
