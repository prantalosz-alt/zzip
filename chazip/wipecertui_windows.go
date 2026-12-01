package main

// «Πιστοποιητικό τελευταίας διαγραφής…»: every wipe job leaves its certificate data in
// memory (never on disk); the button on the «Οριστική διαγραφή» card saves it as a
// signed PDF (+ .json next to it), and checks a saved certificate.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// lastCert is the certificate of the last finished wipe job (UI thread only).
var lastCert *core.WipeCertificate

// certHint is added to a job's result when its certificate was kept (a catalogue key:
// keepCert returns it translated).
const certHint = "\n\nΠιστοποιητικό διαγραφής (PDF): «Πιστοποιητικό τελευταίας διαγραφής…» στην κάρτα «Οριστική διαγραφή»."

// newCert starts the certificate of a job that starts now.
func newCert(target string, method core.WipeMethod) *core.WipeCertificate {
	return core.NewWipeCertificate(target, method, core.VerifyFull, appVersion)
}

// certWorthy: something was actually destroyed.
func certWorthy(c *core.WipeCertificate) bool {
	return c != nil && c.Totals.Overwritten+c.Totals.DeletedOnly+c.Totals.Done > 0
}

// keepCert (worker goroutine) closes c and makes it the last certificate. It returns
// certHint for the result text, or "" when nothing was destroyed.
func (a *app) keepCert(c *core.WipeCertificate, cancelled bool) string {
	if !certWorthy(c) {
		return ""
	}
	c.Finish(cancelled)
	actRecord(actShred, areaWipe)
	a.mw.Synchronize(func() { lastCert = c })
	return T(certHint)
}

// keepCertUI is keepCert on the UI thread.
func keepCertUI(c *core.WipeCertificate, cancelled bool) string {
	if !certWorthy(c) {
		return ""
	}
	c.Finish(cancelled)
	actRecord(actShred, areaWipe)
	lastCert = c
	return T(certHint)
}

// certFileName suggests a file name: «Πιστοποιητικό διαγραφής 2026-11-20 1755.pdf».
func certFileName(c *core.WipeCertificate) string {
	return Tf("Πιστοποιητικό διαγραφής %s.pdf", c.Finished.Format("2006-01-02 1504"))
}

// showLastCert is the card button.
func (a *app) showLastCert() {
	c := lastCert
	muted := gdiColor(cMuted)
	var dlg *walk.Dialog
	var hide *walk.CheckBox
	var saveBtn, closeBtn *walk.PushButton
	summary := T("Σε αυτή τη συνεδρία του Zzip δεν έχει γίνει ακόμα οριστική διαγραφή. Μετά από κάθε διαγραφή (αρχεία, ελεύθερος χώρος, ίχνη, υπολείμματα, δίσκος, βαθύς καθαρισμός, «Οριστική διαγραφή (Zzip)» από την Εξερεύνηση) το πιστοποιητικό της αποθηκεύεται από εδώ. Τα στοιχεία του κρατιούνται μόνο στη μνήμη, ως το κλείσιμο του Zzip.")
	if c != nil {
		t := c.Totals
		summary = Tf("%s · %s\nΤέλος: %s\n%s, %s (%s)\nΣτοιχεία: %d · αντικαταστάθηκαν/ολοκληρώθηκαν %d · μόνο διαγράφηκαν %d · παραλείφθηκαν %d · απέτυχαν %d",
			core.CertTargetName(c.Target), c.Description, c.Finished.Format("02/01/2006 15:04"),
			c.Method.Name, map[bool]string{true: T("πλήρης επαλήθευση"), false: T("επαλήθευση δειγμάτων")}[c.Verify == "full"], sizeGR(t.Bytes),
			t.Items, t.Overwritten+t.Done, t.DeletedOnly, t.Skipped, t.Failed)
		if c.Cancelled {
			summary += "\n" + T("Διακόπηκε με «Ακύρωση»: καταγράφεται ό,τι έγινε ως τότε.")
		}
		summary = strings.Replace(summary, " · \n", "\n", 1)
	}
	fp := "—"
	if f, err := core.CertKeyFingerprint(); err == nil {
		fp = f
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         T("Zzip — πιστοποιητικό διαγραφής"),
		DefaultButton: &saveBtn,
		CancelButton:  &closeBtn,
		MinSize:       Size{Width: 620},
		Layout:        VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: T("Πιστοποιητικό τελευταίας διαγραφής"), Font: Font{Family: fontSemibold, PointSize: 12}},
			TextLabel{Text: summary, MinSize: Size{Width: 580}},
			CheckBox{AssignTo: &hide, Alignment: AlignHNearVCenter, Text: T("Χωρίς ονόματα αρχείων, με αποτύπωμα (μπορεί να επιβεβαιωθεί αν κάποιος μαντέψει τη διαδρομή)"), Enabled: c != nil},
			TextLabel{Text: T("Στη θέση κάθε ονόματος μπαίνει ένα αποτύπωμα της διαδρομής (HMAC-SHA256 με τυχαίο κλειδί που γράφεται μέσα στο ίδιο το πιστοποιητικό). Το όνομα δεν φαίνεται, αλλά όποιος έχει το πιστοποιητικό και μαντέψει μια διαδρομή (π.χ. C:\\Users\\…\\Μισθοδοσία 2026.xlsx) μπορεί να επιβεβαιώσει ότι σβήστηκε («Έλεγχος αρχείου…»). Υπολογιστής και χρήστης γράφονται πάντα."), TextColor: muted, MinSize: Size{Width: 580}},
			TextLabel{Text: Tf("Το PDF υπογράφεται (Ed25519) με το κλειδί αυτής της εγκατάστασης και δίπλα του γράφεται το ίδιο πιστοποιητικό σε .json, για έλεγχο. Αποτύπωμα κλειδιού: %s", fp), TextColor: muted, MinSize: Size{Width: 580}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					PushButton{Text: T("Έλεγχος πιστοποιητικού…"), OnClicked: func() { a.verifyCertFile(dlg) }},
					HSpacer{},
					PushButton{AssignTo: &saveBtn, Text: T("Αποθήκευση PDF…"), Enabled: c != nil, OnClicked: func() {
						if a.saveCert(dlg, c, hide.Checked()) {
							dlg.Accept()
						}
					}},
					PushButton{AssignTo: &closeBtn, Text: T("Κλείσιμο"), OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil {
		a.fail(err)
	}
}

// saveCert asks where, then writes the PDF and the .json. true when saved.
func (a *app) saveCert(owner walk.Form, c *core.WipeCertificate, hideNames bool) bool {
	if c == nil {
		return false
	}
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT | win.OFN_OVERWRITEPROMPT,
		Title: T("Αποθήκευση πιστοποιητικού διαγραφής"), Filter: "PDF (*.pdf)|*.pdf", FilePath: certFileName(c)}
	if ok, _ := fd.ShowSave(owner); !ok {
		return false
	}
	out := fd.FilePath
	if !strings.EqualFold(filepath.Ext(out), ".pdf") {
		out += ".pdf"
	}
	jp := core.CertJSONPath(out)
	if _, err := os.Stat(jp); err == nil {
		if walk.MsgBox(owner, appName, Tf("Υπάρχει ήδη το αρχείο ελέγχου:\n%s\n\nΑντικατάσταση;", jp), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return false
		}
	}
	if _, err := core.SaveCertificate(c, out, hideNames); err != nil {
		walk.MsgBox(owner, appName, Tf("Το πιστοποιητικό δεν αποθηκεύτηκε: %s", errText(err)), walk.MsgBoxIconError)
		return false
	}
	a.setStatus(Tf("Το πιστοποιητικό αποθηκεύτηκε: %s", out))
	walk.MsgBox(owner, appName, Tf("Το πιστοποιητικό αποθηκεύτηκε:\n\n%s\n\nΚαι για έλεγχο της υπογραφής (κράτα τα μαζί):\n%s", out, jp), walk.MsgBoxIconInformation)
	return true
}

// verifyCertFile checks a saved certificate (.json) and says whose key signed it.
func (a *app) verifyCertFile(owner walk.Form) {
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Έλεγχος πιστοποιητικού (το .json δίπλα στο PDF)"), Filter: T("Πιστοποιητικό Zzip (*.json)|*.json")}
	if ok, _ := fd.ShowOpen(owner); !ok {
		return
	}
	data, err := readLimited(fd.FilePath, 64<<20)
	if err != nil {
		walk.MsgBox(owner, appName, errText(err), walk.MsgBoxIconError)
		return
	}
	c, fp, err := core.VerifyCertificate(data)
	if err != nil {
		walk.MsgBox(owner, appName, errText(err), walk.MsgBoxIconError)
		return
	}
	a.certCheckDialog(owner, c, fp)
}

// certCheckDialog shows a checked certificate: intact, and genuine only if the key
// fingerprint is that of the computer that issued it. A path can be looked up in it
// (also when the names are hidden).
func (a *app) certCheckDialog(owner walk.Form, c *core.WipeCertificate, fp string) {
	match := T("Δεν ταιριάζει με αυτόν τον υπολογιστή: σύγκρινέ το με το αποτύπωμα που δείχνει το Zzip του υπολογιστή που το έβγαλε (κάρτα «Οριστική διαγραφή» → «Πιστοποιητικό τελευταίας διαγραφής…»).")
	if mine, err := core.CertKeyFingerprint(); err == nil && mine == fp {
		match = T("Το αποτύπωμα ταιριάζει με αυτόν τον υπολογιστή.")
	}
	info := Tf("Ακέραιο — δεν έχει αλλάξει. Είναι γνήσιο μόνο αν το αποτύπωμα κλειδιού ταιριάζει με του υπολογιστή που το έβγαλε: %s\n\n%s\n\nΑρ.: %s\n%s\nΤέλος: %s\nΥπολογιστής: %s\nΣτοιχεία: %d",
		fp, match, c.ID, core.CertTargetName(c.Target), c.Finished.Format("02/01/2006 15:04"), c.Computer, c.Totals.Items)
	var dlg *walk.Dialog
	var path *walk.LineEdit
	var res *walk.TextLabel
	var closeBtn *walk.PushButton
	check := func() {
		p := strings.TrimSpace(path.Text())
		if p == "" {
			res.SetText(T("Γράψε ολόκληρη τη διαδρομή του αρχείου, π.χ. C:\\Users\\…\\έγγραφο.pdf"))
			return
		}
		nums := core.CertFindPath(c, p)
		switch {
		case len(nums) > 0:
			var l []string
			for _, n := range nums {
				l = append(l, fmt.Sprint(n))
			}
			res.SetText(Tf("Περιλαμβάνεται: γραμμή %s του πίνακα «Στοιχεία» του PDF (δες εκεί το αποτέλεσμα).", strings.Join(l, ", ")))
		case c.Totals.Omitted > 0:
			res.SetText(Tf("Δεν βρέθηκε στα στοιχεία που αναφέρονται ένα ένα (άλλα %d μετριούνται μόνο στα σύνολα). Έλεγξε ότι η διαδρομή είναι ακριβώς όπως ήταν.", c.Totals.Omitted))
		default:
			res.SetText(T("Δεν περιλαμβάνεται σε αυτό το πιστοποιητικό (ή η διαδρομή δεν είναι γραμμένη ακριβώς όπως ήταν· κεφαλαία/πεζά δεν μετράνε)."))
		}
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:        T("Zzip — έλεγχος πιστοποιητικού"),
		CancelButton: &closeBtn,
		MinSize:      Size{Width: 620},
		Layout:       VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			TextLabel{Text: info, MinSize: Size{Width: 580}},
			Label{Text: T("Έλεγχος αρχείου (προαιρετικά): ήταν ένα συγκεκριμένο αρχείο σε αυτή τη διαγραφή;"), Font: Font{Family: fontSemibold, PointSize: 10}},
			LineEdit{AssignTo: &path, CueBanner: T("Ολόκληρη διαδρομή, π.χ. C:\\Users\\…\\έγγραφο.pdf"), OnKeyDown: func(k walk.Key) {
				if k == walk.KeyReturn {
					check()
				}
			}},
			TextLabel{AssignTo: &res, TextColor: gdiColor(cMuted), MinSize: Size{Width: 580}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					PushButton{Text: T("Έλεγχος αρχείου…"), OnClicked: check},
					HSpacer{},
					PushButton{AssignTo: &closeBtn, Text: T("Κλείσιμο"), OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(owner)
	if err != nil {
		a.fail(err)
	}
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New(T("το αρχείο είναι υπερβολικά μεγάλο για πιστοποιητικό"))
	}
	return b, err
}
