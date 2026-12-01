package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

func leftoverKindName(kind string) string {
	switch kind {
	case "copy":
		return T("Αντίγραφο")
	case "recycle":
		return T("Κάδος (ίδιο περιεχόμενο)")
	case "recycle-name":
		return T("Κάδος (ίδιο όνομα)")
	case "office":
		return T("Αντίγραφο ασφαλείας προγράμματος")
	case "link":
		return T("Συντόμευση «Πρόσφατα»")
	}
	return kind
}

// leftoverModel is the checkable list of found leftovers (one row each).
type leftoverModel struct {
	walk.TableModelBase
	items   []core.Leftover
	checked []bool
}

func (m *leftoverModel) RowCount() int { return len(m.items) }

func (m *leftoverModel) Value(row, col int) interface{} {
	l := m.items[row]
	switch col {
	case 0:
		return leftoverKindName(l.Kind)
	case 1:
		return filepath.Base(l.Path)
	case 2:
		return filepath.Dir(l.Path)
	case 3:
		return sizeGR(l.Size)
	}
	return l.Why
}

func (m *leftoverModel) Checked(row int) bool { return m.checked[row] }

func (m *leftoverModel) SetChecked(row int, c bool) error {
	m.checked[row] = c
	return nil
}

// cleanLeftovers finds what is left of files that were locked with Zzip (copies,
// Recycle Bin, editor backups, recent shortcuts) and destroys what the user ticks.
func (a *app) cleanLeftovers() {
	if !a.idle() {
		return
	}
	var found []core.Leftover
	stopped := false
	a.keepPw = true
	a.runThen(T("Αναζήτηση υπολειμμάτων κλειδωμένων αρχείων…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var err error
		found, err = core.ScanLeftovers(ctx, nil, nil)
		if err == nil {
			dashLeftoversFound(len(found))
		}
		if errors.Is(err, context.Canceled) {
			stopped = true
			return quietPrefix + T("Η αναζήτηση σταμάτησε με «Ακύρωση»."), nil
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + T("Η αναζήτηση υπολειμμάτων τελείωσε."), nil
	}, func() {
		if !stopped {
			a.leftoversDialog(found)
		}
	})
}

func (a *app) leftoversDialog(found []core.Leftover) {
	muted := gdiColor(cMuted)
	if core.LockedIndexReset() {
		walk.MsgBox(a.mw, appName, T("Το κλειδί των «αποτυπωμάτων» έπρεπε να ξαναφτιαχτεί. Αντίγραφα αρχείων που κλειδώθηκαν πριν από αυτό δεν αναγνωρίζονται πια ως αντίγραφα."), walk.MsgBoxIconInformation)
	}
	if len(found) == 0 {
		walk.MsgBox(a.mw, appName, Tf("Δεν βρέθηκαν υπολείμματα κλειδωμένων αρχείων.\n\n%s", T(core.LeftoverLimits)), walk.MsgBoxIconInformation)
		return
	}
	m := &leftoverModel{items: found, checked: make([]bool, len(found))}
	for i, l := range found {
		m.checked[i] = l.Default
	}
	var dlg *walk.Dialog
	var tv *walk.TableView
	var why *walk.TextLabel
	var okBtn, cancel *walk.PushButton
	var chosen []core.Leftover
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         T("Zzip — υπολείμματα κλειδωμένων αρχείων"),
		DefaultButton: &okBtn,
		CancelButton:  &cancel,
		MinSize:       Size{Width: 820, Height: 560},
		Layout:        VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: T("Ό,τι έμεινε από αρχεία που κλείδωσες"), Font: Font{Family: fontSemibold, PointSize: 12}},
			Label{Text: T("Τσεκαρισμένα είναι μόνο τα σίγουρα. Τα υπόλοιπα έλεγξέ τα πριν τα τσεκάρεις. Τα .zzip δεν αγγίζονται ποτέ."), TextColor: muted},
			TableView{
				AssignTo: &tv, Model: m, CheckBoxes: true, AlternatingRowBG: true, MinSize: Size{Height: 280},
				Columns: []TableViewColumn{
					{Title: T("Είδος"), Width: 190},
					{Title: T("Αρχείο"), Width: 210},
					{Title: T("Φάκελος"), Width: 260},
					{Title: T("Μέγεθος"), Width: 80},
				},
				OnCurrentIndexChanged: func() {
					if i := tv.CurrentIndex(); i >= 0 && i < len(found) {
						why.SetText(found[i].Why)
					}
				},
			},
			TextLabel{AssignTo: &why, TextColor: muted, MinSize: Size{Width: 760}},
			TextLabel{Text: T(core.LeftoverLimits), TextColor: muted, MinSize: Size{Width: 760}},
			Label{Text: Tf("Μέθοδος: %s. Χωρίς επαναφορά.", methodLine()), TextColor: muted},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &okBtn, Text: T("Οριστική διαγραφή…"), OnClicked: func() {
						chosen = nil
						for i, c := range m.checked {
							if c {
								chosen = append(chosen, found[i]) // the scan's own values (they carry their link)
							}
						}
						if len(chosen) == 0 {
							walk.MsgBox(dlg, appName, T("Τσέκαρε τουλάχιστον ένα αρχείο."), walk.MsgBoxIconWarning)
							return
						}
						dlg.Accept()
					}},
					PushButton{AssignTo: &cancel, Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK || len(chosen) == 0 {
		return
	}
	var size int64
	for _, l := range chosen {
		size += l.Size
	}
	msg := Tf("Θα σβηστούν ΟΡΙΣΤΙΚΑ, χωρίς επαναφορά: %s (%s).\n\nΚάθε αρχείο ελέγχεται ξανά λίγο πριν σβηστεί.\n\nΜέθοδος: %s.\n\nΣυνέχεια;",
		Tn(len(chosen), "%d αρχείο", "%d αρχεία"), sizeGR(size), methodLine())
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	if !a.idle() {
		return
	}
	method := core.Method
	a.keepPw = true
	a.run(T("Οριστική διαγραφή υπολειμμάτων…"), func(ctx context.Context, prog core.Progress) (string, error) {
		res, err := core.CleanLeftovers(ctx, chosen, prog)
		cancelled := errors.Is(err, context.Canceled)
		if err != nil && !cancelled && res.Cleaned == 0 && len(res.Skipped) == 0 {
			return "", err
		}
		var msg string
		switch {
		case cancelled:
			msg = Tf("Σταμάτησε με «Ακύρωση». Σβήστηκαν %s.", Tn(res.Cleaned, "%d αρχείο", "%d αρχεία"))
		default:
			msg = Tf("%s (μέθοδος «%s»).",
				Tn(res.Cleaned, "Σβήστηκε οριστικά %d αρχείο", "Σβήστηκαν οριστικά %d αρχεία"), method.Name())
		}
		if err != nil && !cancelled {
			msg += "\n\n" + Tf("Σταμάτησε: %s", errText(err))
		}
		if res.DeletedOnly > 0 {
			msg += "\n\n" + Tn(res.DeletedOnly,
				"Διαγράφηκε χωρίς αντικατάσταση (συνδεδεμένο, συμπιεσμένο ή αρχείο cloud): %d",
				"Διαγράφηκαν χωρίς αντικατάσταση (συνδεδεμένα, συμπιεσμένα ή αρχεία cloud): %d")
		}
		if n := len(res.Skipped); n > 0 {
			k := min(n, 10)
			msg += "\n\n" + Tf("%s:\n%s",
				Tn(n, "Παραλείφθηκε %d (σε χρήση, άλλαξε ή χωρίς άδεια)", "Παραλείφθηκαν %d (σε χρήση, άλλαξαν ή χωρίς άδεια)"),
				strings.Join(res.Skipped[:k], "\n"))
			if n > k {
				msg += "\n" + Tn(n-k, "… και άλλο %d", "… και άλλα %d")
			}
		}
		msg += "\n\n" + T("Για ό,τι είχε σβηστεί παλιότερα με τον συνηθισμένο τρόπο: «Καθαρισμός ελεύθερου χώρου…».")
		if err == nil {
			msg += a.keepCert(leftoversCert(method, chosen, res), false)
		}
		return msg, nil
	})
}

// leftoversCert is the certificate of a finished leftovers cleaning: every chosen file,
// skipped or cleaned (CleanLeftovers counts files deleted without overwriting only in
// total, so that is a note).
func leftoversCert(method core.WipeMethod, chosen []core.Leftover, res core.TraceResult) *core.WipeCertificate {
	cert := newCert(core.CertLeftovers, method)
	skipped := map[string]bool{}
	for _, p := range res.Skipped {
		skipped[p] = true
	}
	for _, l := range chosen {
		it := core.CertItem{Name: l.Path, Size: l.Size, Result: core.ResDone, Reason: leftoverKindName(l.Kind), IsPath: true}
		if skipped[l.Path] {
			it.Result, it.Reason = core.ResSkipped, T("σε χρήση, άλλαξε ή χωρίς άδεια")
		}
		cert.Add(it)
	}
	if res.DeletedOnly > 0 {
		cert.Notes = append(cert.Notes, Tn(res.DeletedOnly,
			"Από τα αρχεία που σβήστηκαν, %d διαγράφηκε χωρίς αντικατάσταση (συνδεδεμένο, συμπιεσμένο ή αρχείο cloud).",
			"Από τα αρχεία που σβήστηκαν, %d διαγράφηκαν χωρίς αντικατάσταση (συνδεδεμένα, συμπιεσμένα ή αρχεία cloud)."))
	}
	return cert
}
