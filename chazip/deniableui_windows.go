package main

// «Κρυφή θυρίδα (δύο κωδικοί)…»: an archive with visible (decoy) files and optional
// hidden files, each opened by its own password (design: docs/hidden-design.md).

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// One literal, so that the whole explanation is one catalogue key (T(hiddenExplain)).
const hiddenExplain = "Ένα αρχείο .zzip με δύο κωδικούς. Ο πρώτος ανοίγει τα «ορατά» αρχεία. Ο δεύτερος ανοίγει τα κρυφά. Χωρίς τον δεύτερο κωδικό δεν φαίνεται αν υπάρχει κρυφό μέρος: όλα τα τέτοια αρχεία μοιάζουν ίδια.\r\n\r\nΜπορείς να φτιάξεις και αρχεία ΧΩΡΙΣ κρυφό μέρος στην ίδια μορφή (άφησε κενή τη λίστα των κρυφών)· έτσι κανείς δεν μπορεί να αποδείξει ποια έχουν.\r\n\r\nΠροστατεύει όταν κάποιος σε πιέζει να δώσεις κωδικό: δίνεις τον πρώτο.\r\n\r\nΔΕΝ προστατεύει από ίχνη έξω από το αρχείο: «Πρόσφατα» των Windows, λίστες του Office, μικρογραφίες, αντίγραφα. Αν ανοίξεις κρυφό αρχείο, καθάρισε μετά τα ίχνη (καρτέλα «Έλεγχος & διαγραφή»). Ένα αρχείο που επεξεργάστηκες δείχνει ότι άλλαξε (όχι όμως τι άλλαξε). Δύο αντίγραφα του ίδιου αρχείου από διαφορετικές στιγμές (ιστορικό εκδόσεων του cloud, αντίγραφα ασφαλείας) δείχνουν ότι άλλαξε το κρυφό μέρος, αν το επεξεργάστηκες. Κοινόχρηστα αρχεία (με ταυτότητα) δεν μπορούν να έχουν κρυφό μέρος."

// pathsSize adds up the sizes of files and folders (links are not followed).
func pathsSize(paths []string) int64 {
	var n int64
	for _, p := range paths {
		filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if i, err := d.Info(); err == nil {
					n += i.Size()
				}
			}
			return nil
		})
	}
	return n
}

// hiddenRoom: the hidden part must fit in max(256 KB, visible part rounded up to 64 KB).
// The visible part is counted after compression, so this is only an estimate.
func hiddenRoom(visible int64) int64 {
	const step = 64 << 10
	r := (visible + step - 1) / step * step
	return max(256<<10, r)
}

// strengthText is the strength line under a password pair.
func strengthText(p1, p2 string) string {
	n := core.PasswordLen(p1)
	switch {
	case n == 0:
		return T("Γράψε κωδικό.")
	case n < core.MinPasswordLen:
		return Tf("Πολύ μικρός: %d/%d χαρακτήρες", n, core.MinPasswordLen)
	case p2 != "" && p1 != p2:
		return T("Οι δύο κωδικοί δεν ταιριάζουν")
	}
	bits := core.StrengthBits(p1)
	switch {
	case bits >= 100:
		return T("Πολύ ισχυρός")
	case bits >= 75:
		return T("Ισχυρός")
	case bits >= core.MinStrengthBits:
		return T("Αποδεκτός")
	}
	return T("Αδύναμος (θα απορριφθεί)")
}

func (a *app) createHidden() {
	if !a.requirePro() || !a.idle() {
		return
	}
	if len(a.files) == 0 {
		a.warn(T("Πρόσθεσε πρώτα στη σελίδα «Κλείδωμα» τα ορατά αρχεία (αυτά που ανοίγουν με τον πρώτο κωδικό)."))
		return
	}
	muted := gdiColor(cMuted)
	visible := append([]string{}, a.files...)
	visSize := pathsSize(visible)
	var hidden []string
	var dlg *walk.Dialog
	var lb *walk.ListBox
	var hidLbl, s1, s2 *walk.Label
	var v1, v2, h1, h2 *walk.LineEdit
	var shredCB *walk.CheckBox
	var okBtn, cancel *walk.PushButton
	var pwV, pwH string
	shred := false
	room := hiddenRoom(visSize)
	refresh := func() {
		lb.SetModel(append([]string{}, hidden...))
		hs := pathsSize(hidden)
		txt := Tf("Κρυφά: %s · χωράνε περίπου έως %s (όσο τα ορατά μετά τη συμπίεση, τουλάχιστον 256 KB).", sizeGR(hs), sizeGR(room))
		if hs > room {
			txt = "⚠ " + txt + " " + T("Πρόσθεσε ορατά αρχεία ή αφαίρεσε κρυφά.")
		}
		hidLbl.SetText(txt)
	}
	addHidden := func(paths ...string) {
	next:
		for _, p := range paths {
			for _, q := range append(append([]string{}, hidden...), visible...) {
				if strings.EqualFold(p, q) {
					continue next
				}
			}
			hidden = append(hidden, p)
		}
		refresh()
	}
	strength := func() {
		s1.SetText(strengthText(v1.Text(), v2.Text()))
		s2.SetText(strengthText(h1.Text(), h2.Text()))
		if h1.Text() == "" && h2.Text() == "" {
			s2.SetText(T("Μόνο αν προσθέσεις κρυφά αρχεία."))
		}
		if h1.Text() != "" && h1.Text() == v1.Text() {
			s2.SetText(T("Πρέπει να είναι διαφορετικός από τον κωδικό των ορατών"))
		}
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:        T("Zzip — κρυφή θυρίδα (δύο κωδικοί)"),
		CancelButton: &cancel,
		MinSize:      Size{Width: 700},
		Layout:       VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 14}, Spacing: 7},
		Children: []Widget{
			TextLabel{Text: T(hiddenExplain), TextColor: muted, MinSize: Size{Width: 650}},
			secLabel(Tf("1. Ορατά αρχεία: τα %s της σελίδας «Κλείδωμα» (%s)", Tn(len(visible), "%d στοιχείο", "%d στοιχεία"), sizeGR(visSize))),
			Composite{Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 6}, Children: []Widget{
				LineEdit{AssignTo: &v1, PasswordMode: true, CueBanner: T("Κωδικός ορατών"), OnTextChanged: strength},
				PushButton{Text: T("Ίδιος με «Κλείδωμα»"), OnClicked: func() { v1.SetText(a.pw1.Text()); v2.SetText(a.pw2.Text()) }},
				LineEdit{AssignTo: &v2, PasswordMode: true, CueBanner: T("Ξανά ο κωδικός ορατών"), OnTextChanged: strength},
				Label{AssignTo: &s1, TextColor: muted},
			}},
			secLabel(T("2. Κρυφά αρχεία (προαιρετικά: χωρίς αυτά, μόνο ο πρώτος κωδικός)")),
			ListBox{AssignTo: &lb, MultiSelection: true, MinSize: Size{Height: 90}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("+ Αρχεία…"), OnClicked: func() {
					fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Κρυφά αρχεία")}
					if ok, _ := fd.ShowOpenMultiple(dlg); ok {
						addHidden(fd.FilePaths...)
					}
				}},
				PushButton{Text: T("+ Φάκελος…"), OnClicked: func() {
					fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Κρυφός φάκελος")}
					if ok, _ := fd.ShowBrowseFolder(dlg); ok {
						addHidden(fd.FilePath)
					}
				}},
				PushButton{Text: T("Αφαίρεση"), OnClicked: func() {
					drop := map[int]bool{}
					for _, i := range lb.SelectedIndexes() {
						drop[i] = true
					}
					var keep []string
					for i, p := range hidden {
						if !drop[i] {
							keep = append(keep, p)
						}
					}
					hidden = keep
					refresh()
				}},
				HSpacer{},
			}},
			Label{AssignTo: &hidLbl, TextColor: muted, Text: Tf("Τα κρυφά χωράνε περίπου έως %s (όσο τα ορατά μετά τη συμπίεση, τουλάχιστον 256 KB).", sizeGR(room))},
			Composite{Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 6}, Children: []Widget{
				LineEdit{AssignTo: &h1, PasswordMode: true, CueBanner: T("Κωδικός κρυφών (άλλος!)"), OnTextChanged: strength},
				Label{Text: ""},
				LineEdit{AssignTo: &h2, PasswordMode: true, CueBanner: T("Ξανά ο κωδικός κρυφών"), OnTextChanged: strength},
				Label{AssignTo: &s2, TextColor: muted},
			}},
			CheckBox{AssignTo: &shredCB, Alignment: AlignHNearVCenter, Text: T("Οριστική διαγραφή των πρωτοτύπων (ορατών και κρυφών) αφού επαληθευτεί το κλείδωμα")},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &okBtn, Text: T("Κλείδωμα…"), OnClicked: func() {
					switch {
					case len(hidden) == 0 && (h1.Text() != "" || h2.Text() != ""):
						walk.MsgBox(dlg, appName, T("Έγραψες κωδικό κρυφών αλλά δεν πρόσθεσες κρυφά αρχεία. Πρόσθεσέ τα, ή σβήσε τον κωδικό κρυφών για αρχείο χωρίς κρυφό μέρος."), walk.MsgBoxIconWarning)
					case !a.strongEnough(v1.Text()) || (len(hidden) > 0 && !a.strongEnough(h1.Text())):
					case v1.Text() != v2.Text() || h1.Text() != h2.Text():
						walk.MsgBox(dlg, appName, T("Κάποιος κωδικός δεν ταιριάζει με την επιβεβαίωσή του."), walk.MsgBoxIconWarning)
					case len(hidden) > 0 && v1.Text() == h1.Text():
						walk.MsgBox(dlg, appName, errText(core.ErrSamePasswords)+".", walk.MsgBoxIconWarning)
					case pathsSize(hidden) > room:
						walk.MsgBox(dlg, appName, errText(core.ErrHiddenTooBig), walk.MsgBoxIconWarning)
					default: // read the boxes before the dialog is destroyed
						pwV, pwH, shred = v1.Text(), h1.Text(), shredCB.Checked()
						if len(hidden) == 0 {
							pwH = "" // same format, no hidden part
						}
						dlg.Accept()
					}
				}},
				PushButton{AssignTo: &cancel, Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK {
		return
	}
	if shred {
		all := append(append([]string{}, visible...), hidden...)
		list := make([]string, 0, 9)
		for i, f := range all {
			if i == 8 {
				list = append(list, Tf("… και άλλα %d", len(all)-8))
				break
			}
			list = append(list, filepath.Base(f))
		}
		if walk.MsgBox(a.mw, appName, Tf("Μετά το κλείδωμα, τα πρωτότυπα (όλα όσα κλειδώνονται) θα διαγραφούν ΟΡΙΣΤΙΚΑ, αφού το Zzip ελέγξει ότι ανοίγουν σωστά από το νέο αρχείο:\n\n%s\n\nΜέθοδος: %s, %s.\n\n%s\n\n%s",
			strings.Join(list, "\n"), methodLine(), verifyLine(), honestNote, T("Συνέχεια;")),
			walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
	}
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Αποθήκευση κρυπτογραφημένου αρχείου"),
		Filter: "Zzip (*.zzip)|*.zzip", FilePath: T("Αρχείο") + ext, InitialDirPath: filepath.Dir(visible[0])}
	if ok, _ := fd.ShowSave(a.mw); !ok {
		return
	}
	out := fd.FilePath
	if !strings.EqualFold(filepath.Ext(out), ext) {
		out += ext
	}
	if _, err := os.Stat(out); err == nil {
		if walk.MsgBox(a.mw, appName, Tf("Το αρχείο υπάρχει ήδη. Αντικατάσταση;\n%s", out), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
	}
	if c, ok := insideCloud(out, a.clouds); ok {
		if walk.MsgBox(a.mw, appName, Tf("Το αρχείο θα αποθηκευτεί στο %s, που κρατά παλιές εκδόσεις.\n\nΑν αργότερα επεξεργαστείς το κρυφό μέρος, δύο εκδόσεις από διαφορετικές στιγμές δείχνουν ότι κάτι άλλαξε εκεί που τα ορατά αρχεία έμειναν ίδια. Το ίδιο ισχύει για αντίγραφα ασφαλείας.\n\nΓια κρυφή θυρίδα που θα επεξεργάζεσαι, προτίμησε φάκελο χωρίς συγχρονισμό.\n\nΣυνέχεια;", c.Name),
			walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
	}
	if !a.idle() {
		return
	}
	a.runThen(T("Κλείδωμα με κρυφή θυρίδα (δύο φορές Argon2id)…"), func(ctx context.Context, prog core.Progress) (string, error) {
		start := time.Now()
		if _, err := core.CreateDeniable(ctx, out, visible, pwV, hidden, pwH, core.MaxParams, prog); err != nil {
			if errors.Is(err, core.ErrHiddenTooBig) || errors.Is(err, core.ErrSamePasswords) {
				return "", err // already in plain Greek
			}
			return "", fmt.Errorf(T("Το κλείδωμα απέτυχε: %s"), errText(err))
		}
		st, _ := os.Stat(out)
		how := T("Με τον πρώτο κωδικό ανοίγουν τα ορατά αρχεία, με τον δεύτερο τα κρυφά. Θυμήσου και τους δύο: δεν ανακτώνται.")
		if len(hidden) == 0 {
			how = T("Χωρίς κρυφό μέρος, στην ίδια μορφή με τις κρυφές θυρίδες: ανοίγει με τον κωδικό σου και δεν ξεχωρίζει από αυτές.")
		}
		msg := Tf("Έτοιμο σε %s: %s (%s).\n\n%s", time.Since(start).Round(time.Second), filepath.Base(out), human(st.Size()), how)
		if shred {
			msg += "\n\n" + Tf("Ορατά:%s", a.shredAfter(ctx, out, pwV, visible, prog))
			if len(hidden) > 0 {
				msg += "\n\n" + Tf("Κρυφά:%s", a.shredAfter(ctx, out, pwH, hidden, prog))
			}
		}
		if !settingOn("DeniableAll", false) && getSetting("DeniableAuto") == "" { // once: on from the first use
			msg += "\n\n" + deniableAutoNote
		}
		return msg, nil
	}, func() {
		if !settingOn("DeniableAll", false) && getSetting("DeniableAuto") == "" {
			boolSetting("DeniableAll", true)   // see deniableAutoNote; «Ρυθμίσεις» turns it off
			setSetting("DeniableAuto", "done") // only once: turned off later, it stays off
		}
		if shred {
			a.files = nil
			a.refresh()
		}
	})
}
