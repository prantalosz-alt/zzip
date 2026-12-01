package main

// «Στείλε με link»: encrypt files here, upload only the ciphertext, hand out a
// link whose key is in the #fragment (see core/linksend.go and
// docs/linksend-design.md). Also «Άνοιγμα link…» to receive such a link in Zzip.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// sendPageURL: the static page (web/send/index.html) that decrypts in the
// recipient's browser. Supabase can't serve HTML, so it is hosted elsewhere
// (GitHub Pages); the key goes after # and never reaches that host either.
const sendPageURL = "https://prantalosz-alt.github.io/zzip-send/"

// The choices of the «Λήγει σε» and «Μέχρι» boxes. Their Greek text is the catalogue
// key: the slices are built before the language is known, so each label is translated
// where it is shown (tSlice, T), never here.
const (
	sendExp1h  = "1 ώρα"
	sendExp24h = "24 ώρες"
	sendExp7d  = "7 ημέρες"
	sendDL1    = "1 λήψη"
	sendDL3    = "3 λήψεις"
	sendDL10   = "10 λήψεις"
)

var (
	sendExpiryLabels = []string{sendExp1h, sendExp24h, sendExp7d}
	sendExpiryValues = []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}
	sendDLLabels     = []string{sendDL1, sendDL3, sendDL10}
	sendDLValues     = []int{1, 3, 10}
)

// tSlice translates a list of catalogue keys, for a ComboBox model.
func tSlice(keys []string) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = T(k)
	}
	return out
}

// sendHonestNote: its text is a catalogue key, translated where it is shown.
const sendHonestNote = "Όποιος έχει το link μπορεί να ανοίξει το αρχείο μέχρι να λήξει· στείλ' το μόνο στον παραλήπτη."

// sendJob runs work in the background for a dialog, with its own progress bar.
type sendJob struct {
	dlg    *walk.Dialog
	bar    *walk.ProgressBar
	status *walk.Label
	cancel context.CancelFunc
	closed bool // the dialog is gone: late results must not touch its widgets
}

func (j *sendJob) close() {
	j.closed = true
	if j.cancel != nil {
		j.cancel()
	}
}

func (j *sendJob) start(busy func(bool), work func(ctx context.Context, step func(string, int64, int64)) (func(), error)) {
	ctx, cancel := context.WithCancel(context.Background())
	j.cancel = cancel
	busy(true)
	j.bar.SetValue(0)
	last := -1
	step := func(msg string, done, total int64) {
		v := 0
		if total > 0 {
			v = int(done * 1000 / total)
		}
		if v == last && done != 0 {
			return
		}
		last = v
		j.dlg.Synchronize(func() {
			if j.closed {
				return
			}
			j.bar.SetValue(v)
			if msg != "" {
				j.status.SetText(msg)
			}
		})
	}
	safeGo("send", func() {
		after, err := work(ctx, step)
		j.dlg.Synchronize(func() {
			cancel()
			if j.closed {
				return
			}
			j.cancel = nil
			busy(false)
			if err != nil {
				j.bar.SetValue(0)
				if ctx.Err() != nil {
					j.status.SetText(T("Διακόπηκε."))
					return
				}
				j.status.SetText(Tf("Σφάλμα: %s", errText(err)))
				walk.MsgBox(j.dlg, appName, errText(err), walk.MsgBoxIconError)
				return
			}
			j.bar.SetValue(1000)
			if after != nil {
				after()
			}
		})
	})
}

func (a *app) showSendLink() {
	var (
		dlg                                   *walk.Dialog
		lb                                    *walk.ListBox
		total, status                         *walk.Label
		cbExp, cbDL                           *walk.ComboBox
		bar                                   *walk.ProgressBar
		btnCreate, btnStop, btnAdd, btnRemove *walk.PushButton
		result                                *walk.Composite
		linkEdit                              *walk.LineEdit
		resultInfo                            *walk.Label
		btnCopy, btnRevoke                    *walk.PushButton
		files                                 []string
		link                                  core.SendLink
		linkText                              string
	)
	for _, p := range a.files { // start from the files already chosen in «Κλείδωμα»
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			files = append(files, p)
		}
	}
	job := &sendJob{}
	refresh := func() {
		var items []string
		var sum int64
		for _, p := range files {
			var n int64
			if st, err := os.Stat(p); err == nil {
				n = st.Size()
			}
			sum += n
			items = append(items, filepath.Base(p)+"   ·   "+human(n))
		}
		lb.SetModel(items)
		t := Tf("%s · %s (μέχρι %d MB)", Tn(len(files), "%d αρχείο", "%d αρχεία"), human(sum), core.SendMaxPlain>>20)
		if len(files) > 1 {
			t += T(" · θα σταλούν ως ένα .zip")
		}
		total.SetText(t)
		btnCreate.SetEnabled(len(files) > 0)
	}
	busy := func(b bool) {
		for _, w := range []walk.Widget{btnCreate, btnAdd, btnRemove, cbExp, cbDL, lb, btnRevoke} {
			w.SetEnabled(!b)
		}
		btnStop.SetEnabled(b)
		if !b {
			btnCreate.SetEnabled(len(files) > 0)
		}
	}
	addFiles := func() {
		fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT | win.OFN_ALLOWMULTISELECT, Title: T("Αρχεία για αποστολή με link")}
		if ok, _ := fd.ShowOpenMultiple(dlg); !ok {
			return
		}
	next:
		for _, p := range fd.FilePaths {
			for _, q := range files {
				if strings.EqualFold(p, q) {
					continue next
				}
			}
			files = append(files, p)
		}
		refresh()
	}
	removeSel := func() {
		var keep []string
		sel := map[int]bool{}
		for _, i := range lb.SelectedIndexes() {
			sel[i] = true
		}
		for i, p := range files {
			if !sel[i] {
				keep = append(keep, p)
			}
		}
		files = keep
		refresh()
	}
	create := func() {
		if len(files) == 0 {
			return
		}
		paths := append([]string(nil), files...)
		exp := sendExpiryValues[max(0, cbExp.CurrentIndex())]
		dls := sendDLValues[max(0, cbDL.CurrentIndex())]
		result.SetVisible(false)
		job.start(busy, func(ctx context.Context, step func(string, int64, int64)) (func(), error) {
			step(T("Κρυπτογράφηση στον υπολογιστή σου…"), 0, 1)
			meta, plain, err := core.SendPack(ctx, paths)
			if err != nil {
				return nil, err
			}
			key, err := core.NewSendKey()
			if err != nil {
				return nil, err
			}
			var ct bytes.Buffer
			ct.Grow(int(core.SendCipherSize(70<<10, core.SendPaddedSize(meta.Size)))) // exact upper bound (padded): one allocation
			err = core.SendEncrypt(&ct, key, meta, bytes.NewReader(plain))
			clear(plain)
			plain = nil // let the plaintext go before the upload
			if err != nil {
				return nil, err
			}
			step(T("Ανέβασμα του κρυπτογραφημένου αρχείου…"), 0, 1)
			l, err := core.DefaultSendClient().SendUpload(ctx, ct.Bytes(), key, exp, dls, func(d, t int64) {
				step(T("Ανέβασμα του κρυπτογραφημένου αρχείου…"), d, t)
			})
			if err != nil {
				return nil, err
			}
			return func() {
				link = l
				linkText = core.SendLinkURL(sendPageURL, l.ID, l.Key)
				linkEdit.SetText(linkText)
				until := l.ExpiresAt.Local().Format("02/01/2006 15:04")
				if l.ExpiresAt.IsZero() {
					until = Tf("%s από τώρα", T(sendExpiryLabels[max(0, cbExp.CurrentIndex())]))
				}
				resultInfo.SetText(Tf("Ισχύει μέχρι %s ή για %s, ό,τι έρθει πρώτο.", until, T(sendDLLabels[max(0, cbDL.CurrentIndex())])))
				result.SetVisible(true)
				btnRevoke.SetEnabled(true)
				status.SetText(T("Το link είναι έτοιμο. Ο διακομιστής κρατά μόνο κρυπτογραφημένα δεδομένα· το κλειδί είναι μόνο μέσα στο link."))
			}, nil
		})
	}
	revoke := func() {
		if link.ID == "" {
			return
		}
		if walk.MsgBox(dlg, appName, T("Να ακυρωθεί το link; Το κρυπτογραφημένο αρχείο σβήνεται από τον διακομιστή και το link παύει να ανοίγει."), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			return
		}
		l := link
		job.start(busy, func(ctx context.Context, step func(string, int64, int64)) (func(), error) {
			step(T("Ακύρωση link…"), 0, 1)
			if err := core.DefaultSendClient().SendDelete(ctx, l); err != nil {
				return nil, err
			}
			return func() {
				clear(link.Key)
				link, linkText = core.SendLink{}, ""
				linkEdit.SetText("")
				result.SetVisible(false)
				status.SetText(T("Το link ακυρώθηκε και το αρχείο σβήστηκε από τον διακομιστή."))
			}, nil
		})
	}

	err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Στείλε με link"), MinSize: Size{Width: 580, Height: 560},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Στείλε αρχεία με ένα link"), Font: Font{Family: fontSemibold, PointSize: 12}},
			Label{Text: T("Τα αρχεία κρυπτογραφούνται εδώ, στον υπολογιστή σου· ανεβαίνει μόνο το κρυπτογραφημένο αντίγραφο. Ο παραλήπτης τα ανοίγει από οποιονδήποτε browser, χωρίς Zzip."), TextColor: gdiColor(cMuted)},
			ListBox{AssignTo: &lb, MultiSelection: true, MinSize: Size{Height: 120}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{AssignTo: &btnAdd, Text: T("+ Αρχεία…"), OnClicked: addFiles},
				PushButton{AssignTo: &btnRemove, Text: T("Αφαίρεση"), OnClicked: removeSel},
				HSpacer{},
				Label{AssignTo: &total, TextColor: gdiColor(cMuted)},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				Label{Text: T("Λήγει σε:")},
				ComboBox{AssignTo: &cbExp, Model: tSlice(sendExpiryLabels), CurrentIndex: 1},
				HSpacer{Size: 12},
				Label{Text: T("Μέχρι:")},
				ComboBox{AssignTo: &cbDL, Model: tSlice(sendDLLabels), CurrentIndex: 1},
				HSpacer{},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{AssignTo: &btnCreate, Text: T("Δημιουργία link"), MinSize: Size{Height: 34}, OnClicked: create},
				PushButton{AssignTo: &btnStop, Text: T("Διακοπή"), Enabled: false, OnClicked: func() {
					if job.cancel != nil {
						job.cancel()
					}
				}},
				HSpacer{},
			}},
			ProgressBar{AssignTo: &bar, MinValue: 0, MaxValue: 1000},
			Label{AssignTo: &status, TextColor: gdiColor(cMuted)},
			Composite{
				AssignTo: &result, Visible: false,
				Layout: VBox{MarginsZero: true, Spacing: 6},
				Children: []Widget{
					LineEdit{AssignTo: &linkEdit, ReadOnly: true},
					Label{AssignTo: &resultInfo},
					Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
						PushButton{AssignTo: &btnCopy, Text: T("Αντιγραφή"), OnClicked: func() {
							if linkText == "" {
								return
							}
							if err := secureCopy(dlg, linkText, 2*time.Minute); err != nil {
								walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
								return
							}
							status.SetText(T("Αντιγράφηκε (σβήνεται από το πρόχειρο σε 2 λεπτά). Επικόλλησέ το στο μήνυμά σου."))
						}},
						PushButton{AssignTo: &btnRevoke, Text: T("Ακύρωση link"), OnClicked: revoke},
						HSpacer{},
					}},
				},
			},
			Label{Text: T(sendHonestNote), Font: Font{Family: fontSemibold, PointSize: 9}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { dlg.Accept() }},
			}},
		},
	}.Create(a.mw)
	if err != nil {
		a.fail(err)
		return
	}
	job.dlg, job.bar, job.status = dlg, bar, status
	dlg.Closing().Attach(func(canceled *bool, reason walk.CloseReason) { job.close() })
	refresh()
	dlg.Run()
	clear(link.Key)
	linkEdit.SetText("")
}

// showOpenLink receives a «Στείλε με link» link inside Zzip (useful also before
// the recipient page is hosted anywhere).
func (a *app) showOpenLink() {
	var (
		dlg              *walk.Dialog
		le               *walk.LineEdit
		bar              *walk.ProgressBar
		status           *walk.Label
		btnOpen, btnStop *walk.PushButton
	)
	job := &sendJob{}
	busy := func(b bool) {
		btnOpen.SetEnabled(!b)
		le.SetEnabled(!b)
		btnStop.SetEnabled(b)
	}
	open := func() {
		text := strings.TrimSpace(le.Text())
		id, _, err := core.ParseSendLink(text)
		if err != nil {
			walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconWarning)
			return
		}
		c := core.DefaultSendClient()
		job.start(busy, func(ctx context.Context, step func(string, int64, int64)) (func(), error) {
			step(T("Έλεγχος link…"), 0, 1)
			info, err := c.SendMetaInfo(ctx, id)
			if err != nil {
				return nil, err
			}
			if !info.Ready {
				return nil, core.ErrSendNotReady
			}
			meta, data, err := c.SendReceive(ctx, text, func(d, t int64) { step(T("Λήψη και αποκρυπτογράφηση…"), d, t) })
			if err != nil {
				return nil, err
			}
			left := info.Remaining - 1
			return func() {
				defer clear(data)
				title := T("Αποθήκευση αρχείου")
				filter := T("Όλα τα αρχεία (*.*)|*.*")
				if strings.EqualFold(filepath.Ext(meta.Name), ".zip") {
					title = Tn(len(meta.Files), "Αποθήκευση .zip (%d αρχείο)", "Αποθήκευση .zip (%d αρχεία)")
					filter = T("Zip (*.zip)|*.zip|") + filter
				}
				if bad := meta.Risky(); len(bad) > 0 {
					shown := bad
					if len(shown) > 5 {
						shown = append(shown[:5:5], "…")
					}
					if walk.MsgBox(dlg, T("Προσοχή: εκτελέσιμο αρχείο"),
						Tf("Προσοχή: εκτελέσιμο αρχείο.\n\n%s\n\nΜπορεί να τρέξει πρόγραμμα στον υπολογιστή σου. Αποθήκευσέ το μόνο αν το περίμενες από αυτόν τον αποστολέα.\n\nΝα αποθηκευτεί;",
							strings.Join(shown, "\n")),
						walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
						status.SetText(T("Δεν αποθηκεύτηκε. (Η λήψη μετρήθηκε στο link.)"))
						return
					}
				}
				fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT | win.OFN_OVERWRITEPROMPT, Title: title, Filter: filter, FilePath: meta.Name}
				ok, _ := fd.ShowSave(dlg)
				if !ok {
					status.SetText(T("Δεν αποθηκεύτηκε. (Η λήψη μετρήθηκε στο link.)"))
					return
				}
				marked, err := saveReceived(fd.FilePath, data, core.SendZoneIdentifier(sendPageURL))
				if err != nil {
					walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
					return
				}
				if !marked {
					walk.MsgBox(dlg, appName, T("Το αρχείο αποθηκεύτηκε, αλλά ο δίσκος (π.χ. στικάκι FAT/exFAT) δεν κρατά την ένδειξη «από το Internet». Έτσι τα Windows (SmartScreen, Προστατευμένη προβολή του Office) δεν θα σε προειδοποιήσουν όταν το ανοίξεις· άνοιξέ το με προσοχή."),
						walk.MsgBoxIconWarning)
				}
				le.SetText("")
				msg := Tf("Αποθηκεύτηκε: %s", fd.FilePath)
				if left > 0 {
					msg = Tf("Αποθηκεύτηκε: %s · %s", fd.FilePath,
						Tn(left, "το link επιτρέπει ακόμα %d λήψη", "το link επιτρέπει ακόμα %d λήψεις"))
				}
				status.SetText(msg)
			}, nil
		})
	}
	err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Άνοιγμα link"), MinSize: Size{Width: 560},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Άνοιγμα link που σου έστειλαν"), Font: Font{Family: fontSemibold, PointSize: 12}},
			Label{Text: T("Επικόλλησε ολόκληρο το link (μαζί με ό,τι ακολουθεί το #). Το αρχείο κατεβαίνει κρυπτογραφημένο και ανοίγει μόνο εδώ. Κάθε άνοιγμα μετράει ως μία λήψη."), TextColor: gdiColor(cMuted)},
			LineEdit{AssignTo: &le, CueBanner: "https://…/#…"},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{AssignTo: &btnOpen, Text: T("Λήψη και άνοιγμα"), MinSize: Size{Height: 34}, OnClicked: open},
				PushButton{AssignTo: &btnStop, Text: T("Διακοπή"), Enabled: false, OnClicked: func() {
					if job.cancel != nil {
						job.cancel()
					}
				}},
				HSpacer{},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { dlg.Accept() }},
			}},
			ProgressBar{AssignTo: &bar, MinValue: 0, MaxValue: 1000},
			Label{AssignTo: &status, TextColor: gdiColor(cMuted)},
		},
	}.Create(a.mw)
	if err != nil {
		a.fail(err)
		return
	}
	job.dlg, job.bar, job.status = dlg, bar, status
	dlg.Closing().Attach(func(canceled *bool, reason walk.CloseReason) { job.close() })
	dlg.Run()
	le.SetText("")
}

// saveReceived writes a received file the way a browser download is written:
// a temp file in the target folder gets the Mark-of-the-Web (Zone.Identifier)
// first, then the content, then it is renamed over the target. So the file
// never exists under its name without the mark. marked is false when the
// volume has no alternate data streams (FAT/exFAT).
func saveReceived(target string, data, zone []byte) (marked bool, err error) {
	f, err := os.CreateTemp(filepath.Dir(target), ".zzip-link-*.part")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	marked = os.WriteFile(tmp+":Zone.Identifier", zone, 0o644) == nil
	if _, err = f.Write(data); err != nil {
		return false, err
	}
	if err = f.Sync(); err != nil {
		return false, err
	}
	if err = f.Close(); err != nil {
		return false, err
	}
	if err = os.Rename(tmp, target); err != nil {
		return false, err
	}
	return marked, nil
}
