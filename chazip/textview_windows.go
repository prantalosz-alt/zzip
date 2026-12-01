package main

// Text editor for .txt/.md/.csv/.log/.json files inside a .zzip: the text exists only in
// this window's memory and is saved straight back into the archive (never to disk).

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf16"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// archiveWritable: Zzip may write a new version of the archive (no read-only
// attribute, and its folder accepts new files).
func archiveWritable(arc string) bool {
	st, err := os.Stat(arc)
	if err != nil || st.Mode().Perm()&0o200 == 0 {
		return false
	}
	f, err := os.CreateTemp(filepath.Dir(arc), ".zzip-w*.tmp")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

type textViewer struct {
	a              *app
	mw             *walk.MainWindow
	te             *walk.TextEdit
	status         *walk.Label
	saveBtn        *walk.PushButton
	ctx            context.Context
	cancel         context.CancelFunc // discard() stops a save that is still running
	arc, pw        string
	name           string
	id             []byte // HeaderID of the archive version the text belongs to
	enc            int
	crlf, mixed    bool
	dirty          bool
	loading        bool
	readOnly       bool
	saving         bool
	closeAfterSave bool
	gone           bool // closed: nothing may touch the window any more
	editProc       uintptr
	onSaved        func(err error) // closing Zzip waits for this save (exitSave)
}

// maxTextView is the largest text this window takes. A Win32 edit control keeps the
// text as UTF-16 (twice the bytes) plus its own line table, lays the whole buffer out
// on every change and is addressed with 32-bit character offsets: handed core's
// MaxMemText (50 MB → 100 MB of UTF-16 and a line table over several million lines) it
// takes minutes to open a file, or fails to show it at all. A few MB is what it holds
// while staying usable; bigger files are better opened with a real editor.
const maxTextView = 4 << 20

// textTooBigMsg: %d MB of text, %d MB limit.
const textTooBigMsg = `Το κείμενο είναι πολύ μεγάλο για τον επεξεργαστή του Zzip: %d MB, όριο %d MB.

Άνοιξέ το με «Άνοιγμα με πρόγραμμα» (προσωρινό αντίγραφο στον ιδιωτικό φάκελο του Zzip, που ξανακλειδώνεται και σβήνεται οριστικά μόλις κλείσεις το πρόγραμμα) ή με «Ξεκλείδωμα σε φάκελο…» και τον δικό σου επεξεργαστή.`

// textViewTooBig: the message for a text that this window cannot hold (nil = it can).
// Zzip never writes the text to disk itself, so the way out is «Άνοιγμα με πρόγραμμα»
// (a protected temporary copy, shredded and relocked when the program closes) or
// unlocking into a folder — never a half-loaded editor window.
func textViewTooBig(n int) error {
	if n <= maxTextView {
		return nil
	}
	return errors.New(Tf(textTooBigMsg, n>>20, maxTextView>>20))
}

func (a *app) openTextViewer(arc, pw, name string, data, id []byte) error {
	if err := textViewTooBig(len(data)); err != nil {
		return err // the caller zeroes data and shows the message
	}
	d, err := decodeText(data)
	core.Zero(data) // only the editor holds the text from now on
	if err != nil {
		return err
	}
	v := &textViewer{a: a, arc: arc, pw: pw, name: name, id: id, enc: d.enc, crlf: d.crlf, mixed: d.mixed}
	v.ctx, v.cancel = context.WithCancel(context.Background())
	note := T("Το κείμενο υπάρχει μόνο στη μνήμη. Ctrl+S: αποθήκευση μέσα στο .zzip.")
	switch {
	case arc == "": // no archive: the Recycle Bin preview
		v.readOnly, note = true, T("Προβολή μόνο για ανάγνωση (από τον Κάδο)")
	case d.readOnly != "":
		v.readOnly, note = true, d.readOnly
	case !archiveWritable(arc):
		v.readOnly, note = true, T("Μόνο ανάγνωση: το αρχείο .zzip δεν μπορεί να αλλάξει (μόνο για ανάγνωση ή φάκελος χωρίς άδεια εγγραφής).")
	}
	var mono *walk.CheckBox
	err = MainWindow{
		AssignTo:   &v.mw,
		Title:      unlockedTitle(filepath.Base(name)),
		Size:       Size{Width: 900, Height: 680},
		MinSize:    Size{Width: 500, Height: 360},
		Font:       Font{Family: fontRegular, PointSize: 10},
		Background: bgBrush{Color: gdiColor(uiPage)},
		Layout:     VBox{Margins: Margins{Left: 12, Top: 12, Right: 12, Bottom: 12}, Spacing: 10},
		Children: []Widget{
			TextEdit{AssignTo: &v.te, VScroll: true, ReadOnly: v.readOnly,
				Font: Font{Family: "Consolas", PointSize: 10},
				OnTextChanged: func() {
					if !v.loading && !v.dirty && !v.gone {
						v.dirty = true
						v.showState(T("Υπάρχουν αλλαγές που δεν αποθηκεύτηκαν."))
					}
				},
				OnKeyDown: func(key walk.Key) {
					safely(func() {
						switch {
						case key == walk.KeyS && walk.ControlDown():
							v.save(false)
						case key == walk.KeyA && walk.ControlDown():
							v.te.SetTextSelection(0, -1)
						}
					})
				}},
			asCard(Composite{ // the toolbar
				Layout: HBox{Margins: Margins{Left: 16, Top: 8, Right: 10, Bottom: 8}, Spacing: 8},
				Children: []Widget{
					CheckBox{AssignTo: &mono, Text: T("Σταθερό πλάτος"), Checked: true, OnCheckedChanged: func() {
						fam := fontRegular
						if mono.Checked() {
							fam = "Consolas"
						}
						if f, err := walk.NewFont(fam, 10, 0); err == nil {
							v.te.SetFont(f)
						}
					}},
					Label{AssignTo: &v.status, TextColor: gdiColor(cMuted), EllipsisMode: EllipsisEnd, MinSize: Size{Width: 200}},
					HSpacer{},
					primary(PushButton{AssignTo: &v.saveBtn, Text: T("Αποθήκευση"), Enabled: !v.readOnly, OnClicked: func() { safely(func() { v.save(false) }) }}),
					PushButton{Text: T("Κλείσιμο"), OnClicked: func() { v.mw.Close() }},
				},
			}),
		},
	}.Create()
	if err != nil {
		v.cancel()
		return err
	}
	if icon, err := walk.NewIconFromResourceId(2); err == nil {
		v.mw.SetIcon(icon)
	}
	excludeFromCapture(v.mw)
	v.te.SetMaxLength(maxTextView) // not 0x7FFFFFFE: see maxTextView
	v.loading = true
	v.te.SetText(d.text)
	v.loading = false
	v.showState(note)
	v.guardClipboard()
	v.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if v.gone {
			return
		}
		if !v.ask() {
			*canceled = true
			return
		}
		v.cleanup() // the window is closing now
	})
	addViewer(v)
	v.mw.Show()
	v.te.SetFocus()
	return nil
}

func (v *textViewer) showState(s string) {
	if !v.gone && v.status != nil {
		v.status.SetText(s)
	}
}

// ---- copying: only through Zzip's protected clipboard ----

var (
	editViewers = map[win.HWND]*textViewer{}
	editProcCB  uintptr
)

// guardClipboard routes copy and cut in the editor through secureCopy: kept out of the
// Win+V history and the cloud clipboard, cleared after 2 minutes and on every lock.
func (v *textViewer) guardClipboard() {
	if editProcCB == 0 {
		editProcCB = syscall.NewCallback(textEditProc)
	}
	h := v.te.Handle()
	editViewers[h] = v
	v.editProc = win.SetWindowLongPtr(h, win.GWLP_WNDPROC, editProcCB)
}

func textEditProc(hwnd win.HWND, msg uint32, wp, lp uintptr) uintptr {
	v := editViewers[hwnd]
	if v == nil {
		return win.DefWindowProc(hwnd, msg, wp, lp)
	}
	ctrl := win.GetKeyState(win.VK_CONTROL) < 0
	shift := win.GetKeyState(win.VK_SHIFT) < 0
	copyMsg := msg == win.WM_COPY || (msg == win.WM_CHAR && wp == 3) ||
		(msg == win.WM_KEYDOWN && wp == win.VK_INSERT && ctrl && !shift)
	cutMsg := msg == win.WM_CUT || (msg == win.WM_CHAR && wp == 24) ||
		(msg == win.WM_KEYDOWN && wp == win.VK_DELETE && shift && !ctrl)
	if copyMsg || cutMsg {
		safely(func() { v.copySelection(cutMsg && !v.readOnly) })
		return 0
	}
	return win.CallWindowProc(v.editProc, hwnd, msg, wp, lp)
}

func (v *textViewer) copySelection(cut bool) {
	if v.gone {
		return
	}
	start, end := v.te.TextSelection() // UTF-16 positions
	if end <= start {
		return
	}
	u := utf16.Encode([]rune(v.te.Text()))
	if start < 0 || end > len(u) {
		return
	}
	if err := secureCopy(v.mw, string(utf16.Decode(u[start:end])), 2*time.Minute); err != nil {
		v.showState(T("Η αντιγραφή απέτυχε."))
		return
	}
	if cut {
		v.te.ReplaceSelectedText("", true)
	}
	v.showState(T("Αντιγράφηκε (χωρίς ιστορικό Win+V/cloud). Το πρόχειρο καθαρίζει σε 2 λεπτά."))
}

// ---- saving ----

// save writes the text back into the archive in the background; editing goes on.
// Nothing happens when there are no changes. A change of format is asked first.
func (v *textViewer) save(closeAfter bool) { v.saveWith(closeAfter, false) }

// saveWith: auto (closing Zzip) asks nothing (autoSaveChoices). true = a save started.
func (v *textViewer) saveWith(closeAfter, auto bool) bool {
	if v.gone || v.readOnly || !v.dirty {
		return false
	}
	if v.saving {
		v.showState(T("Αποθηκεύεται ήδη…"))
		return false
	}
	data, fits := encodeText(v.te.Text(), v.enc, v.crlf)
	if auto {
		toCRLF, toUTF8 := autoSaveChoices(v.mixed, fits)
		if toCRLF {
			v.mixed = false // as «Ναι» to the line-ending question
		}
		if toUTF8 {
			core.Zero(data)
			v.enc = encUTF8
			data, _ = encodeText(v.te.Text(), v.enc, v.crlf)
		}
		return v.startSave(data, closeAfter)
	}
	core.Zero(data)
	if v.mixed {
		if walk.MsgBox(v.mw, appName, T("Το αρχείο έχει ανάμεικτες αλλαγές γραμμής (Windows και Unix). Με την αποθήκευση γίνονται όλες τύπου Windows (CRLF).\n\nΑποθήκευση;"),
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return false
		}
		v.mixed = false
	}
	data, ok := encodeText(v.te.Text(), v.enc, v.crlf)
	if !ok { // the old Greek encoding cannot hold the new text
		core.Zero(data)
		if walk.MsgBox(v.mw, appName, T("Το κείμενο έχει πλέον χαρακτήρες που δεν χωρούν στην παλιά ελληνική κωδικοποίηση (Windows-1253) του αρχείου.\n\nΝα αποθηκευτεί ως UTF-8; Παλιά προγράμματα ίσως το δείχνουν με λάθος χαρακτήρες."),
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return false
		}
		v.enc = encUTF8
		data, _ = encodeText(v.te.Text(), v.enc, v.crlf)
	}
	return v.startSave(data, closeAfter)
}

// startSave writes data (then zeroed) into the archive in the background.
func (v *textViewer) startSave(data []byte, closeAfter bool) bool {
	v.saving, v.closeAfterSave = true, closeAfter
	v.dirty = false // edits made while saving mark it dirty again
	v.saveBtn.SetEnabled(false)
	v.showState(T("Αποθηκεύεται μέσα στο .zzip…"))
	ctx, arc, pw, name, id := v.ctx, v.arc, v.pw, v.name, v.id
	viewerSaves.Add(1)
	safeGo("text viewer save", func() {
		released := false
		defer func() {
			if !released { // panicked: the session end must not wait for this save
				viewerSaves.Done()
			}
		}()
		newID, err := core.ReplaceEntryBytesID(ctx, arc, pw, name, data, core.MaxParams, id)
		core.Zero(data)
		released = true
		viewerSaves.Done()
		v.a.mw.Synchronize(func() {
			safely(func() { v.saved(newID, err) })
		})
	})
	return true
}

func (v *textViewer) saved(newID []byte, err error) {
	v.saving = false
	cb := v.onSaved
	v.onSaved = nil
	if v.gone {
		return
	}
	v.saveBtn.SetEnabled(true)
	if err != nil {
		v.dirty, v.closeAfterSave = true, false
		msg := Tf("Οι αλλαγές ΔΕΝ αποθηκεύτηκαν: %s", saveErrText(err))
		if errors.Is(err, core.ErrArchiveSwapped) {
			msg += "\n\n" + T("Αντίγραψε το κείμενο αλλού αν το χρειάζεσαι πριν κλείσεις το παράθυρο.")
		}
		var elsewhere *core.ErrEntrySavedElsewhere
		if errors.As(err, &elsewhere) {
			v.showState(T("ΔΕΝ αποθηκεύτηκε: το ίδιο αρχείο αποθηκεύτηκε από άλλο παράθυρο του Zzip."))
		} else {
			v.showState(T("Οι αλλαγές ΔΕΝ αποθηκεύτηκαν."))
		}
		if cb != nil { // closing Zzip: it reports (and keeps this window open)
			cb(err)
			return
		}
		walk.MsgBox(v.mw, appName, msg, walk.MsgBoxIconError)
		return
	}
	if cb != nil {
		defer cb(nil)
	}
	propagateArchiveID(v, v.id, newID)
	v.id = newID
	v.showState(Tf("Αποθηκεύτηκε %s.", time.Now().Format("15:04")))
	if v.closeAfterSave && !v.dirty {
		v.finish()
	}
}

// propagateArchiveID: after v saved, the other windows of the same archive that show a
// DIFFERENT entry and started from the same version follow the new version (their
// entry was not touched). A second window of the SAME entry keeps the old version: its
// save is refused (core.ErrEntrySavedElsewhere) and its text stays open.
func propagateArchiveID(v *textViewer, oldID, newID []byte) {
	if len(oldID) == 0 || len(newID) == 0 {
		return
	}
	key := core.ArchiveKey(v.arc)
	for _, o := range openViewers {
		t, ok := o.(*textViewer)
		if !ok || t == v || t.gone || t.arc == "" || t.name == v.name || core.ArchiveKey(t.arc) != key {
			continue
		}
		if bytes.Equal(t.id, oldID) {
			t.id = newID
		}
	}
}

// ---- closing ----

// exitSave (memViewer): closing Zzip saves unsaved edits as Ctrl+S would, without a
// question (planViewerExit). done runs on the UI thread when the text is in the
// archive (or the save failed); false = nothing to wait for.
func (v *textViewer) exitSave(done func(err error)) bool {
	switch planViewerExit(v.gone, v.readOnly, v.dirty, v.saving) {
	case viewerWaitSave: // then once more if it was edited during that save
		v.onSaved = func(err error) {
			if err == nil && v.dirty && v.exitSave(done) {
				return
			}
			done(err)
		}
		return true
	case viewerSaveNow:
		if !v.saveWith(false, true) {
			return false
		}
		v.onSaved = done
		return true
	}
	return false
}

// ask: may the window close? Unsaved changes → Ναι = save, then close; Όχι = close
// without saving; Άκυρο = stay.
func (v *textViewer) ask() bool {
	if v.saving {
		walk.MsgBox(v.mw, appName, T("Περίμενε να τελειώσει η αποθήκευση."), walk.MsgBoxIconInformation)
		return false
	}
	if v.dirty && !v.readOnly {
		switch walk.MsgBox(v.mw, appName, Tf("Αποθήκευση των αλλαγών στο «%s» μέσα στο .zzip;", filepath.Base(v.name)),
			walk.MsgBoxYesNoCancel|walk.MsgBoxIconQuestion) {
		case walk.DlgCmdYes:
			v.save(true) // closes when saved
			return false
		case walk.DlgCmdNo:
		default:
			return false
		}
	}
	return true
}

// discard: panic key / locks. No questions, no saving; a save still running is stopped
// before it replaces the archive.
func (v *textViewer) discard() { v.finish() }

// finish forgets everything and closes the window.
func (v *textViewer) finish() {
	if v.gone {
		return
	}
	v.cleanup()
	v.mw.Close() // Closing sees gone and lets it close
}

// cleanup forgets the text, the password and the archive (the window stays as it is).
func (v *textViewer) cleanup() {
	if v.gone {
		return
	}
	v.gone = true
	v.cancel()
	removeViewer(v)
	if v.editProc != 0 {
		h := v.te.Handle()
		win.SetWindowLongPtr(h, win.GWLP_WNDPROC, v.editProc)
		delete(editViewers, h)
	}
	v.loading = true
	v.te.SetText("") // empties the edit control's buffer
	v.pw, v.arc, v.name, v.id = "", "", "", nil
}
