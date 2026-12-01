package main

// Text and PDF files from a .zzip open INSIDE Zzip, decrypted only in memory (never
// written to disk), and close again on the panic key, screen lock, sleep and idle lock.

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/jchv/go-webview2/webviewloader"
	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

// memViewer is an open in-memory viewer window (textViewer, pdfViewer).
type memViewer interface {
	// discard closes the window at once WITHOUT saving and forgets the decrypted data.
	discard()
	// exitSave (Zzip closes, «Κλείδωμα όλων»): saves unsaved edits without a question
	// (as Ctrl+S would); true = done will be called on the UI thread when finished.
	exitSave(done func(err error)) bool
}

// openViewers are the viewer windows open now (UI thread only).
var openViewers []memViewer

func addViewer(v memViewer) { openViewers = append(openViewers, v) }

func removeViewer(v memViewer) {
	var keep []memViewer
	for _, o := range openViewers {
		if o != v {
			keep = append(keep, o)
		}
	}
	openViewers = keep
}

// closeViewers is for the panic key and the locks: every viewer closes now, unsaved
// text is discarded, decrypted bytes are zeroed and PDF browser folders are wiped.
func closeViewers() {
	for _, v := range append([]memViewer{}, openViewers...) {
		v.discard()
	}
	openViewers = nil
}

// closeSavedViewers is closeViewers after a bug in Zzip (endEmergency): a window that
// still holds unsaved work (its automatic save failed, or LibreOffice is still open)
// stays open; the others close. kept: how many stayed, cloud: one of them is from the
// cloud folder (which then stays unlocked for it).
func closeSavedViewers() (kept int, cloud bool) {
	var keep []memViewer
	for _, v := range append([]memViewer{}, openViewers...) {
		if viewerUnsaved(v) {
			keep = append(keep, v)
			for _, c := range cvs.viewers {
				cloud = cloud || c == v
			}
			continue
		}
		v.discard()
	}
	openViewers = keep
	return len(keep), cloud
}

// viewerUnsaved: the viewer may hold work that is nowhere else.
func viewerUnsaved(v memViewer) bool {
	switch t := v.(type) {
	case *textViewer:
		return !t.gone && !t.readOnly && (t.dirty || t.saving)
	case *cvTextViewer:
		return !t.gone && !t.readOnly && (t.dirty || t.saving)
	case *loSession:
		return !t.isGone() // LibreOffice still open: it may hold unsaved changes
	}
	return false
}

// viewerSaves counts text saves still writing into an archive.
var viewerSaves sync.WaitGroup

// waitViewerSaves waits (at most d) for running viewer saves to finish or give up after
// their viewer was discarded. Called by the panic key before it re-locks other files.
func waitViewerSaves(d time.Duration) {
	done := make(chan struct{})
	safeGoRecover("viewer saves wait", nil, func() { viewerSaves.Wait(); close(done) })
	select {
	case <-done:
	case <-time.After(d):
	}
}

// safely runs a viewer callback: a bug in a viewer must never take Zzip (and its
// locks) down with it, least of all from inside a Windows or WebView2 callback.
func safely(f func()) {
	defer func() { recover() }()
	f()
}

// memKind tells how an entry opens: "text", "pdf" or "" (with its program, as before).
func memKind(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt", ".md", ".csv", ".tsv", ".log", ".json", ".xml", ".ini", ".yaml", ".yml",
		".cfg", ".conf", ".ps1", ".bat", ".html", ".htm", ".sql", ".srt", ".env":
		return "text" // shown as plain text (HTML too: never rendered)
	case ".pdf":
		return "pdf"
	}
	return ""
}

// openEntry opens one entry of the archive shown on «Ξεκλείδωμα»: text and PDF inside
// Zzip from memory, everything else with its program (openEntryFile).
func (a *app) openEntry(name string) {
	actRecord(actUnlock, areaArchive) // a file opened from an archive (counted on the attempt)
	kind := memKind(name)
	if kind == "" {
		if a.openEntryInLibreOffice(name) { // Office documents: protected LibreOffice, from memory
			if getSetting("LONoteShown") != "1" {
				setSetting("LONoteShown", "1")
				walk.MsgBox(a.mw, appName, T(libreOfficeNote), walk.MsgBoxIconInformation)
			}
			return
		}
		if isLibreOfficeDoc(name) && getSetting("LOMissingShown") != "1" {
			setSetting("LOMissingShown", "1")
			walk.MsgBox(a.mw, appName, T(libreOfficeMissingNote), walk.MsgBoxIconInformation)
		}
		a.openEntryFile(name)
		return
	}
	if kind == "pdf" && !webView2Available() {
		if walk.MsgBox(a.mw, appName, Tf("Για να ανοίγουν τα PDF μέσα στο Zzip χρειάζεται το Microsoft Edge WebView2, που δεν βρέθηκε σε αυτόν τον υπολογιστή.\n\nΑν συνεχίσεις, το «%s» θα γραφτεί ΞΕΚΛΕΙΔΩΤΟ σε προσωρινό αρχείο στον δίσκο και θα ανοίξει με το πρόγραμμα PDF του υπολογιστή. Το αντίγραφο σβήνεται οριστικά μόλις το κλείσεις.\n\nΣυνέχεια;", filepath.Base(name)),
			walk.MsgBoxOKCancel|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdOK {
			return
		}
		a.openEntryFile(name)
		return
	}
	arc, pw, ok := a.checkExtractInputs()
	if !ok {
		return
	}
	limit := int64(core.MaxMemText)
	if kind == "pdf" {
		limit = core.MaxMemPDF
	}
	gen := a.lockGen
	var data, id []byte
	a.runThen(T("Ξεκλείδωμα στη μνήμη…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var err error
		data, id, err = core.ReadEntry(ctx, arc, pw, name, limit)
		if errors.Is(err, core.ErrEntryTooBig) {
			return "", errors.New(Tf("Το «%s» είναι πολύ μεγάλο για να ανοίξει μέσα στο Zzip (όριο %d MB). Αποσυμπίεσέ το με «Ξεκλείδωμα σε φάκελο…».", filepath.Base(name), limit>>20))
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + Tf("Το «%s» άνοιξε μέσα στο Zzip. Δεν γράφτηκε πουθενά στον δίσκο.", filepath.Base(name)), nil
	}, func() {
		defer func() {
			if r := recover(); r != nil { // a viewer bug never takes Zzip down
				core.Zero(data)
				a.fail(errors.New(T("Το παράθυρο προβολής δεν άνοιξε λόγω εσωτερικού σφάλματος. Άνοιξέ το με «Ξεκλείδωμα σε φάκελο…».")))
			}
		}()
		if gen != a.lockGen { // panic / screen lock meanwhile: never show it
			core.Zero(data)
			return
		}
		var err error
		if kind == "text" {
			err = a.openTextViewer(arc, pw, name, data, id)
		} else {
			err = a.openPDFViewer(name, data)
		}
		if err != nil {
			core.Zero(data)
			a.fail(err)
		}
	})
}

var procSetWindowDisplayAffinity = windows.NewLazySystemDLL("user32.dll").NewProc("SetWindowDisplayAffinity")

// excludeFromCapture keeps a viewer window out of screenshots, screen recording and
// screen sharing (WDA_EXCLUDEFROMCAPTURE; on Windows before 10 2004 it shows black).
func excludeFromCapture(w walk.Form) {
	const wdaMonitor, wdaExcludeFromCapture = 0x1, 0x11
	if r, _, _ := procSetWindowDisplayAffinity.Call(uintptr(w.Handle()), wdaExcludeFromCapture); r == 0 {
		procSetWindowDisplayAffinity.Call(uintptr(w.Handle()), wdaMonitor)
	}
}

// includeInCapture undoes excludeFromCapture (WDA_NONE).
func includeInCapture(w walk.Form) {
	procSetWindowDisplayAffinity.Call(uintptr(w.Handle()), 0)
}

// webView2Available: the Edge WebView2 runtime is installed.
func webView2Available() bool {
	v, err := webviewloader.GetInstalledVersion()
	return err == nil && v != ""
}

// ---- minimal COM helpers for the WebView2 calls the binding does not offer ----

// comObj is any COM interface pointer: its first word is the method table.
type comObj struct{ vtbl *[128]uintptr }

//go:uintptrescapes
func comCall(o *comObj, method int, args ...uintptr) uintptr {
	all := append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)
	r, _, _ := syscall.SyscallN(o.vtbl[method], all...)
	return r
}

func comRelease(o *comObj) {
	if o != nil {
		comCall(o, 2)
	}
}

// comHandler is a COM event handler (IUnknown + Invoke(sender, args)) made in Go.
type comHandler struct {
	vtbl   *comHandlerVtbl
	iid    windows.GUID // the handler interface it implements
	invoke func(sender, args *comObj)
}

var iidIUnknown = windows.GUID{Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}

type comHandlerVtbl struct{ qi, addRef, release, invoke uintptr }

var handlerVtbl *comHandlerVtbl

func newComHandler(iid windows.GUID, invoke func(sender, args *comObj)) *comHandler {
	if handlerVtbl == nil { // callbacks are a limited resource: made once
		handlerVtbl = &comHandlerVtbl{
			qi: syscall.NewCallback(func(this *comHandler, riid *windows.GUID, out **comHandler) uintptr {
				if riid != nil && (*riid == iidIUnknown || *riid == this.iid) {
					*out = this
					return 0
				}
				*out = nil
				return 0x80004002 // E_NOINTERFACE
			}),
			addRef:  syscall.NewCallback(func(this *comHandler) uintptr { return 1 }),
			release: syscall.NewCallback(func(this *comHandler) uintptr { return 1 }),
			invoke: syscall.NewCallback(func(this *comHandler, sender, args *comObj) uintptr {
				if this.invoke != nil {
					safely(func() { this.invoke(sender, args) })
				}
				return 0
			}),
		}
	}
	return &comHandler{vtbl: handlerVtbl, iid: iid, invoke: invoke}
}

// saveErrText explains why an edit was not saved into the .zzip. A shared file whose
// recipient key differs from the contact's stored one is named plainly.
func saveErrText(err error) string {
	var rk *core.RecipientKeyChangedError
	if errors.As(err, &rk) {
		return Tf("Το κλειδί της επαφής %s στο αρχείο διαφέρει από αυτό που έχεις· έλεγξε τον αριθμό ασφαλείας.", rk.Name)
	}
	return errText(err)
}
