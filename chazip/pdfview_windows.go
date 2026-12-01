package main

// PDF viewer for PDF files inside a .zzip: the decrypted PDF stays in memory and is
// handed to an embedded Edge WebView2 (InPrivate, scripts off, no save/print) as the
// answer to https://zzip.local/doc.pdf. The browser's profile folder is wiped on close.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/jchv/go-webview2/pkg/edge"
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

const (
	pdfHost = "https://zzip.local/"
	pdfURL  = pdfHost + "doc.pdf"
	// command line for the browser processes (best effort; read when they start)
	wv2Args = "--disable-breakpad --disable-crash-reporter --no-first-run --disk-cache-size=1 --disable-features=msSmartScreenProtection"
)

var (
	procSHCreateMemStream = windows.NewLazySystemDLL("shlwapi.dll").NewProc("SHCreateMemStream")

	// interface IDs, from the WebView2 SDK
	iidCoreWebView2_4       = windows.GUID{Data1: 0x20d02d59, Data2: 0x6df2, Data3: 0x42dc, Data4: [8]byte{0xbd, 0x06, 0xf9, 0x8a, 0x69, 0x4b, 0x13, 0x02}}
	iidSettings7            = windows.GUID{Data1: 0x488dc902, Data2: 0x35ef, Data3: 0x42d2, Data4: [8]byte{0xbc, 0x7d, 0x94, 0xb6, 0x5c, 0x4b, 0xc4, 0x9c}}
	iidNavStartingHandler   = windows.GUID{Data1: 0x9adbe429, Data2: 0xf36d, Data3: 0x432b, Data4: [8]byte{0x9d, 0xdc, 0xf8, 0x88, 0x1f, 0xbd, 0x76, 0xe3}}
	iidNewWindowHandler     = windows.GUID{Data1: 0xd4c185fe, Data2: 0xc81c, Data3: 0x4989, Data4: [8]byte{0x97, 0xaf, 0x2d, 0x3f, 0xa7, 0xab, 0x56, 0x51}}
	iidDownloadStartHandler = windows.GUID{Data1: 0xefedc989, Data2: 0xc396, Data3: 0x41ca, Data4: [8]byte{0x83, 0xf7, 0x07, 0xf8, 0x45, 0xa5, 0x57, 0x24}}
)

// Method numbers in the WebView2 interfaces (counted from the SDK's interface order,
// IUnknown = 0..2).
const (
	wvGetSettings             = 3
	wvAddNavigationStarting   = 7
	wvGetBrowserProcessID     = 37
	wvAddNewWindowRequested   = 44
	wv4AddDownloadStarting    = 75
	envCreateResourceResponse = 4
	ctrlClose                 = 24
	navArgsGetURI             = 3
	navArgsPutCancel          = 8
	newWinArgsPutHandled      = 6
	dlArgsPutCancel           = 5
	// ICoreWebView2Settings7 (includes Settings 1–6)
	setScript         = 4
	setWebMessage     = 6
	setScriptDialogs  = 8
	setStatusBar      = 10
	setDevTools       = 12
	setContextMenus   = 14
	setHostObjects    = 16
	setZoomControl    = 18
	setErrorPage      = 20
	setPasswordSave   = 26
	setAutofill       = 28
	setHiddenPdfItems = 34
	// COREWEBVIEW2_PDF_TOOLBAR_ITEMS: SAVE | PRINT | SAVE_AS | FULL_SCREEN | MORE_SETTINGS
	pdfHiddenItems = 0x1 | 0x2 | 0x4 | 0x800 | 0x1000
)

type pdfViewer struct {
	a        *app
	mw       *walk.MainWindow
	host     *walk.Composite
	chrome   *edge.Chromium
	data     []byte
	name     string
	dir      string        // the browser's private profile folder
	handlers []*comHandler // kept alive while the browser may call them
	proc     windows.Handle
	gone     bool
}

// wv2Root holds the browsers' private profile folders.
func wv2Root() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip")
}

// wipeBrowserDirsNow wipes the given profile folders right now; with none given (UI
// thread only), every one not used by an open viewer — at Zzip start, whatever a crash
// or a power cut left. It returns the folders that are still there.
func wipeBrowserDirsNow(dirs ...string) []string {
	busy := map[string]bool{}
	if len(dirs) == 0 {
		dirs, _ = filepath.Glob(filepath.Join(wv2Root(), "wv2-*"))
		for _, v := range openViewers {
			if p, ok := v.(*pdfViewer); ok {
				busy[strings.ToLower(p.dir)] = true
			}
		}
	}
	var left []string
	for _, d := range dirs {
		if busy[strings.ToLower(d)] {
			continue
		}
		wipeDir(d)
		if _, err := os.Stat(d); err == nil {
			left = append(left, d)
		}
	}
	return left
}

// wipeBrowserDirsLater keeps retrying in the background while browser processes still
// hold files.
func wipeBrowserDirsLater(dirs []string) {
	if len(dirs) == 0 {
		return
	}
	safeGo("wipe browser dirs", func() {
		for try := 0; try < 30 && len(dirs) > 0; try++ {
			time.Sleep(2 * time.Second)
			var left []string
			for _, d := range dirs {
				wipeDir(d)
				if _, err := os.Stat(d); err == nil {
					left = append(left, d)
				}
			}
			dirs = left
		}
	})
}

func (a *app) openPDFViewer(name string, data []byte) error {
	wipeBrowserDirsLater(wipeBrowserDirsNow()) // leftovers of earlier viewers
	werExcludeViewers()                        // a crash report must not carry the PDF (wer_windows.go)
	dir := filepath.Join(wv2Root(), "wv2-"+randomName())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	core.MakePrivate(dir)
	v := &pdfViewer{a: a, data: data, name: name, dir: dir}
	err := MainWindow{
		AssignTo: &v.mw,
		Title:    unlockedTitle(filepath.Base(name)),
		Size:     Size{Width: 1000, Height: 760},
		MinSize:  Size{Width: 500, Height: 400},
		Font:     Font{Family: fontRegular, PointSize: 10},
		Layout:   VBox{MarginsZero: true, Spacing: 0},
		Children: []Widget{
			Composite{ // the toolbar: a white strip with the same pills as the app
				Background: bgBrush{Color: gdiColor(uiCard)},
				Layout:     HBox{Margins: Margins{Left: 14, Top: 8, Right: 10, Bottom: 8}, Spacing: 8},
				Children: []Widget{
					Label{Text: T("Μόνο στη μνήμη· δεν γράφεται στον δίσκο. Χωρίς αποθήκευση, εκτύπωση και αντιγραφή."), TextColor: gdiColor(cMuted), EllipsisMode: EllipsisEnd},
					HSpacer{},
					PushButton{Text: T("Κλείσιμο"), OnClicked: func() { v.mw.Close() }},
				},
			},
			Composite{AssignTo: &v.host, Layout: VBox{MarginsZero: true}},
		},
	}.Create()
	if err != nil {
		os.RemoveAll(dir)
		return err
	}
	if icon, err := walk.NewIconFromResourceId(2); err == nil {
		v.mw.SetIcon(icon)
	}
	excludeFromCapture(v.mw)
	v.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		safely(func() { v.cleanup(true) }) // a PDF has nothing to save
	})
	addViewer(v)
	v.mw.Show()

	v.chrome = edge.NewChromium()
	v.chrome.DataPath = dir
	v.chrome.InPrivate = true // refused (Embed fails) if this runtime cannot do it
	v.chrome.SetGlobalPermission(edge.CoreWebView2PermissionStateDeny)
	old, had := os.LookupEnv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
	os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", wv2Args)
	ok := v.chrome.Embed(uintptr(v.host.Handle()))
	if had {
		os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", old)
	} else {
		os.Unsetenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
	}
	if v.gone { // closed, panic key or a lock while the browser was starting
		v.stopBrowser(false)
		return nil
	}
	if !ok || v.chrome.WebView() == nil {
		v.discard()
		return errors.New(T("Δεν ξεκίνησε με ασφάλεια το WebView2 για την προβολή του PDF (χρειάζεται ενημερωμένο Microsoft Edge WebView2). Άνοιξέ το με «Ξεκλείδωμα σε φάκελο…»."))
	}
	if err := v.lockDown(); err != nil { // fail closed
		v.discard()
		return err
	}
	v.chrome.AcceleratorKeyCallback = func(key uint) (block bool) {
		block = true
		safely(func() { block = blockBrowserKeys(key) })
		return block
	}
	v.chrome.WebResourceRequestedCallback = func(req *edge.ICoreWebView2WebResourceRequest, args *edge.ICoreWebView2WebResourceRequestedEventArgs) {
		safely(func() { v.serve(req, args) })
	}
	v.chrome.AddWebResourceRequestedFilter("*", edge.COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
	v.host.SizeChanged().Attach(func() {
		if !v.gone {
			v.chrome.Resize()
		}
	})
	v.chrome.Resize()
	v.chrome.Navigate(pdfURL)
	v.chrome.Focus()
	return nil
}

// errLockDown is built when it is needed, not at start-up, so its text is in the
// language the UI is in by then (a package variable is made before initLang runs).
func errLockDown() error {
	return errors.New(T("Το PDF δεν εμφανίζεται: δεν μπόρεσαν να απενεργοποιηθούν με σιγουριά η αποθήκευση, η εκτύπωση και τα σενάρια του προγράμματος προβολής (χρειάζεται ενημερωμένο Microsoft Edge WebView2)."))
}

// lockDown: scripts, dev tools, menus, save/print buttons, navigation away, new
// windows and downloads all off. Any failure refuses the PDF.
func (v *pdfViewer) lockDown() error {
	wv := (*comObj)(unsafe.Pointer(v.chrome.WebView()))
	if pid := uint32(0); comCall(wv, wvGetBrowserProcessID, uintptr(unsafe.Pointer(&pid))) == 0 && pid != 0 {
		v.proc, _ = windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	}
	var settings, s7 *comObj
	if comCall(wv, wvGetSettings, uintptr(unsafe.Pointer(&settings))) != 0 || settings == nil {
		return errLockDown()
	}
	defer comRelease(settings)
	if comCall(settings, 0, uintptr(unsafe.Pointer(&iidSettings7)), uintptr(unsafe.Pointer(&s7))) != 0 || s7 == nil {
		return errLockDown()
	}
	defer comRelease(s7)
	for _, set := range [][2]uintptr{
		{setScript, 0}, {setWebMessage, 0}, {setScriptDialogs, 0}, {setStatusBar, 0},
		{setDevTools, 0}, {setContextMenus, 0}, {setHostObjects, 0}, {setZoomControl, 1},
		{setErrorPage, 0}, {setPasswordSave, 0}, {setAutofill, 0}, {setHiddenPdfItems, pdfHiddenItems},
	} {
		if comCall(s7, int(set[0]), set[1]) != 0 {
			return errLockDown()
		}
	}
	var token int64
	nav := newComHandler(iidNavStartingHandler, func(sender, args *comObj) {
		var p *uint16
		comCall(args, navArgsGetURI, uintptr(unsafe.Pointer(&p)))
		uri := windows.UTF16PtrToString(p)
		if p != nil {
			windows.CoTaskMemFree(unsafe.Pointer(p))
		}
		if v.gone || !(uri == pdfURL || strings.HasPrefix(uri, pdfURL+"#")) {
			comCall(args, navArgsPutCancel, 1)
		}
	})
	newWin := newComHandler(iidNewWindowHandler, func(sender, args *comObj) {
		comCall(args, newWinArgsPutHandled, 1) // handled, and no window given: nothing opens
	})
	dl := newComHandler(iidDownloadStartHandler, func(sender, args *comObj) {
		comCall(args, dlArgsPutCancel, 1)
	})
	v.handlers = append(v.handlers, nav, newWin, dl)
	if comCall(wv, wvAddNavigationStarting, uintptr(unsafe.Pointer(nav)), uintptr(unsafe.Pointer(&token))) != 0 ||
		comCall(wv, wvAddNewWindowRequested, uintptr(unsafe.Pointer(newWin)), uintptr(unsafe.Pointer(&token))) != 0 {
		return errLockDown()
	}
	var wv4 *comObj
	if comCall(wv, 0, uintptr(unsafe.Pointer(&iidCoreWebView2_4)), uintptr(unsafe.Pointer(&wv4))) != 0 || wv4 == nil {
		return errLockDown()
	}
	defer comRelease(wv4)
	if comCall(wv4, wv4AddDownloadStarting, uintptr(unsafe.Pointer(dl)), uintptr(unsafe.Pointer(&token))) != 0 {
		return errLockDown()
	}
	return nil
}

// blockBrowserKeys stops print, save, open, new window, reload, copy and developer
// tools keys (the PDF can be read, not copied or saved).
func blockBrowserKeys(key uint) bool {
	ctrl := win.GetKeyState(win.VK_CONTROL) < 0
	switch {
	case key == win.VK_F12, key == win.VK_F5, key == win.VK_F7:
		return true
	case ctrl && (key == win.VK_INSERT || strings.ContainsRune("PSONJUIRCX", rune(key))):
		return true
	}
	return false
}

// serve answers every request: the PDF from memory, 404 for anything else, 500 when
// the answer cannot be built.
func (v *pdfViewer) serve(req *edge.ICoreWebView2WebResourceRequest, args *edge.ICoreWebView2WebResourceRequestedEventArgs) {
	uri, _ := req.GetUri()
	env := v.chrome.Environment()
	if env == nil {
		return
	}
	status, reason, headers := 404, "Not Found", "Cache-Control: no-store"
	var stream *comObj
	if !v.gone && len(v.data) > 0 && uri == pdfURL {
		r, _, _ := procSHCreateMemStream.Call(uintptr(unsafe.Pointer(&v.data[0])), uintptr(len(v.data)))
		stream = *(**comObj)(unsafe.Pointer(&r)) // the IStream* Windows returned (a copy of the PDF)
		if stream != nil {
			status, reason = 200, "OK"
			headers = "Content-Type: application/pdf\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff"
		} else {
			status, reason = 500, "Internal Server Error"
		}
	}
	rp, _ := windows.UTF16PtrFromString(reason)
	hp, _ := windows.UTF16PtrFromString(headers)
	var resp *comObj
	var sp uintptr
	if stream != nil {
		sp = uintptr(unsafe.Pointer(stream))
	}
	if comCall((*comObj)(unsafe.Pointer(env)), envCreateResourceResponse, sp, uintptr(status),
		uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(hp)), uintptr(unsafe.Pointer(&resp))) == 0 && resp != nil {
		args.PutResponse((*edge.ICoreWebView2WebResourceResponse)(unsafe.Pointer(resp)))
		comRelease(resp) // the browser keeps its own reference
	}
	comRelease(stream)
}

// exitSave (memViewer; Zzip quits): nothing to save. Close now, wait for the browser
// and wipe its folder.
func (v *pdfViewer) exitSave(func(error)) bool {
	if !v.gone {
		v.cleanup(true)
		v.mw.Close()
	}
	return false
}

// discard (panic key, locks): close at once; the folder is wiped in the background.
func (v *pdfViewer) discard() {
	if v.gone {
		return
	}
	v.cleanup(false)
	v.mw.Close()
}

// cleanup forgets the PDF and stops the browser. wait: wait (≤ 5 s) for the browser
// process to end and wipe its profile folder now; otherwise in the background.
func (v *pdfViewer) cleanup(wait bool) {
	if v.gone {
		return
	}
	v.gone = true
	removeViewer(v)
	core.Zero(v.data)
	v.data = nil
	v.stopBrowser(wait)
}

func (v *pdfViewer) stopBrowser(wait bool) {
	if v.chrome != nil {
		if c := v.chrome.GetController(); c != nil {
			comCall((*comObj)(unsafe.Pointer(c)), ctrlClose) // ends the browser processes
		}
	}
	proc, dir := v.proc, v.dir
	v.proc = 0
	finish := func() {
		if proc != 0 {
			windows.WaitForSingleObject(proc, 5000)
			windows.CloseHandle(proc)
		}
		wipeBrowserDirsLater(wipeBrowserDirsNow(dir))
	}
	if wait {
		finish()
	} else {
		go finish()
	}
}
