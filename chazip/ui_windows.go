package main

// The shared look on Windows (docs/ui-style.md).
//
// Buttons: every push button of a Zzip window becomes an owner-drawn native BUTTON.
// The control stays what it was (Tab order, Enter and Space, Alt+letter, the dialog's
// default button, the screen-reader name, Enabled, Visible, OnClicked): only its
// painting is ours. The parent's WM_DRAWITEM is caught by subclassing the parent; the
// button itself is subclassed for hover, the hand cursor, its ideal size, and to keep
// BS_OWNERDRAW when walk or the dialog manager switches BS_DEFPUSHBUTTON on and off.
// A thread CBT hook themes each Zzip window when it is first activated, and buttons
// created later on the next tick (uiFlush).
//
// Cards: a Composite with the uiCard background gets a rounded card bitmap as its
// brush (walk aligns bitmap brushes for its children, as GradientComposite does).
// Panels: custom widgets that paint a uiScene (header, hero, banner, empty state).

import (
	"image"
	"image/color"
	"math"
	"reflect"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// uiFS is the font size setting (A−/A/A+) the owner-drawn buttons and panels use.
var uiFS = 1.0

var uiMeasureCache *textMeasure

func uiM() *textMeasure {
	if uiMeasureCache == nil {
		uiMeasureCache = newTextMeasure()
	}
	return uiMeasureCache
}

var (
	user32UI           = windows.NewLazySystemDLL("user32.dll")
	procSetWindowsHook = user32UI.NewProc("SetWindowsHookExW")
	procCallNextHook   = user32UI.NewProc("CallNextHookEx")
	procFillRect       = user32UI.NewProc("FillRect")
	procGetWindowTextW = user32UI.NewProc("GetWindowTextW")
	procGetWindowTextL = user32UI.NewProc("GetWindowTextLengthW")
	procIsWindow       = user32UI.NewProc("IsWindow")
)

const (
	whCBT           = 5
	hcbtActivate    = 5
	hcbtCreateWnd   = 3
	odsNoFocusRect  = 0x0200
	odsNoAccel      = 0x0100
	bsTypeMask      = 0xF
	gwlStyle        = -16
	dlgcButton      = 0x2000
	dlgcDefPush     = 0x0010
	dlgcUndefPush   = 0x0020
	wmGetDlgCode    = 0x0087
	wmEnable        = 0x000A
	wmSetText       = 0x000C
	wmNCDestroy     = 0x0082
	wmSetCursor     = 0x0020
	wmEraseBkgnd    = 0x0014
	wmMouseMove     = 0x0200
	wmStyleChanging = 0x007C
)

// ---- owner-drawn buttons ----

type ownBtn struct {
	hwnd     win.HWND
	spec     ownSpec
	explicit bool // the role was set by code (not guessed)
	dynDef   bool // the dialog's current default button (BS_DEFPUSHBUTTON)
	hover    bool
	proc     uintptr // the window procedure we replaced
	pb       *walk.PushButton
	lastW    int // the width the ideal height was given for
}

var (
	owns       = map[win.HWND]*ownBtn{}
	ownParents = map[win.HWND]uintptr{}
	ownByPB    = map[*walk.PushButton]*ownBtn{}
	ownBtnCB   = windows.NewCallback(ownBtnProc)
	ownParCB   = windows.NewCallback(ownParentProc)
	cbtCB      = windows.NewCallback(cbtProc)
	cbtHook    uintptr
	uiCreated  []win.HWND
	uiRoots    = map[win.HWND]bool{}
)

// pendingSpec: a role given in a declaration, applied once the button exists.
type pendingSpec struct {
	pb   **walk.PushButton
	spec ownSpec
}

var pendingSpecs []pendingSpec

// withSpec gives a declared PushButton an owner-drawn role.
func withSpec(pb PushButton, spec ownSpec) PushButton {
	if pb.AssignTo == nil {
		pb.AssignTo = new(*walk.PushButton)
	}
	pendingSpecs = append(pendingSpecs, pendingSpec{pb.AssignTo, spec})
	return pb
}

// primary: the dark pill (the one action of an area).
func primary(pb PushButton) PushButton { return withSpec(pb, ownSpec{Role: rolePrimary, Icon: -1}) }

// dangerPill: a light pill with red text (cannot be undone).
func dangerPill(pb PushButton) PushButton { return withSpec(pb, ownSpec{Role: roleDanger, Icon: -1}) }

// actionCard: an action card of a grid (icon, the button's text as title, desc, cta).
func actionCard(icon int, tone uiTone, desc, cta string, pb PushButton) PushButton {
	return withSpec(pb, ownSpec{Role: roleAction, Icon: icon, Tone: tone, Desc: desc, CTA: cta})
}

// stepButton: one row of a step list; setStep updates done / next.
func stepButton(n int, desc, cta string, first, last bool, pb PushButton) PushButton {
	return withSpec(pb, ownSpec{Role: roleStep, Icon: -1, Step: n, Desc: desc, CTA: cta, First: first, Last: last})
}

// setStep marks a step row done / the next one.
func setStep(pb *walk.PushButton, done, next bool) {
	if o := ownByPB[pb]; o != nil && (o.spec.Done != done || o.spec.Next != next) {
		o.spec.Done, o.spec.Next = done, next
		win.InvalidateRect(o.hwnd, nil, false)
		desc := o.spec.Desc
		if done {
			desc = Tf("Έγινε. %s", desc)
		}
		pb.Accessibility().SetDescription(desc)
	}
}

func isWalkRoot(hwnd win.HWND) bool {
	return strings.Contains(className(win.GetAncestor(hwnd, win.GA_ROOT)), "Walk_")
}

func className(hwnd win.HWND) string {
	if hwnd == 0 {
		return ""
	}
	buf := make([]uint16, 128)
	n, _ := win.GetClassName(hwnd, &buf[0], len(buf))
	return syscall.UTF16ToString(buf[:max(0, n)])
}

func isPushButton(hwnd win.HWND) bool {
	if !strings.EqualFold(className(hwnd), "Button") {
		return false
	}
	t := uint32(win.GetWindowLong(hwnd, gwlStyle)) & bsTypeMask
	return t == win.BS_PUSHBUTTON || t == win.BS_DEFPUSHBUTTON || t == win.BS_OWNERDRAW && owns[hwnd] != nil
}

// ownify makes a push button owner-drawn (once); nil if it is not a push button.
func ownify(hwnd win.HWND) *ownBtn {
	if o := owns[hwnd]; o != nil {
		return o
	}
	if hwnd == 0 || !isWindow(hwnd) || !isPushButton(hwnd) {
		return nil
	}
	st := uint32(win.GetWindowLong(hwnd, gwlStyle))
	o := &ownBtn{hwnd: hwnd, spec: ownSpec{Role: roleSecondary, Icon: -1}}
	if st&bsTypeMask == win.BS_DEFPUSHBUTTON { // a dialog's default button: its main action
		o.spec.Role, o.dynDef = rolePrimary, true
	}
	owns[hwnd] = o
	o.proc = win.SetWindowLongPtr(hwnd, win.GWLP_WNDPROC, ownBtnCB)
	if p := win.GetParent(hwnd); p != 0 {
		if _, ok := ownParents[p]; !ok {
			ownParents[p] = win.SetWindowLongPtr(p, win.GWLP_WNDPROC, ownParCB)
		}
	}
	win.SetWindowLong(hwnd, gwlStyle, int32(st&^bsTypeMask|win.BS_OWNERDRAW))
	win.InvalidateRect(hwnd, nil, false)
	return o
}

func windowText(hwnd win.HWND) string {
	n, _, _ := procGetWindowTextL.Call(uintptr(hwnd))
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

func dpiScale(hwnd win.HWND) float64 {
	d := win.GetDpiForWindow(hwnd)
	if d == 0 {
		d = 96
	}
	return float64(d) / 96
}

func clientW(hwnd win.HWND) int {
	var rc win.RECT
	win.GetClientRect(hwnd, &rc)
	return int(rc.Right - rc.Left)
}

func ownBtnProc(hwnd win.HWND, msg uint32, wp, lp uintptr) uintptr {
	o := owns[hwnd]
	if o == nil {
		return win.DefWindowProc(hwnd, msg, wp, lp)
	}
	call := func(wp, lp uintptr) uintptr { return win.CallWindowProc(o.proc, hwnd, msg, wp, lp) }
	switch msg {
	case wmStyleChanging:
		if int32(wp) == gwlStyle {
			ss := ptrAt[styleStruct](lp)
			switch ss.StyleNew & bsTypeMask {
			case win.BS_DEFPUSHBUTTON:
				o.dynDef = true
			case win.BS_PUSHBUTTON, 0xA: // 0xA: walk clearing BS_DEFPUSHBUTTON from BS_OWNERDRAW
				o.dynDef = false
			}
			ss.StyleNew = ss.StyleNew&^bsTypeMask | win.BS_OWNERDRAW
		}
	case win.BM_SETSTYLE:
		switch uint32(wp) & bsTypeMask {
		case win.BS_DEFPUSHBUTTON:
			o.dynDef = true
		case win.BS_PUSHBUTTON:
			o.dynDef = false
		}
		wp = wp&^bsTypeMask | win.BS_OWNERDRAW
		r := call(wp, lp)
		win.InvalidateRect(hwnd, nil, false)
		return r
	case wmGetDlgCode:
		r := call(wp, lp)
		if r&dlgcButton != 0 && r&(dlgcDefPush|dlgcUndefPush) == 0 {
			if o.dynDef {
				r |= dlgcDefPush
			} else {
				r |= dlgcUndefPush
			}
		}
		return r
	case win.BCM_GETIDEALSIZE:
		s := ptrAt[win.SIZE](lp)
		w := 0.0
		if o.spec.Role == roleAction || o.spec.Role == roleStep {
			w = float64(clientW(hwnd))
			o.lastW = int(w)
		}
		sc := dpiScale(hwnd)
		iw, ih := ownSize(plainLabel(windowText(hwnd)), o.spec, w, sc, uiFS, uiM())
		if o.spec.Role == roleAction || o.spec.Role == roleStep {
			iw = ownMinW(o.spec, sc) + 2*uiFocM*sc
		}
		s.CX, s.CY = int32(math.Ceil(iw)), int32(math.Ceil(ih))
		return 1
	case win.WM_SIZE:
		r := call(wp, lp)
		if (o.spec.Role == roleAction || o.spec.Role == roleStep) && o.pb != nil {
			if w := clientW(hwnd); w > 0 && w != o.lastW { // the height follows the width
				o.lastW = w
				pb := o.pb
				pb.Synchronize(func() {
					if !pb.IsDisposed() {
						pb.RequestLayout()
					}
				})
			}
		}
		return r
	case wmMouseMove:
		if !o.hover {
			o.hover = true
			tme := win.TRACKMOUSEEVENT{DwFlags: win.TME_LEAVE, HwndTrack: hwnd}
			tme.CbSize = uint32(unsafe.Sizeof(tme))
			win.TrackMouseEvent(&tme)
			win.InvalidateRect(hwnd, nil, false)
		}
	case win.WM_MOUSELEAVE:
		o.hover = false
		win.InvalidateRect(hwnd, nil, false)
	case wmSetCursor:
		if win.LOWORD(uint32(lp)) == win.HTCLIENT && win.IsWindowEnabled(hwnd) {
			win.SetCursor(win.LoadCursor(0, win.MAKEINTRESOURCE(win.IDC_HAND)))
			return 1
		}
	case wmEraseBkgnd:
		return 1
	case wmEnable, wmSetText:
		r := call(wp, lp)
		win.InvalidateRect(hwnd, nil, false)
		return r
	case wmNCDestroy:
		r := call(wp, lp)
		if o.pb != nil {
			delete(ownByPB, o.pb)
		}
		delete(owns, hwnd)
		return r
	}
	return call(wp, lp)
}

func ownParentProc(hwnd win.HWND, msg uint32, wp, lp uintptr) uintptr {
	old := ownParents[hwnd]
	switch msg {
	case win.WM_DRAWITEM:
		dis := ptrAt[win.DRAWITEMSTRUCT](lp)
		if o := owns[dis.HwndItem]; o != nil {
			o.draw(dis, hwnd)
			return 1
		}
	case wmNCDestroy:
		delete(ownParents, hwnd)
	}
	if old == 0 {
		return win.DefWindowProc(hwnd, msg, wp, lp)
	}
	return win.CallWindowProc(old, hwnd, msg, wp, lp)
}

// draw paints the button: the parent's background (its brush, aligned, so cards and
// bitmap brushes show through the corners), the scene's shapes, then GDI text.
func (o *ownBtn) draw(dis *win.DRAWITEMSTRUCT, parent win.HWND) {
	rc := dis.RcItem
	w, h := int(rc.Right-rc.Left), int(rc.Bottom-rc.Top)
	if w <= 0 || h <= 0 {
		return
	}
	sc := dpiScale(o.hwnd)
	is := dis.ItemState
	st := btnState{
		Hover:    o.hover && is&win.ODS_DISABLED == 0,
		Press:    is&win.ODS_SELECTED != 0,
		Focus:    is&win.ODS_FOCUS != 0 && is&odsNoFocusRect == 0,
		Disabled: is&win.ODS_DISABLED != 0,
	}
	s := ownScene(plainLabel(windowText(o.hwnd)), o.spec, st, w, h, sc, uiFS, uiM())

	mem := win.CreateCompatibleDC(dis.HDC)
	bmp := win.CreateCompatibleBitmap(dis.HDC, int32(w), int32(h))
	oldBmp := win.SelectObject(mem, win.HGDIOBJ(bmp))
	full := win.RECT{Right: int32(w), Bottom: int32(h)}
	br := win.SendMessage(parent, win.WM_CTLCOLORSTATIC, uintptr(mem), uintptr(o.hwnd))
	if br == 0 {
		br = uintptr(win.GetSysColorBrush(win.COLOR_BTNFACE))
	}
	procFillRect.Call(uintptr(mem), uintptr(unsafe.Pointer(&full)), br)
	alphaBlit(mem, s.render().img, 0, 0)
	gdiTexts(mem, s.texts)
	win.BitBlt(dis.HDC, rc.Left, rc.Top, int32(w), int32(h), mem, 0, 0, win.SRCCOPY)
	win.SelectObject(mem, oldBmp)
	win.DeleteObject(win.HGDIOBJ(bmp))
	win.DeleteDC(mem)
}

// alphaBlit draws a premultiplied RGBA image over hdc.
func alphaBlit(hdc win.HDC, img *image.RGBA, x, y int) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	var bi win.BITMAPINFOHEADER
	bi.BiSize = uint32(unsafe.Sizeof(bi))
	bi.BiWidth, bi.BiHeight = int32(w), -int32(h)
	bi.BiPlanes, bi.BiBitCount, bi.BiCompression = 1, 32, win.BI_RGB
	var bits unsafe.Pointer
	dib := win.CreateDIBSection(hdc, &bi, win.DIB_RGB_COLORS, &bits, 0, 0)
	if dib == 0 {
		return
	}
	defer win.DeleteObject(win.HGDIOBJ(dib))
	px := unsafe.Slice((*byte)(bits), w*h*4)
	for i := 0; i < w*h; i++ {
		p := img.Pix[i*4 : i*4+4]
		px[i*4], px[i*4+1], px[i*4+2], px[i*4+3] = p[2], p[1], p[0], p[3]
	}
	src := win.CreateCompatibleDC(hdc)
	old := win.SelectObject(src, win.HGDIOBJ(dib))
	win.AlphaBlend(hdc, int32(x), int32(y), int32(w), int32(h), src, 0, 0, int32(w), int32(h),
		win.BLENDFUNCTION{BlendOp: 0, SourceConstantAlpha: 255, AlphaFormat: win.AC_SRC_ALPHA})
	win.SelectObject(src, old)
	win.DeleteDC(src)
}

type gdiFontKey struct {
	f  dashFont
	px int
}

var gdiFonts = map[gdiFontKey]win.HFONT{}

func gdiFont(f dashFont, px float64) win.HFONT {
	k := gdiFontKey{f, int(math.Round(px))}
	if h, ok := gdiFonts[k]; ok {
		return h
	}
	spec := dashFontSpec[f]
	face := fontRegular
	switch {
	case spec.mono:
		face = "Consolas"
	case spec.semi:
		face = fontSemibold
	}
	lf := win.LOGFONT{LfHeight: -int32(k.px), LfWeight: win.FW_NORMAL, LfCharSet: win.DEFAULT_CHARSET, LfQuality: win.CLEARTYPE_QUALITY}
	name, _ := syscall.UTF16FromString(face)
	copy(lf.LfFaceName[:len(lf.LfFaceName)-1], name)
	h := win.CreateFontIndirect(&lf)
	gdiFonts[k] = h
	return h
}

func gdiTexts(hdc win.HDC, texts []dashText) {
	win.SetBkMode(hdc, win.TRANSPARENT)
	for _, t := range texts {
		old := win.SelectObject(hdc, win.HGDIOBJ(gdiFont(t.F, t.Px)))
		win.SetTextColor(hdc, win.COLORREF(uint32(t.Col.R)|uint32(t.Col.G)<<8|uint32(t.Col.B)<<16))
		r := win.RECT{Left: int32(t.R.x + 0.5), Top: int32(t.R.y + 0.5), Right: int32(t.R.x + t.R.w + 2), Bottom: int32(t.R.y + t.R.h + 2)}
		f := uint32(win.DT_LEFT)
		switch t.Align {
		case alignCenter:
			f = win.DT_CENTER
		case alignRight:
			f = win.DT_RIGHT
		}
		s, _ := syscall.UTF16FromString(t.S)
		win.DrawTextEx(hdc, &s[0], int32(len(s)-1), &r, f|win.DT_TOP|win.DT_SINGLELINE|win.DT_NOPREFIX|win.DT_END_ELLIPSIS, nil)
		win.SelectObject(hdc, old)
	}
}

// ---- theming windows ----

// uiInstall hooks window activation on the UI thread (call once, before windows).
func uiInstall() {
	if cbtHook != 0 {
		return
	}
	cbtHook, _, _ = procSetWindowsHook.Call(whCBT, cbtCB, 0, uintptr(win.GetCurrentThreadId()))
}

func cbtProc(code int32, wp, lp uintptr) uintptr {
	switch code {
	case hcbtActivate:
		safely(func() { uiThemeRoot(win.HWND(wp)) })
	case hcbtCreateWnd:
		if len(uiCreated) < 4096 {
			uiCreated = append(uiCreated, win.HWND(wp))
		}
	}
	r, _, _ := procCallNextHook.Call(cbtHook, uintptr(code), wp, lp)
	return r
}

// uiThemeRoot themes a Zzip top-level window and everything in it, once.
func uiThemeRoot(hwnd win.HWND) {
	uiFlush()
	if uiRoots[hwnd] || !isWalkRoot(hwnd) {
		return
	}
	uiRoots[hwnd] = true
	for _, c := range childWindows(hwnd) {
		ownify(c)
	}
}

// styleStruct is STYLESTRUCT (WM_STYLECHANGING).
type styleStruct struct{ StyleOld, StyleNew uint32 }

var (
	uiEnumOut []win.HWND
	uiEnumCB  = windows.NewCallback(func(h win.HWND, _ uintptr) uintptr {
		uiEnumOut = append(uiEnumOut, h)
		return 1
	})
)

// childWindows: every window under hwnd (EnumChildWindows goes down the whole tree).
func childWindows(hwnd win.HWND) []win.HWND {
	uiEnumOut = nil
	win.EnumChildWindows(hwnd, uiEnumCB, 0)
	out := uiEnumOut
	uiEnumOut = nil
	return out
}

// uiFlush (UI thread, each tick): roles from declarations, buttons created since,
// panels to hook.
func uiFlush() {
	if len(pendingSpecs) > 0 {
		keep := pendingSpecs[:0]
		for _, p := range pendingSpecs {
			pb := *p.pb
			if pb == nil { // not created yet (a dialog still being built)
				if len(keep) < 512 {
					keep = append(keep, p)
				}
				continue
			}
			if pb.IsDisposed() { // its dialog closed before the tick: nothing to style
				continue
			}
			if o := ownify(pb.Handle()); o != nil {
				o.spec, o.explicit, o.pb = p.spec, true, pb
				ownByPB[pb] = o
				if p.spec.Desc != "" {
					pb.Accessibility().SetDescription(p.spec.Desc)
				}
				win.InvalidateRect(o.hwnd, nil, false)
				pb.RequestLayout()
			}
		}
		pendingSpecs = keep
	}
	if len(uiCreated) > 0 {
		list := uiCreated
		uiCreated = nil
		for _, h := range list {
			if isWindow(h) && isWalkRoot(h) {
				ownify(h)
			}
		}
	}
	if len(pendingCards) > 0 {
		keep := pendingCards[:0]
		for _, p := range pendingCards {
			if c := *p; c != nil && !c.IsDisposed() {
				cardifyOne(c)
			} else if c == nil && len(keep) < 512 {
				keep = append(keep, p)
			}
		}
		pendingCards = keep
	}
	live := uiPanels[:0]
	for _, p := range uiPanels {
		p.hook()
		if p.cw == nil || !p.cw.IsDisposed() { // dialogs' panels go with them (hook frees their bitmap)
			live = append(live, p)
		}
	}
	clear(uiPanels[len(live):])
	uiPanels = live
	liveG := uiGrids[:0]
	for _, g := range uiGrids {
		g.hook()
		if g.c == nil || !g.c.IsDisposed() {
			liveG = append(liveG, g)
		}
	}
	clear(uiGrids[len(liveG):])
	uiGrids = liveG
}

// ---- backgrounds: one GDI brush per colour ----

// bgBrush: a declared background of colour Color. Every window with the same colour
// shares one cached brush (bgBrushes) instead of a new brush per dialog or card. walk
// itself frees a brush when the last window using it goes away; the cache then makes
// it again on the next use (so at most one brush per colour exists at a time, and the
// main window keeps the common ones alive for the whole run).
type bgBrush struct{ Color walk.Color }

func (b bgBrush) Create() (walk.Brush, error) { return bgBrushes.get(b.Color) }

var bgBrushes = colorCache[walk.Color, walk.Brush]{
	mk:    func(c walk.Color) (walk.Brush, error) { return walk.NewSolidColorBrush(c) },
	alive: brushAlive,
}

// brushAlive: b still holds its GDI handle (walk zeroes it when it disposes b; the
// handle is not exported, so it is read through reflection).
func brushAlive(b walk.Brush) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	v := reflect.ValueOf(b)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return false
	}
	h := v.Elem().FieldByName("hBrush")
	return h.IsValid() && h.Uint() != 0
}

// ---- cards ----

type cardBg struct {
	c       *walk.Composite
	outside color.RGBA
	fill    color.RGBA
	w, h    int
	bmp     *walk.Bitmap
	br      *walk.BitmapBrush
}

var cardBgs = map[*walk.Composite]*cardBg{}

func colorOf(b walk.Brush) (color.RGBA, bool) {
	if s, ok := b.(*walk.SolidColorBrush); ok {
		c := s.Color()
		return rgb(c.R(), c.G(), c.B()), true
	}
	return color.RGBA{}, false
}

// uiCardify turns every Composite with the plain card background into a rounded card
// (not cards inside cards).
func uiCardify(w walk.Window) {
	if c, ok := w.(*walk.Composite); ok {
		cardifyOne(c)
	}
	if ct, ok := w.(walk.Container); ok {
		ch := ct.Children()
		for i := 0; i < ch.Len(); i++ {
			uiCardify(ch.At(i))
		}
	}
}

// cardifyOne makes c a rounded card if it has the plain card background.
func cardifyOne(c *walk.Composite) {
	if cardBgs[c] == nil && !c.IsDisposed() {
		if col, ok := colorOf(c.Background()); ok && col == uiCard {
			out := uiPage
			var p walk.Window = c.Parent()
			for p != nil {
				if pc, ok := colorOf(p.Background()); ok {
					out = pc
					break
				}
				wd, ok := p.(walk.Widget)
				if p.Background() != nil || !ok || wd.Parent() == nil {
					break
				}
				p = wd.Parent()
			}
			if out != uiCard {
				// The plain card brush is the shared cached one (bgBrush): update's
				// SetBackground only detaches it from c, and walk frees it when no
				// window uses it any more (bgBrushes then makes it again), so it is
				// neither leaked nor disposed under another window here.
				k := &cardBg{c: c, outside: out, fill: uiCard}
				cardBgs[c] = k
				c.SizeChanged().Attach(k.update)
				c.Disposing().Attach(func() { k.dispose(); delete(cardBgs, c) })
				k.update()
			}
		}
	}
}

// pendingCards: cards declared with asCard, made round once they exist (dialogs).
var pendingCards []**walk.Composite

// asCard: c as a card (white, rounded once created).
func asCard(c Composite) Composite {
	if c.AssignTo == nil {
		c.AssignTo = new(*walk.Composite)
	}
	pendingCards = append(pendingCards, c.AssignTo)
	c.Background = bgBrush{Color: gdiColor(uiCard)} // shared, not one brush per card
	return c
}

func (k *cardBg) update() {
	b := k.c.ClientBoundsPixels()
	if b.Width <= 0 || b.Height <= 0 || b.Width == k.w && b.Height == k.h {
		return
	}
	k.w, k.h = b.Width, b.Height
	sc := float64(k.c.DPI()) / 96
	cv := newCanvas(b.Width, b.Height, k.outside)
	drawCard(cv, 0, 0, float64(b.Width), float64(b.Height), k.fill, sc)
	bmp, err := walk.NewBitmapFromImageForDPI(cv.img, k.c.DPI())
	if err != nil {
		return
	}
	br, err := walk.NewBitmapBrush(bmp)
	if err != nil {
		bmp.Dispose()
		return
	}
	k.c.SetBackground(br)
	k.dispose()
	k.bmp, k.br = bmp, br
	win.RedrawWindow(k.c.Handle(), nil, 0, win.RDW_INVALIDATE|win.RDW_ERASE|win.RDW_ALLCHILDREN)
}

func (k *cardBg) dispose() {
	if k.br != nil {
		k.br.Dispose()
		k.br = nil
	}
	if k.bmp != nil {
		k.bmp.Dispose()
		k.bmp = nil
	}
}

// uiCardBox: a card as a declaration (white, 20 px inside, 8 between rows).
func uiCardBox(assign **walk.Composite, children ...Widget) Composite {
	return asCard(Composite{
		AssignTo: assign,
		Layout:   VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
		Children: children,
	})
}

// uiPageBox: a page of cards on the grey background, 16 px between them; it scrolls
// when they do not fit (720 px high, A+).
func uiPageBox(assign **walk.Composite, children ...Widget) Composite {
	return Composite{
		AssignTo: assign,
		Visible:  false,
		Layout:   VBox{MarginsZero: true},
		Children: []Widget{ScrollView{
			HorizontalFixed: true,
			Background:      bgBrush{Color: gdiColor(uiPage)},
			Layout:          VBox{Margins: Margins{Right: 2, Bottom: 2}, Spacing: 16},
			Children:        append(children, VSpacer{}),
		}},
	}
}

// ---- section labels ----

var secLabels []**walk.Label

// uiMono: the Consolas font the section labels wear now (disposed in uiFontScale when
// a new scale replaces it, so repeated «A+» does not leak one HFONT per click).
var uiMono *walk.Font

const secPt = 8

// secLabel: a SECTION LABEL in small monospace capitals.
func secLabel(s string) Label {
	if len(secLabels) > 256 { // dialogs come and go
		keep := secLabels[:0]
		for _, p := range secLabels {
			if *p == nil || !(*p).IsDisposed() {
				keep = append(keep, p)
			}
		}
		secLabels = keep
	}
	p := new(*walk.Label)
	secLabels = append(secLabels, p)
	return Label{AssignTo: p, Text: grCaps(s), Font: Font{Family: "Consolas", PointSize: secPt}, TextColor: gdiColor(uiMuted), EllipsisMode: EllipsisEnd}
}

// uiFontScale re-fonts the section labels and re-lays the panels and buttons for the
// font size setting fs.
func uiFontScale(fs float64) {
	uiFS = fs
	mono := mustFont("Consolas", max(6, int(math.Round(secPt*fs))), 0)
	for _, p := range secLabels {
		if l := *p; l != nil && !l.IsDisposed() {
			l.SetFont(mono)
		}
	}
	if uiMono != nil { // every label has the new one now: the old HFONT goes back to GDI
		uiMono.Dispose()
	}
	uiMono = mono
	for _, p := range uiPanels {
		p.relayout()
	}
	for _, g := range uiGrids {
		g.reflow()
	}
	for _, o := range owns {
		win.InvalidateRect(o.hwnd, nil, false)
		if o.pb != nil {
			o.pb.RequestLayout()
		}
	}
}

// ---- panels: custom widgets showing a uiScene ----

type uiPanel struct {
	laying bool // inside relayout: see the latch there
	cw     *walk.CustomWidget
	build  func(w int, sc, fs float64) *uiScene
	name   func() string
	scene  *uiScene
	bmp    *walk.Bitmap
	hooked bool
	h      int
	said   string
	fonts  [dfCount]*walk.Font
	fontFS float64
	// what the scene was built for: a size change that leaves these alone needs no
	// rebuild and no repaint
	builtW, builtDPI int
	builtFS          float64
}

var uiPanels []*uiPanel

func newPanel(build func(w int, sc, fs float64) *uiScene, name func() string) *uiPanel {
	p := &uiPanel{build: build, name: name}
	uiPanels = append(uiPanels, p)
	return p
}

// widget is the panel's declaration.
func (p *uiPanel) widget() CustomWidget {
	// PaintBuffered: one off-screen frame, blitted once. With the default mode walk
	// erases the widget to the page colour first and the scene is drawn over it, which
	// shows as a flicker on every repaint (the page header, 2.6.1).
	return CustomWidget{AssignTo: &p.cw, PaintPixels: p.paint, InvalidatesOnResize: true, PaintMode: PaintBuffered,
		MinSize: Size{Height: 24}}
}

func (p *uiPanel) hook() {
	if p.hooked || p.cw == nil {
		return
	}
	p.hooked = true
	p.cw.SizeChanged().Attach(p.onResize)
	p.cw.Disposing().Attach(p.free)
	p.cw.Accessibility().SetRole(walk.AccRoleStatictext)
	p.relayout()
}

// free lets go of the panel's bitmap and scene when its widget goes (a closed dialog).
func (p *uiPanel) free() {
	if p.bmp != nil {
		p.bmp.Dispose()
		p.bmp = nil
	}
	p.scene = nil
}

// onResize rebuilds the scene only when the size change can have changed it. A size
// change that leaves the width and the DPI alone (the header row going to two rows, a
// dialog growing downwards) draws exactly the same scene, and rebuilding it there is a
// repaint for nothing — repeated, a flicker.
func (p *uiPanel) onResize() {
	if p.cw == nil || p.cw.IsDisposed() {
		return
	}
	w, dpi := p.cw.ClientBoundsPixels().Width, p.cw.DPI()
	if w <= 0 {
		return
	}
	if p.scene != nil && w == p.builtW && dpi == p.builtDPI && uiFS == p.builtFS {
		return
	}
	p.relayout()
}

// relayout rebuilds the scene for the widget's width and sizes it to its height.
// The latch: SetMinMaxSizePixels and RequestLayout below can bring the size change
// straight back here, and a second pass would rebuild and repaint for nothing.
func (p *uiPanel) relayout() {
	if p.cw == nil || p.cw.IsDisposed() || p.laying {
		return
	}
	p.laying = true
	defer func() { p.laying = false }()
	w := p.cw.ClientBoundsPixels().Width
	if w <= 0 {
		return
	}
	sc := float64(p.cw.DPI()) / 96
	p.builtW, p.builtDPI, p.builtFS = w, p.cw.DPI(), uiFS
	p.scene = p.build(w, sc, uiFS)
	if p.bmp != nil {
		p.bmp.Dispose()
		p.bmp = nil
	}
	if p.scene.H != p.h {
		p.h = p.scene.H
		p.cw.SetMinMaxSizePixels(walk.Size{Height: p.h}, walk.Size{Height: p.h})
		if par := p.cw.Parent(); par != nil {
			par.RequestLayout()
		}
	}
	if p.name != nil {
		if s := p.name(); s != p.said {
			p.said = s
			p.cw.Accessibility().SetName(s)
		}
	}
	p.cw.Invalidate()
}

func (p *uiPanel) font(f dashFont) *walk.Font {
	if p.fontFS != uiFS || p.fonts[f] == nil {
		if p.fontFS != uiFS {
			for i, old := range p.fonts { // give the HFONTs of the old scale back to GDI
				if old != nil {
					old.Dispose()
				}
				p.fonts[i] = nil
			}
			p.fontFS = uiFS
		}
		spec := dashFontSpec[f]
		family := fontRegular
		switch {
		case spec.mono:
			family = "Consolas"
		case spec.semi:
			family = fontSemibold
		}
		p.fonts[f] = mustFont(family, dashPt(f, uiFS), 0)
	}
	return p.fonts[f]
}

func (p *uiPanel) paint(c *walk.Canvas, _ walk.Rectangle) error {
	s := p.scene
	if s == nil {
		return nil
	}
	// The scene is as tall as the widget, but between a rebuild and the layout that
	// follows it the widget can be a few pixels taller. Paint the whole client
	// rectangle in one pass (PaintBuffered: no erase, so nothing else does).
	if b := p.cw.ClientBoundsPixels(); b.Height > s.H || b.Width > s.W {
		if br, err := bgBrushes.get(gdiColor(s.Bg)); err == nil {
			c.FillRectanglePixels(br, b)
		}
	}
	if p.bmp == nil {
		bmp, err := walk.NewBitmapFromImageForDPI(s.render().img, p.cw.DPI())
		if err != nil {
			return err
		}
		p.bmp = bmp
	}
	if err := c.DrawImagePixels(p.bmp, walk.Point{}); err != nil {
		return err
	}
	for _, t := range s.texts {
		f := walk.TextLeft
		switch t.Align {
		case alignCenter:
			f = walk.TextCenter
		case alignRight:
			f = walk.TextRight
		}
		r := walk.Rectangle{X: int(t.R.x + 0.5), Y: int(t.R.y + 0.5), Width: int(t.R.w + 1.5), Height: int(t.R.h + 1.5)}
		c.DrawTextPixels(t.S, p.font(t.F), gdiColor(t.Col), r, f|walk.TextTop|walk.TextSingleLine|walk.TextNoPrefix|walk.TextEndEllipsis)
	}
	return nil
}

// uiEmpty: an empty state (icon, title, sentence) with its one action under it.
func uiEmpty(assign **walk.Composite, icon int, title, sub string, action PushButton) Composite {
	p := newPanel(func(w int, sc, fs float64) *uiScene {
		return uiEmptyScene(icon, title, sub, w, uiCard, sc, fs, uiM())
	}, func() string { return title + ". " + sub })
	return Composite{
		AssignTo: assign,
		Visible:  false,
		Layout:   VBox{Margins: Margins{Top: 16, Bottom: 16}, Spacing: 12},
		Children: []Widget{
			p.widget(),
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{HSpacer{}, primary(action), HSpacer{}}},
		},
	}
}

func isWindow(h win.HWND) bool {
	r, _, _ := procIsWindow.Call(uintptr(h))
	return r != 0
}

// ---- a grid of cards that reflows (3, 2 or 1 columns) ----

type uiFlowGrid struct {
	c       *walk.Composite
	need    func(sc, fs float64) float64
	maxCols int
	cols    int // columns in force (0: not measured yet)
	builtW  int // the width, DPI and font size the column count was decided for
	builtD  int
	builtFS float64
	flowing bool // reflow is running: the layout it asks for must not reenter it
	hooked  bool
}

var uiGrids []*uiFlowGrid

func newFlowGrid(maxCols int, need func(sc, fs float64) float64) *uiFlowGrid {
	g := &uiFlowGrid{need: need, maxCols: maxCols}
	uiGrids = append(uiGrids, g)
	return g
}

func (g *uiFlowGrid) widget(children []Widget) Composite {
	return Composite{AssignTo: &g.c, Layout: Grid{Columns: g.maxCols, MarginsZero: true, Spacing: 10}, Children: children}
}

func (g *uiFlowGrid) hook() {
	if g.hooked || g.c == nil {
		return
	}
	g.hooked = true
	g.c.SizeChanged().Attach(g.reflow)
	g.reflow()
}

// reflow gives the grid as many columns as fit. It runs from OnSizeChanged, and a new
// layout on a live container asks for another layout, which changes the size again and
// comes straight back — the call that overflowed the stack in 2.6.0 (see the patch in
// deps/walk/layout.go): so it is guarded against reentrancy, decides the count with a
// dead band (gridColsFit) so it cannot oscillate, and does nothing at all when neither
// the width nor the count changed.
//
// The layout has to be a new one: walk's GridLayout only ever grows its grid of cells
// (GridLayout.ensureSufficientSize), so reusing it for fewer columns would leave the
// columns it no longer fills taking their share of the width.
func (g *uiFlowGrid) reflow() {
	if g.c == nil || g.c.IsDisposed() || g.flowing {
		return
	}
	w := g.c.ClientBoundsPixels().Width
	if w <= 0 {
		return
	}
	dpi := g.c.DPI()
	if g.cols > 0 && w == g.builtW && dpi == g.builtD && uiFS == g.builtFS {
		return // the same width and text size: the same columns, and nothing to write
	}
	sc := float64(dpi) / 96
	cols := gridColsFit(float64(w), 10*sc, g.need(sc, uiFS), g.maxCols, g.cols)
	g.builtW, g.builtD, g.builtFS = w, dpi, uiFS
	if cols == g.cols {
		return
	}
	g.flowing = true
	defer func() { g.flowing = false }()
	g.cols = cols
	g.c.SetSuspended(true)
	defer g.c.SetSuspended(false) // one layout and one repaint for the whole change
	l := walk.NewGridLayout()
	l.SetMargins(walk.Margins{})
	l.SetSpacing(10)
	g.c.SetLayout(l) //uicheck:ok guarded by g.flowing, only when gridColsFit changed the count
	ch := g.c.Children()
	for i := 0; i < ch.Len(); i++ {
		l.SetRange(ch.At(i), walk.Rectangle{X: i % cols, Y: i / cols, Width: 1, Height: 1})
	}
}

// pillRow: a row of pills that wraps onto the next line when it does not fit (narrow
// window, A+): nothing is cut off.
func pillRow(kids ...Widget) Composite {
	var out []Widget
	for _, k := range kids {
		if _, sp := k.(HSpacer); !sp {
			out = append(out, k)
		}
	}
	return Composite{Layout: Flow{MarginsZero: true, Spacing: 8}, Children: out}
}

// ptrAt reads a message's lParam as the pointer it is.
func ptrAt[T any](lp uintptr) *T { return *(**T)(unsafe.Pointer(&lp)) }
