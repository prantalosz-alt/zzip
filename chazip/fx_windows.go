package main

// Animated custom widgets on top of lxn/walk: each frame is rendered by gfx.go
// into a bitmap, then text is drawn with GDI so it stays crisp (ClearType).

import (
	"image/color"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lxn/walk"
	"github.com/lxn/win"
)

// fx is one custom-drawn widget.
type fx struct {
	cw     *walk.CustomWidget
	render func(w, h int, scale float64) *canvas
	text   func(c *walk.Canvas, b walk.Rectangle, scale float64)
	// sig, when set, is everything render draws from (a comparable value). The frame
	// is then rasterised once per size, DPI and signature and kept, instead of being
	// rasterised again on every WM_PAINT Windows sends.
	sig    func() any
	hover  anim
	press  anim
	onTap  func()
	enable func() bool

	bmp                *walk.Bitmap // the kept frame and what it was drawn for
	bmpW, bmpH, bmpDPI int
	bmpSig             any
}

// frame returns the widget's frame as a bitmap, rasterising it only when it cannot
// reuse the one it kept.
func (f *fx) frame(w, h, dpi int, scale float64) (*walk.Bitmap, error) {
	var sig any
	if f.sig != nil {
		sig = f.sig()
		if f.bmp != nil && f.bmpW == w && f.bmpH == h && f.bmpDPI == dpi && f.bmpSig == sig {
			return f.bmp, nil
		}
	}
	bmp, err := walk.NewBitmapFromImageForDPI(f.render(w, h, scale).img, dpi)
	if err != nil {
		return nil, err
	}
	if f.sig == nil {
		return bmp, nil // not cacheable: paint disposes it
	}
	f.freeFrame()
	f.bmp, f.bmpW, f.bmpH, f.bmpDPI, f.bmpSig = bmp, w, h, dpi, sig
	return bmp, nil
}

// freeFrame lets go of the kept frame (a new one, or the widget going away).
func (f *fx) freeFrame() {
	if f.bmp != nil {
		f.bmp.Dispose()
		f.bmp = nil
	}
	f.bmpW, f.bmpH, f.bmpDPI, f.bmpSig = 0, 0, 0, nil
}

func (f *fx) paint(c *walk.Canvas, _ walk.Rectangle) error {
	b := f.cw.ClientBoundsPixels()
	dpi := f.cw.DPI()
	scale := float64(dpi) / 96
	bmp, err := f.frame(b.Width, b.Height, dpi, scale)
	if err != nil {
		return err
	}
	if bmp != f.bmp {
		defer bmp.Dispose()
	}
	if err := c.DrawImagePixels(bmp, walk.Point{}); err != nil {
		return err
	}
	if f.text != nil {
		f.text(c, b, scale)
	}
	return nil
}

func (f *fx) enabled() bool { return f.enable == nil || f.enable() }

// hookFrame lets go of the kept frame when the widget goes away.
func (f *fx) hookFrame() {
	if f.cw != nil {
		f.cw.Disposing().Attach(f.freeFrame)
	}
}

// hookMouse makes the widget clickable with hover and press animation.
func (f *fx) hookMouse() {
	f.cw.SetCursor(walk.CursorHand())
	f.cw.MouseDown().Attach(func(x, y int, btn walk.MouseButton) {
		if btn == walk.LeftButton && f.enabled() {
			f.press.set(1)
		}
	})
	f.cw.MouseUp().Attach(func(x, y int, btn walk.MouseButton) {
		was := f.press.target > 0
		f.press.set(0)
		b := f.cw.ClientBoundsPixels()
		if was && btn == walk.LeftButton && x >= 0 && y >= 0 && x < b.Width && y < b.Height && f.enabled() && f.onTap != nil {
			f.onTap()
		}
	})
}

// underCursor reports whether the mouse is over the widget.
func (f *fx) underCursor() bool {
	if !f.cw.Visible() {
		return false
	}
	var pt win.POINT
	if !win.GetCursorPos(&pt) {
		return false
	}
	win.ScreenToClient(f.cw.Handle(), &pt)
	b := f.cw.ClientBoundsPixels()
	return pt.X >= 0 && pt.Y >= 0 && int(pt.X) < b.Width && int(pt.Y) < b.Height
}

// animFrame is the frame time while the window is shown (~40 fps), animIdle the one it
// drops to while the window is hidden next to the clock: nothing is drawn then, but the
// safety watchers (idle lock, re-locking, the session's own clock) run off this ticker
// every 2 s and must go on running. Ticking 40 times slower there is also a battery fix.
const (
	animFrame = 25 * time.Millisecond
	animIdle  = 500 * time.Millisecond
)

// animator ticks all animations at ~40 fps on the UI thread.
type animator struct {
	mw    *walk.MainWindow
	last  time.Time
	start time.Time
	tick  func(dt, t float64)
	// idle, when set, reports that nothing is on screen: the ticker slows to animIdle.
	idle func() bool
}

func (an *animator) run() {
	an.start, an.last = time.Now(), time.Now()
	safeGoRecover("fx", nil, func() {
		tk := time.NewTicker(animFrame)
		defer tk.Stop()
		slow := false
		var pending atomic.Bool
		for range tk.C {
			if an.mw.IsDisposed() {
				return
			}
			if an.idle != nil {
				if want := an.idle(); want != slow {
					slow = want
					if slow {
						tk.Reset(animIdle)
					} else {
						tk.Reset(animFrame)
					}
				}
			}
			if !pending.CompareAndSwap(false, true) {
				continue // the UI thread is still busy: skip a frame instead of queueing work
			}
			an.mw.Synchronize(func() {
				defer pending.Store(false)
				now := time.Now()
				dt := now.Sub(an.last).Seconds()
				an.last = now
				if dt > 0.1 {
					dt = 0.1
				}
				an.tick(dt, now.Sub(an.start).Seconds())
			})
		}
	})
}

func gdiColor(c interface{ RGBA() (r, g, b, a uint32) }) walk.Color {
	r, g, b, _ := c.RGBA()
	return walk.RGB(byte(r>>8), byte(g>>8), byte(b>>8))
}

func mustFont(family string, size int, style walk.FontStyle) *walk.Font {
	f, err := walk.NewFont(family, size, style)
	if err != nil {
		f, _ = walk.NewFont("Segoe UI", size, style)
	}
	return f
}

var procDwmSetWindowAttribute = windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")

// themeTitleBar colours the window title bar like the sidebar (Windows 11; older
// Windows ignore it and keep their own title bar).
func themeTitleBar(hwnd win.HWND) {
	if procDwmSetWindowAttribute.Find() != nil {
		return
	}
	set := func(attr uint32, c color.RGBA) {
		ref := uint32(c.R) | uint32(c.G)<<8 | uint32(c.B)<<16
		procDwmSetWindowAttribute.Call(uintptr(hwnd), uintptr(attr), uintptr(unsafe.Pointer(&ref)), 4)
	}
	set(35, cSide)              // DWMWA_CAPTION_COLOR
	set(36, rgb(255, 255, 255)) // DWMWA_TEXT_COLOR
	set(34, cSide)              // DWMWA_BORDER_COLOR
}
