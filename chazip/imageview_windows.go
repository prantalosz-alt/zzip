package main

// The in-memory image viewer of «Κλειδωμένοι φάκελοι»: JPEG, PNG, GIF, BMP, WEBP and
// TIFF are decrypted and decoded only in memory (core.DecodeImage, EXIF orientation
// applied) and drawn by Zzip, never written to the disk or handed to another program.
// Next/previous, zoom, pan, rotate and fullscreen. It closes on Panic and every lock.

import (
	"context"
	"image"
	"path"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

type imageViewer struct {
	a       *app
	mw      *walk.MainWindow
	cw      *walk.CustomWidget
	status  *walk.Label
	list    []core.CVEntry
	idx     int
	load    func(ctx context.Context, e core.CVEntry) ([]byte, error)
	ctx     context.Context
	cancel  context.CancelFunc
	img     image.Image
	bmp     *walk.Bitmap
	zoom    float64 // 0 = fit the window
	offX    int     // pan, in pixels
	offY    int
	dragX   int
	dragY   int
	drag    bool
	full    bool
	loading int // generation of the image being loaded
	gone    bool
}

// openImageViewer shows list[idx]; load decrypts an entry into memory.
func (a *app) openImageViewer(list []core.CVEntry, idx int, load func(ctx context.Context, e core.CVEntry) ([]byte, error)) error {
	v := &imageViewer{a: a, list: list, idx: idx, load: load}
	v.ctx, v.cancel = context.WithCancel(context.Background())
	tb := func(text, tip string, f func()) PushButton {
		return PushButton{Text: text, ToolTipText: tip, MaxSize: Size{Width: 44}, OnClicked: func() { safely(f) }}
	}
	err := MainWindow{
		AssignTo: &v.mw,
		Title:    unlockedTitle(T("Εικόνα")),
		Size:     Size{Width: 1000, Height: 740},
		MinSize:  Size{Width: 420, Height: 320},
		Font:     Font{Family: fontRegular, PointSize: 10},
		Layout:   VBox{MarginsZero: true, Spacing: 0},
		Children: []Widget{
			CustomWidget{
				AssignTo:            &v.cw,
				PaintPixels:         v.paint,
				PaintMode:           PaintBuffered, // one off-screen frame: no flicker while panning
				InvalidatesOnResize: true,
				Background:          bgBrush{Color: walk.RGB(0x18, 0x18, 0x1C)},
				OnKeyDown:           func(k walk.Key) { safely(func() { v.key(k) }) },
				OnMouseDown: func(x, y int, b walk.MouseButton) {
					v.cw.SetFocus()
					if b == walk.LeftButton {
						v.drag, v.dragX, v.dragY = true, x, y
					}
				},
				OnMouseMove: func(x, y int, b walk.MouseButton) {
					if v.drag && b == walk.LeftButton && v.zoom > 0 {
						v.offX += x - v.dragX
						v.offY += y - v.dragY
						v.dragX, v.dragY = x, y
						v.cw.Invalidate()
					}
				},
				OnMouseUp: func(x, y int, b walk.MouseButton) { v.drag = false },
			},
			Composite{ // the toolbar: a white strip with the same pills as the app
				Background: bgBrush{Color: gdiColor(uiCard)},
				Layout:     HBox{Margins: Margins{Left: 10, Top: 8, Right: 10, Bottom: 8}, Spacing: 6},
				Children: []Widget{
					tb("◀", T("Προηγούμενη (←)"), func() { v.step(-1) }),
					tb("▶", T("Επόμενη (→)"), func() { v.step(1) }),
					tb("−", T("Σμίκρυνση (−)"), func() { v.zoomBy(1 / 1.25) }),
					tb("+", T("Μεγέθυνση (+)"), func() { v.zoomBy(1.25) }),
					tb("⤢", T("Προσαρμογή στο παράθυρο (0)"), v.fit),
					tb("1:1", T("Πραγματικό μέγεθος (1)"), func() { v.setZoom(1) }),
					tb("⟲", T("Περιστροφή αριστερά (L)"), func() { v.rotate(false) }),
					tb("⟳", T("Περιστροφή δεξιά (R)"), func() { v.rotate(true) }),
					tb("⛶", T("Πλήρης οθόνη (F11, Esc για έξοδο)"), v.toggleFull),
					Label{AssignTo: &v.status, TextColor: gdiColor(cMuted), EllipsisMode: EllipsisEnd, MinSize: Size{Width: 200}},
					HSpacer{},
					PushButton{Text: T("Κλείσιμο"), OnClicked: func() { v.mw.Close() }},
				},
			},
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
	v.cw.MouseWheel().Attach(func(x, y int, b walk.MouseButton) {
		if int16(uint32(b)>>16) > 0 { // wheel delta in the high word
			v.zoomBy(1.15)
		} else {
			v.zoomBy(1 / 1.15)
		}
	})
	v.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) { v.cleanup() })
	addViewer(v)
	v.mw.Show()
	v.cw.SetFocus()
	v.show()
	return nil
}

func (v *imageViewer) key(k walk.Key) {
	switch k {
	case walk.KeyLeft, walk.KeyPrior, walk.KeyBack:
		v.step(-1)
	case walk.KeyRight, walk.KeyNext, walk.KeySpace:
		v.step(1)
	case walk.KeyHome:
		v.idx = 0
		v.show()
	case walk.KeyEnd:
		v.idx = len(v.list) - 1
		v.show()
	case walk.KeyOEMPlus, walk.KeyAdd:
		v.zoomBy(1.25)
	case walk.KeyOEMMinus, walk.KeySubtract:
		v.zoomBy(1 / 1.25)
	case walk.Key0, walk.KeyNumpad0:
		v.fit()
	case walk.Key1, walk.KeyNumpad1:
		v.setZoom(1)
	case walk.KeyR:
		v.rotate(!walk.ShiftDown())
	case walk.KeyL:
		v.rotate(false)
	case walk.KeyF11, walk.KeyF:
		v.toggleFull()
	case walk.KeyEscape:
		if v.full {
			v.toggleFull()
		} else {
			v.mw.Close()
		}
	}
}

func (v *imageViewer) step(d int) {
	if len(v.list) < 2 {
		return
	}
	v.idx = (v.idx + d + len(v.list)) % len(v.list)
	v.show()
}

// show decrypts and decodes list[idx] in the background.
func (v *imageViewer) show() {
	if v.gone || v.idx < 0 || v.idx >= len(v.list) {
		return
	}
	e := v.list[v.idx]
	v.loading++
	gen := v.loading
	v.mw.SetTitle(unlockedTitle(path.Base(e.Path)))
	v.status.SetText(Tf("%d / %d · Αποκρυπτογράφηση στη μνήμη…", v.idx+1, len(v.list)))
	safeGo("image viewer load", func() {
		var img image.Image
		data, err := v.load(v.ctx, e)
		if err == nil {
			img, err = core.DecodeImage(data)
			core.Zero(data)
		}
		v.mw.Synchronize(func() {
			if v.gone || gen != v.loading {
				if img != nil {
					core.ZeroImage(img)
				}
				return
			}
			if err != nil {
				v.status.SetText(Tf("%d / %d · Δεν ανοίγει: %s", v.idx+1, len(v.list), errText(err)))
				v.setImage(nil)
				return
			}
			v.setImage(img)
			b := img.Bounds()
			v.status.SetText(Tf("%d / %d · %d×%d · %s · μόνο στη μνήμη", v.idx+1, len(v.list), b.Dx(), b.Dy(), sizeGR(e.Size)))
		})
	})
}

func (v *imageViewer) setImage(img image.Image) {
	if v.bmp != nil {
		v.bmp.Dispose()
		v.bmp = nil
	}
	if v.img != nil && v.img != img {
		core.ZeroImage(v.img)
	}
	v.img = img
	v.zoom, v.offX, v.offY = 0, 0, 0
	if img != nil {
		if b, err := walk.NewBitmapFromImageForDPI(img, 96); err == nil {
			v.bmp = b
		} else {
			v.status.SetText(Tf("Δεν σχεδιάζεται: %s", err.Error()))
		}
	}
	v.cw.Invalidate()
}

func (v *imageViewer) rotate(cw bool) {
	if v.img == nil {
		return
	}
	v.setImage(core.Rotate90(v.img, cw))
}

func (v *imageViewer) fit() {
	v.zoom, v.offX, v.offY = 0, 0, 0
	v.cw.Invalidate()
}

// scale: the current zoom (fit: computed from the window).
func (v *imageViewer) scale() float64 {
	if v.zoom > 0 || v.img == nil {
		return v.zoom
	}
	b, c := v.img.Bounds(), v.cw.ClientBoundsPixels()
	s := min(float64(c.Width)/float64(b.Dx()), float64(c.Height)/float64(b.Dy()))
	return min(s, 1) // small images are not blown up
}

func (v *imageViewer) setZoom(z float64) {
	v.zoom = min(max(z, 0.02), 16)
	v.cw.Invalidate()
}

func (v *imageViewer) zoomBy(f float64) {
	if v.img == nil {
		return
	}
	s := v.scale()
	v.offX, v.offY = int(float64(v.offX)*f), int(float64(v.offY)*f)
	v.setZoom(s * f)
}

func (v *imageViewer) toggleFull() {
	v.full = !v.full
	v.mw.SetFullscreen(v.full)
	v.cw.SetFocus()
}

func (v *imageViewer) paint(c *walk.Canvas, _ walk.Rectangle) error {
	cb := v.cw.ClientBoundsPixels()
	if br, err := bgBrushes.get(walk.RGB(0x18, 0x18, 0x1C)); err == nil { // shared, cached
		c.FillRectanglePixels(br, cb)
	}
	if v.bmp == nil || v.img == nil {
		return nil
	}
	s := v.scale()
	b := v.img.Bounds()
	w, h := int(float64(b.Dx())*s), int(float64(b.Dy())*s)
	x := (cb.Width-w)/2 + v.offX
	y := (cb.Height-h)/2 + v.offY
	return c.DrawImageStretchedPixels(v.bmp, walk.Rectangle{X: x, Y: y, Width: max(w, 1), Height: max(h, 1)})
}

// cleanup: the window is closing (or discarded): forget the pixels.
func (v *imageViewer) cleanup() {
	if v.gone {
		return
	}
	v.gone = true
	v.cancel()
	if v.bmp != nil {
		v.bmp.Dispose() // GDI frees it (it cannot be zeroed from here)
		v.bmp = nil
	}
	if v.img != nil {
		core.ZeroImage(v.img)
		v.img = nil
	}
	v.list = nil
	removeViewer(v)
}

func (v *imageViewer) discard() {
	if v.gone {
		return
	}
	v.cleanup()
	v.mw.Close()
}

// exitSave (memViewer): a picture has nothing to save; it closes with the rest.
func (v *imageViewer) exitSave(func(error)) bool { return false }
