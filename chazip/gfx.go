package main

// Anti-aliased drawing for Zzip's custom widgets. Pure Go (golang.org/x/image/vector),
// so every widget can be rendered and checked on any OS.

import (
	"image"
	"image/color"
	"image/draw"
	"math"

	"golang.org/x/image/vector"
)

// Theme colours (1.5: dark violet sidebar, flat violet accents).
var (
	cBg       = rgb(0xF5, 0xF4, 0xFB)
	cCard     = rgb(0xFF, 0xFF, 0xFF)
	cInk      = rgb(0x1B, 0x18, 0x3A)
	cMuted    = rgb(0x6B, 0x68, 0x86)
	cTrack    = rgb(0xE8, 0xE6, 0xF5)
	cAccent1  = rgb(0x53, 0x4A, 0xB7) // violet
	cAccent2  = rgb(0x6A, 0x60, 0xD0) // lighter violet (flat-looking gradients)
	cSide     = rgb(0x26, 0x21, 0x5C) // sidebar
	cSideText = rgb(0xCE, 0xCB, 0xF6)
	cSideSel  = rgb(0x53, 0x4A, 0xB7)
	cSideLine = rgb(0x7F, 0x77, 0xDD)
	cSuccess1 = rgb(0x10, 0xB9, 0x81)
	cSuccess2 = rgb(0x22, 0xC5, 0x5E)
	cDanger1  = rgb(0xEF, 0x44, 0x44)
	cDanger2  = rgb(0xF9, 0x73, 0x16)
	cDisabled = rgb(0xCB, 0xD5, 0xE1)
)

func rgb(r, g, b uint8) color.RGBA { return color.RGBA{r, g, b, 255} }

func withAlpha(c color.RGBA, a float64) color.RGBA {
	a = clamp01(a)
	return color.RGBA{uint8(float64(c.R) * a), uint8(float64(c.G) * a), uint8(float64(c.B) * a), uint8(255 * a)}
}

func mix(a, b color.RGBA, t float64) color.RGBA {
	t = clamp01(t)
	l := func(x, y uint8) uint8 { return uint8(float64(x) + (float64(y)-float64(x))*t + 0.5) }
	return color.RGBA{l(a.R, b.R), l(a.G, b.G), l(a.B, b.B), l(a.A, b.A)}
}

func lighten(c color.RGBA, t float64) color.RGBA { return mix(c, rgb(255, 255, 255), t) }
func darken(c color.RGBA, t float64) color.RGBA  { return mix(c, rgb(0, 0, 0), t) }

func clamp01(v float64) float64 { return math.Max(0, math.Min(1, v)) }

// gradient is a linear gradient usable as a paint source.
type gradient struct {
	x0, y0, x1, y1 float64
	c0, c1         color.RGBA
}

func (g gradient) ColorModel() color.Model { return color.RGBAModel }
func (g gradient) Bounds() image.Rectangle {
	return image.Rect(-1e6, -1e6, 1e6, 1e6)
}
func (g gradient) At(x, y int) color.Color {
	dx, dy := g.x1-g.x0, g.y1-g.y0
	l2 := dx*dx + dy*dy
	t := 0.0
	if l2 > 0 {
		t = ((float64(x)+0.5-g.x0)*dx + (float64(y)+0.5-g.y0)*dy) / l2
	}
	return mix(g.c0, g.c1, t)
}

// canvas wraps an RGBA image with path helpers. Coordinates are in pixels.
type canvas struct {
	img *image.RGBA
	w   int
	h   int
}

func newCanvas(w, h int, bg color.RGBA) *canvas {
	if w < 1 {
		w = 1
	}
	if h < 1 {
		h = 1
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), image.NewUniform(bg), image.Point{}, draw.Src)
	return &canvas{img, w, h}
}

func roundRectPath(r *vector.Rasterizer, x, y, w, h, rad float64) {
	rad = math.Min(rad, math.Min(w, h)/2)
	k := rad * 0.5523 // cubic bezier circle constant
	f := func(v float64) float32 { return float32(v) }
	r.MoveTo(f(x+rad), f(y))
	r.LineTo(f(x+w-rad), f(y))
	r.CubeTo(f(x+w-rad+k), f(y), f(x+w), f(y+rad-k), f(x+w), f(y+rad))
	r.LineTo(f(x+w), f(y+h-rad))
	r.CubeTo(f(x+w), f(y+h-rad+k), f(x+w-rad+k), f(y+h), f(x+w-rad), f(y+h))
	r.LineTo(f(x+rad), f(y+h))
	r.CubeTo(f(x+rad-k), f(y+h), f(x), f(y+h-rad+k), f(x), f(y+h-rad))
	r.LineTo(f(x), f(y+rad))
	r.CubeTo(f(x), f(y+rad-k), f(x+rad-k), f(y), f(x+rad), f(y))
	r.ClosePath()
}

func (c *canvas) roundRect(x, y, w, h, rad float64, src image.Image) {
	if w <= 0 || h <= 0 {
		return
	}
	// rasterize only the shape's bounding box: a full-canvas rasterizer per shape is slow
	x0, y0 := int(math.Floor(x)), int(math.Floor(y))
	box := image.Rect(x0, y0, int(math.Ceil(x+w))+1, int(math.Ceil(y+h))+1).Intersect(c.img.Bounds())
	if box.Empty() {
		return
	}
	r := vector.NewRasterizer(box.Dx(), box.Dy())
	roundRectPath(r, x-float64(box.Min.X), y-float64(box.Min.Y), w, h, rad)
	r.Draw(c.img, box, src, box.Min)
}

func (c *canvas) circle(cx, cy, rad float64, src image.Image) {
	c.roundRect(cx-rad, cy-rad, 2*rad, 2*rad, rad, src)
}

// arc strokes a circular arc from a0 to a1 (radians, clockwise from 3 o'clock).
func (c *canvas) arc(cx, cy, rad, thick, a0, a1 float64, src image.Image) {
	if a1 < a0 {
		a0, a1 = a1, a0
	}
	n := int(math.Max(8, (a1-a0)*rad/2))
	ext := rad + thick
	box := image.Rect(int(cx-ext)-1, int(cy-ext)-1, int(cx+ext)+2, int(cy+ext)+2).Intersect(c.img.Bounds())
	if box.Empty() {
		return
	}
	r := vector.NewRasterizer(box.Dx(), box.Dy())
	cx0, cy0 := cx, cy
	cx, cy = cx-float64(box.Min.X), cy-float64(box.Min.Y)
	ro, ri := rad+thick/2, rad-thick/2
	pt := func(rr, a float64) (float32, float32) {
		return float32(cx + rr*math.Cos(a)), float32(cy + rr*math.Sin(a))
	}
	x, y := pt(ro, a0)
	r.MoveTo(x, y)
	for i := 1; i <= n; i++ {
		x, y = pt(ro, a0+(a1-a0)*float64(i)/float64(n))
		r.LineTo(x, y)
	}
	for i := n; i >= 0; i-- {
		x, y = pt(ri, a0+(a1-a0)*float64(i)/float64(n))
		r.LineTo(x, y)
	}
	r.ClosePath()
	r.Draw(c.img, box, src, box.Min)
	// round caps
	for _, a := range []float64{a0, a1} {
		c.circle(cx0+rad*math.Cos(a), cy0+rad*math.Sin(a), thick/2, src)
	}
}

func uni(c color.RGBA) image.Image { return image.NewUniform(c) }

// ---------- animation helpers ----------

// anim moves smoothly toward a target (exponential ease-out).
type anim struct{ v, target float64 }

func (a *anim) set(t float64)  { a.target = t }
func (a *anim) jump(t float64) { a.v, a.target = t, t }

// step advances by dt seconds; returns true while still moving.
func (a *anim) step(dt, speed float64) bool {
	d := a.target - a.v
	if math.Abs(d) < 0.001 {
		a.v = a.target
		return false
	}
	a.v += d * (1 - math.Exp(-speed*dt))
	return true
}

// ---------- widget renderers ----------

// lockState drives the header animation.
type lockState struct {
	t       float64 // seconds since start (idle motion)
	shackle float64 // 0 closed .. 1 open
	spin    float64 // 0..1 visibility of the busy ring
	flash   float64 // 0..1 success/error glow
	tone    int     // 0 normal, 1 success, -1 error
}

// renderHeader draws the sidebar brand: a violet tile with the animated lock (the
// name is drawn as text next to it). Tone flashes it green / red.
func renderHeader(w, h int, s lockState, scale float64) *canvas {
	c := newCanvas(w, h, cSide)
	tile := cSideLine
	switch s.tone {
	case 1:
		tile = mix(tile, cSuccess1, s.flash)
	case -1:
		tile = mix(tile, cDanger1, s.flash)
	}
	fh := float64(h)
	sz := 44 * scale
	tx, ty := 16*scale, (fh-sz)/2
	c.roundRect(tx, ty, sz, sz, 13*scale, uni(tile))
	cx, cy := tx+sz/2, ty+sz/2+3*scale
	k := 0.62 // lock size relative to the 1.4 banner
	white := rgb(255, 255, 255)
	lift := s.shackle * 5 * scale
	c.arc(cx, cy-8*k*scale-lift, 9*k*scale, 4.2*k*scale, math.Pi, 2*math.Pi, uni(white))
	c.roundRect(cx-11.1*k*scale, cy-8*k*scale-lift, 4.2*k*scale, 8*k*scale+lift, 2*k*scale, uni(white))
	if s.shackle < 0.5 {
		c.roundRect(cx+6.9*k*scale, cy-8*k*scale-lift, 4.2*k*scale, 8*k*scale+lift, 2*k*scale, uni(white))
	} else {
		c.roundRect(cx+6.9*k*scale, cy-8*k*scale-lift, 4.2*k*scale, 5*k*scale, 2*k*scale, uni(white))
	}
	c.roundRect(cx-15*k*scale, cy-2*k*scale, 30*k*scale, 22*k*scale, 6*k*scale, uni(white))
	c.circle(cx, cy+7*k*scale, 3.2*k*scale, uni(tile))
	if s.spin > 0.01 {
		a := s.t * 5
		c.arc(tx+sz/2, ty+sz/2, sz/2+5*scale, 2.5*scale, a, a+1.6, uni(withAlpha(cSideText, 0.9*s.spin)))
	}
	if s.tone != 0 && s.flash > 0.01 {
		c.roundRect(tx-4*scale*s.flash, ty-4*scale*s.flash, sz+8*scale*s.flash, sz+8*scale*s.flash, 16*scale, uni(withAlpha(tile, 0.25*s.flash)))
		c.roundRect(tx, ty, sz, sz, 13*scale, uni(withAlpha(tile, 0)))
	}
	return c
}

// maskRoundRect composites src over dst only inside the rounded rectangle.
func maskRoundRect(dst, src *image.RGBA, x, y, w, h, rad float64) {
	b := dst.Bounds()
	r := vector.NewRasterizer(b.Dx(), b.Dy())
	roundRectPath(r, x, y, w, h, rad)
	mask := image.NewAlpha(b)
	r.Draw(mask, b, image.Opaque, image.Point{})
	draw.DrawMask(dst, b, src, image.Point{}, mask, image.Point{}, draw.Over)
}

// renderProgress draws the bar. value 0..1; marquee animates with t; tone colours it.
func renderProgress(w, h int, value float64, marquee bool, t float64, tone int, bg color.RGBA, scale float64) *canvas {
	c := newCanvas(w, h, bg)
	fw, fh := float64(w), float64(h)
	c.roundRect(0, 0, fw, fh, fh/2, uni(cTrack))
	g1, g2 := cAccent1, cAccent2
	switch tone {
	case 1:
		g1, g2 = cSuccess1, cSuccess2
	case -1:
		g1, g2 = cDanger1, cDanger2
	}
	if marquee {
		seg := fw * 0.28
		x := math.Mod(t*fw*0.6, fw+seg) - seg
		bar := newCanvas(w, h, color.RGBA{})
		bar.roundRect(x, 0, seg, fh, fh/2, gradient{x, 0, x + seg, 0, g1, g2})
		maskRoundRect(c.img, bar.img, 0, 0, fw, fh, fh/2)
		return c
	}
	fillW := math.Max(fh, fw*clamp01(value))
	if value <= 0 {
		return c
	}
	c.roundRect(0, 0, fillW, fh, fh/2, gradient{0, 0, fw, 0, g1, g2})
	if tone == 0 && value < 1 { // moving shimmer
		sx := math.Mod(t*fw*0.5, fillW+fw*0.2) - fw*0.1
		sh := newCanvas(w, h, color.RGBA{})
		sh.roundRect(sx, 0, fw*0.1, fh, fh/2, uni(withAlpha(rgb(255, 255, 255), 0.35)))
		maskRoundRect(c.img, sh.img, 0, 0, fillW, fh, fh/2)
	}
	return c
}

// strengthColor maps 0..1 to red → amber → green.
func strengthColor(v float64) color.RGBA {
	if v < 0.5 {
		return mix(cDanger1, rgb(0xF5, 0x9E, 0x0B), v*2)
	}
	return mix(rgb(0xF5, 0x9E, 0x0B), cSuccess1, (v-0.5)*2)
}

// renderStrength draws four segments filled up to v (0..1).
func renderStrength(w, h int, v float64, bg color.RGBA, scale float64) *canvas {
	c := newCanvas(w, h, bg)
	fw, fh := float64(w), float64(h)
	gap := 6 * scale
	sw := (fw - 3*gap) / 4
	col := strengthColor(v)
	for i := 0; i < 4; i++ {
		x := float64(i) * (sw + gap)
		c.roundRect(x, 0, sw, fh, fh/2, uni(cTrack))
		f := clamp01(v*4 - float64(i))
		if f > 0 {
			c.roundRect(x, 0, math.Max(fh, sw*f), fh, fh/2, uni(col))
		}
	}
	return c
}

// ---------- sidebar navigation ----------

// renderNav draws the vertical menu: a sliding highlight (pos = selected row, eased),
// a hover tint on row `hoverRow` (strength hover), and an icon per row.
func renderNav(w, h, n int, rowH float64, pos float64, hoverRow int, hover float64, icons []int, scale float64) *canvas {
	c := newCanvas(w, h, cSide)
	fw := float64(w)
	pad := 12 * scale
	if hoverRow >= 0 && hover > 0.01 && math.Abs(float64(hoverRow)-pos) > 0.5 {
		y := float64(hoverRow) * rowH
		c.roundRect(pad, y+4*scale, fw-2*pad, rowH-8*scale, 10*scale, uni(withAlpha(rgb(255, 255, 255), 0.07*hover)))
	}
	y := pos * rowH
	c.roundRect(pad, y+4*scale, fw-2*pad, rowH-8*scale, 10*scale, uni(cSideSel))
	for i := 0; i < n; i++ {
		sel := clamp01(1 - math.Abs(pos-float64(i)))
		bg := mix(cSide, cSideSel, sel)
		col := mix(cSideText, rgb(255, 255, 255), sel)
		cx, cy := pad+22*scale, float64(i)*rowH+rowH/2
		drawIcon(c, icons[i], cx, cy, 9*scale, col, bg)
	}
	return c
}

// ---------- sidebar footer: Συνεδρία, Πανικός, Ρυθμίσεις, text size ----------

const (
	footSession = iota
	footPanic
	footSettings
	footSmaller
	footReset
	footBigger
	footAbout // «Σχετικά · έκδοση …»: the version line opens «Σχετικά»
	footCount
)

type frect struct{ x, y, w, h float64 }

func (r frect) has(x, y float64) bool { return x >= r.x && y >= r.y && x < r.x+r.w && y < r.y+r.h }

// footerHeight is the footer's height at 96 dpi.
const footerHeight = 192

// footerLayout gives the clickable areas (pixels) of the sidebar footer.
func footerLayout(w int, scale float64) [footCount]frect {
	fw := float64(w)
	pad := 12 * scale
	var r [footCount]frect
	r[footSession] = frect{pad, 6 * scale, fw - 2*pad, 40 * scale}
	r[footPanic] = frect{pad, 52 * scale, fw - 2*pad, 38 * scale}
	r[footSettings] = frect{pad, 96 * scale, fw - 2*pad, 38 * scale}
	bw := (fw - 2*pad - 2*6*scale) / 3
	for i, k := range []int{footSmaller, footReset, footBigger} {
		r[k] = frect{pad + float64(i)*(bw+6*scale), 140 * scale, bw, 26 * scale}
	}
	r[footAbout] = frect{pad, 168 * scale, fw - 2*pad, 22 * scale}
	return r
}

// renderSideFooter draws the footer on the dark sidebar; hoverItem is a foot* index.
// sessionOn: a «Συνεδρία εργασίας» is active (green, open lock) or not (grey, closed lock).
func renderSideFooter(w, h int, sessionOn, panicOn bool, hoverItem int, hover float64, scale float64) *canvas {
	c := newCanvas(w, h, cSide)
	L := footerLayout(w, scale)
	white := rgb(255, 255, 255)
	for k := 0; k < footCount; k++ {
		r := L[k]
		if k == footPanic && !panicOn {
			continue
		}
		hv := 0.0
		if k == hoverItem {
			hv = hover
		}
		switch k {
		case footSession:
			col, icon := cSideText, iconLock
			if sessionOn {
				col, icon = rgb(0x86, 0xEF, 0xAC), iconUnlock
			}
			c.roundRect(r.x, r.y, r.w, r.h, 10*scale, uni(withAlpha(col, 0.35+0.3*hv)))
			c.roundRect(r.x+1*scale, r.y+1*scale, r.w-2*scale, r.h-2*scale, 9*scale, uni(mix(cSide, col, 0.06+0.1*hv)))
			drawIcon(c, icon, r.x+22*scale, r.y+r.h/2, 9*scale, col, cSide)
		case footPanic:
			red := rgb(0xF0, 0x95, 0x95)
			c.roundRect(r.x, r.y, r.w, r.h, 10*scale, uni(withAlpha(red, 0.55+0.3*hv)))
			c.roundRect(r.x+1*scale, r.y+1*scale, r.w-2*scale, r.h-2*scale, 9*scale, uni(mix(cSide, red, 0.08+0.12*hv)))
			drawIcon(c, iconAlert, r.x+22*scale, r.y+r.h/2, 9*scale, red, cSide)
		case footSettings:
			if hv > 0.01 {
				c.roundRect(r.x, r.y, r.w, r.h, 10*scale, uni(withAlpha(white, 0.07*hv)))
			}
			drawIcon(c, iconGear, r.x+22*scale, r.y+r.h/2, 9*scale, cSideText, cSide)
		case footAbout:
			if hv > 0.01 {
				c.roundRect(r.x, r.y, r.w, r.h, 8*scale, uni(withAlpha(white, 0.07*hv)))
			}
			drawIcon(c, iconInfo, r.x+13*scale, r.y+r.h/2, 6.5*scale, mix(cSideText, cSide, 0.25*(1-hv)), cSide)
		default:
			c.roundRect(r.x, r.y, r.w, r.h, 8*scale, uni(withAlpha(white, 0.08+0.08*hv)))
		}
	}
	return c
}

const (
	iconLock = iota
	iconUnlock
	iconPeople
	iconMail
	iconSearch
	iconGlobe
	iconInfo
	iconKey
	iconAlert
	iconGear
	iconCloud    // «Φάκελος cloud»: a cloud with a small lock
	iconOverview // «Επισκόπηση»: a gauge
	iconFolder
	iconClock
	iconRefresh
	iconCheck
	iconTrash  // «Σβήσε αρχεία», «Κάδος»
	iconDrive  // free space, whole disk
	iconDoc    // a page with lines: certificates, files
	iconSpark  // a four-point star: cleaning traces
	iconBackup // a disk under a circular arrow: «Αντίγραφα ασφαλείας»
)

// drawIcon draws a small line icon centred at (cx, cy) with radius r.
func drawIcon(c *canvas, kind int, cx, cy, r float64, col, bg color.RGBA) {
	src := uni(col)
	t := r * 0.22 // stroke
	switch kind {
	case iconLock, iconUnlock:
		lift := 0.0
		if kind == iconUnlock {
			lift = r * 0.35
		}
		c.arc(cx, cy-r*0.25-lift, r*0.5, t, math.Pi, 2*math.Pi, src)
		c.roundRect(cx-r*0.5-t/2, cy-r*0.25-lift, t, r*0.45+lift, t/2, src)
		if kind == iconLock {
			c.roundRect(cx+r*0.5-t/2, cy-r*0.25, t, r*0.45, t/2, src)
		}
		c.roundRect(cx-r*0.85, cy+r*0.05, r*1.7, r*1.05, r*0.25, src)
	case iconPeople:
		c.circle(cx-r*0.35, cy-r*0.4, r*0.36, src)
		c.arc(cx-r*0.35, cy+r*0.75, r*0.62, t, math.Pi*1.05, math.Pi*1.95, src)
		c.circle(cx+r*0.55, cy-r*0.3, r*0.28, uni(withAlpha(col, 0.75)))
		c.arc(cx+r*0.55, cy+r*0.7, r*0.48, t*0.9, math.Pi*1.1, math.Pi*1.9, uni(withAlpha(col, 0.75)))
	case iconMail:
		c.roundRect(cx-r, cy-r*0.65, 2*r, r*1.3, r*0.2, src)
		c.roundRect(cx-r+t, cy-r*0.65+t, 2*r-2*t, r*1.3-2*t, r*0.12, uni(bg))
		for _, sgn := range []float64{-1, 1} {
			for k := 0.0; k <= 1; k += 0.08 {
				c.circle(cx+sgn*(r-t)*(1-k), cy-r*0.45+k*r*0.55, t/2, src)
			}
		}
	case iconGlobe:
		c.arc(cx, cy, r*0.85, t, 0, 2*math.Pi, src)
		c.arc(cx, cy, r*0.38, t*0.8, -math.Pi/2, math.Pi*1.5, src)
		c.roundRect(cx-r*0.85, cy-t*0.4, r*1.7, t*0.8, t*0.4, src)
		c.circle(cx, cy, t*0.6, src)
	case iconInfo:
		c.arc(cx, cy, r*0.85, t, 0, 2*math.Pi, src)
		c.circle(cx, cy-r*0.4, t*0.7, src)
		c.roundRect(cx-t/2, cy-r*0.12, t, r*0.62, t/2, src)
	case iconKey:
		// ring at the left, shaft to the right with two teeth
		c.arc(cx-r*0.45, cy, r*0.42, t, 0, 2*math.Pi, src)
		c.roundRect(cx-r*0.05, cy-t/2, r*0.95, t, t/2, src)
		c.roundRect(cx+r*0.48, cy, t, r*0.38, t/2, src)
		c.roundRect(cx+r*0.78, cy, t, r*0.3, t/2, src)
	case iconAlert: // warning triangle drawn as stacked bars, with a "!"
		for k := 0.0; k <= 1; k += 0.08 {
			half := r * 0.95 * k
			yy := cy - r*0.8 + k*r*1.55
			c.roundRect(cx-half, yy, 2*half, t*0.9, t*0.45, src)
		}
		c.roundRect(cx-t*0.45, cy-r*0.25, t*0.9, r*0.5, t*0.45, uni(bg))
		c.circle(cx, cy+r*0.5, t*0.5, uni(bg))
	case iconGear:
		for i := 0; i < 8; i++ {
			a := float64(i) * math.Pi / 4
			c.circle(cx+math.Cos(a)*r*0.78, cy+math.Sin(a)*r*0.78, r*0.2, src)
		}
		c.circle(cx, cy, r*0.72, src)
		c.circle(cx, cy, r*0.3, uni(bg))
	case iconCloud:
		c.circle(cx-r*0.47, cy+r*0.12, r*0.36, src)
		c.circle(cx+r*0.02, cy-r*0.18, r*0.52, src)
		c.circle(cx+r*0.55, cy+r*0.14, r*0.34, src)
		c.roundRect(cx-r*0.83, cy+r*0.12, r*1.72, r*0.36, r*0.18, src)
		c.arc(cx+r*0.02, cy-r*0.02, r*0.15, t*0.55, math.Pi, 2*math.Pi, uni(bg))
		c.roundRect(cx-r*0.18, cy-r*0.02, r*0.4, r*0.3, r*0.06, uni(bg))
	case iconSearch:
		c.arc(cx-r*0.15, cy-r*0.15, r*0.6, t, 0, 2*math.Pi, src)
		for k := 0.0; k <= 1; k += 0.1 {
			c.circle(cx+r*0.3+k*r*0.5, cy+r*0.3+k*r*0.5, t*0.6, src)
		}
	case iconOverview: // a gauge: three quarters of a ring and a needle
		c.arc(cx, cy+r*0.12, r*0.82, t, math.Pi*0.75, math.Pi*2.25, src)
		a := math.Pi * 1.72
		for k := 0.0; k <= 1; k += 0.1 {
			c.circle(cx+math.Cos(a)*r*0.62*k, cy+r*0.12+math.Sin(a)*r*0.62*k, t*0.55, src)
		}
		c.circle(cx, cy+r*0.12, t*0.95, src)
	case iconFolder:
		c.roundRect(cx-r*0.9, cy-r*0.62, r*0.8, r*0.4, r*0.12, src)
		c.roundRect(cx-r*0.9, cy-r*0.42, r*1.8, r*1.2, r*0.18, src)
		c.roundRect(cx-r*0.9+t, cy-r*0.42+t*1.6, r*1.8-2*t, r*1.2-t*2.6, r*0.1, uni(bg))
	case iconClock:
		c.arc(cx, cy, r*0.82, t, 0, 2*math.Pi, src)
		c.roundRect(cx-t/2, cy-r*0.5, t, r*0.55, t/2, src)
		c.roundRect(cx-t/2, cy-t/2, r*0.42, t, t/2, src)
	case iconRefresh: // a circular arrow
		c.arc(cx, cy, r*0.72, t, math.Pi*0.15, math.Pi*1.7, src)
		ex, ey := cx+math.Cos(math.Pi*1.7)*r*0.72, cy+math.Sin(math.Pi*1.7)*r*0.72
		c.triangle(ex-r*0.42, ey-r*0.22, ex+r*0.12, ey+r*0.38, ex+r*0.22, ey-r*0.36, src)
	case iconCheck:
		for k := 0.0; k <= 1; k += 0.08 {
			c.circle(cx-r*0.62+k*r*0.42, cy+k*r*0.42, t*0.6, src)
			c.circle(cx-r*0.2+k*r*0.85, cy+r*0.42-k*r*0.9, t*0.6, src)
		}
	case iconTrash:
		c.roundRect(cx-r*0.8, cy-r*0.62, r*1.6, t, t/2, src)
		c.roundRect(cx-r*0.28, cy-r*0.85, r*0.56, t*1.2, t/2, src)
		c.roundRect(cx-r*0.6, cy-r*0.45, r*1.2, r*1.3, r*0.18, src)
		c.roundRect(cx-r*0.6+t, cy-r*0.45, r*1.2-2*t, r*1.3-t, r*0.1, uni(bg))
		for _, dx := range []float64{-0.2, 0.2} {
			c.roundRect(cx+dx*r-t/2, cy-r*0.22, t, r*0.75, t/2, src)
		}
	case iconDrive:
		c.roundRect(cx-r*0.9, cy-r*0.55, r*1.8, r*1.1, r*0.25, src)
		c.roundRect(cx-r*0.9+t, cy-r*0.55+t, r*1.8-2*t, r*1.1-2*t, r*0.15, uni(bg))
		c.roundRect(cx-r*0.9, cy+r*0.02, r*1.8, t, 0, src)
		c.circle(cx+r*0.5, cy+r*0.3, t*0.65, src)
	case iconDoc:
		c.roundRect(cx-r*0.62, cy-r*0.85, r*1.24, r*1.7, r*0.18, src)
		c.roundRect(cx-r*0.62+t, cy-r*0.85+t, r*1.24-2*t, r*1.7-2*t, r*0.1, uni(bg))
		for i := 0; i < 3; i++ {
			w := r * 0.7
			if i == 2 {
				w = r * 0.45
			}
			c.roundRect(cx-r*0.35, cy-r*0.4+float64(i)*r*0.36, w, t*0.85, t*0.42, src)
		}
	case iconBackup: // a small history arrow (as «Ανανέωση») over a disk
		c.roundRect(cx-r*0.9, cy+r*0.22, r*1.8, r*0.66, r*0.18, src)
		c.roundRect(cx-r*0.9+t, cy+r*0.22+t, r*1.8-2*t, r*0.66-2*t, r*0.08, uni(bg))
		c.circle(cx+r*0.52, cy+r*0.55, t*0.6, src)
		ay, ar := cy-r*0.4, r*0.46
		c.arc(cx, ay, ar, t*0.9, math.Pi*0.15, math.Pi*1.7, src)
		ex, ey := cx+math.Cos(math.Pi*1.7)*ar, ay+math.Sin(math.Pi*1.7)*ar
		c.triangle(ex-r*0.3, ey-r*0.16, ex+r*0.08, ey+r*0.28, ex+r*0.16, ey-r*0.26, src)
	case iconSpark:
		for _, s := range []struct{ x, y, k float64 }{{-0.15, 0.05, 1}, {0.55, -0.5, 0.45}} {
			px, py, k := cx+s.x*r, cy+s.y*r, s.k*r
			c.triangle(px-k*0.22, py, px+k*0.22, py, px, py-k*0.85, src)
			c.triangle(px-k*0.22, py, px+k*0.22, py, px, py+k*0.85, src)
			c.triangle(px, py-k*0.22, px, py+k*0.22, px-k*0.85, py, src)
			c.triangle(px, py-k*0.22, px, py+k*0.22, px+k*0.85, py, src)
		}
	}
}

// ---------- «Επισκόπηση» drawing helpers ----------

// triangle fills a triangle (arrows of the delta pill, the refresh icon).
func (c *canvas) triangle(x0, y0, x1, y1, x2, y2 float64, src image.Image) {
	box := image.Rect(int(math.Floor(math.Min(x0, math.Min(x1, x2)))), int(math.Floor(math.Min(y0, math.Min(y1, y2)))),
		int(math.Ceil(math.Max(x0, math.Max(x1, x2))))+1, int(math.Ceil(math.Max(y0, math.Max(y1, y2))))+1).Intersect(c.img.Bounds())
	if box.Empty() {
		return
	}
	r := vector.NewRasterizer(box.Dx(), box.Dy())
	ox, oy := float64(box.Min.X), float64(box.Min.Y)
	r.MoveTo(float32(x0-ox), float32(y0-oy))
	r.LineTo(float32(x1-ox), float32(y1-oy))
	r.LineTo(float32(x2-ox), float32(y2-oy))
	r.ClosePath()
	r.Draw(c.img, box, src, box.Min)
}

// ring strokes a full circle (the hollow «future» dots).
func (c *canvas) ring(cx, cy, rad, thick float64, col color.RGBA) {
	c.circle(cx, cy, rad, uni(col))
	c.circle(cx, cy, math.Max(0, rad-thick), uni(cCard))
}

// Overview palette: near-monochrome, colour only for status.
var (
	cDashInk  = rgb(0x17, 0x15, 0x2E) // dark pills, filled dots
	cDashLine = rgb(0xEC, 0xEB, 0xF3) // hairlines
	cDashDot2 = rgb(0x8B, 0x84, 0xE0) // unlocks (violet)
	cDashDot3 = rgb(0xC9, 0xC5, 0xEC) // shreds (pale violet)
	cDashOff  = rgb(0xE6, 0xE4, 0xEF) // empty past dots
	cDashFut  = rgb(0xD9, 0xD6, 0xE6) // hollow future dots
)

// statusColors: chip background, text, dot for a dashStatus.
func statusColors(st dashStatus) (bg, fg, dot color.RGBA) {
	switch st {
	case stOK:
		return rgb(0xE3, 0xF6, 0xEA), rgb(0x16, 0x65, 0x34), rgb(0x22, 0xC5, 0x5E)
	case stWarn:
		return rgb(0xFE, 0xF3, 0xD6), rgb(0x8A, 0x4B, 0x08), rgb(0xF5, 0x9E, 0x0B)
	case stYou:
		return rgb(0xEC, 0xFB, 0xC5), rgb(0x3F, 0x62, 0x12), rgb(0x84, 0xCC, 0x16)
	case stBad:
		return rgb(0xFD, 0xE8, 0xE8), rgb(0x99, 0x1B, 0x1B), rgb(0xEF, 0x44, 0x44)
	}
	return rgb(0xF0, 0xEF, 0xF5), rgb(0x6B, 0x68, 0x86), rgb(0xA8, 0xA5, 0xBD)
}

// drawPill: a fully rounded button. dark: the primary (ink) style, else a light
// outlined one; hover lightens / tints it.
func drawPill(c *canvas, x, y, w, h float64, dark bool, hover bool, scale float64) {
	if dark {
		col := cDashInk
		if hover {
			col = lighten(col, 0.16)
		}
		c.roundRect(x, y+1.5*scale, w, h, h/2, uni(withAlpha(cDashInk, 0.10)))
		c.roundRect(x, y, w, h, h/2, uni(col))
		return
	}
	edge := rgb(0xDD, 0xDB, 0xE8)
	fill := cCard
	if hover {
		edge, fill = rgb(0xC9, 0xC6, 0xDA), rgb(0xF6, 0xF5, 0xFA)
	}
	c.roundRect(x, y, w, h, h/2, uni(edge))
	c.roundRect(x+scale, y+scale, w-2*scale, h-2*scale, h/2-scale, uni(fill))
}

// drawChip: the status pill of a row (the text is drawn over it, after the dot).
func drawChip(c *canvas, x, y, w, h float64, st dashStatus, scale float64) {
	bg, _, dot := statusColors(st)
	c.roundRect(x, y, w, h, h/2, uni(bg))
	c.circle(x+h/2+1*scale, y+h/2, 3*scale, uni(dot))
}

// drawDeltaPill: green up, red down, grey same; the arrow is drawn, the text after it.
func drawDeltaPill(c *canvas, x, y, w, h float64, delta int, scale float64) {
	bg, fg := rgb(0xF0, 0xEF, 0xF5), rgb(0x6B, 0x68, 0x86)
	switch {
	case delta > 0:
		bg, fg = rgb(0xE3, 0xF6, 0xEA), rgb(0x16, 0x65, 0x34)
	case delta < 0:
		bg, fg = rgb(0xFD, 0xE8, 0xE8), rgb(0x99, 0x1B, 0x1B)
	}
	c.roundRect(x, y, w, h, h/2, uni(bg))
	ax, ay, s := x+h*0.55, y+h/2, h*0.2
	switch {
	case delta > 0:
		c.triangle(ax-s, ay+s*0.7, ax+s, ay+s*0.7, ax, ay-s*0.9, uni(fg))
	case delta < 0:
		c.triangle(ax-s, ay-s*0.7, ax+s, ay-s*0.7, ax, ay+s*0.9, uni(fg))
	default:
		c.roundRect(ax-s, ay-s*0.55, 2*s, s*0.4, s*0.2, uni(fg))
		c.roundRect(ax-s, ay+s*0.15, 2*s, s*0.4, s*0.2, uni(fg))
	}
}

// deltaColor is the text colour of the delta pill.
func deltaColor(delta int) color.RGBA {
	switch {
	case delta > 0:
		return rgb(0x16, 0x65, 0x34)
	case delta < 0:
		return rgb(0x99, 0x1B, 0x1B)
	}
	return rgb(0x6B, 0x68, 0x86)
}

// drawSpark: tiny bars, today on the right; days without activity are a small dot.
func drawSpark(c *canvas, x, y, w, h float64, vals []int, hot bool, scale float64) {
	n := len(vals)
	if n == 0 {
		return
	}
	m := 1
	for _, v := range vals {
		m = max(m, v)
	}
	pitch := w / float64(n)
	bw := math.Max(1.5*scale, pitch*0.58)
	for i, v := range vals {
		bx := x + float64(i)*pitch + (pitch-bw)/2
		if v <= 0 {
			c.roundRect(bx, y+h-bw, bw, bw, bw/2, uni(cDashOff))
			continue
		}
		bh := math.Max(bw, h*float64(v)/float64(m))
		col := mix(cDashDot3, cDashInk, 0.25+0.75*float64(v)/float64(m))
		if !hot {
			col = mix(col, cCard, 0.15)
		}
		c.roundRect(bx, y+h-bh, bw, bh, bw/2, uni(col))
	}
}

// dotChart is the geometry of the dot-matrix chart.
type dotChart struct {
	x, y, w     float64 // the dot grid (y = top of the top row)
	rows        int
	pitchX      float64
	pitchY, rad float64
}

func newDotChart(x, y, w float64, cols, rows int, scale float64) dotChart {
	px := w / float64(cols)
	rad := math.Max(1.6*scale, math.Min(px*0.30, 4.6*scale))
	py := math.Max(rad*2+2.2*scale, math.Min(px*0.9, rad*2+4.5*scale))
	return dotChart{x: x, y: y, w: w, rows: rows, pitchX: px, pitchY: py, rad: rad}
}

func (d dotChart) height() float64 { return float64(d.rows) * d.pitchY }

func (d dotChart) colX(i int) float64 { return d.x + (float64(i)+0.5)*d.pitchX }

// drawDots: past columns stack lock (ink), unlock (violet), shred (pale) dots from
// the bottom over pale empty dots; future columns are faded hollow rings. hover is
// the highlighted column (-1 none).
func drawDots(c *canvas, d dotChart, bs []actBucket, hover int, scale float64) {
	unit := dotUnit(bs, d.rows)
	for i, b := range bs {
		cx := d.colX(i)
		if i == hover {
			c.roundRect(cx-d.pitchX/2+scale, d.y-d.pitchY*0.25, d.pitchX-2*scale, d.height()+d.pitchY*0.2, math.Min(d.pitchX/2, 8*scale), uni(rgb(0xF3, 0xF2, 0xF9)))
		}
		l, u, s := dotSplit(b, unit, d.rows)
		for r := 0; r < d.rows; r++ {
			cy := d.y + d.height() - (float64(r)+0.5)*d.pitchY
			switch {
			case b.future:
				c.ring(cx, cy, d.rad, math.Max(1, 1.1*scale), cDashFut)
			case r < l:
				c.circle(cx, cy, d.rad, uni(cDashInk))
			case r < l+u:
				c.circle(cx, cy, d.rad, uni(cDashDot2))
			case r < l+u+s:
				c.circle(cx, cy, d.rad, uni(cDashDot3))
			default:
				c.circle(cx, cy, d.rad, uni(cDashOff))
			}
		}
	}
}
