package main

// The shared look of every page (docs/ui-style.md): the tokens, a small scene builder
// (shapes drawn by gfx.go, texts measured with the Inter files, as «Επισκόπηση» does)
// and the components built with it. Pure Go: the Windows side (ui_windows.go) paints
// these scenes on owner-drawn buttons and custom widgets, the previews
// (ui_preview_test.go) into PNG files, from the same layout code.

import (
	"fmt"
	"image/color"
	"math"
	"strconv"
	"strings"
	"time"
)

// ---- tokens ----

var (
	uiPage    = cBg                   // page and dialog background
	uiCard    = cCard                 // cards, toolbars
	uiEdge    = rgb(0xE9, 0xE7, 0xF2) // the 1 px edge under a card
	uiInk     = cDashInk              // titles, values, the dark pill
	uiMuted   = cMuted                // secondary text, monospace labels
	uiLine    = cDashLine             // hairlines
	uiBorder  = rgb(0xDD, 0xDB, 0xE8) // light pill / action card outline
	uiBorderH = rgb(0xC9, 0xC6, 0xDA) // the outline on hover
	uiFocus   = cAccent1              // keyboard focus ring
	uiTile    = rgb(0xF1, 0xF0, 0xF7) // the circle behind an icon
	uiHoverBg = rgb(0xF5, 0xF4, 0xFA) // a row under the mouse
	uiOffText = rgb(0x8E, 0x8B, 0xA5) // disabled text (exempt from contrast rules)
	uiDanger  = rgb(0xB4, 0x23, 0x18) // the text of a destructive pill
	uiWhite   = rgb(0xFF, 0xFF, 0xFF) //
	uiClear   = color.RGBA{}          // a transparent scene (owner-drawn buttons)
	uiLink    = rgb(0x45, 0x3D, 0xA0) // the violet of a step's line
	uiPress   = rgb(0xEE, 0xED, 0xF5) // a light pill while pressed
	uiOffFill = rgb(0xEC, 0xEB, 0xF3) // a disabled pill
	uiDarkHov = rgb(0x3A, 0x38, 0x4F) // the dark pill under the mouse
	uiFaint   = rgb(0xFB, 0xFB, 0xFD) // an action card at rest
	uiTintBan = rgb(0xF4, 0xF2, 0xFD) // the locked-file banner
	uiTrackBg = rgb(0xEB, 0xE9, 0xF4) // a progress track
	uiDangerE = rgb(0xF3, 0xC7, 0xC3) // a destructive pill's outline
	uiDangerH = rgb(0xFE, 0xF3, 0xF2) // … and its fill on hover
	uiMutedOn = rgb(0xC9, 0xC5, 0xEC) // muted text on the dark ink
)

// Spacing (px at 96 dpi): the unit is 8, with 4 for fine steps.
const (
	uiS1    = 4.0
	uiS2    = 8.0
	uiS3    = 12.0
	uiS4    = 16.0
	uiS5    = 20.0 // inside a card, as on «Επισκόπηση»
	uiS6    = 24.0
	uiRCard = 18.0
	uiRBan  = 16.0
	uiRTile = 12.0
	uiFocM  = 3.0 // room around an owner-drawn button for its focus ring
)

// uiTone is the colour of a status chip.
type uiTone int

const (
	toneGrey uiTone = iota
	toneOK
	toneWarn
	toneDanger
	toneLime
)

// toneColors: chip background, text, dot (the dashboard's status colours, plus red).
func toneColors(t uiTone) (bg, fg, dot color.RGBA) {
	switch t {
	case toneOK:
		return rgb(0xE3, 0xF6, 0xEA), rgb(0x16, 0x65, 0x34), rgb(0x22, 0xC5, 0x5E)
	case toneWarn:
		return rgb(0xFE, 0xF3, 0xD6), rgb(0x8A, 0x4B, 0x08), rgb(0xF5, 0x9E, 0x0B)
	case toneDanger:
		return rgb(0xFD, 0xE8, 0xE8), rgb(0x99, 0x1B, 0x1B), rgb(0xEF, 0x44, 0x44)
	case toneLime:
		return rgb(0xEC, 0xFB, 0xC5), rgb(0x3F, 0x62, 0x12), rgb(0x84, 0xCC, 0x16)
	}
	return rgb(0xF0, 0xEF, 0xF5), rgb(0x6B, 0x68, 0x86), rgb(0xA8, 0xA5, 0xBD)
}

// ---- the scene ----

// uiScene: shapes (ops) over a background, then texts, and clickable areas.
type uiScene struct {
	W, H  int
	Bg    color.RGBA
	ops   []func(c *canvas)
	texts []dashText
	hits  []dashHit
}

func (s *uiScene) render() *canvas {
	c := newCanvas(s.W, s.H, s.Bg)
	for _, op := range s.ops {
		op(c)
	}
	return c
}

// uiB builds a scene; sc is the DPI scale, fs the font size setting.
type uiB struct {
	s      *uiScene
	m      *textMeasure
	sc, fs float64
	W      float64
}

func newUIB(w int, bg color.RGBA, sc, fs float64, m *textMeasure) *uiB {
	w = max(w, 1)
	return &uiB{s: &uiScene{W: w, Bg: bg}, m: m, sc: sc, fs: fs, W: float64(w)}
}

func (b *uiB) px(f dashFont) float64           { return dashPx(f, b.fs, b.sc) }
func (b *uiB) tw(f dashFont, s string) float64 { return b.m.width(f, b.px(f), s) }
func (b *uiB) lh(f dashFont) float64           { return b.m.lineH(f, b.px(f)) }
func (b *uiB) op(fn func(c *canvas))           { b.s.ops = append(b.s.ops, fn) }
func (b *uiB) hit(id string, r frect)          { b.s.hits = append(b.s.hits, dashHit{id, r}) }

// done closes the scene at height h.
func (b *uiB) done(h float64) *uiScene {
	b.s.H = max(1, int(math.Ceil(h)))
	return b.s
}

// fit shortens s with «…» until it fits in w.
func (b *uiB) fit(f dashFont, s string, w float64) string {
	if b.tw(f, s) <= w {
		return s
	}
	r := []rune(s)
	for len(r) > 0 {
		r = r[:len(r)-1]
		t := strings.TrimRight(string(r), " ·,") + "…"
		if b.tw(f, t) <= w {
			return t
		}
	}
	return ""
}

// text adds one line at (x, y) in width w; returns the line height.
func (b *uiB) text(s string, f dashFont, col color.RGBA, x, y, w float64, align int) float64 {
	h := b.lh(f)
	if s = b.fit(f, s, w); s != "" {
		b.s.texts = append(b.s.texts, dashText{S: s, F: f, Px: b.px(f), Col: col, R: frect{x, y, w, h}, Align: align})
	}
	return h
}

// wrap breaks s into at most maxLines lines of width w (the last one shortened).
func (b *uiB) wrap(f dashFont, s string, w float64, maxLines int) []string {
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		cur := ""
		words := b.splitLong(f, strings.Fields(para), w)
		for i, wd := range words {
			try := wd
			if cur != "" {
				try = cur + " " + wd
			}
			if b.tw(f, try) <= w || cur == "" {
				cur = try
				continue
			}
			if len(lines) == maxLines-1 {
				cur += " " + strings.Join(words[i:], " ")
				break
			}
			lines = append(lines, cur)
			cur = wd
		}
		if len(lines) >= maxLines {
			break
		}
		if cur != "" {
			lines = append(lines, b.fit(f, cur, w))
		}
	}
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	return lines
}

// splitLong breaks a word wider than w with hyphens (narrow cards at A+).
func (b *uiB) splitLong(f dashFont, words []string, w float64) []string {
	var out []string
	for _, wd := range words {
		for b.tw(f, wd) > w {
			r := []rune(wd)
			n := len(r) - 1
			for n > 2 && b.tw(f, string(r[:n])+"-") > w {
				n--
			}
			if n <= 2 {
				break
			}
			out = append(out, string(r[:n])+"-")
			wd = string(r[n:])
		}
		out = append(out, wd)
	}
	return out
}

// lines adds wrapped text; returns its height.
func (b *uiB) lines(s string, f dashFont, col color.RGBA, x, y, w float64, maxLines int, align int) float64 {
	h := 0.0
	for i, l := range b.wrap(f, s, w, maxLines) {
		if i > 0 {
			h += 2 * b.sc
		}
		h += b.text(l, f, col, x, y+h, w, align)
	}
	return h
}

// linesH is the height lines() would take.
func (b *uiB) linesH(s string, f dashFont, w float64, maxLines int) float64 {
	n := len(b.wrap(f, s, w, maxLines))
	if n == 0 {
		return 0
	}
	return float64(n)*b.lh(f) + float64(n-1)*2*b.sc
}

// under moves the ops added since mark after the op added last (a card goes under its
// content).
func (b *uiB) under(mark int) {
	n := len(b.s.ops)
	last := b.s.ops[n-1]
	copy(b.s.ops[mark+1:], b.s.ops[mark:n-1])
	b.s.ops[mark] = last
}

// ---- components ----

// drawCard: the rounded white card with its edge (1 px drop).
func drawCard(c *canvas, x, y, w, h float64, fill color.RGBA, sc float64) {
	c.roundRect(x, y+1*sc, w, h-1*sc, uiRCard*sc, uni(uiEdge))
	c.roundRect(x, y, w, h-1*sc, uiRCard*sc, uni(fill))
}

func (b *uiB) hairline(x, y, w float64) {
	sc := b.sc
	b.op(func(c *canvas) { c.roundRect(x, y, w, math.Max(1, sc), 0, uni(uiLine)) })
}

// mono: a SECTION LABEL; returns its height.
func (b *uiB) mono(s string, x, y, w float64) float64 {
	return b.text(grCaps(s), dfMono, uiMuted, x, y, w, alignLeft)
}

// pillRole: how an owner-drawn button looks.
type pillRole int

const (
	roleSecondary pillRole = iota // light, outlined
	rolePrimary                   // dark ink: the one action of an area
	roleDanger                    // light with red text: cannot be undone
	roleAction                    // an action card of a grid
	roleStep                      // a row of a step list
)

// btnState is what the mouse and the keyboard do to a button.
type btnState struct{ Hover, Press, Focus, Disabled bool }

func (b *uiB) btnH() float64 { return math.Round(math.Max(b.lh(dfBtn)+14*b.sc, 32*b.sc)) }

func (b *uiB) pillW(label string, icon int) float64 {
	iw := 0.0
	if icon >= 0 {
		iw = b.lh(dfBtn)*0.62 + 8*b.sc
	}
	return math.Ceil(b.tw(dfBtn, label) + 32*b.sc + iw)
}

// pill draws a pill button of width w (0: its natural width); returns the width.
func (b *uiB) pill(id, label string, icon int, role pillRole, st btnState, x, y, w float64) float64 {
	sc, h := b.sc, b.btnH()
	if w <= 0 {
		w = b.pillW(label, icon)
	}
	b.op(func(c *canvas) { drawPillUI(c, x, y, w, h, role, st, sc) })
	pad := math.Min(16*sc, w/6)
	iw := 0.0
	fg := pillText(role, st)
	if icon >= 0 {
		iw = b.lh(dfBtn)*0.62 + 8*sc
		r := b.lh(dfBtn) * 0.36
		bg := pillFill(role, st)
		b.op(func(c *canvas) { drawIcon(c, icon, x+pad+r*0.85, y+h/2, r, fg, bg) })
	}
	tw := b.tw(dfBtn, label)
	tx := x + pad + iw
	avail := w - 2*pad - iw
	if tw < avail { // centred when the pill is wider than its text
		tx += (avail - tw) / 2
		avail = tw + 1
	}
	b.text(label, dfBtn, fg, tx, y+(h-b.lh(dfBtn))/2, avail+1, alignLeft)
	if id != "" {
		b.hit(id, frect{x, y, w, h})
	}
	return w
}

func pillFill(role pillRole, st btnState) color.RGBA {
	switch {
	case st.Disabled:
		return uiOffFill
	case role == rolePrimary && st.Press:
		return darken(uiInk, 0.2)
	case role == rolePrimary && st.Hover:
		return uiDarkHov
	case role == rolePrimary:
		return uiInk
	case st.Press:
		return uiPress
	case st.Hover && role == roleDanger:
		return uiDangerH
	case st.Hover:
		return uiHoverBg
	}
	return uiCard
}

func pillText(role pillRole, st btnState) color.RGBA {
	switch {
	case st.Disabled:
		return uiOffText
	case role == rolePrimary:
		return uiWhite
	case role == roleDanger:
		return uiDanger
	}
	return uiInk
}

// drawPillUI: the dashboard's pill with hover, press, disabled and the focus ring.
func drawPillUI(c *canvas, x, y, w, h float64, role pillRole, st btnState, sc float64) {
	if st.Focus {
		m := uiFocM * sc
		c.roundRect(x-m, y-m, w+2*m, h+2*m, (h+2*m)/2, uni(uiFocus))
		c.roundRect(x-m+2*sc, y-m+2*sc, w+2*m-4*sc, h+2*m-4*sc, (h+2*m-4*sc)/2, uni(uiCard))
	}
	fill := pillFill(role, st)
	if role == rolePrimary && !st.Disabled {
		if !st.Press {
			c.roundRect(x, y+1.5*sc, w, h-1.5*sc, h/2, uni(withAlpha(uiInk, 0.12)))
		}
		c.roundRect(x, y, w, h-1.5*sc, h/2, uni(fill))
		return
	}
	edge := uiBorder
	switch {
	case st.Disabled:
		edge = uiOffFill
	case role == roleDanger:
		edge = uiDangerE
	case st.Hover || st.Press:
		edge = uiBorderH
	}
	c.roundRect(x, y, w, h, h/2, uni(edge))
	c.roundRect(x+sc, y+sc, w-2*sc, h-2*sc, h/2-sc, uni(fill))
}

func (b *uiB) chipH() float64 { return math.Round(b.lh(dfChip) + 8*b.sc) }
func (b *uiB) chipW(label string) float64 {
	return math.Ceil(b.chipH() + b.tw(dfChip, label) + 8*b.sc)
}

// chip draws a status chip; returns its width.
func (b *uiB) chip(t uiTone, label string, x, y float64) float64 {
	sc, h, w := b.sc, b.chipH(), b.chipW(label)
	bg, fg, dot := toneColors(t)
	b.op(func(c *canvas) {
		c.roundRect(x, y, w, h, h/2, uni(bg))
		c.circle(x+h/2+1*sc, y+h/2, 3*sc, uni(dot))
	})
	b.text(label, dfChip, fg, x+h*0.78, y+(h-b.lh(dfChip))/2, w-h*0.78-3*sc, alignLeft)
	return w
}

// iconTile: an icon in a circle of diameter d (grey, or the tone's colours).
func (b *uiB) iconTile(icon int, cx, cy, d float64, t uiTone, plain bool) {
	bg, fg := uiTile, uiInk
	if !plain {
		var dot color.RGBA
		bg, _, dot = toneColors(t)
		fg = darken(dot, 0.25)
		if t == toneGrey {
			fg = uiInk
			bg = uiTile
		}
	}
	b.op(func(c *canvas) {
		c.circle(cx, cy, d/2, uni(bg))
		drawIcon(c, icon, cx, cy, d*0.28, fg, bg)
	})
}

// uiKV is one row of a key/value list.
type uiKV struct{ K, V string }

// kv draws the rows with hairlines between them; returns the bottom.
func (b *uiB) kv(rows []uiKV, x, y, w float64) float64 {
	rowH := math.Round(b.lh(dfSemi) + 14*b.sc)
	for i, r := range rows {
		ry := y + float64(i)*rowH
		if i > 0 {
			b.hairline(x, ry, w)
		}
		vw := math.Min(b.tw(dfSemi, r.V)+2, w*0.6)
		b.text(r.K, dfBody, uiMuted, x, ry+(rowH-b.lh(dfBody))/2, w-vw-10*b.sc, alignLeft)
		b.text(r.V, dfSemi, uiInk, x+w-vw, ry+(rowH-b.lh(dfSemi))/2, vw, alignRight)
	}
	return y + float64(len(rows))*rowH
}

// ---- scenes for custom widgets ----

// uiHeaderScene: the page title and the «date · context» line, on the page
// background. The page's pills are native, to its right (ui_windows.go).
func uiHeaderScene(title, sub string, now time.Time, w int, sc, fs float64, m *textMeasure) *uiScene {
	b := newUIB(w, uiPage, sc, fs, m)
	y := b.text(title, dfTitle, uiInk, 0, 0, b.W, alignLeft) + 2*sc
	line := dateLineGR(now)
	if sub != "" {
		line += " · " + sub
	}
	y += b.lines(line, dfDate, uiMuted, 0, y, b.W, 2, alignLeft)
	return b.done(y + 2*sc)
}

// heroSpec is a status hero: what is protected and how it stands.
type heroSpec struct {
	Icon        int
	Tone        uiTone
	Label       string // «BROWSER · CHROME»
	Title, Chip string
	Text        string
	KV          []uiKV
}

// uiHeroScene draws a hero inside a card (the card's padding is around it).
func uiHeroScene(h heroSpec, w int, sc, fs float64, m *textMeasure) *uiScene {
	b := newUIB(w, uiCard, sc, fs, m)
	d := math.Round(math.Max(52*sc, (b.lh(dfMono)+b.lh(dfCardTitle))*1.25))
	tx := d + 16*sc
	cw := b.chipW(h.Chip)
	head := b.lh(dfMono) + 4*sc + b.lh(dfTitle)
	side := tx+b.tw(dfTitle, h.Title)+16*sc+cw <= b.W
	titleW := b.W - tx
	if side {
		titleW = b.W - tx - cw - 16*sc
	}
	top := math.Max(0, (d-head)/2)
	b.iconTile(h.Icon, d/2, d/2, d, h.Tone, false)
	b.mono(h.Label, tx, top, b.W-tx)
	ty := top + b.lh(dfMono) + 4*sc
	b.text(h.Title, dfTitle, uiInk, tx, ty, titleW, alignLeft)
	y := math.Max(d, top+head)
	if side {
		b.chip(h.Tone, h.Chip, b.W-cw, ty+(b.lh(dfTitle)-b.chipH())/2)
	} else {
		b.chip(h.Tone, h.Chip, tx, y+6*sc)
		y += 6*sc + b.chipH()
	}
	if h.Text != "" {
		y += 14 * sc
		y += b.lines(h.Text, dfBody, uiMuted, 0, y, b.W, 5, alignLeft)
	}
	if len(h.KV) > 0 {
		y = b.kv(h.KV, 0, y+10*sc, b.W)
	}
	return b.done(y + 2*sc)
}

// bannerSpec: the locked-file banner on «Ξεκλείδωμα».
type bannerSpec struct {
	Name, Meta, Info string
	State            string // the line under it («Ξεκλειδώνω με τη συνεδρία…»)
	Chip             string
	Tone             uiTone
	Open             bool // unlocked: the open-lock icon
}

func uiBannerScene(bn bannerSpec, w int, sc, fs float64, m *textMeasure) *uiScene {
	b := newUIB(w, uiPage, sc, fs, m)
	pad := 14 * sc
	mark := len(b.s.ops)
	d := math.Round(math.Max(40*sc, b.lh(dfSemi)*1.6))
	tx := pad + d + 12*sc
	cw := 0.0
	if bn.Chip != "" {
		cw = b.chipW(bn.Chip)
	}
	side := cw > 0 && b.W-tx-pad-cw-12*sc >= 200*sc*b.fs
	tw := b.W - tx - pad
	if side {
		tw -= cw + 12*sc
	}
	y := pad
	y += b.mono("Κλειδωμένο αρχείο Zzip", tx, y, tw) + 3*sc
	nameY := y
	y += b.text(bn.Name, dfSemi, uiInk, tx, y, tw, alignLeft) + 2*sc
	y += b.lines(bn.Meta, dfSmall, uiMuted, tx, y, b.W-tx-pad, 2, alignLeft)
	if bn.Info != "" {
		y += 2*sc + b.lines(bn.Info, dfSmall, uiMuted, tx, y+2*sc, b.W-tx-pad, 2, alignLeft)
	}
	if cw > 0 {
		if side {
			b.chip(bn.Tone, bn.Chip, b.W-pad-cw, nameY+(b.lh(dfSemi)-b.chipH())/2)
		} else {
			b.chip(bn.Tone, bn.Chip, tx, y+6*sc)
			y += 6*sc + b.chipH()
		}
	}
	if bn.State != "" {
		y += 6 * sc
		y += b.lines(bn.State, dfBody, uiInk, tx, y, b.W-tx-pad, 3, alignLeft)
	}
	h := y + pad
	icon := iconLock
	if bn.Open {
		icon = iconUnlock
	}
	tone := bn.Tone
	b.op(func(c *canvas) {
		c.roundRect(0, 0, b.W, h, uiRBan*sc, uni(uiTintBan))
		bg, _, dot := toneColors(tone)
		if tone == toneGrey {
			bg, dot = rgb(0xE4, 0xE1, 0xF7), cAccent1
		}
		c.circle(pad+d/2, pad+d/2, d/2, uni(bg))
		drawIcon(c, icon, pad+d/2, pad+d/2, d*0.28, darken(dot, 0.25), bg)
	})
	b.under(mark)
	return b.done(h)
}

// uiEmptyScene: an icon in a circle, a title and one sentence, centred (the one
// action is a native pill under it).
func uiEmptyScene(icon int, title, sub string, w int, bg color.RGBA, sc, fs float64, m *textMeasure) *uiScene {
	b := newUIB(w, bg, sc, fs, m)
	d := math.Round(48 * sc)
	y := 12 * sc
	b.iconTile(icon, b.W/2, y+d/2, d, toneGrey, true)
	y += d + 12*sc
	y += b.lines(title, dfSemi, uiInk, 0, y, b.W, 2, alignCenter) + 4*sc
	y += b.lines(sub, dfSmall, uiMuted, 0, y, b.W, 3, alignCenter)
	return b.done(y + 8*sc)
}

// uiStepsHead: «ΒΗΜΑΤΑ» and «1 από 3 έγιναν» over a progress track.
func uiStepsHead(label string, done, total int, w int, sc, fs float64, m *textMeasure) *uiScene {
	b := newUIB(w, uiCard, sc, fs, m)
	cnt := fmt.Sprintf("%d από %d έγιναν", done, total)
	switch done {
	case 0:
		cnt = "κανένα δεν έγινε ακόμα"
	case 1:
		cnt = fmt.Sprintf("1 από %d έγινε", total)
	}
	cntW := b.tw(dfSmall, cnt) + 2
	lw := b.W - cntW - 12*sc
	y := 0.0
	if lw < b.tw(dfMono, grCaps(label)) {
		y += b.mono(label, 0, 0, b.W) + 4*sc
		b.text(cnt, dfSmall, uiMuted, 0, y, b.W, alignLeft)
		y += b.lh(dfSmall)
	} else {
		b.mono(label, 0, (b.lh(dfSmall)-b.lh(dfMono))/2, lw)
		b.text(cnt, dfSmall, uiMuted, b.W-cntW, 0, cntW, alignRight)
		y += b.lh(dfSmall)
	}
	y += 8 * sc
	th, frac := math.Round(6*sc), 0.0
	if total > 0 {
		frac = float64(done) / float64(total)
	}
	ty := y
	b.op(func(c *canvas) {
		c.roundRect(0, ty, b.W, th, th/2, uni(uiTrackBg))
		if frac > 0 {
			ok := rgb(0x22, 0xC5, 0x5E)
			c.roundRect(0, ty, math.Max(th, b.W*frac), th, th/2, uni(ok))
		}
	})
	return b.done(y + th + 4*sc)
}

// ---- owner-drawn buttons ----

// ownSpec is what an owner-drawn button shows besides its text.
type ownSpec struct {
	Role  pillRole
	Icon  int    // -1: none
	Tone  uiTone // action card tile
	Desc  string // action card / step: the one line under the title
	CTA   string // action card / step: the pill's label
	Step  int    // step number (1…)
	Done  bool   // step done: a check
	Next  bool   // step: the next one to do (dark pill)
	First bool   // step: no line above the circle
	Last  bool   // step: no line below
}

// ownMinW is the smallest width an owner-drawn button asks for: action cards and steps
// stretch with the grid / page, so they ask for little (and never push the window
// wider at A+).
func ownMinW(o ownSpec, sc float64) float64 {
	switch o.Role {
	case roleAction:
		return 150 * sc
	case roleStep:
		return 240 * sc
	}
	return 0
}

// ownSize: the size an owner-drawn button needs at width w (w <= 0: its natural width).
func ownSize(text string, o ownSpec, w, sc, fs float64, m *textMeasure) (float64, float64) {
	b := newUIB(1, uiClear, sc, fs, m)
	fm := uiFocM * sc
	switch o.Role {
	case roleAction:
		if w <= 0 {
			w = ownMinW(o, sc)
		}
		return w, b.actionH(text, o, w-2*fm) + 2*fm
	case roleStep:
		if w <= 0 {
			w = ownMinW(o, sc)
		}
		return w, b.stepH(text, o, w-2*fm) + 2*fm
	}
	return b.pillW(text, o.Icon) + 2*fm, b.btnH() + 2*fm
}

// ownScene: the whole owner-drawn button, on a transparent background.
func ownScene(text string, o ownSpec, st btnState, w, h int, sc, fs float64, m *textMeasure) *uiScene {
	b := newUIB(w, uiClear, sc, fs, m)
	fm := uiFocM * sc
	x, y, iw, ih := fm, fm, b.W-2*fm, float64(h)-2*fm
	switch o.Role {
	case roleAction:
		b.actionCard(text, o, st, x, y, iw, ih)
	case roleStep:
		b.stepRow(text, o, st, x, y, iw, ih)
	default:
		bh := b.btnH()
		b.pill("", text, o.Icon, o.Role, st, x, y+math.Max(0, (ih-bh)/2), iw)
	}
	return b.done(float64(h))
}

const (
	acPad  = 14.0
	acTile = 36.0
)

func (b *uiB) acPill(o ownSpec, iw float64) float64 {
	return math.Min(b.pillW(o.CTA, -1), iw)
}

// actionH: the height of an action card at width w (its outline included).
func (b *uiB) actionH(title string, o ownSpec, w float64) float64 {
	sc := b.sc
	iw := w - 2*acPad*sc
	h := acPad*sc + acTile*sc + 10*sc
	h += b.linesH(cardTitle(title), dfSemi, iw, 3) + 4*sc
	h += math.Max(b.linesH(o.Desc, dfSmall, iw, 3), 2*b.lh(dfSmall)+2*sc)
	if o.CTA != "" {
		h += 12*sc + b.btnH()
	}
	return math.Ceil(h + acPad*sc)
}

// actionCard: icon, title, description and a pill; the whole card is one button.
func (b *uiB) actionCard(title string, o ownSpec, st btnState, x, y, w, h float64) {
	sc := b.sc
	b.op(func(c *canvas) {
		r := uiRTile * sc
		if st.Focus {
			m := uiFocM * sc
			c.roundRect(x-m, y-m, w+2*m, h+2*m, r+m, uni(uiFocus))
			c.roundRect(x-m+2*sc, y-m+2*sc, w+2*m-4*sc, h+2*m-4*sc, r+m-2*sc, uni(uiCard))
		}
		edge, fill := uiBorder, uiFaint
		switch {
		case st.Disabled:
			edge, fill = uiOffFill, uiFaint
		case st.Press:
			edge, fill = uiBorderH, uiPress
		case st.Hover:
			edge, fill = uiBorderH, uiCard
		}
		c.roundRect(x, y, w, h, r, uni(edge))
		c.roundRect(x+sc, y+sc, w-2*sc, h-2*sc, r-sc, uni(fill))
	})
	ix, iw := x+acPad*sc, w-2*acPad*sc
	cy := y + acPad*sc
	d := acTile * sc
	ink, mut := uiInk, uiMuted
	if st.Disabled {
		ink, mut = uiOffText, uiOffText
	}
	b.iconTile(o.Icon, ix+d/2, cy+d/2, d, o.Tone, o.Tone == toneGrey)
	cy += d + 10*sc
	cy += b.lines(cardTitle(title), dfSemi, ink, ix, cy, iw, 3, alignLeft) + 4*sc
	b.lines(o.Desc, dfSmall, mut, ix, cy, iw, 3, alignLeft)
	if o.CTA != "" {
		role := roleSecondary
		if o.Tone == toneDanger {
			role = roleDanger
		}
		ps := btnState{Hover: st.Hover, Press: st.Press, Disabled: st.Disabled}
		b.pill("", o.CTA, -1, role, ps, ix, y+h-acPad*sc-b.btnH(), b.acPill(o, iw))
	}
}

// cardTitle drops the «…» of a button that opens a dialog: on a card the pill says it.
func cardTitle(s string) string { return strings.TrimSuffix(strings.TrimSpace(s), "…") }

// stepTitle drops the «1. » the button text starts with (the number is in the circle).
func stepTitle(s string, n int) string {
	return cardTitle(strings.TrimPrefix(s, strconv.Itoa(n)+"."))
}

// stepLay: where the parts of a step row go at width w.
type stepLay struct {
	d, tx, textW, pillW float64
	below               bool
}

func (b *uiB) stepLayout(o ownSpec, w float64) stepLay {
	sc := b.sc
	d := math.Round(math.Max(28*sc, b.lh(dfSemi)*1.5))
	l := stepLay{d: d, tx: 10*sc + d + 14*sc}
	if o.CTA != "" {
		l.pillW = b.pillW(o.CTA, -1)
	}
	l.textW = w - l.tx - 10*sc
	if l.pillW > 0 {
		if w-l.tx-l.pillW-22*sc >= 180*sc*b.fs {
			l.textW = w - l.tx - l.pillW - 22*sc
		} else {
			l.below = true
			l.pillW = math.Min(l.pillW, w-l.tx-10*sc)
		}
	}
	return l
}

func (b *uiB) stepH(title string, o ownSpec, w float64) float64 {
	sc := b.sc
	l := b.stepLayout(o, w)
	t := stepTitle(title, o.Step)
	h := b.linesH(t, dfSemi, l.textW, 2) + 2*sc + b.linesH(o.Desc, dfSmall, l.textW, 3)
	if l.below {
		h += 10*sc + b.btnH()
	}
	return math.Ceil(math.Max(h, math.Max(l.d, b.btnH())) + 24*sc)
}

// stepRow: a numbered (or checked) circle on a line that joins the steps, the title and
// description, and the pill.
func (b *uiB) stepRow(title string, o ownSpec, st btnState, x, y, w, h float64) {
	sc := b.sc
	l := b.stepLayout(o, w)
	t := stepTitle(title, o.Step)
	cx, cy := x+10*sc+l.d/2, y+12*sc+l.d/2
	b.op(func(c *canvas) {
		if st.Focus {
			m := uiFocM * sc
			c.roundRect(x-m, y-m, w+2*m, h+2*m, uiRTile*sc+m, uni(uiFocus))
			c.roundRect(x-m+2*sc, y-m+2*sc, w+2*m-4*sc, h+2*m-4*sc, uiRTile*sc+m-2*sc, uni(uiCard))
		}
		if st.Hover || st.Press {
			c.roundRect(x, y, w, h, uiRTile*sc, uni(uiHoverBg))
		}
		lw := math.Max(1.5*sc, 2*sc)
		line := uiBorder
		if o.Done {
			line = rgb(0x9F, 0xDC, 0xB5)
		}
		if !o.First {
			c.roundRect(cx-lw/2, y-uiFocM*sc, lw, cy-y+uiFocM*sc, 0, uni(line))
		}
		if !o.Last {
			c.roundRect(cx-lw/2, cy, lw, y+h-cy+uiFocM*sc, 0, uni(line))
		}
		switch {
		case o.Done:
			bg, _, dot := toneColors(toneOK)
			c.circle(cx, cy, l.d/2, uni(dot))
			_ = bg
			drawIcon(c, iconCheck, cx, cy, l.d*0.3, uiWhite, dot)
		case o.Next && !st.Disabled:
			c.circle(cx, cy, l.d/2, uni(uiInk))
		default:
			c.ring(cx, cy, l.d/2, math.Max(1.5*sc, 1.5), uiBorderH)
		}
	})
	if !o.Done {
		col := uiInk
		if o.Next && !st.Disabled {
			col = uiWhite
		}
		b.text(strconv.Itoa(o.Step), dfSemi, col, cx-l.d/2, cy-b.lh(dfSemi)/2, l.d, alignCenter)
	}
	ink, mut := uiInk, uiMuted
	if st.Disabled {
		ink, mut = uiOffText, uiOffText
	}
	textH := b.linesH(t, dfSemi, l.textW, 2) + 2*sc + b.linesH(o.Desc, dfSmall, l.textW, 3)
	ty := y + 12*sc
	if !l.below {
		ty = y + math.Max(12*sc, (h-textH)/2)
	}
	ty += b.lines(t, dfSemi, ink, x+l.tx, ty, l.textW, 2, alignLeft) + 2*sc
	ty += b.lines(o.Desc, dfSmall, mut, x+l.tx, ty, l.textW, 3, alignLeft)
	if o.CTA != "" {
		role := roleSecondary
		if o.Next {
			role = rolePrimary
		}
		ps := btnState{Hover: st.Hover, Press: st.Press, Disabled: st.Disabled}
		px, py := x+w-10*sc-l.pillW, y+(h-b.btnH())/2
		if l.below {
			px, py = x+l.tx, ty+10*sc
		}
		b.pill("", o.CTA, -1, role, ps, px, py, l.pillW)
	}
}

// gridCols: how many columns of cards fit in w (gap between them) when each needs
// need (1 … maxCols). It is the bare division: use gridColsFit wherever the answer
// comes back as a new width (a live container), so that it cannot oscillate.
func gridCols(w, gap, need float64, maxCols int) int {
	n := int((w + gap) / (need + gap))
	return max(1, min(maxCols, n))
}

// gridColsBand is the dead band (device pixels) around the width at which one more
// column of cards fits. Inside it the grid keeps the column count it already has.
const gridColsBand = 12

// gridColsEdge: the width at which column c starts to fit (gridCols' own threshold).
func gridColsEdge(c int, gap, need float64) float64 { return float64(c)*(need+gap) - gap }

// gridColsFit is gridCols with hysteresis: prev is the column count in force now, or 0
// when there is none yet. uiFlowGrid.reflow (ui_windows.go) runs from OnSizeChanged and
// a new column count means a new layout on a live container, which asks for another
// layout and comes straight back: without the dead band a width that wobbles by a
// pixel — or the layout change itself — flips the cards between two counts for ever
// (the flicker of 2.6.1), and SetLayout from a size handler is what overflowed the
// stack in 2.6.0.
func gridColsFit(w, gap, need float64, maxCols, prev int) int {
	n := gridCols(w, gap, need, maxCols)
	if prev < 1 || prev > maxCols {
		return n
	}
	switch {
	case n > prev && w < gridColsEdge(prev+1, gap, need)+gridColsBand:
		return prev // one more column would fit, but only just: keep this one
	case n < prev && w > gridColsEdge(prev, gap, need)-gridColsBand:
		return prev // one column too many, but only just
	}
	return n
}

// ---- the locked folders' grid of cells (lockfolderui_windows.go) ----

// lfColsBand is the dead band (device pixels) around the width at which one more
// column of cells fits.
const lfColsBand = 24

// lfGridCols: how many columns of cells (cell wide each) fit in width, 1 at least.
// prev is the count in force now, or 0 when there is none yet; with a prev the count
// only changes once the width is a dead band clear of the edge, because the count
// decides how many rows there are, the rows decide the grid's height, the height
// decides whether the ScrollView shows a scrollbar, and the scrollbar takes ~17 px off
// the width again — a loop that would flip the grid between two counts for ever.
func lfGridCols(width, cell, prev int) int {
	if cell <= 0 {
		return max(1, prev)
	}
	n := max(1, width/cell)
	if prev < 1 || n == prev {
		return n
	}
	switch {
	case n > prev && width < (prev+1)*cell+lfColsBand:
		return prev // one more column would fit, but only just: keep this one
	case n < prev && width > prev*cell-lfColsBand:
		return prev // one column too many, but only just
	}
	return n
}

// actionNeed: the narrowest an action card may be: its longest word and its pill fit.
func actionNeed(titles, ctas []string, sc, fs float64, m *textMeasure) float64 {
	b := newUIB(1, uiClear, sc, fs, m)
	need := 120 * sc
	for _, t := range titles {
		for _, w := range strings.Fields(cardTitle(t)) {
			need = math.Max(need, (b.tw(dfSemi, w)+2)*0.72) // longer words break with a hyphen
		}
	}
	for _, c := range ctas {
		need = math.Max(need, b.pillW(c, -1))
	}
	return math.Ceil(need + 2*acPad*sc + 2*uiFocM*sc)
}

// plainLabel removes the mnemonic marks: «&&» is «&», «&x» is «x».
func plainLabel(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	var out []rune
	r := []rune(s)
	for i := 0; i < len(r); i++ {
		if r[i] == '&' && i+1 < len(r) {
			i++
		}
		out = append(out, r[i])
	}
	return string(out)
}
