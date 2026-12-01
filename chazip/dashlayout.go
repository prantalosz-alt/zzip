package main

// The «Επισκόπηση» page as one custom-drawn widget: buildDash lays out a dashView for
// a width and returns a scene: the shapes (rendered into a bitmap by gfx.go helpers),
// the texts (drawn with GDI on Windows, so they stay crisp, and with the same Inter
// fonts in the previews) and the clickable areas. Text is measured with the Inter
// font files in pure Go, so the layout is identical on screen and in the previews.

import (
	"fmt"
	"image/color"
	"math"
	"strings"
	"unicode/utf8"

	"golang.org/x/image/font"
	"golang.org/x/image/font/opentype"
)

// dashFont is a text style of the page.
type dashFont int

const (
	dfTitle     dashFont = iota // «Επισκόπηση»
	dfDate                      // the date line
	dfHero                      // the big number
	dfHeroUnit                  // «/100»
	dfBody                      // key/value labels
	dfSemi                      // row titles, values
	dfSmall                     // secondary lines
	dfMono                      // small monospace caps labels
	dfBtn                       // pill buttons, segmented
	dfChip                      // status chips, delta pill
	dfCardTitle                 // «Προστασία»
	dfScore                     // the number of a score card
	dfCount
)

// dashFontSpec: point sizes at 100 % (A); semi = Inter SemiBold, mono = Consolas.
var dashFontSpec = [dfCount]struct {
	semi, mono bool
	pt         float64
}{
	dfTitle: {true, false, 20}, dfDate: {false, false, 10}, dfHero: {true, false, 44}, dfHeroUnit: {true, false, 14},
	dfBody: {false, false, 10}, dfSemi: {true, false, 10.5}, dfSmall: {false, false, 9}, dfMono: {false, true, 8},
	dfBtn: {true, false, 9.5}, dfChip: {true, false, 8.5}, dfCardTitle: {true, false, 12.5},
	dfScore: {true, false, 24},
}

// dashPt is the point size for the font size setting fs (A−/A/A+: 1 … 1.75).
func dashPt(f dashFont, fs float64) int { return max(6, int(math.Round(dashFontSpec[f].pt*fs))) }

// dashPx: the em size in pixels, as GDI makes it (points × dpi / 72).
func dashPx(f dashFont, fs, scale float64) float64 { return float64(dashPt(f, fs)) * scale * 96 / 72 }

// ---- measuring with the Inter files ----

const monoAdvance = 1126.0 / 2048 // Consolas: every glyph is this wide (em)

type faceKey struct {
	semi bool
	px   int
}

type textMeasure struct {
	reg, semi *opentype.Font
	faces     map[faceKey]font.Face
}

func newTextMeasure() *textMeasure {
	m := &textMeasure{faces: map[faceKey]font.Face{}}
	m.reg, _ = opentype.Parse(interRegular)
	m.semi, _ = opentype.Parse(interSemiBold)
	return m
}

func (m *textMeasure) face(semi bool, px float64) font.Face {
	k := faceKey{semi, int(math.Round(px * 4))}
	if f, ok := m.faces[k]; ok {
		return f
	}
	src := m.reg
	if semi {
		src = m.semi
	}
	if src == nil {
		return nil
	}
	f, err := opentype.NewFace(src, &opentype.FaceOptions{Size: float64(k.px) / 4, DPI: 72, Hinting: font.HintingFull})
	if err != nil {
		return nil
	}
	if len(m.faces) > 64 {
		m.faces = map[faceKey]font.Face{}
	}
	m.faces[k] = f
	return f
}

func (m *textMeasure) width(f dashFont, px float64, s string) float64 {
	spec := dashFontSpec[f]
	if spec.mono {
		return math.Ceil(monoAdvance * px * float64(utf8.RuneCountInString(s)))
	}
	fc := m.face(spec.semi, px)
	if fc == nil {
		return 0.56 * px * float64(utf8.RuneCountInString(s))
	}
	return float64(font.MeasureString(fc, s).Ceil())
}

// lineH and ascent: the height of a single line and its baseline from the top.
func (m *textMeasure) lineH(f dashFont, px float64) float64 {
	spec := dashFontSpec[f]
	if spec.mono {
		return math.Ceil(px * 1.172) // Consolas: (ascent + descent) / em
	}
	if fc := m.face(spec.semi, px); fc != nil {
		mt := fc.Metrics()
		return float64((mt.Ascent + mt.Descent).Ceil())
	}
	return math.Ceil(px * 1.21)
}

func (m *textMeasure) ascent(f dashFont, px float64) float64 {
	spec := dashFontSpec[f]
	if spec.mono {
		return math.Round(px * 0.915)
	}
	if fc := m.face(spec.semi, px); fc != nil {
		return float64(fc.Metrics().Ascent.Ceil())
	}
	return math.Round(px * 0.97)
}

// ---- the scene ----

const (
	alignLeft = iota
	alignCenter
	alignRight
)

// dashText is one line of text, top-aligned in R (R.h = the line height).
type dashText struct {
	S     string
	F     dashFont
	Px    float64
	Col   color.RGBA
	R     frect
	Align int
}

// dashHit is a clickable area: "rng:1", "primary", "row:<id>", "need:<id>",
// "snooze:<id>", "alert:<id>", "col:<i>".
type dashHit struct {
	ID string
	R  frect
}

type dashScene struct {
	W, H  int
	ops   []func(c *canvas)
	texts []dashText
	hits  []dashHit
}

// render draws the shapes (the texts are drawn over it by the caller).
func (s *dashScene) render() *canvas {
	c := newCanvas(s.W, s.H, cBg)
	for _, op := range s.ops {
		op(c)
	}
	return c
}

// hitAt is the clickable area under (x, y), "" if none (the last one added wins).
func (s *dashScene) hitAt(x, y float64) string {
	for i := len(s.hits) - 1; i >= 0; i-- {
		if s.hits[i].R.has(x, y) {
			return s.hits[i].ID
		}
	}
	return ""
}

// layoutSig: a fingerprint of where the clickable areas are (ids and rectangles,
// to the pixel). Hover styling that moves nothing keeps it; a refresh that reflows
// the page changes it.
func (s *dashScene) layoutSig() uint64 {
	h := uint64(14695981039346656037)
	mix := func(v uint64) { h = (h ^ v) * 1099511628211 }
	mix(uint64(s.W)<<32 | uint64(uint32(s.H)))
	for _, t := range s.hits {
		for i := 0; i < len(t.ID); i++ {
			mix(uint64(t.ID[i]))
		}
		mix(0xFF)
		for _, v := range [4]float64{t.R.x, t.R.y, t.R.w, t.R.h} {
			mix(uint64(int64(math.Round(v))))
		}
	}
	return h
}

// clickGate: a click acts only if the button went down and up on the same item and
// the layout did not change in between (a refresh moved the cards under the mouse).
type clickGate struct {
	id   string
	sig  uint64
	down bool
}

func (g *clickGate) press(id string, sig uint64) { g.id, g.sig, g.down = id, sig, id != "" }

// release: the item to act on, "" for none.
func (g *clickGate) release(id string, sig uint64) string {
	ok := g.down && id == g.id && sig == g.sig
	g.down = false
	if !ok {
		return ""
	}
	return id
}

func (g *clickGate) cancel() { g.down = false }

type dashBuilder struct {
	s         *dashScene
	m         *textMeasure
	v         *dashView
	hover     string
	sc, fs, W float64
}

func (b *dashBuilder) px(f dashFont) float64           { return dashPx(f, b.fs, b.sc) }
func (b *dashBuilder) tw(f dashFont, s string) float64 { return b.m.width(f, b.px(f), s) }
func (b *dashBuilder) lh(f dashFont) float64           { return b.m.lineH(f, b.px(f)) }
func (b *dashBuilder) op(fn func(c *canvas))           { b.s.ops = append(b.s.ops, fn) }
func (b *dashBuilder) hit(id string, r frect)          { b.s.hits = append(b.s.hits, dashHit{id, r}) }
func (b *dashBuilder) hov(id string) bool              { return id != "" && b.hover == id }

// fit shortens s with «…» until it fits in w.
func (b *dashBuilder) fit(f dashFont, s string, w float64) string {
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
func (b *dashBuilder) text(s string, f dashFont, col color.RGBA, x, y, w float64, align int) float64 {
	h := b.lh(f)
	s = b.fit(f, s, w)
	if s != "" {
		b.s.texts = append(b.s.texts, dashText{S: s, F: f, Px: b.px(f), Col: col, R: frect{x, y, w, h}, Align: align})
	}
	return h
}

// wrap breaks s into at most maxLines lines of width w (the last one shortened).
func (b *dashBuilder) wrap(f dashFont, s string, w float64, maxLines int) []string {
	var lines []string
	cur := ""
	words := strings.Fields(s)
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
			cur = cur + " " + strings.Join(words[i:], " ")
			break
		}
		lines = append(lines, cur)
		cur = wd
	}
	if cur != "" {
		lines = append(lines, b.fit(f, cur, w))
	}
	return lines
}

// lines adds wrapped text; returns its height.
func (b *dashBuilder) lines(s string, f dashFont, col color.RGBA, x, y, w float64, maxLines int, gap float64) float64 {
	h := 0.0
	for i, l := range b.wrap(f, s, w, maxLines) {
		if i > 0 {
			h += gap
		}
		h += b.text(l, f, col, x, y+h, w, alignLeft)
	}
	return h
}

func (b *dashBuilder) card(x, y, w, h float64) {
	sc := b.sc
	b.op(func(c *canvas) {
		c.roundRect(x, y+1*sc, w, h, 18*sc, uni(rgb(0xE9, 0xE7, 0xF2)))
		c.roundRect(x, y, w, h, 18*sc, uni(cCard))
	})
}

func (b *dashBuilder) btnH() float64 { return math.Round(math.Max(b.lh(dfBtn)+14*b.sc, 32*b.sc)) }

// pill adds a pill button with an optional icon (-1: none); returns its width.
func (b *dashBuilder) pill(id, label string, icon int, dark bool, x, y float64) float64 {
	sc, h := b.sc, b.btnH()
	pad := 16 * sc
	iw := 0.0
	if icon >= 0 {
		iw = b.lh(dfBtn)*0.62 + 8*sc
	}
	w := math.Ceil(b.tw(dfBtn, label) + 2*pad + iw)
	hv := b.hov(id)
	b.op(func(c *canvas) {
		drawPill(c, x, y, w, h, dark, hv, sc)
		if icon >= 0 {
			r := b.lh(dfBtn) * 0.36
			fg, bg := cDashInk, cCard
			if dark {
				fg, bg = rgb(255, 255, 255), cDashInk
				if hv {
					bg = lighten(cDashInk, 0.16)
				}
			}
			drawIcon(c, icon, x+pad+r*0.85, y+h/2, r, fg, bg)
		}
	})
	col := cDashInk
	if dark {
		col = rgb(255, 255, 255)
	}
	b.text(label, dfBtn, col, x+pad+iw, y+(h-b.lh(dfBtn))/2, w-2*pad-iw+2, alignLeft)
	b.hit(id, frect{x, y, w, h})
	return w
}

func (b *dashBuilder) pillWidth(label string, icon bool) float64 {
	iw := 0.0
	if icon {
		iw = b.lh(dfBtn)*0.62 + 8*b.sc
	}
	return math.Ceil(b.tw(dfBtn, label) + 32*b.sc + iw)
}

func (b *dashBuilder) hairline(x, y, w float64) {
	sc := b.sc
	b.op(func(c *canvas) { c.roundRect(x, y, w, math.Max(1, sc), 0, uni(cDashLine)) })
}

// buildDash lays the page out for width w (pixels).
func buildDash(v *dashView, w int, scale, fs float64, hover string, m *textMeasure) *dashScene {
	b := &dashBuilder{s: &dashScene{W: max(w, 1)}, m: m, v: v, hover: hover, sc: scale, fs: fs, W: float64(max(w, 1))}
	y := b.header(0)
	y = b.hero(y + 16*scale)
	for _, a := range v.Alerts {
		y = b.alert(a, y+12*scale)
	}
	y += 14 * scale
	gap := 14 * scale
	if len(v.Cards) > 0 {
		y = b.protCards(y, gap) + gap
	}
	if b.W >= (430+300)*scale*fs+gap {
		lw := math.Floor((b.W - gap) * 0.58)
		y1 := b.protection(0, y, lw)
		y2 := b.needs(lw+gap, y, b.W-lw-gap)
		y = math.Max(y1, y2)
	} else {
		y = b.protection(0, y, b.W)
		y = b.needs(0, y+gap, b.W)
	}
	y = b.footnote(y + 12*scale)
	b.s.H = int(math.Ceil(y + 6*scale))
	return b.s
}

// header: title, date, the range switch and the primary pill (wrapping when narrow).
func (b *dashBuilder) header(y float64) float64 {
	sc, v := b.sc, b.v
	th := b.text(T(pgOverview), dfTitle, cInk, 0, y, b.W, alignLeft)
	dh := b.text(dateLineGR(v.Now), dfDate, cMuted, 0, y+th+2*sc, b.W, alignLeft)
	leftH := th + 2*sc + dh
	leftW := math.Max(b.tw(dfTitle, T(pgOverview)), b.tw(dfDate, dateLineGR(v.Now)))
	if v.VersionLine != "" { // «Zzip 2.4.0 · ενημερωμένο»: the version is always in sight
		vh := b.text(v.VersionLine, dfDate, cMuted, 0, y+leftH+2*sc, b.W, alignLeft)
		leftH += 2*sc + vh
		leftW = math.Max(leftW, b.tw(dfDate, v.VersionLine))
	}

	h := b.btnH()
	segPad := 14 * sc
	var segW []float64
	segTotal := 6 * sc
	for _, n := range rangeNames {
		sw := math.Ceil(b.tw(dfBtn, T(n)) + 2*segPad)
		segW = append(segW, sw)
		segTotal += sw
	}
	label, icon := T("Ξεκίνα συνεδρία"), iconUnlock
	if v.SessionActive {
		label, icon = T("Κλείδωμα όλων"), iconLock
	}
	primW := b.pillWidth(label, true)

	var segX, segY, primX, primY float64
	switch {
	case leftW+24*sc+segTotal+10*sc+primW <= b.W: // one row, on the right
		primX = b.W - primW
		segX = primX - 10*sc - segTotal
		segY = y + math.Max(0, (leftH-h)/2)
		primY = segY
		y += math.Max(leftH, h)
	case segTotal+10*sc+primW <= b.W: // a second row
		segX, segY = 0, y+leftH+12*sc
		primX, primY = segTotal+10*sc, segY
		y = segY + h
	default: // two more rows (narrow and A+)
		segX, segY = 0, y+leftH+12*sc
		primX, primY = 0, segY+h+8*sc
		y = primY + h
	}
	b.op(func(c *canvas) { c.roundRect(segX, segY, segTotal, h, h/2, uni(rgb(0xEB, 0xE9, 0xF4))) })
	x := segX + 3*sc
	for i, n := range rangeNames {
		id := fmt.Sprintf("rng:%d", i)
		sel := i == v.Range
		sx, sw := x, segW[i]
		if sel {
			b.op(func(c *canvas) {
				c.roundRect(sx, segY+3*sc+1*sc, sw, h-6*sc, (h-6*sc)/2, uni(withAlpha(cDashInk, 0.08)))
				c.roundRect(sx, segY+3*sc, sw, h-6*sc, (h-6*sc)/2, uni(cCard))
			})
		}
		col := cMuted
		if sel || b.hov(id) {
			col = cDashInk
		}
		b.text(T(n), dfBtn, col, sx, segY+(h-b.lh(dfBtn))/2, sw, alignCenter)
		b.hit(id, frect{sx, segY, sw, h})
		x += sw
	}
	b.pill("primary", label, icon, true, primX, primY)
	return y
}

// hero: the score card with the delta pill, the key/value list and the dot chart.
func (b *dashBuilder) hero(y0 float64) float64 {
	sc, v := b.sc, b.v
	mark := len(b.s.ops)
	P := 20 * sc
	x0, iw := P, b.W-2*P
	y := y0 + P
	mono := cMuted

	// the number block
	num := fmt.Sprint(v.Score)
	numW, unitW := b.tw(dfHero, num), b.tw(dfHeroUnit, "/100")
	pillH := math.Round(b.lh(dfChip) + 8*sc)
	pillW := 0.0
	if v.DeltaKnown {
		pillW = math.Ceil(pillH*0.95 + b.tw(dfChip, v.DeltaText) + 10*sc)
	}
	rowW := numW + 4*sc + unitW
	kvMin := 220 * sc
	for _, kv := range v.KV {
		kvMin = math.Max(kvMin, b.tw(dfBody, kv.Key)+b.tw(dfSemi, kv.Value)+28*sc)
	}
	blockW := math.Max(rowW+12*sc+pillW, b.tw(dfBody, v.Verdict))
	side := iw >= blockW+32*sc+kvMin
	leftW := iw
	if side {
		leftW = iw - 32*sc - math.Max(kvMin, math.Min(iw*0.46, 380*sc))
	}

	lab := b.text(T("ΒΑΘΜΟΣ ΠΡΟΣΤΑΣΙΑΣ"), dfMono, mono, x0, y, leftW, alignLeft)
	ny := y + lab + 4*sc
	nh := b.text(num, dfHero, cDashInk, x0, ny, numW+2, alignLeft)
	base := ny + b.m.ascent(dfHero, b.px(dfHero))
	b.text("/100", dfHeroUnit, cMuted, x0+numW+4*sc, base-b.m.ascent(dfHeroUnit, b.px(dfHeroUnit)), unitW+2, alignLeft)
	after := ny + nh
	if v.DeltaKnown {
		px, py := x0+rowW+12*sc, base-b.m.ascent(dfHeroUnit, b.px(dfHeroUnit))+(b.lh(dfHeroUnit)-pillH)/2
		if px+pillW > x0+leftW { // below the number
			px, py = x0, after+2*sc
			after = py + pillH
		}
		d := v.Delta
		b.op(func(c *canvas) { drawDeltaPill(c, px, py, pillW, pillH, d, sc) })
		b.text(v.DeltaText, dfChip, deltaColor(d), px+pillH*0.95, py+(pillH-b.lh(dfChip))/2, pillW-pillH*0.95, alignLeft)
	}
	after += 4 * sc
	after += b.lines(v.Verdict, dfBody, cMuted, x0, after, leftW, 2, 2*sc)
	if len(v.Parts) > 1 { // «Πώς υπολογίζεται»
		after += 8*sc + b.howLink(x0, after+8*sc, leftW)
	}
	left := after

	// key/value list
	kvX, kvW, kvY := x0, iw, left+16*sc
	if side {
		kvW = iw - leftW - 32*sc
		kvX, kvY = x0+iw-kvW, y
	}
	rowH := math.Round(b.lh(dfSemi) + 14*sc)
	for i, kv := range v.KV {
		ry := kvY + float64(i)*rowH
		if i > 0 {
			b.hairline(kvX, ry, kvW)
		}
		vw := math.Min(b.tw(dfSemi, kv.Value)+2, kvW*0.62)
		b.text(kv.Key, dfBody, cMuted, kvX, ry+(rowH-b.lh(dfBody))/2, kvW-vw-10*sc, alignLeft)
		b.text(kv.Value, dfSemi, cDashInk, kvX+kvW-vw, ry+(rowH-b.lh(dfSemi))/2, vw, alignRight)
	}
	kvEnd := kvY + float64(len(v.KV))*rowH
	if side {
		y = math.Max(left, kvEnd)
	} else {
		y = kvEnd
	}
	if v.HowOpen && len(v.Parts) > 1 {
		y = b.howPanel(x0, y+18*sc, iw)
	}

	// the dot chart
	y += 20 * sc
	b.hairline(x0, y, iw)
	y += 16 * sc
	title := Tf("ΔΡΑΣΤΗΡΙΟΤΗΤΑ · %s", grCaps(T(rangeNames[v.Range])))
	tw := b.tw(dfMono, title)
	legend := []struct {
		col color.RGBA
		s   string
	}{
		{cDashInk, Tf("Κλειδώματα %d", v.Totals[0])},
		{cDashDot2, Tf("Ξεκλειδώματα %d", v.Totals[1])},
		{cDashDot3, Tf("Διαγραφές %d", v.Totals[2])},
	}
	dotR := 3.5 * sc
	legW := 0.0
	for i, l := range legend {
		if i > 0 {
			legW += 14 * sc
		}
		legW += 2*dotR + 6*sc + b.tw(dfSmall, l.s)
	}
	b.text(title, dfMono, mono, x0, y+(b.lh(dfSmall)-b.lh(dfMono))/2, iw, alignLeft)
	lx, ly := x0+iw-legW, y
	if tw+20*sc+legW > iw { // the legend under the title, wrapping
		lx, ly = x0, y+b.lh(dfSmall)+6*sc
	}
	for _, l := range legend {
		w := 2*dotR + 6*sc + b.tw(dfSmall, l.s)
		if lx+w > x0+iw+1 {
			lx, ly = x0, ly+b.lh(dfSmall)+4*sc
		}
		cx, cy, col := lx+dotR, ly+b.lh(dfSmall)/2, l.col
		b.op(func(c *canvas) { c.circle(cx, cy, dotR, uni(col)) })
		b.text(l.s, dfSmall, cMuted, lx+2*dotR+6*sc, ly, w, alignLeft)
		lx += w + 14*sc
	}
	y = ly + b.lh(dfSmall) + 12*sc

	nowH := math.Round(b.lh(dfMono) + 6*sc)
	gridTop := y + nowH + 8*sc
	d := newDotChart(x0, gridTop, iw, len(v.Buckets), 7, sc)
	hoverCol := -1
	if strings.HasPrefix(b.hover, "col:") {
		fmt.Sscanf(b.hover, "col:%d", &hoverCol)
	}
	bs := v.Buckets
	b.op(func(c *canvas) { drawDots(c, d, bs, hoverCol, sc) })
	gridBottom := gridTop + d.height()

	// x labels
	ly = gridBottom + 6*sc
	for i, bk := range v.Buckets {
		lab := ""
		t := wallTime(bk.start, v.Now.Location())
		switch v.Range {
		case rangeToday:
			if i%6 == 0 {
				lab = fmt.Sprintf("%02d", i)
			}
		case range7:
			lab = grWeekdayShort(t.Weekday())
		case range30:
			if (len(v.Buckets)-1-i)%5 == 0 {
				lab = fmt.Sprint(t.Day())
			}
		}
		if lab != "" {
			cx := d.colX(i)
			lw := b.tw(dfMono, lab) + 4
			b.text(lab, dfMono, mono, cx-lw/2, ly, lw, alignCenter)
		}
	}
	if v.Range == rangeToday {
		lw := b.tw(dfMono, "24") + 4
		b.text("24", dfMono, mono, x0+iw-lw, ly, lw, alignRight)
	}
	end := ly + b.lh(dfMono)

	// «ΤΩΡΑ hh:mm»
	nx := x0 + v.NowPos*d.pitchX
	nowLabel := Tf("ΤΩΡΑ %02d:%02d", v.Now.Hour(), v.Now.Minute())
	nw := math.Ceil(b.tw(dfMono, nowLabel) + 14*sc)
	npx := math.Max(x0, math.Min(nx-nw/2, x0+iw-nw))
	pillY := y
	b.op(func(c *canvas) {
		c.roundRect(nx-0.75*sc, pillY+nowH-2*sc, 1.5*sc, gridBottom-(pillY+nowH)+4*sc, 0.75*sc, uni(withAlpha(cDashInk, 0.85)))
		c.roundRect(npx, pillY, nw, nowH, nowH/2, uni(cDashInk))
	})
	if hoverCol < 0 {
		b.text(nowLabel, dfMono, rgb(255, 255, 255), npx, y+(nowH-b.lh(dfMono))/2, nw, alignCenter)
	}
	for i := range v.Buckets {
		b.hit(fmt.Sprintf("col:%d", i), frect{d.x + float64(i)*d.pitchX, y, d.pitchX, end - y})
	}
	if hoverCol >= 0 && hoverCol < len(v.Buckets) {
		bk := v.Buckets[hoverCol]
		t1, t2 := bucketLabel(bk, v.Range), bucketDetail(bk)
		if bk.future {
			t2 = T("δεν έχει έρθει ακόμα")
		}
		tw := math.Ceil(math.Max(b.tw(dfSemi, t1), b.tw(dfSmall, t2)) + 20*sc)
		th := math.Ceil(b.lh(dfSemi) + b.lh(dfSmall) + 14*sc)
		tx := math.Max(x0, math.Min(d.colX(hoverCol)-tw/2, x0+iw-tw))
		ty := y
		b.op(func(c *canvas) {
			c.roundRect(tx, ty+2*sc, tw, th, 10*sc, uni(withAlpha(cDashInk, 0.15)))
			c.roundRect(tx, ty, tw, th, 10*sc, uni(cDashInk))
		})
		b.text(t1, dfSemi, rgb(255, 255, 255), tx+10*sc, ty+7*sc, tw-20*sc, alignLeft)
		b.text(t2, dfSmall, rgb(0xC9, 0xC5, 0xEC), tx+10*sc, ty+7*sc+b.lh(dfSemi), tw-20*sc, alignLeft)
	}
	y = end + P
	b.card(0, y0, b.W, y-y0)
	b.moveCardUnder(mark) // the card goes under its content
	return y
}

// moveCardUnder puts the card op added last before the ops added since mark.
func (b *dashBuilder) moveCardUnder(mark int) {
	n := len(b.s.ops)
	card := b.s.ops[n-1]
	copy(b.s.ops[mark+1:], b.s.ops[mark:n-1])
	b.s.ops[mark] = card
}

// alert: a strip with an icon, two lines and a dark pill button.
func (b *dashBuilder) alert(a dashAlert, y0 float64) float64 {
	sc := b.sc
	mark := len(b.s.ops)
	pad := 14 * sc
	iconD := math.Round(math.Max(30*sc, b.lh(dfSemi)*1.3))
	tx := pad + iconD + 12*sc
	bw := b.pillWidth(a.Button, false)
	h := b.btnH()
	avail := b.W - tx - pad - bw - 16*sc
	below := avail < 200*sc*b.fs
	if below {
		avail = b.W - tx - pad
	}
	y := y0 + pad
	th := b.lines(a.Text, dfSemi, cDashInk, tx, y, avail, 2, 1*sc)
	sh := b.lines(a.Sub, dfSmall, cMuted, tx, y+th+2*sc, avail, 2, 1*sc)
	textH := th + 2*sc + sh
	var by float64
	inner := math.Max(textH, h)
	if below {
		by = y + textH + 10*sc
		inner = textH + 10*sc + h
	} else {
		by = y + (inner-h)/2
	}
	bx := b.W - pad - bw
	if below {
		bx = tx
	}
	b.pill("alert:"+a.ID, a.Button, -1, true, bx, by)
	hgt := inner + 2*pad
	bg, _, dot := statusColors(a.Tone)
	icon := iconAlert
	if a.Tone == stOK {
		icon = iconRefresh
	}
	cy := y0 + pad + math.Min(inner, textH)/2
	if !below {
		cy = y0 + hgt/2
	}
	b.op(func(c *canvas) {
		c.roundRect(0, y0+1*sc, b.W, hgt, 16*sc, uni(rgb(0xE9, 0xE7, 0xF2)))
		c.roundRect(0, y0, b.W, hgt, 16*sc, uni(mix(cCard, bg, 0.55)))
		c.circle(pad+iconD/2, cy, iconD/2, uni(bg))
		drawIcon(c, icon, pad+iconD/2, cy, iconD*0.3, darken(dot, 0.25), bg)
	})
	b.moveCardUnder(mark)
	return y0 + hgt
}

// protection: the «Προστασία» list.
func (b *dashBuilder) protection(x0, y0, w float64) float64 {
	sc, v := b.sc, b.v
	mark := len(b.s.ops)
	P := 20 * sc
	y := y0 + P - 2*sc
	ok := 0
	for _, r := range v.Rows {
		if r.Status == stOK {
			ok++
		}
	}
	th := b.text(T("Προστασία"), dfCardTitle, cDashInk, x0+P, y, w-2*P, alignLeft)
	cnt := Tf("%d από %d εντάξει", ok, len(v.Rows))
	cw := b.tw(dfSmall, cnt) + 2
	if b.tw(dfCardTitle, T("Προστασία"))+16*sc+cw <= w-2*P {
		b.text(cnt, dfSmall, cMuted, x0+w-P-cw, y+(th-b.lh(dfSmall))/2, cw, alignRight)
	}
	y += th + 8*sc

	ix := x0 + P - 8*sc // rows: hover band a little wider than the text
	iw := w - 2*P + 16*sc
	iconD := math.Round(math.Max(32*sc, (b.lh(dfSemi)+b.lh(dfSmall))*0.82))
	chipH := math.Round(b.lh(dfChip) + 8*sc)
	sparkW, sparkH := float64(sparkDays)*4.4*sc, math.Round(18*sc)
	chev := b.tw(dfBody, "›") + 6*sc
	// one arrangement for the whole card, so chips and sparklines line up:
	// 0: spark + chip on the right, 1: chip only, 2: chip under the text
	tx := ix + 8*sc + iconD + 12*sc
	right := ix + iw - 8*sc - chev
	widest := 0.0
	for _, r := range v.Rows {
		widest = math.Max(widest, math.Ceil(chipH+b.tw(dfChip, T(dashStatusText[r.Status]))+8*sc))
	}
	minText := 170 * sc * b.fs
	mode := 0
	if right-widest-12*sc-sparkW-12*sc-tx < minText {
		mode = 1
		if right-widest-12*sc-tx < minText {
			mode = 2
		}
	}
	for i, r := range v.Rows {
		id := "row:" + r.ID
		chipW := math.Ceil(chipH + b.tw(dfChip, T(dashStatusText[r.Status])) + 8*sc)
		textR := right - 12*sc
		switch mode {
		case 0:
			textR = right - widest - 12*sc - sparkW - 14*sc
		case 1:
			textR = right - widest - 14*sc
		}
		textH := b.lh(dfSemi) + 2*sc + b.lh(dfSmall)
		if mode == 2 {
			textH += 6*sc + chipH
		}
		rowH := math.Round(math.Max(iconD, textH) + 20*sc)
		if i > 0 {
			b.hairline(tx, y, ix+iw-8*sc-tx)
		}
		hv := b.hov(id)
		ry, icon := y, r.Icon
		b.op(func(c *canvas) {
			if hv {
				c.roundRect(ix, ry+2*sc, iw, rowH-4*sc, 12*sc, uni(rgb(0xF5, 0xF4, 0xFA)))
			}
			bg := rgb(0xF1, 0xF0, 0xF7)
			c.circle(ix+8*sc+iconD/2, ry+rowH/2, iconD/2, uni(bg))
			drawIcon(c, icon, ix+8*sc+iconD/2, ry+rowH/2, iconD*0.27, cDashInk, bg)
		})
		ty := y + (rowH-textH)/2
		b.text(r.Title, dfSemi, cDashInk, tx, ty, textR-tx, alignLeft)
		b.text(r.Sub, dfSmall, cMuted, tx, ty+b.lh(dfSemi)+2*sc, textR-tx, alignLeft)
		cx, cy := right-chipW, y+(rowH-chipH)/2
		if mode == 2 {
			cx, cy = tx, ty+b.lh(dfSemi)+2*sc+b.lh(dfSmall)+6*sc
		}
		st := r.Status
		_, fg, _ := statusColors(st)
		b.op(func(c *canvas) { drawChip(c, cx, cy, chipW, chipH, st, sc) })
		b.text(T(dashStatusText[st]), dfChip, fg, cx+chipH*0.78, cy+(chipH-b.lh(dfChip))/2, chipW-chipH*0.78-4*sc, alignLeft)
		if mode == 0 {
			vals := v.Sparks[r.ID]
			sx, sy := right-widest-12*sc-sparkW, y+(rowH-sparkH)/2
			if len(vals) == 0 {
				vals = make([]int, sparkDays)
			}
			hot := st != stOff
			b.op(func(c *canvas) { drawSpark(c, sx, sy, sparkW, sparkH, vals, hot, sc) })
		}
		b.text("›", dfBody, cMuted, ix+iw-8*sc-chev, y+(rowH-b.lh(dfBody))/2, chev, alignRight)
		b.hit(id, frect{ix, y, iw, rowH})
		y += rowH
	}
	y += P - 8*sc
	b.card(x0, y0, w, y-y0)
	b.moveCardUnder(mark)
	return y
}

// needs: «Χρειάζεσαι εσύ (N)» with a primary pill and «Αργότερα» per item.
func (b *dashBuilder) needs(x0, y0, w float64) float64 {
	sc, v := b.sc, b.v
	mark := len(b.s.ops)
	P := 20 * sc
	y := y0 + P - 2*sc
	iw := w - 2*P
	x := x0 + P
	y += b.text(Tf("Χρειάζεσαι εσύ (%d)", len(v.Needs)), dfCardTitle, cDashInk, x, y, iw, alignLeft) + 10*sc
	if len(v.Needs) == 0 {
		d := math.Round(30 * sc)
		cy := y + d/2
		ok := rgb(0x22, 0xC5, 0x5E)
		b.op(func(c *canvas) {
			c.circle(x+d/2, cy, d/2, uni(rgb(0xE3, 0xF6, 0xEA)))
			drawIcon(c, iconCheck, x+d/2, cy, d*0.32, darken(ok, 0.2), rgb(0xE3, 0xF6, 0xEA))
		})
		tx := x + d + 12*sc
		h := b.text(T("Τίποτα δεν περιμένει από σένα"), dfSemi, cDashInk, tx, y, x+iw-tx, alignLeft)
		h += 2*sc + b.lines(T("Όταν κάτι χρειάζεται την προσοχή σου, θα εμφανιστεί εδώ."), dfSmall, cMuted, tx, y+h+2*sc, x+iw-tx, 3, 1*sc)
		y += math.Max(d, h) + P
	} else {
		for i, n := range v.Needs {
			if i > 0 {
				b.hairline(x, y, iw)
				y += 14 * sc
			}
			gain := ""
			gw := 0.0
			if n.Gain > 0 {
				gain = Tn(n.Gain, "+%d ΜΟΝΑΔΑ", "+%d ΜΟΝΑΔΕΣ")
				gw = b.tw(dfMono, gain) + 2
			}
			tw := iw
			if gw > 0 {
				tw = iw - gw - 10*sc
			}
			th := b.lines(n.Title, dfSemi, cDashInk, x, y, tw, 2, 1*sc)
			if gw > 0 {
				b.text(gain, dfMono, rgb(0x16, 0x65, 0x34), x+iw-gw, y+(b.lh(dfSemi)-b.lh(dfMono))/2, gw, alignRight)
			}
			y += th + 3*sc
			y += b.lines(n.Sub, dfSmall, cMuted, x, y, iw, 3, 1*sc) + 10*sc
			pw := b.pillWidth(n.Button, false)
			b.pill("need:"+n.ID, n.Button, -1, true, x, y)
			lx, ly := x+pw+8*sc, y
			if lx+b.pillWidth(T("Αργότερα"), false) > x+iw {
				lx, ly = x, y+b.btnH()+8*sc
			}
			b.pill("snooze:"+n.ID, T("Αργότερα"), -1, false, lx, ly)
			y = ly + b.btnH() + 14*sc
		}
		y += P - 14*sc
	}
	b.card(x0, y0, w, y-y0)
	b.moveCardUnder(mark)
	return y
}

func (b *dashBuilder) footnote(y float64) float64 {
	s := T("Η δραστηριότητα καταγράφεται μόνο ως αριθμοί ανά ώρα, χωρίς ονόματα αρχείων, κρυπτογραφημένη για τον λογαριασμό σου των Windows, για 30 ημέρες. Απενεργοποίηση στις Ρυθμίσεις.")
	if !b.v.LogOn {
		s = T("Η «Καταγραφή δραστηριότητας (μόνο αριθμοί)» είναι ανενεργή: το γράφημα μένει κενό. Ενεργοποίηση στις Ρυθμίσεις.")
	}
	return y + b.lines(s, dfSmall, cMuted, 4*b.sc, y, b.W-8*b.sc, 6, 1*b.sc)
}

// ---- the height the page is forced to ----

// dashFitBand is the dead band (device pixels) on the height forced on the page.
const dashFitBand = 24

// dashHeight decides the height to force on the page's widget: want is the height the
// scene needs and prev the height forced now (0: none yet). A scene that came out a
// little shorter than the height in force keeps that height — the page simply ends in
// its own background colour (dashPaint fills it) — because the height decides whether
// the ScrollView shows a scrollbar, the scrollbar takes ~17 px off the width, and a
// narrower page is laid out again with another height: the loop that made the page
// shiver at some window widths. Growing is never held back, so nothing is ever cut off.
func dashHeight(want, prev int) int {
	if want <= 0 {
		return prev
	}
	if prev > 0 && want < prev && want > prev-dashFitBand {
		return prev
	}
	return want
}
