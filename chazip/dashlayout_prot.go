package main

// Drawing of the score cards («Προστασία εγγράφων / δίσκου / browser») and of
// «Πώς υπολογίζεται» in the hero. Same scene model as dashlayout.go: shapes as ops,
// texts measured with Inter, hits by id:
//   "how"                 «Πώς υπολογίζεται» (opens / closes the panel)
//   "tab:<card>:<id>"     the drive / browser selector
//   "dtype:<n>"           a document row (to «Έλεγχος», that kind selected)
//   "dlock:<n>"           «Κλείδωσέ τα» of a document row
//   "pfix:<card>:<check>" «Διόρθωσε» of a check (and its row)

import (
	"fmt"
	"image/color"
	"math"

	"chazip/core"
)

// protColors: chip background, text and dot of a check state.
func protColors(st core.CheckState) (bg, fg, dot color.RGBA) {
	switch st {
	case core.CheckOK:
		return rgb(0xE3, 0xF6, 0xEA), rgb(0x16, 0x65, 0x34), rgb(0x22, 0xC5, 0x5E)
	case core.CheckWarn:
		return rgb(0xFE, 0xF3, 0xD6), rgb(0x8A, 0x4B, 0x08), rgb(0xF5, 0x9E, 0x0B)
	case core.CheckBad:
		return rgb(0xFD, 0xE8, 0xE8), rgb(0x99, 0x1B, 0x1B), rgb(0xEF, 0x44, 0x44)
	}
	return rgb(0xF0, 0xEF, 0xF5), rgb(0x6B, 0x68, 0x86), rgb(0xA8, 0xA5, 0xBD)
}

// drawLine: a straight stroke of thickness t (two triangles, round ends).
func drawLine(c *canvas, x0, y0, x1, y1, t float64, col color.RGBA) {
	dx, dy := x1-x0, y1-y0
	l := math.Hypot(dx, dy)
	if l < 0.01 {
		c.circle(x0, y0, t/2, uni(col))
		return
	}
	nx, ny := -dy/l*t/2, dx/l*t/2
	c.triangle(x0+nx, y0+ny, x1+nx, y1+ny, x1-nx, y1-ny, uni(col))
	c.triangle(x0+nx, y0+ny, x1-nx, y1-ny, x0-nx, y0-ny, uni(col))
	c.circle(x0, y0, t/2, uni(col))
	c.circle(x1, y1, t/2, uni(col))
}

// drawBadge: a round state mark: ✓, !, ✕ or ? (the ? is a text drawn over it).
func drawBadge(c *canvas, cx, cy, d float64, st core.CheckState, sc float64) {
	bg, fg, _ := protColors(st)
	c.circle(cx, cy, d/2, uni(bg))
	s, t := d*0.2, math.Max(1.6*sc, d*0.09)
	switch st {
	case core.CheckOK:
		drawLine(c, cx-s*1.05, cy+s*0.05, cx-s*0.25, cy+s*0.85, t, fg)
		drawLine(c, cx-s*0.25, cy+s*0.85, cx+s*1.15, cy-s*0.75, t, fg)
	case core.CheckWarn:
		drawLine(c, cx, cy-s*1.05, cx, cy+s*0.25, t, fg)
		c.circle(cx, cy+s*1.0, t*0.6, uni(fg))
	case core.CheckBad:
		drawLine(c, cx-s*0.85, cy-s*0.85, cx+s*0.85, cy+s*0.85, t, fg)
		drawLine(c, cx-s*0.85, cy+s*0.85, cx+s*0.85, cy-s*0.85, t, fg)
	}
}

// drawTrend: the 30-day line of a score (−1: no score that day), today's dot.
func drawTrend(c *canvas, x, y, w, h float64, vals []int, sc float64) {
	lo, hi, n := 101, -1, len(vals)
	for _, v := range vals {
		if v >= 0 {
			lo, hi = min(lo, v), max(hi, v)
		}
	}
	base := y + h
	c.roundRect(x, base-0.5*sc, w, math.Max(1, sc), 0, uni(cDashLine))
	if hi < 0 || n < 2 {
		return
	}
	span := float64(max(hi-lo, 12)) // a 2-point change does not fill the box
	mid := float64(lo+hi) / 2
	px := func(i int) float64 { return x + float64(i)*w/float64(n-1) }
	py := func(v int) float64 { return y + 3*sc + (h-6*sc)*(0.5-(float64(v)-mid)/span) }
	t := 1.6 * sc
	px0, py0, have := 0.0, 0.0, false
	for i, v := range vals {
		if v < 0 {
			continue
		}
		X, Y := px(i), py(v)
		if have {
			drawLine(c, px0, py0, X, Y, t, mix(cDashDot2, cDashInk, 0.35))
		}
		px0, py0, have = X, Y, true
	}
	if have {
		c.circle(px0, py0, 3.2*sc, uni(cCard))
		c.circle(px0, py0, 2.4*sc, uni(cDashInk))
	}
}

// ---- «Πώς υπολογίζεται» ----

func (b *dashBuilder) howLink(x, y, w float64) float64 {
	label := T("Πώς υπολογίζεται")
	if b.v.HowOpen {
		label = T("Κλείσιμο υπολογισμού")
	}
	col := mix(cDashDot2, cDashInk, 0.45)
	if b.hov("how") {
		col = cDashInk
	}
	lw := math.Min(b.tw(dfSmall, label)+2, w-14*b.sc)
	h := b.text(label, dfSmall, col, x, y, lw, alignLeft)
	cx, cy, s := x+lw+7*b.sc, y+h/2, 2.6*b.sc
	open := b.v.HowOpen
	b.op(func(c *canvas) {
		if open {
			drawLine(c, cx-s, cy+s*0.5, cx, cy-s*0.5, 1.3*b.sc, col)
			drawLine(c, cx, cy-s*0.5, cx+s, cy+s*0.5, 1.3*b.sc, col)
		} else {
			drawLine(c, cx-s, cy-s*0.5, cx, cy+s*0.5, 1.3*b.sc, col)
			drawLine(c, cx, cy+s*0.5, cx+s, cy-s*0.5, 1.3*b.sc, col)
		}
	})
	b.hit("how", frect{x, y - 3*b.sc, lw + 14*b.sc, h + 6*b.sc})
	return h
}

// howPanel: one line per part (name, weight, a bar, the score) and how unknowns count.
func (b *dashBuilder) howPanel(x0, y0, w float64) float64 {
	sc := b.sc
	pad := 14 * sc
	y := y0 + pad
	ix, iw := x0+pad, w-2*pad
	mark := len(b.s.ops)
	y += b.text(T("ΠΩΣ ΥΠΟΛΟΓΙΖΕΤΑΙ"), dfMono, cMuted, ix, y, iw, alignLeft) + 8*sc
	nameW := 0.0
	for _, p := range b.v.Parts {
		nameW = math.Max(nameW, b.tw(dfBody, p.Name))
	}
	wW := b.tw(dfMono, T("ΒΑΡΟΣ 40%")) + 2
	scoreW := b.tw(dfSemi, "100") + 2
	rowH := math.Round(b.lh(dfSemi) + 10*sc)
	barX := ix + nameW + 16*sc + wW + 16*sc
	barW := ix + iw - scoreW - 14*sc - barX
	compact := barW < 60*sc
	for _, p := range b.v.Parts {
		ty := y + (rowH-b.lh(dfBody))/2
		if compact {
			b.text(p.Name, dfBody, cDashInk, ix, ty, iw-scoreW-wW-20*sc, alignLeft)
			b.text(fmt.Sprintf("%d%%", p.Weight), dfMono, cMuted, ix+iw-scoreW-wW-8*sc, y+(rowH-b.lh(dfMono))/2, wW, alignRight)
		} else {
			b.text(p.Name, dfBody, cDashInk, ix, ty, nameW+2, alignLeft)
			b.text(Tf("ΒΑΡΟΣ %d%%", p.Weight), dfMono, cMuted, ix+nameW+16*sc, y+(rowH-b.lh(dfMono))/2, wW, alignLeft)
			bh := 6 * sc
			by, val, known := y+(rowH-bh)/2, float64(p.Score)/100, p.Known
			bx, bw := barX, barW
			b.op(func(c *canvas) {
				c.roundRect(bx, by, bw, bh, bh/2, uni(cDashOff))
				if known && val > 0 {
					c.roundRect(bx, by, math.Max(bh, bw*val), bh, bh/2, uni(cDashInk))
				}
			})
		}
		s := "—"
		if p.Known {
			s = fmt.Sprint(p.Score)
		}
		b.text(s, dfSemi, cDashInk, ix+iw-scoreW, y+(rowH-b.lh(dfSemi))/2, scoreW, alignRight)
		y += rowH
	}
	y += 6 * sc
	y += b.lines(T("Ο βαθμός είναι ο σταθμισμένος μέσος όρος των μερών. Ένα μέρος χωρίς στοιχεία (π.χ. χωρίς browser) δεν μετρά και τα βάρη μοιράζονται στα υπόλοιπα· ό,τι είναι «άγνωστο» δεν χαμηλώνει τον βαθμό."),
		dfSmall, cMuted, ix, y, iw, 4, 1*sc)
	y += pad
	h := y - y0
	b.op(func(c *canvas) { c.roundRect(x0, y0, w, h, 14*sc, uni(rgb(0xF7, 0xF6, 0xFB))) })
	b.moveCardUnder(mark)
	return y
}

// ---- the cards ----

// protCards lays the cards out: two columns (each card goes under the shorter one)
// when there is room, one column otherwise. Returns the bottom.
func (b *dashBuilder) protCards(y0, gap float64) float64 {
	cards := b.v.Cards
	minW := 340 * b.sc * b.fs
	if b.W < 2*minW+gap || len(cards) == 1 {
		y := y0
		for i := range cards {
			if i > 0 {
				y += gap
			}
			y = b.protCard(&cards[i], 0, y, b.W)
		}
		return y
	}
	cw := math.Floor((b.W - gap) / 2)
	colY := [2]float64{y0, y0}
	for i := range cards {
		col := 0
		if colY[1] < colY[0]-1 {
			col = 1
		}
		x := 0.0
		if col == 1 {
			x = b.W - cw
		}
		y := colY[col]
		if y > y0 {
			y += gap
		}
		colY[col] = b.protCard(&cards[i], x, y, cw)
	}
	return math.Max(colY[0], colY[1])
}

func (b *dashBuilder) protCard(c *protCard, x0, y0, w float64) float64 {
	sc := b.sc
	mark := len(b.s.ops)
	P := 20 * sc
	x, iw := x0+P, w-2*P
	y := y0 + P - 2*sc

	// title, and the 30-day line on the right
	th := b.lh(dfCardTitle)
	trW, trH := math.Round(96*sc), math.Round(26*sc)
	showTrend := iw-b.tw(dfCardTitle, c.Title)-16*sc >= trW
	titleW := iw
	if showTrend {
		titleW = iw - trW - 16*sc
		tx, ty, vals := x+iw-trW, y+th+4*sc-trH, c.Trend
		b.op(func(cv *canvas) { drawTrend(cv, tx, ty, trW, trH, vals, sc) })
		lbl := T("30 ΗΜΕΡΕΣ")
		b.text(lbl, dfMono, cMuted, x+iw-trW, y+th+8*sc, trW, alignRight)
	}
	b.text(c.Title, dfCardTitle, cDashInk, x, y, titleW, alignLeft)
	y += th + 8*sc

	// the number, «/100», the delta pill; the header pill on the right
	num := "—"
	if c.Known {
		num = fmt.Sprint(c.Score)
	}
	numW := b.tw(dfScore, num)
	nh := b.text(num, dfScore, cDashInk, x, y, numW+2, alignLeft)
	base := y + b.m.ascent(dfScore, b.px(dfScore))
	uy := base - b.m.ascent(dfHeroUnit, b.px(dfHeroUnit))
	unit := "/100"
	if !c.Known {
		unit = T("άγνωστο")
	}
	uw := b.tw(dfHeroUnit, unit)
	b.text(unit, dfHeroUnit, cMuted, x+numW+4*sc, uy, uw+2, alignLeft)
	rowEnd := x + numW + 4*sc + uw
	after := y + nh
	if c.DeltaKnown {
		pillH := math.Round(b.lh(dfChip) + 8*sc)
		pillW := math.Ceil(pillH*0.95 + b.tw(dfChip, c.DeltaText) + 10*sc)
		px, py := rowEnd+12*sc, uy+(b.lh(dfHeroUnit)-pillH)/2
		if px+pillW > x+iw {
			px, py = x, after+2*sc
			after = py + pillH
		} else {
			rowEnd = px + pillW
		}
		d := c.Delta
		b.op(func(cv *canvas) { drawDeltaPill(cv, px, py, pillW, pillH, d, sc) })
		b.text(c.DeltaText, dfChip, deltaColor(d), px+pillH*0.95, py+(pillH-b.lh(dfChip))/2, pillW-pillH*0.95, alignLeft)
	}
	y = after + 6*sc
	y += b.lines(c.Meaning, dfSmall, cMuted, x, y, iw, 4, 1*sc) + 14*sc

	// the selector (drives, browsers)
	if len(c.Tabs) > 1 {
		y = b.protTabs(c, x, y, iw) + 12*sc
	}

	if c.ID == "docs" {
		for i, r := range c.Types {
			y = b.docRow(r, x, y, iw, i == 0)
		}
		y += 4 * sc
	}
	// one arrangement per card: the pills on the right, or all under their text
	side := 0.0
	for _, ch := range c.Checks {
		side = math.Max(side, b.pillWidth(protFixButton(ch.Fix), false)+b.tw(dfMono, "+00")+18*sc)
	}
	d := math.Round(math.Max(22*sc, b.lh(dfSemi)*1.1))
	below := iw-d-10*sc-side < 190*sc*b.fs
	for i, ch := range c.Checks {
		y = b.checkRow(c, ch, x, y, iw, i == 0 && c.ID != "docs", below)
	}
	y += P - 6*sc
	b.card(x0, y0, w, y-y0)
	b.moveCardUnder(mark)
	return y
}

// protTabs: a segmented selector, wrapping to more rows when narrow.
func (b *dashBuilder) protTabs(c *protCard, x, y, w float64) float64 {
	sc := b.sc
	h := math.Round(b.lh(dfBtn) + 12*sc)
	pad := 12 * sc
	var ws []float64
	total := 6 * sc
	for _, t := range c.Tabs {
		tw := math.Ceil(b.tw(dfBtn, t) + 2*pad)
		ws = append(ws, tw)
		total += tw
	}
	if total > w { // too wide: plain chips in rows
		cx, cy := x, y
		for i, t := range c.Tabs {
			if cx+ws[i] > x+w && cx > x {
				cx, cy = x, cy+h+6*sc
			}
			b.tab(c, i, t, cx, cy, math.Min(ws[i], w), h, true)
			cx += ws[i] + 6*sc
		}
		return cy + h
	}
	sx := x
	b.op(func(cv *canvas) { cv.roundRect(sx, y, total, h, h/2, uni(rgb(0xEB, 0xE9, 0xF4))) })
	cx := x + 3*sc
	for i, t := range c.Tabs {
		b.tab(c, i, t, cx, y, ws[i], h, false)
		cx += ws[i]
	}
	return y + h
}

func (b *dashBuilder) tab(c *protCard, i int, label string, x, y, w, h float64, alone bool) {
	sc := b.sc
	id := "tab:" + c.ID + ":" + c.TabIDs[i]
	sel := i == c.Sel
	ih := h - 6*sc
	iy := y + 3*sc
	if alone {
		ih, iy = h, y
	}
	b.op(func(cv *canvas) {
		switch {
		case sel:
			cv.roundRect(x, iy+1*sc, w, ih, ih/2, uni(withAlpha(cDashInk, 0.08)))
			cv.roundRect(x, iy, w, ih, ih/2, uni(cCard))
		case alone:
			cv.roundRect(x, iy, w, ih, ih/2, uni(rgb(0xEB, 0xE9, 0xF4)))
		}
	})
	col := cMuted
	if sel || b.hov(id) {
		col = cDashInk
	}
	b.text(label, dfBtn, col, x, y+(h-b.lh(dfBtn))/2, w, alignCenter)
	b.hit(id, frect{x, y, w, h})
}

// chip: a status pill with a dot; returns its width.
func (b *dashBuilder) protChip(label string, st core.CheckState, x, y float64, right bool) float64 {
	sc := b.sc
	h := math.Round(b.lh(dfChip) + 8*sc)
	w := math.Ceil(h*0.8 + b.tw(dfChip, label) + 9*sc)
	if right {
		x -= w
	}
	bg, fg, dot := protColors(st)
	b.op(func(c *canvas) {
		c.roundRect(x, y, w, h, h/2, uni(bg))
		c.circle(x+h/2+1*sc, y+h/2, 3*sc, uni(dot))
	})
	b.text(label, dfChip, fg, x+h*0.8, y+(h-b.lh(dfChip))/2, w-h*0.8-4*sc, alignLeft)
	return w
}

// docRow: «PDF ……… chip [Κλείδωσέ τα]», the stacked bar, the counts and where.
func (b *dashBuilder) docRow(r docTypeRow, x, y0, w float64, first bool) float64 {
	sc := b.sc
	rowMark := len(b.s.ops)
	if !first {
		b.hairline(x, y0, w)
	}
	id := fmt.Sprintf("dtype:%d", r.Type)
	y := y0 + 12*sc
	total := r.Locked + r.Unlocked
	chip, st := "", r.State
	switch {
	case !r.Known:
		chip, st = T("χωρίς έλεγχο"), core.CheckUnknown
	case total == 0:
		chip, st = T("κανένα"), core.CheckUnknown
	case r.Unlocked == 0:
		chip = T("Όλα κλειδωμένα")
	default:
		chip = Tn(r.Unlocked, "%d ξεκλείδωτο", "%d ξεκλείδωτα")
	}
	chipH := math.Round(b.lh(dfChip) + 8*sc)
	bh := b.btnH()
	lockBtn := r.Known && r.Unlocked > 0
	top := math.Max(b.lh(dfSemi), chipH)
	if lockBtn {
		top = math.Max(top, bh)
	}
	right := x + w
	if lockBtn {
		pw := b.pillWidth(T("Κλείδωσέ τα"), true)
		b.pill(fmt.Sprintf("dlock:%d", r.Type), T("Κλείδωσέ τα"), iconLock, true, right-pw, y+(top-bh)/2)
		right -= pw + 8*sc
	}
	cw := b.protChip(chip, st, right, y+(top-chipH)/2, true)
	b.text(T(core.DocTypeNames[r.Type]), dfSemi, cDashInk, x, y+(top-b.lh(dfSemi))/2, right-cw-10*sc-x, alignLeft)
	y += top + 8*sc

	// the bar: locked (ink) and plaintext (amber / red) parts
	barH := math.Round(8 * sc)
	lf := 0.0
	if total > 0 {
		lf = float64(r.Locked) / float64(total)
	}
	_, _, dot := protColors(st)
	known, bx, by := r.Known, x, y
	b.op(func(c *canvas) {
		c.roundRect(bx, by, w, barH, barH/2, uni(cDashOff))
		if total == 0 {
			return
		}
		lw := w * lf
		if known && r.Unlocked > 0 {
			c.roundRect(bx, by, w, barH, barH/2, uni(dot))
			if lw > 0 {
				c.roundRect(bx, by, math.Max(lw, barH), barH, barH/2, uni(cDashInk))
				c.roundRect(bx+lw-1*sc, by, 2*sc, barH, 0, uni(cCard)) // a gap between the parts
			}
		} else if lw > 0 {
			c.roundRect(bx, by, math.Max(lw, barH), barH, barH/2, uni(cDashInk))
		}
	})
	y += barH + 6*sc

	counts := Tn(r.Locked, "%d κλειδωμένο", "%d κλειδωμένα")
	if r.Known {
		counts += " · " + Tn(r.Unlocked, "%d ξεκλείδωτο", "%d ξεκλείδωτα")
		if r.Where != "" {
			counts += " · " + r.Where
		}
	}
	y += b.lines(counts, dfSmall, cMuted, x, y, w, 2, 1*sc) + 12*sc
	if b.hov(id) {
		hy, hh := y0+2*sc, y-y0-4*sc
		b.op(func(c *canvas) { c.roundRect(x-8*sc, hy, w+16*sc, hh, 12*sc, uni(rgb(0xF7, 0xF6, 0xFB))) })
		b.moveCardUnder(rowMark) // the band goes under the row
	}
	b.hitUnder(id, frect{x - 8*sc, y0, w + 16*sc, y - y0})
	return y
}

// hitUnder adds a hit that the hits added before it (pills) still win over.
func (b *dashBuilder) hitUnder(id string, r frect) {
	b.s.hits = append([]dashHit{{id, r}}, b.s.hits...)
}

// checkRow: badge, title and line, and «Διόρθωσε» (or «άγνωστο»).
func (b *dashBuilder) checkRow(c *protCard, ch core.Check, x, y0, w float64, first, below bool) float64 {
	sc := b.sc
	if !first {
		b.hairline(x+30*sc, y0, w-30*sc)
	}
	id := "pfix:" + c.ID + ":" + ch.ID
	fixable := ch.Fix != "" && (ch.State == core.CheckWarn || ch.State == core.CheckBad)
	d := math.Round(math.Max(22*sc, b.lh(dfSemi)*1.1))
	tx := x + d + 10*sc
	label := protFixButton(ch.Fix)
	bw, bh := b.pillWidth(label, false), b.btnH()
	gain := ""
	if g := c.Gains[ch.ID]; fixable && g > 0 {
		gain = fmt.Sprintf("+%d", g)
	}
	gw := 0.0
	if gain != "" {
		gw = b.tw(dfMono, gain) + 2
	}
	sideW := 0.0
	switch {
	case fixable:
		sideW = bw + 8*sc
		if gw > 0 {
			sideW += gw + 8*sc
		}
	case ch.State == core.CheckUnknown:
		sideW = b.tw(dfChip, T("άγνωστο")) + 30*sc
	}
	below = below && fixable
	textW := x + w - tx
	if !below {
		textW -= sideW
	}
	y := y0 + 10*sc
	th := b.lines(ch.Title, dfSemi, cDashInk, tx, y, textW, 2, 1*sc)
	sh := b.lines(ch.Sub, dfSmall, cMuted, tx, y+th+2*sc, textW, 3, 1*sc)
	textH := th + 2*sc + sh
	inner := textH
	if fixable && !below {
		inner = math.Max(textH, bh)
	}
	st := ch.State
	cy := y + math.Min(b.lh(dfSemi), inner)/2
	if !below {
		cy = y + inner/2
	}
	if inner > 2*b.lh(dfSemi) {
		cy = y + b.lh(dfSemi)/2 + 1*sc
	}
	b.op(func(cv *canvas) { drawBadge(cv, x+d/2, cy, d, st, sc) })
	if st == core.CheckUnknown {
		b.text("?", dfChip, cMuted, x, cy-b.lh(dfChip)/2, d, alignCenter)
	}
	switch {
	case fixable && below:
		py := y + textH + 8*sc
		b.pill(id, label, -1, false, tx, py)
		if gw > 0 {
			b.text(gain, dfMono, rgb(0x16, 0x65, 0x34), tx+bw+10*sc, py+(bh-b.lh(dfMono))/2, gw, alignLeft)
		}
		inner = textH + 8*sc + bh
	case fixable:
		py := y + (inner-bh)/2
		b.pill(id, label, -1, false, x+w-bw, py)
		if gw > 0 {
			b.text(gain, dfMono, rgb(0x16, 0x65, 0x34), x+w-bw-8*sc-gw, py+(bh-b.lh(dfMono))/2, gw, alignRight)
		}
	case st == core.CheckUnknown:
		chipH := math.Round(b.lh(dfChip) + 8*sc)
		b.protChip(T("άγνωστο"), st, x+w, y+(inner-chipH)/2, true)
	}
	y += inner + 10*sc
	if fixable {
		b.hitUnder(id, frect{x, y0, w, y - y0})
	}
	return y
}
