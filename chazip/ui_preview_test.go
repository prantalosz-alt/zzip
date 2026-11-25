package main

import (
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"os"
	"strings"
	"testing"
	"time"
	"unicode"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
)

// ---- drawing scenes into PNG files ----

var previewMono *opentype.Font

// drawTexts draws scene texts at (dx, dy) with Inter (Go Mono for the Consolas labels).
// A Consolas label with Greek in it (a section heading such as «ΣΥΜΠΛΗΡΩΣΗ ΣΤΟΝ
// BROWSER») is drawn with Inter instead, sized to the width Consolas gives it: Go Mono's
// Greek letters are slab-serif shapes that look nothing like Consolas' Greek.
func drawTexts(dst *image.RGBA, texts []dashText, m *textMeasure, dx, dy float64) {
	if previewMono == nil {
		previewMono, _ = opentype.Parse(gomono.TTF)
	}
	for _, tx := range texts {
		spec := dashFontSpec[tx.F]
		var face font.Face
		switch {
		case spec.mono && hasGreek(tx.S):
			face = m.face(false, tx.Px)
			if w := float64(font.MeasureString(face, tx.S).Ceil()); w > m.width(tx.F, tx.Px, tx.S) && w > 0 {
				face = m.face(false, tx.Px*m.width(tx.F, tx.Px, tx.S)/w)
			}
		case spec.mono:
			face, _ = opentype.NewFace(previewMono, &opentype.FaceOptions{Size: tx.Px * 0.92, DPI: 72, Hinting: font.HintingFull})
		default:
			face = m.face(spec.semi, tx.Px)
		}
		wd := float64(font.MeasureString(face, tx.S).Ceil())
		x := tx.R.x
		switch tx.Align {
		case alignCenter:
			x += (tx.R.w - wd) / 2
		case alignRight:
			x += tx.R.w - wd
		}
		d := font.Drawer{Dst: dst, Src: image.NewUniform(tx.Col), Face: face,
			Dot: fixed.P(int(math.Round(x+dx)), int(math.Round(tx.R.y+dy+m.ascent(tx.F, tx.Px))))}
		d.DrawString(tx.S)
	}
}

// blit draws a scene (shapes, then texts) over dst at (x, y).
func blit(dst *image.RGBA, s *uiScene, m *textMeasure, x, y int) {
	c := s.render()
	draw.Draw(dst, c.img.Bounds().Add(image.Pt(x, y)), c.img, image.Point{}, draw.Over)
	drawTexts(dst, s.texts, m, float64(x), float64(y))
}

func savePNG(t *testing.T, img image.Image, path string) {
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
}

func fill(w, h int, c color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), image.NewUniform(c), image.Point{}, draw.Src)
	return img
}

var previewNow = time.Date(2026, 11, 22, 10, 40, 0, 0, time.Local)

// ---- the components ----

func TestPreviewUIComponents(t *testing.T) {
	m := newTextMeasure()
	for _, fs := range []float64{1, 1.75} {
		suffix := "100"
		if fs > 1 {
			suffix = "175"
		}
		sc := 1.0
		// pills: roles × states, on a card
		img := fill(760, 330, uiPage)
		cv := &canvas{img, 760, 330}
		drawCard(cv, 16, 16, 728, 298, uiCard, sc)
		y := 36
		states := []struct {
			n  string
			st btnState
		}{{"rest", btnState{}}, {"hover", btnState{Hover: true}}, {"press", btnState{Press: true}}, {"focus", btnState{Focus: true}}, {"off", btnState{Disabled: true}}}
		for _, role := range []pillRole{rolePrimary, roleSecondary, roleDanger} {
			x := 36
			label := map[pillRole]string{rolePrimary: "Κλείδωμα τώρα", roleSecondary: "Επιλογή…", roleDanger: "Σβήσιμο"}[role]
			for _, s := range states {
				w, h := ownSize(label, ownSpec{Role: role, Icon: -1}, 0, sc, fs, m)
				blit(img, ownScene(label, ownSpec{Role: role, Icon: -1}, s.st, int(w), int(h), sc, fs, m), m, x, y)
				x += int(w) + 8
			}
			y += 64 + int(30*(fs-1))
		}
		// chips
		b := newUIB(700, uiCard, sc, fs, m)
		x := 0.0
		for _, c := range []struct {
			t uiTone
			s string
		}{{toneOK, "Κλειδωμένο"}, {toneWarn, "Ανοιχτό"}, {toneDanger, "Λάθος κωδικός"}, {toneLime, "Σειρά σου"}, {toneGrey, "Ανενεργό"}} {
			x += b.chip(c.t, c.s, x, 0) + 8
		}
		blit(img, b.done(b.chipH()), m, 36, y)
		savePNG(t, img, "/tmp/ui-pills-"+suffix+".png")

		// a card: section label, key/value list, empty state
		img = fill(760, 520, uiPage)
		cv = &canvas{img, 760, 520}
		b = newUIB(340, uiCard, sc, fs, m)
		yy := b.mono("Πληροφορίες αρχείου", 0, 0, 340) + 8
		yy = b.kv([]uiKV{{"Μορφή", "Zzip v5"}, {"Μέγεθος", "4,2 MB"}, {"Κλειδώθηκε", "21/11/2026 18:04"}, {"Ανοίγει με", "κωδικό"}}, 0, yy, 340)
		s := b.done(yy)
		drawCard(cv, 16, 16, 380, float64(s.H)+40, uiCard, sc)
		blit(img, s, m, 36, 36)
		e := uiEmptyScene(iconFolder, "Δεν υπάρχουν κλειδωμένοι φάκελοι", "Κλείδωσε τις Φωτογραφίες, τις Λήψεις ή όποιον φάκελο θέλεις: ανοίγουν μόνο εδώ.", 300, uiCard, sc, fs, m)
		bw, bh := ownSize("Πρόσθεσε φάκελο…", ownSpec{Role: rolePrimary, Icon: -1}, 0, sc, fs, m)
		drawCard(cv, 412, 16, 332, float64(e.H)+bh+50, uiCard, sc)
		blit(img, e, m, 428, 36)
		blit(img, ownScene("Πρόσθεσε φάκελο…", ownSpec{Role: rolePrimary, Icon: -1}, btnState{}, int(bw), int(bh), sc, fs, m), m, 428+(300-int(bw))/2, 36+e.H+8)
		// the header
		hs := uiHeaderScene("Ξεκλείδωμα", "Άνοιξε ένα .zzip, δες τι έχει ή επεξεργάσου ένα αρχείο του.", previewNow, 728, sc, fs, m)
		blit(img, hs, m, 16, 330)
		savePNG(t, img, "/tmp/ui-cards-"+suffix+".png")

		// action cards: the 3 × 3 grid of «Έλεγχος & διαγραφή» at the minimum width
		const inner = 546
		var titles, ctas []string
		for _, w := range wipeActions {
			titles, ctas = append(titles, w.title), append(ctas, w.cta)
		}
		cols := gridCols(inner, 10, actionNeed(titles, ctas, sc, fs, m), 3)
		cw := (inner - (cols-1)*10) / cols
		rows := (len(wipeActions) + cols - 1) / cols
		var hs3 []int
		for row := 0; row < rows; row++ {
			hmax := 0.0
			for c := 0; c < cols && row*cols+c < len(wipeActions); c++ {
				a := wipeActions[row*cols+c]
				_, h := ownSize(a.title, ownSpec{Role: roleAction, Icon: a.icon, Tone: a.tone, Desc: a.sub, CTA: a.cta}, float64(cw), sc, fs, m)
				hmax = math.Max(hmax, h)
			}
			hs3 = append(hs3, int(hmax))
		}
		H := 40 + 40
		for _, h := range hs3 {
			H += h + 10
		}
		img = fill(inner+72, H, uiPage)
		cv = &canvas{img, inner + 72, H}
		drawCard(cv, 16, 16, inner+40, float64(H-32), uiCard, sc)
		yy = 36
		for row, h := range hs3 {
			for c := 0; c < cols && row*cols+c < len(wipeActions); c++ {
				a := wipeActions[row*cols+c]
				st := btnState{}
				if row == 0 && c == 1 {
					st.Hover = true
				}
				if row == 1 && c == 0 {
					st.Focus = true
				}
				blit(img, ownScene(a.title, ownSpec{Role: roleAction, Icon: a.icon, Tone: a.tone, Desc: a.sub, CTA: a.cta}, st, cw, h, sc, fs, m), m, 36+c*(cw+10), int(yy))
			}
			yy += float64(h + 10)
		}
		savePNG(t, img, "/tmp/ui-actions-"+suffix+".png")

		// hero + steps (Browsers) and the banner (Ξεκλείδωμα)
		img = fill(760, 900, uiPage)
		cv = &canvas{img, 760, 900}
		hero := uiHeroScene(chromeHero("Chrome", true, vaultLocked, false), 546, sc, fs, m)
		drawCard(cv, 16, 16, 586, float64(hero.H)+40, uiCard, sc)
		blit(img, hero, m, 36, 36)
		yy = float64(hero.H) + 72
		head := uiStepsHead("Κλείδωσε το κανονικό σου browser", 1, 3, 546, sc, fs, m)
		steps := []ownSpec{
			{Role: roleStep, Step: 1, Done: true, First: true, CTA: "Μεταφορά", Desc: "Σελιδοδείκτες, ιστορικό, κωδικοί και cookies πάνε στο κλειδωμένο, με έλεγχο."},
			{Role: roleStep, Step: 2, Next: true, CTA: "Σβήσιμο", Desc: "Μετά τον έλεγχο σβήνονται οριστικά από το κανονικό προφίλ."},
			{Role: roleStep, Step: 3, Last: true, CTA: "Ρύθμιση", Desc: "Οι συντομεύσεις και οι σύνδεσμοι ανοίγουν το κλειδωμένο."},
		}
		stitles := []string{"1. Μεταφορά όλου του προφίλ…", "2. Σβήσιμο από το κανονικό προφίλ…", "3. Συντομεύσεις και σύνδεσμοι…"}
		tot := float64(head.H) + 8
		var sh []float64
		for i, o := range steps {
			_, h := ownSize(stitles[i], o, 546, sc, fs, m)
			sh = append(sh, h)
			tot += h
		}
		drawCard(cv, 16, yy, 586, tot+40, uiCard, sc)
		blit(img, head, m, 36, int(yy)+20)
		sy := yy + 20 + float64(head.H) + 8
		for i, o := range steps {
			st := btnState{}
			if i == 2 {
				st.Hover = true
			}
			blit(img, ownScene(stitles[i], o, st, 546, int(sh[i]), sc, fs, m), m, 36, int(sy))
			sy += sh[i]
		}
		yy = sy + 40
		bn := bannerOf("Συμβόλαιο ενοικίου 2026.pdf.zzip", 4_404_019, 5, true, time.Date(2026, 11, 21, 18, 4, 0, 0, time.Local), formatInfo(5, 0)).withState(arcNeedPw)
		ban := uiBannerScene(bn, 546, sc, fs, m)
		blit(img, ban, m, 36, int(yy))
		savePNG(t, img.SubImage(image.Rect(0, 0, 760, min(900, int(yy)+ban.H+20))).(*image.RGBA), "/tmp/ui-hero-"+suffix+".png")
	}
}

// hasGreek: s has a Greek letter (or a Greek extended one).
func hasGreek(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Greek, r) }) >= 0
}
