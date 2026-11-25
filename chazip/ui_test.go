package main

import (
	"fmt"
	"image/color"
	"math"
	"testing"
	"time"
)

// contrast is the WCAG 2 contrast ratio of two colours.
func contrast(a, b color.RGBA) float64 {
	lum := func(c color.RGBA) float64 {
		ch := func(v uint8) float64 {
			x := float64(v) / 255
			if x <= 0.03928 {
				return x / 12.92
			}
			return math.Pow((x+0.055)/1.055, 2.4)
		}
		return 0.2126*ch(c.R) + 0.7152*ch(c.G) + 0.0722*ch(c.B)
	}
	l1, l2 := lum(a), lum(b)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

// TestUIContrast: every text colour of the style meets WCAG AA (4.5:1) on every
// background it is used on; the focus ring is a 3:1 non-text contrast.
func TestUIContrast(t *testing.T) {
	type pair struct {
		name   string
		fg, bg color.RGBA
	}
	pairs := []pair{
		{"ink on card", uiInk, uiCard}, {"ink on page", uiInk, uiPage}, {"body on card", cInk, uiCard},
		{"muted on card", uiMuted, uiCard}, {"muted on page", uiMuted, uiPage}, {"muted on action card", uiMuted, uiFaint},
		{"muted on banner", uiMuted, uiTintBan}, {"ink on hover row", uiInk, uiHoverBg}, {"ink on pressed pill", uiInk, uiPress},
		{"white on dark pill", uiWhite, uiInk}, {"white on dark pill hover", uiWhite, uiDarkHov}, {"white on dark pill pressed", uiWhite, darken(uiInk, 0.2)},
		{"danger on card", uiDanger, uiCard}, {"danger on hover", uiDanger, uiDangerH}, {"danger on press", uiDanger, uiPress},
		{"muted on track label", uiMutedOn, uiInk},
		{"session bar", rgb(0x8A, 0x4B, 0x08), rgb(0xFE, 0xF3, 0xD6)},
	}
	for _, tn := range []uiTone{toneGrey, toneOK, toneWarn, toneDanger, toneLime} {
		bg, fg, _ := toneColors(tn)
		pairs = append(pairs, pair{fmt.Sprintf("chip tone %d", tn), fg, bg})
	}
	for _, p := range pairs {
		if c := contrast(p.fg, p.bg); c < 4.5 {
			t.Errorf("%s: contrast %.2f < 4.5", p.name, c)
		}
	}
	for _, bg := range []color.RGBA{uiCard, uiPage} {
		if c := contrast(uiFocus, bg); c < 3 {
			t.Errorf("focus ring on %v: %.2f < 3", bg, c)
		}
	}
}

// sceneFits checks that every text of s is inside the scene and fits its box.
func sceneFits(t *testing.T, what string, s *uiScene, m *textMeasure) {
	t.Helper()
	for _, tx := range s.texts {
		if tx.R.x < -0.5 || tx.R.x+tx.R.w > float64(s.W)+0.5 || tx.R.y < -0.5 || tx.R.y+tx.R.h > float64(s.H)+0.5 {
			t.Errorf("%s: %q outside the %d×%d scene: %+v", what, tx.S, s.W, s.H, tx.R)
		}
		if m.width(tx.F, tx.Px, tx.S) > tx.R.w+1 {
			t.Errorf("%s: %q does not fit its box (%.0f > %.0f)", what, tx.S, m.width(tx.F, tx.Px, tx.S), tx.R.w)
		}
	}
	for _, h := range s.hits {
		if h.R.x < -0.5 || h.R.x+h.R.w > float64(s.W)+0.5 {
			t.Errorf("%s: hit %s outside: %+v", what, h.ID, h.R)
		}
	}
}

// TestUILayoutFits: the components at the minimum window (586 px of content, 546 in a
// card) and wider, at every font size A … A+ and at 100 % / 150 % DPI.
func TestUILayoutFits(t *testing.T) {
	m := newTextMeasure()
	now := time.Date(2026, 11, 22, 10, 40, 0, 0, time.Local)
	heroes := []heroSpec{
		chromeHero("Chrome", true, vaultLocked, false), chromeHero("Microsoft Edge", true, vaultOpen, true),
		chromeHero("Brave", false, vaultNotSetup, false), chromeHero("Chrome", true, vaultNotSetup, false),
		sessionHero(true, "Συνεδρία ενεργή · λήγει σε 27′ · 3 κωδικοί", "Μπορείς να προσθέσεις κι άλλον κωδικό (έως 8), για αρχεία με διαφορετικό κωδικό."),
	}
	ban := bannerOf("Συμβόλαιο ενοικίου και παραρτήματα 2026 τελικό.pdf.zzip", 4_404_019, 5, true, now, formatInfo(3, 4))
	var titles, ctas []string
	for _, w := range wipeActions {
		titles, ctas = append(titles, w.title), append(ctas, w.cta)
	}
	for _, sc := range []float64{1, 1.5} {
		for _, fs := range []float64{1, 1.15, 1.3, 1.45, 1.6, 1.75} {
			for _, w0 := range []int{546, 700, 1000} {
				w := int(float64(w0) * sc)
				id := fmt.Sprintf("w=%d fs=%.2f sc=%.1f", w0, fs, sc)
				for i, name := range pageNames {
					sceneFits(t, id+" header "+name, uiHeaderScene(plainLabel(name), pageSubs[i], now, w, sc, fs, m), m)
				}
				for _, h := range heroes {
					sceneFits(t, id+" hero "+h.Title, uiHeroScene(h, w, sc, fs, m), m)
				}
				for s := arcNone; s <= arcWrongPw; s++ {
					sceneFits(t, id+" banner", uiBannerScene(ban.withState(s), w, sc, fs, m), m)
				}
				sceneFits(t, id+" empty", uiEmptyScene(iconFolder, "Δεν υπάρχει κλειδωμένος φάκελος ακόμα", "Κλείδωσε τις Εικόνες, τις Λήψεις ή όποιον φάκελο θέλεις: ανοίγουν μόνο εδώ.", w, uiCard, sc, fs, m), m)
				sceneFits(t, id+" steps head", uiStepsHead("Κλείδωσε το κανονικό σου browser", 1, 3, w, sc, fs, m), m)
				// step rows at the card's width
				for n := 1; n <= 3; n++ {
					o := ownSpec{Role: roleStep, Step: n, CTA: "Μεταφορά", Desc: "Σελιδοδείκτες, ιστορικό, κωδικοί, cookies και επεκτάσεις πάνε στο κλειδωμένο, με έλεγχο ότι ήρθαν όλα.", Next: n == 2, Done: n == 1}
					bw, bh := ownSize("2. Σβήσιμο από το κανονικό προφίλ…", o, float64(w), sc, fs, m)
					sceneFits(t, id+" step", ownScene("2. Σβήσιμο από το κανονικό προφίλ…", o, btnState{Focus: true}, int(bw), int(bh), sc, fs, m), m)
				}
				// the action grid: the columns the grid picks leave every card wide enough
				need := actionNeed(titles, ctas, sc, fs, m)
				cols := gridCols(float64(w), 10*sc, need, 3)
				cw := (float64(w) - float64(cols-1)*10*sc) / float64(cols)
				if cols > 1 && cw < need-1 {
					t.Errorf("%s: %d columns of %.0f px, cards need %.0f", id, cols, cw, need)
				}
				for _, a := range wipeActions {
					o := ownSpec{Role: roleAction, Icon: a.icon, Tone: a.tone, Desc: a.sub, CTA: a.cta}
					_, h := ownSize(a.title, o, cw, sc, fs, m)
					s := ownScene(a.title, o, btnState{Hover: true}, int(cw), int(h), sc, fs, m)
					sceneFits(t, id+" action "+a.title, s, m)
					for _, tx := range s.texts {
						if tx.S != "" && tx.S[len(tx.S)-len("…"):] == "…" && fs <= 1 && w0 >= 546 && tx.F == dfSemi {
							t.Errorf("%s: action title cut at 100 %%: %q", id, tx.S)
						}
					}
				}
			}
			// pills: natural size, every role and state
			for _, label := range []string{"Κλείδωμα αρχείων  →", "Φωτογραφίες & φάκελοι…", "Οριστικό άδειασμα (Gutmann 35)…", "1:1", "◀"} {
				for _, role := range []pillRole{rolePrimary, roleSecondary, roleDanger} {
					o := ownSpec{Role: role, Icon: -1}
					bw, bh := ownSize(label, o, 0, sc, fs, m)
					for _, st := range []btnState{{}, {Hover: true}, {Press: true}, {Focus: true}, {Disabled: true}} {
						s := ownScene(label, o, st, int(bw), int(bh), sc, fs, m)
						sceneFits(t, fmt.Sprintf("pill %q fs=%.2f", label, fs), s, m)
						for _, tx := range s.texts {
							if tx.S != label {
								t.Errorf("pill %q fs=%.2f sc=%.1f: text shortened to %q at its own size", label, fs, sc, tx.S)
							}
						}
					}
				}
			}
		}
	}
}

// TestUIBanner: the banner keeps lockedBanner's facts, and each state its chip.
func TestUIBanner(t *testing.T) {
	now := time.Date(2026, 11, 21, 18, 4, 0, 0, time.Local)
	b := bannerOf("a.pdf.zzip", 2048, 5, true, now, "Πληροφορίες αρχείου: μορφή Zzip v5 · ανοίγει με κωδικό")
	if b.Name != "a.pdf.zzip" || b.Meta != "2,0 KB · κλειδώθηκε με Zzip v5 · 21/11/2026 18:04" || b.Info != "μορφή Zzip v5 · ανοίγει με κωδικό" {
		t.Fatalf("%+v", b)
	}
	if s := b.withState(arcUnlocked); !s.Open || s.Tone != toneOK || s.State[:len("Ξεκλειδώθηκε")] != "Ξεκλειδώθηκε" {
		t.Errorf("unlocked: %+v", s)
	}
	if s := b.withState(arcWrongPw); s.Tone != toneDanger || s.Open {
		t.Errorf("wrong password: %+v", s)
	}
	if gridCols(546, 10, 170, 3) != 3 || gridCols(546, 10, 260, 3) != 2 || gridCols(300, 10, 270, 3) != 1 {
		t.Error("gridCols")
	}
	if cardTitle("Σβήσε αρχεία…") != "Σβήσε αρχεία" || stepTitle("2. Σβήσιμο…", 2) != "Σβήσιμο" {
		t.Error("titles")
	}
}
