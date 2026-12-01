package main

// Previews of the restyled pages and dialogs (/tmp/page-*.png: the page alone at the
// minimum width; /tmp/screen-*.png: the whole window at 100 %, 1100 px wide, with the
// sidebar). The pills, heroes, banner, steps, action cards and header are the real
// scenes the Windows code paints; native controls (text boxes, lists, tables, check
// boxes, combo boxes) are drawn as close look-alikes of Windows 11 controls.

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"math"
	"strings"
	"testing"
	"time"
)

// The page numbers and the sidebar of main_windows.go (that file is Windows-only).
const (
	tpShare    = 4
	tpChrome   = 5
	tpPw       = 7
	tpCloud    = 8
	tpMyFiles  = 9
	tpLF       = 10
	tpOverview = 11
	tpBin      = 12
)

var tNavOrder = []int{tpOverview, 0, 1, tpShare, tpCloud, tpPw, tpChrome, 2, 3}
var tNavIcons = map[int]int{tpOverview: iconOverview, 0: iconLock, 1: iconUnlock, 2: iconMail, 3: iconSearch, tpShare: iconPeople, tpChrome: iconGlobe, tpPw: iconKey, tpCloud: iconCloud}

// ---- a page builder ----

type mockPage struct {
	b    *uiB
	x, w float64 // the content column
}

var (
	nBorder = rgb(0xD1, 0xD1, 0xD6)
	nBottom = rgb(0x86, 0x86, 0x8A)
	nAccent = rgb(0x00, 0x5F, 0xB8) // Windows 11 accent of check boxes
	nAlt    = rgb(0xF7, 0xF7, 0xF9)
	nSel    = rgb(0xCC, 0xE4, 0xF7)
)

func (p *mockPage) sc() float64 { return p.b.sc }

// embed puts a scene (shapes and texts) at (x, y).
func (p *mockPage) embed(s *uiScene, x, y float64) {
	img := s.render().img
	p.b.op(func(c *canvas) {
		draw.Draw(c.img, img.Bounds().Add(image.Pt(int(math.Round(x)), int(math.Round(y)))), img, image.Point{}, draw.Over)
	})
	for _, t := range s.texts {
		t.R.x += math.Round(x)
		t.R.y += math.Round(y)
		p.b.s.texts = append(p.b.s.texts, t)
	}
}

// pill: a real owner-drawn pill; returns its width (focus margin included).
func (p *mockPage) pill(label string, role pillRole, st btnState, x, y float64) float64 {
	w, h := ownSize(label, ownSpec{Role: role, Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
	p.embed(ownScene(label, ownSpec{Role: role, Icon: -1}, st, int(w), int(h), p.sc(), p.b.fs, p.b.m), x, y)
	return w
}

func (p *mockPage) pillH() float64 {
	_, h := ownSize("X", ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
	return h
}

type pl struct {
	s    string
	role pillRole
}

// pills: a wrapping row of pills (pillRow); right puts a single row on the right.
func (p *mockPage) pills(items []pl, x, y, w float64, right bool) float64 {
	h := p.pillH()
	if right {
		tot := 0.0
		for _, it := range items {
			bw, _ := ownSize(it.s, ownSpec{Role: it.role, Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
			tot += bw + 8*p.sc()
		}
		x = x + w - tot + 8*p.sc()
	}
	cx, cy := x, y
	for _, it := range items {
		bw, _ := ownSize(it.s, ownSpec{Role: it.role, Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
		if cx+bw > x+w+1 && cx > x {
			cx, cy = x, cy+h+8*p.sc()
		}
		p.pill(it.s, it.role, btnState{}, cx, cy)
		cx += bw + 8*p.sc()
	}
	return cy + h
}

func (p *mockPage) fieldH() float64 { return math.Round(p.b.lh(dfBody) + 14*p.sc()) }

// field: a Windows 11 text box (cue text grey, or a value; dots for a password).
func (p *mockPage) field(cue, val string, x, y, w float64) float64 {
	sc, h := p.sc(), p.fieldH()
	p.b.op(func(c *canvas) {
		c.roundRect(x, y, w, h, 4*sc, uni(nBorder))
		c.roundRect(x, y+h-2*sc, w, 2*sc, 1*sc, uni(nBottom))
		c.roundRect(x+sc, y+sc, w-2*sc, h-3*sc, 3*sc, uni(uiWhite))
	})
	col, s := uiInk, val
	if s == "" {
		col, s = rgb(0x6E, 0x6E, 0x73), cue
	}
	p.b.text(s, dfBody, col, x+10*sc, y+(h-p.b.lh(dfBody))/2, w-20*sc, alignLeft)
	return y + h
}

func (p *mockPage) combo(val string, x, y, w float64) float64 {
	sc, h := p.sc(), p.fieldH()
	p.b.op(func(c *canvas) {
		c.roundRect(x, y, w, h, 4*sc, uni(nBorder))
		c.roundRect(x+sc, y+sc, w-2*sc, h-2*sc, 3*sc, uni(uiWhite))
		ax, ay := x+w-16*sc, y+h/2
		c.triangle(ax-4*sc, ay-2*sc, ax+4*sc, ay-2*sc, ax, ay+3*sc, uni(rgb(0x5C, 0x5C, 0x60)))
	})
	p.b.text(val, dfBody, uiInk, x+10*sc, y+(h-p.b.lh(dfBody))/2, w-36*sc, alignLeft)
	return y + h
}

// check: a check box; returns its right edge and bottom.
func (p *mockPage) check(label string, on bool, x, y, w float64) (float64, float64) {
	sc := p.sc()
	bs := math.Round(15 * sc)
	lh := p.b.lh(dfBody)
	by := y + (lh-bs)/2
	p.b.op(func(c *canvas) {
		if on {
			c.roundRect(x, by, bs, bs, 3*sc, uni(nAccent))
			drawIcon(c, iconCheck, x+bs/2, by+bs/2, bs*0.42, uiWhite, nAccent)
		} else {
			c.roundRect(x, by, bs, bs, 3*sc, uni(nBottom))
			c.roundRect(x+sc, by+sc, bs-2*sc, bs-2*sc, 2*sc, uni(uiWhite))
		}
	})
	tw := math.Min(p.b.tw(dfBody, label)+2, w-bs-8*sc)
	p.b.text(label, dfBody, uiInk, x+bs+8*sc, y, tw, alignLeft)
	return x + bs + 8*sc + tw, y + lh
}

// list: a list box with rows (sel: the selected row, -1 none).
func (p *mockPage) list(rows []string, sel int, x, y, w, h float64) float64 {
	sc := p.sc()
	rh := math.Round(p.b.lh(dfBody) + 6*sc)
	p.b.op(func(c *canvas) {
		c.roundRect(x, y, w, h, 4*sc, uni(nBorder))
		c.roundRect(x+sc, y+sc, w-2*sc, h-2*sc, 3*sc, uni(uiWhite))
		if sel >= 0 {
			c.roundRect(x+3*sc, y+3*sc+float64(sel)*rh, w-6*sc, rh, 3*sc, uni(nSel))
		}
	})
	for i, r := range rows {
		ry := y + 3*sc + float64(i)*rh
		if ry+rh > y+h {
			break
		}
		p.b.text(r, dfBody, uiInk, x+8*sc, ry+(rh-p.b.lh(dfBody))/2, w-16*sc, alignLeft)
	}
	return y + h
}

// table: a list view with a header row and alternating rows.
func (p *mockPage) table(cols []string, widths []float64, rows [][]string, x, y, w, h float64) float64 {
	sc := p.sc()
	rh := math.Round(p.b.lh(dfBody) + 8*sc)
	p.b.op(func(c *canvas) {
		c.roundRect(x, y, w, h, 4*sc, uni(nBorder))
		c.roundRect(x+sc, y+sc, w-2*sc, h-2*sc, 3*sc, uni(uiWhite))
		c.roundRect(x+sc, y+rh+sc, w-2*sc, sc, 0, uni(rgb(0xE5, 0xE5, 0xEA)))
		for i := range rows {
			if i%2 == 1 && y+rh*float64(i+2) < y+h {
				c.roundRect(x+sc, y+rh*float64(i+1)+2*sc, w-2*sc, rh, 0, uni(nAlt))
			}
		}
	})
	tot := 0.0
	for _, cw := range widths {
		tot += cw
	}
	k := (w - 16*sc) / tot
	cx := x + 8*sc
	for i, c := range cols {
		cw := widths[i] * k
		p.b.text(c, dfSmall, uiMuted, cx, y+(rh-p.b.lh(dfSmall))/2, cw-8*sc, alignLeft)
		for j, r := range rows {
			ry := y + rh*float64(j+1) + 2*sc
			if ry+rh > y+h {
				break
			}
			p.b.text(r[i], dfBody, uiInk, cx, ry+(rh-p.b.lh(dfBody))/2, cw-8*sc, alignLeft)
		}
		cx += cw
	}
	return y + h
}

// card wraps the content built by f (which returns the bottom) in a card.
func (p *mockPage) card(y float64, f func(x, y, w float64) float64) float64 {
	sc := p.sc()
	mark := len(p.b.s.ops)
	end := f(p.x+20*sc, y+18*sc, p.w-40*sc) + 18*sc
	x, w := p.x, p.w
	p.b.op(func(c *canvas) { drawCard(c, x, y, w, end-y, uiCard, sc) })
	p.b.under(mark)
	return end
}

func (p *mockPage) sec(s string, x, y, w float64) float64 { return y + p.b.mono(s, x, y, w) }

func (p *mockPage) muted(s string, x, y, w float64, lines int) float64 {
	return y + p.b.lines(s, dfBody, uiMuted, x, y, w, lines, alignLeft)
}

func (p *mockPage) gap() float64 { return 8 * p.sc() }

// ---- the pages ----

type pageMock struct {
	name  string // file name
	page  int    // the header (pageNames index)
	acts  []pl   // the header's pills
	build func(p *mockPage, y float64) float64
}

var sampleFiles = []string{"Συμβόλαιο ενοικίου 2026.pdf", "Φορολογική δήλωση Ε1.xlsx", "Διαβατήριο (σκαναρισμένο).jpg", "Φάκελος: Έγγραφα γιατρού"}

func pages() []pageMock {
	return []pageMock{
		{"lock", 0, []pl{{"Κρυφή θυρίδα (δύο κωδικοί)…", roleSecondary}}, func(p *mockPage, y float64) float64 {
			y = p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Αρχεία και φάκελοι", x, y, w) + p.gap()
				y = p.muted("Σύρε τα μέσα στο παράθυρο ή πρόσθεσέ τα με τα κουμπιά.", x, y, w, 2) + p.gap()
				y = p.list(sampleFiles, 1, x, y, w, 96*p.sc()) + p.gap()
				return p.pills([]pl{{"+ Αρχεία", 0}, {"+ Φάκελος", 0}, {"Αφαίρεση", 0}, {"Καθαρισμός", 0}}, x, y, w, false)
			}) + 16*p.sc()
			y = p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Κωδικός · τουλάχιστον 20 χαρακτήρες", x, y, w) + p.gap()
				bw, _ := ownSize("Τυχαίος κωδικός", ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.field("", "••••••••••••••••••••••••", x, y, w-bw-8*p.sc())
				p.pill("Τυχαίος κωδικός", roleSecondary, btnState{}, x+w-bw, y+(p.fieldH()-p.pillH())/2)
				y += math.Max(p.fieldH(), p.pillH()) + p.gap()
				p.field("", "••••••••••••••••••••••••", x, y, w-bw-8*p.sc())
				p.pill("Αντιγραφή", roleSecondary, btnState{}, x+w-bw, y+(p.fieldH()-p.pillH())/2)
				y += math.Max(p.fieldH(), p.pillH()) + p.gap()
				st := renderStrength(int(w), int(6*p.sc()), 0.85, uiCard, p.sc())
				yy := y
				p.b.op(func(c *canvas) {
					draw.Draw(c.img, st.img.Bounds().Add(image.Pt(int(x), int(yy))), st.img, image.Point{}, draw.Src)
				})
				y += 6*p.sc() + p.gap()
				p.b.text("Ισχυρός · περίπου 128 bit", dfBody, uiMuted, x, y, w/2, alignLeft)
				cw := p.b.tw(dfBody, "Εμφάνιση") + 26*p.sc()
				p.check("Εμφάνιση", false, x+w-cw, y, cw)
				return y + p.b.lh(dfBody)
			}) + 16*p.sc()
			return p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Αποθήκευση", x, y, w) + p.gap()
				y = p.combo("Δίπλα στα αρχικά", x, y, w) + p.gap()
				y = p.muted("Βρέθηκαν: OneDrive, Google Drive. Τα .zzip ανεβαίνουν κρυπτογραφημένα.", x, y, w, 2) + p.gap()
				_, y = p.check("Οριστική διαγραφή των αρχικών αφού επαληθευτεί το κλείδωμα", true, x, y, w)
				y += p.gap()
				return p.pills([]pl{{"Κλείδωμα αρχείων  →", rolePrimary}}, x, y, w, true)
			})
		}},
		{"unlock", 1, []pl{{"Τα αρχεία μου…", 0}, {"Φωτογραφίες & φάκελοι…", 0}}, func(p *mockPage, y float64) float64 {
			bn := bannerOf("Συμβόλαιο ενοικίου 2026.pdf.zzip", 4_404_019, 5, true, time.Date(2026, 11, 21, 18, 4, 0, 0, time.Local), formatInfo(5, 0)).withState(arcNeedPw)
			s := uiBannerScene(bn, int(p.w), p.sc(), p.b.fs, p.b.m)
			p.embed(s, p.x, y)
			y += float64(s.H) + 16*p.sc()
			y = p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Αρχείο .zzip", x, y, w) + p.gap()
				bw, _ := ownSize("Επιλογή…", ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.field("", `C:\Users\Μαρία\Έγγραφα\Συμβόλαιο ενοικίου 2026.pdf.zzip`, x, y, w-bw-8*p.sc())
				p.pill("Επιλογή…", 0, btnState{}, x+w-bw, y+(p.fieldH()-p.pillH())/2)
				y += math.Max(p.fieldH(), p.pillH()) + p.gap()
				y = p.sec("Κωδικός", x, y, w) + p.gap()
				y = p.field("Ο κωδικός του αρχείου", "", x, y, w) + p.gap()
				r, _ := p.check("Εμφάνιση", false, x, y, w)
				_, y = p.check("Κράτα τον στη συνεδρία", true, r+16*p.sc(), y, w-(r-x)-16*p.sc())
				y += p.gap()
				p.b.text("Η συνεδρία είναι ενεργή: δοκιμάζω πρώτα τους κωδικούς της.", dfBody, rgb(0x16, 0x65, 0x34), x, y, w, alignLeft)
				return y + p.b.lh(dfBody)
			}) + 16*p.sc()
			return p.card(y, func(x, y, w float64) float64 {
				p.sec("Περιεχόμενα", x, y+(p.pillH()-p.b.lh(dfMono))/2, w/2)
				y = p.pills([]pl{{"Προβολή περιεχομένων", 0}}, x, y, w, true) + p.gap()
				y = p.muted("Διπλό κλικ σε ένα αρχείο το ανοίγει (Word, Excel, PDF…). Όταν το κλείσεις, ξανακλειδώνεται μόνο του.", x, y, w, 2) + p.gap()
				y = p.list([]string{"Συμβόλαιο ενοικίου 2026.pdf   (4,2 MB)"}, -1, x, y, w, 70*p.sc()) + p.gap()
				return p.pills([]pl{{"Ξεκλείδωμα σε φάκελο…", rolePrimary}}, x, y, w, true)
			})
		}},
		{"share", tpShare, nil, func(p *mockPage, y float64) float64 {
			y = p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Η ταυτότητά μου", x, y, w) + p.gap()
				y += p.b.text("Είσαι: Μαρία Παπαδοπούλου · ξεκλείδωτη (κλειδί: E:\\Zzip\\maria.zzid)", dfBody, uiMuted, x, y, w, alignLeft) + p.gap()
				return p.pills([]pl{{"Η πρόσκλησή μου (QR)", 0}, {"Αντίγραφο κλειδιού…", 0}, {"Κλείδωμα ταυτότητας", 0}}, x, y, w, false)
			}) + 16*p.sc()
			y = p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Επαφές", x, y, w) + p.gap()
				y = p.muted("Διάλεξε μέχρι 4 για κάθε αρχείο. Διπλό κλικ: ο αριθμός ασφαλείας.", x, y, w, 2) + p.gap()
				y = p.list([]string{"Γιώργος Νικολάου · επιβεβαιωμένος", "Ελένη Κ. (λογίστρια)", "Νίκος Δημητρίου"}, 1, x, y, w, 90*p.sc()) + p.gap()
				return p.pills([]pl{{"+ Επαφή από πρόσκληση…", 0}, {"Αριθμός ασφαλείας", 0}, {"Αφαίρεση", 0}}, x, y, w, false)
			}) + 16*p.sc()
			y = p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Μοίρασε αρχεία", x, y, w) + p.gap()
				y += p.b.text("2 αρχεία από τη σελίδα «Κλείδωμα» · 6,1 MB", dfBody, uiMuted, x, y, w, alignLeft) + p.gap()
				_, y = p.check("Οριστική διαγραφή των αρχικών αφού επαληθευτεί το κλείδωμα", false, x, y, w)
				y += p.gap()
				return p.pills([]pl{{"Δημιουργία κοινόχρηστου .zzip…", rolePrimary}, {"+ Αρχεία", 0}, {"+ Φάκελος", 0}}, x, y, w, false)
			}) + 16*p.sc()
			return p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Στείλε με link", x, y, w) + p.gap()
				y = p.muted("Χωρίς ταυτότητα: ο παραλήπτης ανοίγει από browser.", x, y, w, 2) + p.gap()
				return p.pills([]pl{{"Στείλε με link…", 0}, {"Άνοιγμα link…", 0}}, x, y, w, false)
			})
		}},
		{"cloud", tpCloud, nil, func(p *mockPage, y float64) float64 {
			return p.card(y, func(x, y, w float64) float64 {
				y = p.pills([]pl{{"Κλείδωμα", rolePrimary}, {"Προσθήκη αρχείων", 0}, {"Προσθήκη φακέλου", 0}, {"Νέος φάκελος", 0}}, x, y, w, false) + p.gap()
				y = p.pills([]pl{{"Άνοιγμα", 0}, {"Εξαγωγή…", 0}, {"Μετονομασία…", 0}, {"Διαγραφή", roleDanger}, {"Ανανέωση", 0}, {"Αλλαγή κωδικού…", 0}}, x, y, w, false) + p.gap()
				y += p.b.text("OneDrive › Κρυπτογραφημένα › Λογιστικά 2026", dfSemi, uiInk, x, y, w, alignLeft) + p.gap()
				y = p.table([]string{"Όνομα", "Μέγεθος", "Τροποποίηση"}, []float64{330, 90, 130}, [][]string{
					{"📁 Τιμολόγια", "", "20/11/2026 09:12"}, {"Ισολογισμός 2025.xlsx", "284 KB", "18/11/2026 17:40"},
					{"Μισθοδοσία Νοεμβρίου.pdf", "1,2 MB", "15/11/2026 11:02"}, {"Σύμβαση συνεργασίας.docx", "96 KB", "02/11/2026 13:25"},
					{"Αποδείξεις.zip", "14,8 MB", "28/10/2026 10:15"},
				}, x, y, w, 200*p.sc()) + p.gap()
				_, y = p.check("Οριστική διαγραφή των αρχικών μετά την προσθήκη (αφού ελεγχθεί ότι αποκρυπτογραφούνται σωστά)", false, x, y, w)
				y += p.gap()
				return p.muted("5 στοιχεία · 16,4 MB · τελευταίος συγχρονισμός OneDrive: πριν 2 λεπτά", x, y, w, 2)
			})
		}},
		{"lockedfolders", tpLF, nil, func(p *mockPage, y float64) float64 {
			return p.card(y, func(x, y, w float64) float64 {
				y = p.combo("🔒 Εικόνες", x, y, 220*p.sc()) + p.gap()
				y = p.pills([]pl{{"Κλείδωμα φακέλου", rolePrimary}, {"Προσθήκη φακέλου…", 0}, {"Επαναφορά φακέλου…", 0}}, x, y, w, false) + p.gap()
				h := uiHeroScene(heroSpec{Icon: iconFolder, Tone: toneOK, Label: lfPageName, Title: "Κλειδωμένοι", Chip: "Κλειδωμένο"}, int(w), p.sc(), p.b.fs, p.b.m)
				p.embed(h, x, y)
				y += float64(h.H) + p.gap()
				bw, _ := ownSize("Ξεκλείδωμα", ownSpec{Role: rolePrimary, Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.field("Κωδικός (της συνεδρίας ή των φακέλων)", "", x, y, w-bw-8*p.sc())
				p.pill("Ξεκλείδωμα", rolePrimary, btnState{Focus: true}, x+w-bw, y+(p.fieldH()-p.pillH())/2)
				y += math.Max(p.fieldH(), p.pillH()) + p.gap()
				y = p.muted("Με ενεργή συνεδρία ξεκλειδώνουν μόνοι τους. Κλειδώνουν ξανά με τον Πανικό, το Win+L, την αδράνεια και το κλείσιμο του Zzip.", x, y, w, 3) + p.gap()
				return p.muted("2 φάκελοι · 1.284 φωτογραφίες, 3,9 GB", x, y, w, 1)
			})
		}},
		{"myfiles", tpMyFiles, nil, func(p *mockPage, y float64) float64 {
			return p.card(y, func(x, y, w float64) float64 {
				bw, _ := ownSize("Σάρωση", ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.field("Αναζήτηση (όνομα ή φάκελος)", "", x, y, w-bw-8*p.sc())
				p.pill("Σάρωση", 0, btnState{}, x+w-bw, y+(p.fieldH()-p.pillH())/2)
				y += math.Max(p.fieldH(), p.pillH()) + p.gap()
				y = p.pills([]pl{{"Πρόσθεσε φάκελο / δίσκο…", 0}, {"Προεπιλογή", 0}}, x, y, w, false) + p.gap()
				y += p.b.text(`Ψάχνω σε: C:\Users\Μαρία · E:\   (άλλοι δίσκοι: D: πρόσθεσέ τους αν θέλεις)`, dfBody, uiMuted, x, y, w, alignLeft) + p.gap()
				y = p.table([]string{"Όνομα", "Φάκελος", "Μέγεθος", "Τροποποίηση"}, []float64{230, 260, 80, 120}, [][]string{
					{"🔓 Συμβόλαιο ενοικίου 2026.pdf.zzip", `C:\Users\Μαρία\Έγγραφα`, "4,2 MB", "21/11/2026 18:04"},
					{"Φορολογική δήλωση Ε1.xlsx.zzip", `C:\Users\Μαρία\Έγγραφα\Εφορία`, "312 KB", "19/11/2026 10:30"},
					{"Διαβατήριο.jpg.zzip", `C:\Users\Μαρία\Desktop`, "2,8 MB", "12/11/2026 08:51"},
					{"Ιατρικές εξετάσεις.zip.zzip", `E:\Αρχείο`, "18,6 MB", "03/11/2026 19:22"},
					{"Κωδικοί wifi.txt.zzip", `C:\Users\Μαρία\OneDrive`, "1 KB", "28/10/2026 21:14"},
				}, x, y, w, 210*p.sc()) + p.gap()
				p.b.text("5 από 5 αρχεία .zzip · σάρωση σε 1,4s", dfBody, uiMuted, x, y+(p.pillH()-p.b.lh(dfBody))/2, w/2, alignLeft)
				return p.pills([]pl{{"Άνοιγμα", rolePrimary}}, x, y, w, true)
			})
		}},
		{"passwords", tpPw, nil, func(p *mockPage, y float64) float64 {
			return p.card(y, func(x, y, w float64) float64 {
				b1, _ := ownSize("+ Νέος", ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				b2, _ := ownSize("Κλείδωμα", ownSpec{Role: rolePrimary, Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.field("Αναζήτηση…", "", x, y, w-b1-b2-16*p.sc())
				p.pill("+ Νέος", 0, btnState{}, x+w-b1-b2-8*p.sc(), y+(p.fieldH()-p.pillH())/2)
				p.pill("Κλείδωμα", rolePrimary, btnState{}, x+w-b2, y+(p.fieldH()-p.pillH())/2)
				y += math.Max(p.fieldH(), p.pillH()) + p.gap()
				lw := 220 * p.sc()
				top := y
				p.list([]string{"Google · maria.p@gmail.com", "Τράπεζα Πειραιώς", "gov.gr (Taxisnet)", "Netflix", "Vodafone · 69xxxxxxxx", "Skroutz", "e-ΕΦΚΑ"}, 2, x, y, lw, 300*p.sc())
				dx, dw := x+lw+12*p.sc(), w-lw-12*p.sc()
				kw := 100 * p.sc()
				row := func(k, v string, pass bool) {
					p.b.text(k, dfBody, uiMuted, dx, y+(p.fieldH()-p.b.lh(dfBody))/2, kw-8*p.sc(), alignLeft)
					p.field("", v, dx+kw, y, dw-kw)
					y += p.fieldH() + 8*p.sc()
				}
				row("Τίτλος", "gov.gr (Taxisnet)", false)
				row("Διεύθυνση", "https://www1.aade.gr/taxisnet", false)
				_, cy := p.check(pwExactText, true, dx+kw, y, dw-kw)
				y = cy + 8*p.sc()
				row("Χρήστης", "mpapad1985", false)
				row("Κωδικός", "••••••••••••••", true)
				row("Μυστικό 2FA", "••••••••", true)
				p.b.text("Κωδικός 2FA", dfBody, uiMuted, dx, y, kw, alignLeft)
				p.b.text("481 220 · 18″", dfSemi, uiInk, dx+kw, y, dw-kw, alignLeft)
				y += p.b.lh(dfSemi) + 8*p.sc()
				fw, _ := ownSize(pwForgetText, ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.b.text("Browser", dfBody, uiMuted, dx, y+(p.pillH()-p.b.lh(dfBody))/2, kw-8*p.sc(), alignLeft)
				if aw := dw - kw - fw - 8*p.sc(); aw >= 120*p.sc() {
					p.b.text(pwApprovalsText([]string{"www1.aade.gr"}), dfBody, uiMuted, dx+kw, y+(p.pillH()-p.b.lh(dfBody))/2, aw, alignLeft)
					p.pill(pwForgetText, 0, btnState{}, dx+dw-fw, y)
				} else { // narrow (A+): the button under the text
					p.b.text(pwApprovalsText([]string{"www1.aade.gr"}), dfBody, uiMuted, dx+kw, y+(p.pillH()-p.b.lh(dfBody))/2, dw-kw, alignLeft)
					y += p.pillH() + 4*p.sc()
					p.pill(pwForgetText, 0, btnState{}, dx+dw-fw, y)
				}
				y += p.pillH() + 12*p.sc()
				y = p.pills([]pl{{"Αποθήκευση", rolePrimary}, {"Αντιγραφή χρήστη", 0}, {"Αντιγραφή κωδικού", 0}, {"Αντιγραφή 2FA", 0}, {"Άνοιγμα σελίδας", 0}, {"Διαγραφή", roleDanger}}, dx, y, dw, false)
				y = math.Max(y, top+300*p.sc()) + p.gap()
				y += p.b.text("84 κωδικοί · 2 αδύναμοι · 0 ίδιοι σε πολλές σελίδες", dfBody, uiMuted, x, y, w, alignLeft) + p.gap()
				y = p.pills([]pl{{"Εισαγωγή CSV…", 0}, {"Αλλαγή κύριου κωδικού…", 0}, {"Έλεγχος διαρροής", 0}}, x, y, w, false) + 2*p.gap()
				y = p.sec("Συμπλήρωση στον browser", x, y, w) + p.gap()
				const afOn, afHelp = "Ενεργή συμπλήρωση σε Chrome, Edge και Brave", "Οδηγίες επέκτασης…"
				hw, _ := ownSize(afHelp, ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				if cw := math.Round(15*p.sc()) + 8*p.sc() + p.b.tw(dfBody, afOn) + 2; cw+8*p.sc()+hw <= w {
					p.check(afOn, true, x, y+(p.pillH()-p.b.lh(dfBody))/2, w-hw-8*p.sc())
					y = p.pills([]pl{{afHelp, 0}}, x, y, w, true) + p.gap()
				} else { // narrow (A+): the button wraps under the check box
					_, cy := p.check(afOn, true, x, y, w)
					y = p.pills([]pl{{afHelp, 0}}, x, cy+8*p.sc(), w, false) + p.gap()
				}
				y = p.muted("Ενεργή. Σε σελίδα σύνδεσης πάτα το εικονίδιο του Zzip ή Ctrl+Shift+L. Την πρώτη φορά σε κάθε site το Zzip ρωτά εδώ.", x, y, w, 3) + p.gap()
				return p.pills([]pl{{pwForgetAllText, 0}}, x, y, w, false)
			})
		}},
		{"browsers", tpChrome, []pl{{"Συντόμευση στην επιφάνεια", 0}, {"Κλείδωμα τώρα", rolePrimary}}, func(p *mockPage, y float64) float64 {
			y = p.card(y, func(x, y, w float64) float64 {
				p.sec("Browser", x, y+(p.fieldH()-p.b.lh(dfMono))/2, 80*p.sc())
				y = p.combo("Chrome", x+p.b.tw(dfMono, "BROWSER")+12*p.sc(), y, 200*p.sc()) + p.gap()
				h := uiHeroScene(chromeHero("Chrome", true, vaultOpen, true), int(w), p.sc(), p.b.fs, p.b.m)
				p.embed(h, x, y)
				return y + float64(h.H)
			}) + 16*p.sc()
			return p.card(y, func(x, y, w float64) float64 {
				hs := uiStepsHead("Κλείσωσε το κανονικό σου browser", 1, 3, int(w), p.sc(), p.b.fs, p.b.m)
				hs = uiStepsHead("Κλείδωσε το κανονικό σου browser", 1, 3, int(w), p.sc(), p.b.fs, p.b.m)
				p.embed(hs, x, y)
				y += float64(hs.H) + p.gap()
				steps := []struct {
					t, d, c string
				}{
					{"1. Μεταφορά όλου του προφίλ…", "Σελιδοδείκτες, ιστορικό, κωδικοί, cookies, αυτόματη συμπλήρωση, επεκτάσεις και ρυθμίσεις πάνε στο κλειδωμένο, με έλεγχο ότι ήρθαν όλα.", "Μεταφορά"},
					{"2. Σβήσιμο από το κανονικό προφίλ…", "Μετά τον έλεγχο σβήνονται οριστικά (7 περάσματα) από το κανονικό προφίλ· το κανονικό browser ανοίγει πια άδειο.", "Σβήσιμο"},
					{"3. Συντομεύσεις και σύνδεσμοι…", "Οι συντομεύσεις (επιφάνεια, Έναρξη, γραμμή εργασιών) και οι σύνδεσμοι από άλλα προγράμματα ανοίγουν το κλειδωμένο.", "Ρύθμιση"},
				}
				for i, s := range steps {
					o := ownSpec{Role: roleStep, Step: i + 1, Desc: s.d, CTA: s.c, Done: i == 0, Next: i == 1, First: i == 0, Last: i == 2}
					sw, sh := ownSize(s.t, o, w, p.sc(), p.b.fs, p.b.m)
					p.embed(ownScene(s.t, o, btnState{}, int(sw), int(sh), p.sc(), p.b.fs, p.b.m), x, y)
					y += sh
				}
				y += p.gap()
				y = p.pills([]pl{{"Σβήσιμο αρχείου CSV κωδικών…", 0}, {"Επαναφορά…", 0}}, x, y, w, false) + p.gap()
				return p.muted("ΣΥΓΧΡΟΝΙΣΜΟΣ: αν είναι ανοιχτός (λογαριασμός Google/Microsoft/Brave), ο πάροχος κρατά αντίγραφο των σελιδοδεικτών, του ιστορικού και των κωδικών. Κλείσ' τον ή βάλε φράση πρόσβασης συγχρονισμού.", x, y, w, 4)
			})
		}},
		{"wipe", 3, nil, func(p *mockPage, y float64) float64 {
			y = p.card(y, func(x, y, w float64) float64 { // the scan card (scanui_windows.go: card margins, pillRow, secLabel, primary)
				y += p.b.text("12 αρχεία ΧΩΡΙΣ κρυπτογράφηση", dfSemi, uiInk, x, y, w, alignLeft) + p.gap()
				y = p.muted("Έγγραφα, Επιφάνεια εργασίας, Λήψεις και φάκελοι cloud. Κάθε αρχείο κλειδώνεται δίπλα του ως «όνομα.pdf.zzip».", x, y, w, 2) + p.gap()
				r, _ := p.check("Φωτογραφίες", true, x, y, w)
				_, y = p.check("Βίντεο", false, r+16*p.sc(), y, w)
				y += p.gap()
				y = p.list([]string{`[PDF]  C:\Users\Μαρία\Downloads\Εκκαθαριστικό 2025.pdf   (220 KB, 14/11/2026)`, `[Word]  C:\Users\Μαρία\Desktop\Βιογραφικό.docx   (48 KB, 02/11/2026)`, `[Excel]  C:\Users\Μαρία\Documents\Προϋπολογισμός.xlsx   (31 KB, 28/10/2026)`}, -1, x, y, w, 90*p.sc()) + p.gap()
				y = p.pills([]pl{{"Επιλογή όλων", 0}, {"Να μην ξαναρωτήσεις", 0}, {"Σάρωση τώρα", 0}, {"Φάκελος / στικάκι…", 0}, {"Στις κλειδωμένες Φωτογραφίες", 0}}, x, y, w, false) + p.gap()
				y = p.sec("Κωδικός για το κλείδωμα (ίδιος για όλα τα επιλεγμένα)", x, y, w) + p.gap()
				sw, _ := ownSize("Ίδιος με «Κλείδωμα»", ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.field("Τουλάχιστον 20 χαρακτήρες", "", x, y+(p.pillH()-p.fieldH())/2, w-sw-8*p.sc())
				p.pill("Ίδιος με «Κλείδωμα»", 0, btnState{}, x+w-sw, y)
				y += p.pillH() + p.gap()
				_, y = p.check("Διαγραφή των ξεκλείδωτων πρωτοτύπων αφού επαληθευτεί το κλείδωμα", true, x, y, w)
				y += p.gap()
				return p.pills([]pl{{"Κλείδωμα επιλεγμένων", rolePrimary}, {"🔓 Κλείδωμα με τον κωδικό της συνεδρίας", 0}}, x, y, w, false)
			}) + 16*p.sc()
			return p.card(y, func(x, y, w float64) float64 {
				y = p.sec("Οριστική διαγραφή", x, y, w) + p.gap()
				mw := p.b.tw(dfBody, "Μέθοδος") + 8*p.sc()
				p.b.text("Μέθοδος", dfBody, uiMuted, x, y+(p.fieldH()-p.b.lh(dfBody))/2, mw, alignLeft)
				y = p.combo("DoD 5220.22-M (7 περάσματα)", x+mw, y, w-mw) + p.gap()
				_, y = p.check("Πλήρης επαλήθευση (διπλάσιος χρόνος)", false, x, y, w)
				y += p.gap()
				y = p.muted("Γράφεται από πάνω σε αυτόν τον δίσκο. Αντίγραφα αλλού (Προηγούμενες εκδόσεις, OneDrive, αντίγραφα ασφαλείας, SSD) τα περιορίζει ο «Βαθύς καθαρισμός».", x, y, w, 3) + 12*p.sc()
				var titles, ctas []string
				for _, a := range wipeActions {
					titles, ctas = append(titles, a.title), append(ctas, a.cta)
				}
				cols := gridCols(w, 10*p.sc(), actionNeed(titles, ctas, p.sc(), p.b.fs, p.b.m), 3)
				cardW := (w - float64(cols-1)*10*p.sc()) / float64(cols)
				for r0 := 0; r0 < len(wipeActions); r0 += cols {
					hmax := 0.0
					for i := r0; i < r0+cols && i < len(wipeActions); i++ {
						a := wipeActions[i]
						_, h := ownSize(a.title, ownSpec{Role: roleAction, Icon: a.icon, Tone: a.tone, Desc: a.sub, CTA: a.cta}, cardW, p.sc(), p.b.fs, p.b.m)
						hmax = math.Max(hmax, h)
					}
					for i := r0; i < r0+cols && i < len(wipeActions); i++ {
						a := wipeActions[i]
						st := btnState{Hover: i == 1}
						p.embed(ownScene(a.title, ownSpec{Role: roleAction, Icon: a.icon, Tone: a.tone, Desc: a.sub, CTA: a.cta}, st, int(cardW), int(hmax), p.sc(), p.b.fs, p.b.m), x+float64(i-r0)*(cardW+10*p.sc()), y)
					}
					y += hmax + 10*p.sc()
				}
				return y - 10*p.sc()
			})
		}},
		{"bin", tpBin, nil, func(p *mockPage, y float64) float64 {
			return p.card(y, func(x, y, w float64) float64 {
				bw, _ := ownSize("Ανανέωση", ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				p.field("Αναζήτηση (όνομα ή αρχικός φάκελος)", "", x, y, w-bw-8*p.sc())
				p.pill("Ανανέωση", 0, btnState{}, x+w-bw, y+(p.fieldH()-p.pillH())/2)
				y += math.Max(p.fieldH(), p.pillH()) + p.gap()
				y += p.b.text("37 στοιχεία · 1,9 GB στον Κάδο του C: και του E:", dfBody, uiMuted, x, y, w, alignLeft) + p.gap()
				y = p.table([]string{"Όνομα", "Αρχικός φάκελος", "Μέγεθος", "Διαγράφηκε", "Τύπος"}, []float64{210, 230, 80, 115, 150}, [][]string{
					{"Παλιό βιογραφικό.docx", `C:\Users\Μαρία\Desktop`, "52 KB", "21/11 16:02", "Έγγραφο Word"},
					{"IMG_20241005_1121.jpg", `C:\Users\Μαρία\Pictures`, "3,4 MB", "20/11 22:41", "Εικόνα JPEG"},
					{"Λογαριασμός ΔΕΗ.pdf", `C:\Users\Μαρία\Downloads`, "180 KB", "19/11 09:13", "Έγγραφο PDF"},
					{"Εργασία 2023", `E:\Σχολή`, "412 MB", "15/11 18:55", "Φάκελος"},
				}, x, y, w, 170*p.sc()) + p.gap()
				y = p.muted("Λογαριασμός ΔΕΗ.pdf · 180 KB · από Downloads · διαγράφηκε 19/11/2026 09:13", x, y, w, 2) + p.gap()
				y = p.pills([]pl{{"Προεπισκόπηση", 0}, {"Επαναφορά", 0}, {"Επαναφορά σε…", 0}, {"Οριστική διαγραφή…", roleDanger}}, x, y, w, false) + p.gap()
				y = p.pills([]pl{{"Οριστικό άδειασμα (Gutmann 35)…", roleDanger}}, x, y, w, true) + p.gap()
				y = p.sec("Ρυθμίσεις του Κάδου", x, y, w) + p.gap()
				kw := 240 * p.sc()
				p.b.text("Μέθοδος για τον Κάδο", dfBody, uiMuted, x, y+(p.fieldH()-p.b.lh(dfBody))/2, kw, alignLeft)
				y = p.combo("Gutmann (35 περάσματα)", x+kw, y, w-kw) + p.gap()
				p.b.text("Άδειασμα κάδου αυτόματα με Zzip", dfBody, uiMuted, x, y+(p.fieldH()-p.b.lh(dfBody))/2, kw, alignLeft)
				y = p.combo("Ό,τι είναι πάνω από 30 ημέρες", x+kw, y, w-kw) + p.gap()
				_, y = p.check("«Οριστικό άδειασμα με Zzip (Gutmann 35)» στο δεξί κλικ του Κάδου ανακύκλωσης", true, x, y, w)
				return y
			})
		}},
		{"empty-states", tpLF, nil, func(p *mockPage, y float64) float64 {
			for _, e := range []struct {
				icon        int
				t, s, label string
			}{
				{iconFolder, "Δεν υπάρχει κλειδωμένος φάκελος ακόμα", "Κλείδωσε τις Εικόνες, τις Λήψεις ή όποιον φάκελο θέλεις: ανοίγουν μόνο εδώ, με τη συνεδρία.", "Προσθήκη φακέλου…"},
				{iconSearch, "Δεν βρέθηκαν αρχεία .zzip", "Κανένα κλειδωμένο αρχείο στους φακέλους που κοιτάζει η σάρωση. Πρόσθεσε κι άλλον φάκελο ή δίσκο.", "Πρόσθεσε φάκελο / δίσκο…"},
				{iconTrash, "Ο Κάδος είναι άδειος", "Ό,τι σβήνεις με το Delete έρχεται εδώ. Από εδώ το σβήνεις οριστικά ή το επαναφέρεις.", "Ανανέωση"},
			} {
				y = p.card(y, func(x, y, w float64) float64 {
					s := uiEmptyScene(e.icon, e.t, e.s, int(w), uiCard, p.sc(), p.b.fs, p.b.m)
					p.embed(s, x, y+16*p.sc())
					y += float64(s.H) + 16*p.sc() + 12*p.sc()
					bw, _ := ownSize(e.label, ownSpec{Role: rolePrimary, Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
					p.pill(e.label, rolePrimary, btnState{}, x+(w-bw)/2, y)
					return y + p.pillH() + 16*p.sc()
				}) + 16*p.sc()
			}
			return y - 16*p.sc()
		}},
	}
}

// ---- the window ----

// sidebar draws Zzip's sidebar (the real renderers, the texts in the same fonts).
func sidebar(b *uiB, h float64, selRow int) {
	sc := b.sc
	const navRow = 46.0
	hdr := renderHeader(230, 76, lockState{t: 1.2}, sc)
	nav := renderNav(230, int(navRow*float64(len(tNavOrder))), len(tNavOrder), navRow, float64(selRow), -1, 0, iconsOf(), sc)
	foot := renderSideFooter(230, footerHeight, true, false, -1, 0, sc)
	b.op(func(c *canvas) {
		c.roundRect(0, 0, 230, h, 0, uni(cSide))
		draw.Draw(c.img, hdr.img.Bounds().Add(image.Pt(0, 8)), hdr.img, image.Point{}, draw.Src)
		draw.Draw(c.img, nav.img.Bounds().Add(image.Pt(0, 98)), nav.img, image.Point{}, draw.Src)
		draw.Draw(c.img, foot.img.Bounds().Add(image.Pt(0, int(h)-8-footerHeight)), foot.img, image.Point{}, draw.Src)
	})
	pt := func(p float64) float64 { return p * 96 / 72 }
	b.s.texts = append(b.s.texts, dashText{S: appName, F: dfTitle, Px: pt(20), Col: uiWhite, R: frect{72, 8 + (76-b.m.lineH(dfTitle, pt(20)))/2, 150, b.m.lineH(dfTitle, pt(20))}})
	seg := pt(11)
	for i, pg := range tNavOrder {
		sel := clamp01(1 - math.Abs(float64(selRow-i)))
		col := mix(cSideText, uiWhite, sel)
		b.s.texts = append(b.s.texts, dashText{S: plainLabel(pageNames[pg]), F: dfSemi, Px: seg, Col: col, R: frect{58, 98 + float64(i)*navRow + (navRow-b.m.lineH(dfSemi, seg))/2, 230 - 64, b.m.lineH(dfSemi, seg)}})
	}
	fy := h - 8 - footerHeight
	L := footerLayout(230, sc)
	green := rgb(0x86, 0xEF, 0xAC)
	_ = green
	add := func(s string, f dashFont, px float64, col color.RGBA, r frect, al int) {
		b.s.texts = append(b.s.texts, dashText{S: s, F: f, Px: px, Col: col, R: frect{r.x, fy + r.y + (r.h-b.m.lineH(f, px))/2, r.w, b.m.lineH(f, px)}, Align: al})
	}
	r := L[footSession]
	add("Συνεδρία ενεργή", dfSemi, seg, cSideText, frect{r.x + 40, r.y, r.w - 44, r.h / 2}, alignLeft)
	add("λήγει σε 27′ · 3 αρχεία", dfBody, pt(9), mix(cSideText, cSide, 0.2), frect{r.x + 40, r.y + r.h/2 - 2, r.w - 44, r.h / 2}, alignLeft)
	r = L[footSettings]
	add("Ρυθμίσεις", dfSemi, seg, cSideText, frect{r.x + 40, r.y, r.w - 44, r.h}, alignLeft)
	for k, t := range map[int]string{footSmaller: "A−", footReset: "A", footBigger: "A+"} {
		add(t, dfSemi, seg, uiWhite, L[k], alignCenter)
	}
	r = L[footAbout]
	add("Σχετικά · έκδοση "+appVersion, dfBody, pt(9), mix(cSideText, cSide, 0.25), frect{r.x + 26, r.y, r.w - 28, r.h}, alignLeft)
}

func iconsOf() []int {
	out := make([]int, len(tNavOrder))
	for i, p := range tNavOrder {
		out[i] = tNavIcons[p]
	}
	return out
}

func navRowFor(page int) int {
	switch page {
	case tpMyFiles, tpLF:
		page = 1
	case tpBin, tpBackup:
		page = 3
	}
	for i, p := range tNavOrder {
		if p == page {
			return i
		}
	}
	return -1
}

// header lays the page header like headerRow/headerFit: the pills on the right, or
// under the title when they do not fit.
func header(p *mockPage, pm pageMock, y float64) float64 {
	sc, fs, m := p.sc(), p.b.fs, p.b.m
	actsW := 0.0
	for _, a := range pm.acts {
		w, _ := ownSize(a.s, ownSpec{Role: a.role, Icon: -1}, 0, sc, fs, m)
		actsW += w + 8*sc
	}
	need := p.b.tw(dfTitle, plainLabel(pageNames[pm.page])) + 160*sc + actsW
	if headerMode(int(p.w), int(need), int(actsW), 0) == 1 {
		hs := uiHeaderScene(plainLabel(pageNames[pm.page]), pageSubs[pm.page], previewNow, int(p.w-actsW-8*sc), sc, fs, m)
		p.embed(hs, p.x, y)
		if actsW > 0 {
			p.pills(pm.acts, p.x+p.w-actsW, y, actsW, true)
		}
		return y + math.Max(float64(hs.H), p.pillH())
	}
	hs := uiHeaderScene(plainLabel(pageNames[pm.page]), pageSubs[pm.page], previewNow, int(p.w), sc, fs, m)
	p.embed(hs, p.x, y)
	return p.pills(pm.acts, p.x, y+float64(hs.H)+8*sc, p.w, false)
}

// screen renders the whole window: sidebar, header, the page, the status line.
func screen(pm pageMock, W int, fs float64, m *textMeasure) *uiScene {
	const minH = 800
	build := func(H float64) (*uiB, float64) {
		b := newUIB(W, uiPage, 1, fs, m)
		p := &mockPage{b: b, x: 230 + 22, w: float64(W) - 230 - 44}
		y := header(p, pm, 22) + 10
		y = pm.build(p, y) + 14
		y += b.text("Έτοιμο.", dfBody, uiMuted, p.x, y, 400, alignLeft) + 12
		h := math.Max(minH, y)
		if H > 0 {
			sidebar(b, H, navRowFor(pm.page))
			b.under(0) // the sidebar's bitmap under everything (its texts stay)
		}
		return b, h
	}
	_, h := build(0)
	b, _ := build(h)
	return b.done(h)
}

// pageOnly renders the page column alone at width w (the minimum window: 586).
func pageOnly(pm pageMock, w int, fs float64, m *textMeasure) *uiScene {
	b := newUIB(w+32, uiPage, 1, fs, m)
	p := &mockPage{b: b, x: 16, w: float64(w)}
	y := header(p, pm, 16) + 10
	y = pm.build(p, y) + 16
	return b.done(y)
}

func renderScene(t *testing.T, s *uiScene, m *textMeasure, path string) {
	img := s.render().img
	drawTexts(img, s.texts, m, 0, 0)
	savePNG(t, img, path)
}

func TestPreviewPages(t *testing.T) {
	m := newTextMeasure()
	for _, pm := range pages() {
		renderScene(t, screen(pm, 1100, 1, m), m, "/tmp/screen-"+pm.name+".png")
		renderScene(t, pageOnly(pm, 586, 1, m), m, "/tmp/page-"+pm.name+".png")
		renderScene(t, pageOnly(pm, 586, 1.75, m), m, "/tmp/page-"+pm.name+"-175.png")
	}
}

// TestPagesFit: the page mocks (the restyled layouts) keep every text inside the page
// at the minimum width and at A+, and no two texts are drawn over each other (the
// 175 % overlap of the browser autofill row, r45).
func TestPagesFit(t *testing.T) {
	m := newTextMeasure()
	for _, pm := range pages() {
		for _, fs := range []float64{1, 1.3, 1.75} {
			what := fmt.Sprintf("%s fs=%.2f", pm.name, fs)
			s := pageOnly(pm, 586, fs, m)
			sceneFits(t, what, s, m)
			textsApart(t, what, s, m)
		}
	}
}

// textsApart: the drawn extent of every text (its width, placed by its alignment in its
// box) overlaps no other.
func textsApart(t *testing.T, what string, s *uiScene, m *textMeasure) {
	t.Helper()
	ext := make([]frect, len(s.texts))
	for i, tx := range s.texts {
		w := math.Min(m.width(tx.F, tx.Px, tx.S), tx.R.w)
		x := tx.R.x
		switch tx.Align {
		case alignCenter:
			x += (tx.R.w - w) / 2
		case alignRight:
			x += tx.R.w - w
		}
		ext[i] = frect{x, tx.R.y, w, tx.R.h}
	}
	for i := range ext {
		for j := i + 1; j < len(ext); j++ {
			a, b := ext[i], ext[j]
			if a.x+1 < b.x+b.w && b.x+1 < a.x+a.w && a.y+1 < b.y+b.h && b.y+1 < a.y+a.h {
				t.Errorf("%s: %q and %q overlap", what, s.texts[i].S, s.texts[j].S)
			}
		}
	}
}

var _ = strings.TrimSpace

// ---- dialogs and viewers ----

// window renders a window with a Windows 11 title bar around content built by f.
func window(title string, W int, fs float64, m *textMeasure, body color.RGBA, f func(p *mockPage, y float64) float64) *uiScene {
	build := func(H float64) (*uiB, float64) {
		b := newUIB(W, body, 1, fs, m)
		if H > 0 {
			b.op(func(c *canvas) {
				c.roundRect(0, 0, float64(W), H, 8, uni(rgb(0xBD, 0xBD, 0xC6)))
				c.roundRect(1, 1, float64(W)-2, H-2, 7, uni(body))
				c.roundRect(1, 1, float64(W)-2, 32, 7, uni(uiWhite))
				c.roundRect(1, 25, float64(W)-2, 8, 0, uni(uiWhite))
				c.roundRect(1, 33, float64(W)-2, 1, 0, uni(rgb(0xE5, 0xE5, 0xEA)))
			})
			b.text(title, dfBody, uiInk, 14, 1+(32-b.lh(dfBody))/2, float64(W)-80, alignLeft)
			b.text("×", dfBody, uiInk, float64(W)-40, 1+(32-b.lh(dfBody))/2, 26, alignCenter)
		}
		p := &mockPage{b: b, x: 16, w: float64(W) - 32}
		y := f(p, 34+16) + 16
		return b, y
	}
	_, h := build(0)
	b, _ := build(h)
	return b.done(h)
}

func TestPreviewDialogs(t *testing.T) {
	m := newTextMeasure()
	// «Συνεδρία εργασίας» (the password prompt)
	s := window("Zzip — Συνεδρία εργασίας", 600, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		y = p.card(y, func(x, y, w float64) float64 {
			h := uiHeroScene(sessionHero(false, "Γράψε τον κωδικό σου μία φορά", "Όσο είναι ανοιχτό το Zzip, όλα τα αρχεία .zzip με αυτόν τον κωδικό ανοίγουν χωρίς να τον ξαναγράψεις: διπλό κλικ, «Τα αρχεία μου», Word/Excel/PDF."), int(w), 1, 1, m)
			p.embed(h, x, y)
			y += float64(h.H) + p.gap()
			cw := p.b.tw(dfBody, "Εμφάνιση") + 34
			p.field("Ο κωδικός σου", "", x, y, w-cw-8)
			p.check("Εμφάνιση", false, x+w-cw+8, y+(p.fieldH()-p.b.lh(dfBody))/2, cw)
			return y + p.fieldH()
		}) + 12
		y = p.muted("Η συνεδρία τελειώνει με το «Κλείδωμα όλων», τον Πανικό, το Win+L ή μετά από 30′ αδράνειας. Ο κωδικός μένει μόνο στη μνήμη.", p.x, y, p.w, 3) + 12
		ow, _ := ownSize("Όχι τώρα", ownSpec{Icon: -1}, 0, 1, 1, m)
		p.pills([]pl{{"Έναρξη συνεδρίας", rolePrimary}, {"Τα αρχεία μου…", 0}}, p.x, y, p.w-ow, false)
		p.pill("Όχι τώρα", 0, btnState{}, p.x+p.w-ow, y)
		return y + p.pillH()
	})
	renderScene(t, s, m, "/tmp/screen-session.png")

	// the shred confirmation
	s = window("Zzip — οριστική διαγραφή", 720, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		y = p.card(y, func(x, y, w float64) float64 {
			h := uiHeroScene(heroSpec{Icon: iconTrash, Tone: toneDanger, Label: "Οριστική διαγραφή", Title: "Να σβηστούν οριστικά 3 αρχεία;", Chip: "Δεν αναιρείται"}, int(w), 1, 1, m)
			p.embed(h, x, y)
			y += float64(h.H) + p.gap()
			y = p.sec("Τι σβήνεται", x, y, w) + p.gap()
			y = p.list([]string{`• C:\Users\Μαρία\Desktop\Βιογραφικό παλιό.docx`, `• C:\Users\Μαρία\Downloads\Εκκαθαριστικό 2025.pdf`, `• C:\Users\Μαρία\Pictures\Ταυτότητα.jpg`}, -1, x, y, w, 110) + p.gap()
			y = p.sec("Τι πρέπει να ξέρεις", x, y, w) + p.gap()
			return p.list([]string{"Μέθοδος: DoD 5220.22-M (7 περάσματα), επαλήθευση με δείγματα.", "Αντίγραφα αλλού (OneDrive, Προηγούμενες εκδόσεις) δεν τα φτάνει.", "Για αυτά: «Βαθύς καθαρισμός» στην καρτέλα «Έλεγχος & διαγραφή»."}, -1, x, y, w, 90)
		}) + 12
		return p.pills([]pl{{"Οριστική διαγραφή", roleDanger}, {"Άκυρο", rolePrimary}}, p.x, y, p.w, true)
	})
	renderScene(t, s, m, "/tmp/screen-confirm.png")

	// the lock confirmation of «Έλεγχος» (askLockFiles): every full path, «Άκυρο» default
	paths := []string{`C:\Users\Μαρία\Downloads\Εκκαθαριστικό 2025.pdf`, `C:\Users\Μαρία\OneDrive\Βιογραφικό.docx`, "C:\\Users\\Μαρία\\Desktop\\τιμολόγιο\u202Efdp.exe"}
	s = window("Zzip — κλείδωμα αρχείων", 720, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		y = p.card(y, func(x, y, w float64) float64 {
			h := uiHeroScene(heroSpec{Icon: iconLock, Tone: toneWarn, Label: "Κλείδωμα αρχείων", Title: lockAskTitle(len(paths)), Chip: lockAskChip(true)}, int(w), 1, 1, m)
			p.embed(h, x, y)
			y += float64(h.H) + p.gap()
			y = p.sec("Τι κλειδώνεται", x, y, w) + p.gap()
			var rows []string
			for _, it := range lockAskItems(paths) {
				rows = append(rows, "• "+it)
			}
			y = p.list(rows, -1, x, y, w, 110) + p.gap()
			y = p.sec("Τι πρέπει να ξέρεις", x, y, w) + p.gap()
			return p.list(strings.Split(lockAskDetails(1, true), "\n\n"), -1, x, y, w, 120)
		}) + 12
		return p.pills([]pl{{"Κλείδωμα", roleDanger}, {"Άκυρο", rolePrimary}}, p.x, y, p.w, true)
	})
	renderScene(t, s, m, "/tmp/screen-lockconfirm.png")

	// «Ξεκλείδωτο υπόλοιπο» (chromeLeftoverChoice): «Αργότερα» is the default
	s = window("Ξεκλείδωτο υπόλοιπο του Chrome", 560, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		y = p.muted("Το προφίλ του Chrome έμεινε ΞΕΚΛΕΙΔΩΤΟ στον δίσκο (π.χ. από διακοπή ρεύματος ή κόλλημα).", p.x, y, p.w, 3) + 12
		y = p.muted("«Κλείδωμα ξανά»: κρατά και τις αλλαγές, αλλά θέλει τον κωδικό.", p.x, y, p.w, 3) + 12
		y = p.muted("«Σβήσε το ξεκλείδωτο υπόλοιπο»: σβήνεται οριστικά (7 περάσματα), χωρίς κωδικό. Ό,τι άλλαξε από το τελευταίο κλείδωμα (νέο ιστορικό, κωδικοί, συνδέσεις) ΧΑΝΕΤΑΙ· το κλειδωμένο προφίλ μένει όπως ήταν.", p.x, y, p.w, 4) + 12
		y = p.muted("«Αργότερα»: δεν αλλάζει τίποτα· θα ξαναρωτηθείς.", p.x, y, p.w, 2) + 12
		return p.pills([]pl{{"Κλείδωμα ξανά (κωδικός συνεδρίας)", 0}, {"Σβήσε το ξεκλείδωτο υπόλοιπο του browser…", roleDanger}, {"Αργότερα", rolePrimary}}, p.x, y, p.w, false)
	})
	renderScene(t, s, m, "/tmp/screen-leftover.png")

	// «Κλειδώνω όλα… (N)»
	s = window(appName, 460, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		return p.card(y, func(x, y, w float64) float64 {
			b := newUIB(48, uiCard, 1, 1, m)
			b.iconTile(iconLock, 22, 22, 44, toneGrey, true)
			p.embed(b.done(44), x, y)
			tx, tw := x+64, w-64
			yy := p.sec("Συνεδρία · κλείδωμα", tx, y, tw) + 4
			yy += p.b.text("Κλειδώνω όλα… (7)", dfSemi, uiInk, tx, yy, tw, alignLeft) + 4
			return p.muted("Χωρίς ερωτήσεις: ό,τι δεν κλειδώσει τώρα θα σου το δείξει το Zzip την επόμενη φορά.", tx, yy, tw, 3)
		})
	})
	renderScene(t, s, m, "/tmp/screen-lockall.png")

	// Settings
	s = window("Zzip — επιλογές έναρξης", 640, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		chk := func(x, y, w float64, items ...struct {
			s  string
			on bool
		}) float64 {
			for i, it := range items {
				if i > 0 {
					y += 6
				}
				_, y = p.check(it.s, it.on, x, y, w)
			}
			return y
		}
		type c = struct {
			s  string
			on bool
		}
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Όταν ξεκινάει το Zzip", x, y, w) + p.gap()
			y = chk(x, y, w, c{"Έλεγχος στην αρχή για έγγραφα χωρίς κρυπτογράφηση", true}, c{"Εκκίνηση μαζί με τα Windows (στην περιοχή ειδοποιήσεων)", false}, c{"Ελαχιστοποίηση στην περιοχή ειδοποιήσεων: το ✕ κρύβει το Zzip", false}) + 6
			return p.muted("Χωρίς αυτό (προεπιλογή), το κλείσιμο του παραθύρου κλειδώνει τα πάντα χωρίς ερωτήσεις και κλείνει το Zzip.", x+23, y, w-23, 3)
		}) + 16
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Αρχεία και δεξί κλικ", x, y, w) + p.gap()
			return chk(x, y, w, c{"Τα αρχεία .zzip ανοίγουν με διπλό κλικ στο Zzip", true}, c{"Δεξί κλικ → «Κλείδωμα με Zzip» και «Οριστική διαγραφή (Zzip)»", true}, c{"Όλα τα νέα αρχεία με κωδικό σε μορφή κρυφής θυρίδας", false})
		}) + 16
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Ασφάλεια και ενημερώσεις", x, y, w) + p.gap()
			return chk(x, y, w, c{"Κουμπί πανικού Ctrl+Alt+Shift+L: κλείνει και κλειδώνει όλα", true}, c{"…και κλειδώνει και τα Windows", true}, c{"Αυτόματες ενημερώσεις (μόνο υπογεγραμμένες)", true}, c{"Καταγραφή δραστηριότητας (μόνο αριθμοί) για την «Επισκόπηση»", true})
		}) + 16
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Συνεδρία εργασίας · ένας κωδικός για όλα", x, y, w) + p.gap()
			_, y = p.check("Συνεδρία: ζήτα τον κωδικό όταν ανοίγει το Zzip", true, x, y, w)
			y += 8
			lw := p.b.tw(dfBody, "Διάρκεια συνεδρίας (προεπιλογή):") + 8
			p.b.text("Διάρκεια συνεδρίας (προεπιλογή):", dfBody, uiInk, x, y+(p.fieldH()-p.b.lh(dfBody))/2, lw, alignLeft)
			y = p.combo("30 λεπτά", x+lw, y, 200) + 8
			return chk(x, y, w, c{"Ρώτα πόσο να κρατήσει η συνεδρία όταν ξεκινά", true}, c{"Κλείδωμα συνεδρίας με Win+L / αναστολή", true}, c{"Κλείδωσε ξανά τα αρχεία που ξεκλείδωσα όταν τελειώνει", true})
		}) + 12
		return p.pills([]pl{{"Αποθήκευση", rolePrimary}, {"Άκυρο", 0}}, p.x, y, p.w, true)
	})
	renderScene(t, s, m, "/tmp/screen-settings.png")

	// the text viewer and the image viewer's toolbar
	s = window(unlockedTitle("Σημειώσεις συνάντησης.txt"), 900, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		lines := []string{"Συνάντηση με λογιστή — 21/11", "", "• Προκαταβολή φόρου: 2 δόσεις (Δεκέμβριος, Ιανουάριος)", "• Τιμολόγια Οκτωβρίου: λείπουν 3 (Vodafone, ΔΕΗ, ενοίκιο)", "• Ε9: καμία αλλαγή", "", "Να στείλω μέχρι Παρασκευή τα αντίγραφα κίνησης λογαριασμού."}
		y = p.list(lines, -1, p.x, y, p.w, 360) + 10
		return p.card(y, func(x, y, w float64) float64 {
			r, _ := p.check("Σταθερό πλάτος", true, x, y+(p.pillH()-p.b.lh(dfBody))/2, w)
			p.b.text("Υπάρχουν αλλαγές που δεν αποθηκεύτηκαν.", dfBody, uiMuted, r+16, y+(p.pillH()-p.b.lh(dfBody))/2, 320, alignLeft)
			return p.pills([]pl{{"Αποθήκευση", rolePrimary}, {"Κλείσιμο", 0}}, x, y, w, true)
		})
	})
	renderScene(t, s, m, "/tmp/screen-viewer-text.png")
	s = window(unlockedTitle("Εικόνα"), 900, 1, m, rgb(0x18, 0x18, 0x1C), func(p *mockPage, y float64) float64 {
		y += 300
		b := p.b
		x0, w0 := 1.0, 898.0
		yy := y
		b.op(func(c *canvas) { c.roundRect(x0, yy, w0, 60, 0, uni(uiCard)) })
		x := 11.0
		for _, g := range []string{"◀", "▶", "−", "+", "⤢", "1:1", "⟲", "⟳", "⛶"} {
			bw, _ := ownSize(g, ownSpec{Icon: -1}, 0, 1, 1, m)
			bw = math.Min(bw, 50)
			p.embed(ownScene(g, ownSpec{Icon: -1}, btnState{Hover: g == "+"}, int(bw), int(p.pillH()), 1, 1, m), x, y+8)
			x += bw + 6
		}
		b.text("IMG_2041.jpg · 3 από 128 · 4032×3024 · 100 %", dfBody, uiMuted, x+8, y+8+(p.pillH()-b.lh(dfBody))/2, 300, alignLeft)
		p.pills([]pl{{"Κλείσιμο", 0}}, 600, y+8, 290, true)
		return y + 60
	})
	renderScene(t, s, m, "/tmp/screen-viewer-image.png")
}
