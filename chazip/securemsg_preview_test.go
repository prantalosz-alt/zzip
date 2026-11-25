package main

// Previews of «Ασφαλές μήνυμα» (securemsgui_windows.go), drawn like the other
// /tmp/screen-*.png: the composer in both modes, «Άνοιγμα απάντησης» and the viewer.

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"chazip/core"
)

// radio: a Windows 11 radio button; returns its right edge.
func (p *mockPage) radio(label string, on bool, x, y float64) float64 {
	sc := p.sc()
	bs := math.Round(16 * sc)
	lh := p.b.lh(dfBody)
	by := y + (lh-bs)/2
	p.b.op(func(c *canvas) {
		if on {
			c.roundRect(x, by, bs, bs, bs/2, uni(nAccent))
			c.roundRect(x+bs/2-3.5*sc, by+bs/2-3.5*sc, 7*sc, 7*sc, 3.5*sc, uni(uiWhite))
		} else {
			c.roundRect(x, by, bs, bs, bs/2, uni(nBottom))
			c.roundRect(x+sc, by+sc, bs-2*sc, bs-2*sc, bs/2-sc, uni(uiWhite))
		}
	})
	tw := p.b.tw(dfBody, label) + 2
	p.b.text(label, dfBody, uiInk, x+bs+8*sc, y, tw, alignLeft)
	return x + bs + 8*sc + tw
}

// fieldPills: a text field with pills on its right.
func (p *mockPage) fieldPills(val string, pills []pl, x, y, w float64) float64 {
	tot := 0.0
	for _, it := range pills {
		bw, _ := ownSize(it.s, ownSpec{Role: it.role, Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
		tot += bw + 8*p.sc()
	}
	p.field("", val, x, y, w-tot)
	cx := x + w - tot + 8*p.sc()
	for _, it := range pills {
		cx += p.pill(it.s, it.role, btnState{}, cx, y+(p.fieldH()-p.pillH())/2) + 8*p.sc()
	}
	return y + math.Max(p.fieldH(), p.pillH())
}

// The composer scene's message: one 412 KB attachment.
const (
	previewSubject = "Συμβόλαιο ενοικίου και ΑΦΜ"
	previewAttSize = int64(412 << 10)
)

var previewBody = []string{"Γεια σου Μαρία,", "", "σου στέλνω το συμβόλαιο και τον ΑΦΜ που ζήτησες. Ο IBAN για την", "προκαταβολή είναι στη δεύτερη σελίδα.", "", "Γιάννης"}

func composerScene(m *textMeasure, modeA bool, fs float64) *uiScene {
	return window(msgWinTitle, 760, fs, m, uiPage, func(p *mockPage, y float64) float64 {
		gap := p.gap()
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Ο παραλήπτης", x, y, w) + gap
			r := p.radio(msgModeBText, !modeA, x, y)
			p.radio(msgModeAText, modeA, r+18*p.sc(), y)
			y += p.b.lh(dfBody) + gap
			if modeA {
				y = p.b.text("Για (μία ή περισσότερες επαφές· Ctrl+κλικ):", dfBody, uiInk, x, y, w, alignLeft) + y + 4
				y = p.list([]string{"Μαρία Παπαδάκη · 7F3A-19C2 · επαληθευμένη", "Λογιστήριο Κ. Νικολάου · 22B8-04DE · επαληθευμένη", "Νίκος · 9A01-77F3"}, 0, x, y, w, 84*p.sc()) + 6
				return p.muted("Το ανοίγουν μόνο αυτές οι επαφές (κι εσύ), στο Zzip, και βλέπουν ότι το έγραψες εσύ. Χωρίς κωδικό.", x, y, w, 2)
			}
			y = p.fieldPills("velvet-unwind-saffron-lagoon-thicket-bonfire", []pl{{"Νέος", 0}, {msgCopyPw, roleSecondary}}, x, y, w) + 6
			y = y + p.b.lines(msgPwHint, dfBody, rgb(0xB4, 0x23, 0x18), x, y, w, 2, alignLeft) + 6
			_, y = p.check(msgOwnPwText, false, x, y, w)
			y += 4
			y = p.muted(msgOwnPwPhone, x, y, w, 2) + 6
			return p.muted(msgPassInfo(), x, y, w, 2)
		}) + 12
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Θέμα · κλειδώνεται κι αυτό", x, y, w) + gap
			y = p.field("", previewSubject, x, y, w) + gap
			y = p.sec("Μήνυμα", x, y, w) + gap
			return p.list(previewBody, -1, x, y, w, 150*p.sc())
		}) + 12
		y = p.card(y, func(x, y, w float64) float64 {
			bw := 0.0
			for _, s := range []string{"+ Συνημμένα", "Αφαίρεση"} {
				b, _ := ownSize(s, ownSpec{Icon: -1}, 0, p.sc(), p.b.fs, p.b.m)
				bw += b + 8*p.sc()
			}
			p.sec("Συνημμένα", x, y+(p.pillH()-p.b.lh(dfBody))/2, w-bw)
			y = p.pills([]pl{{"+ Συνημμένα", 0}, {"Αφαίρεση", 0}}, x, y, w, true) + gap
			y = p.list([]string{"Συμβόλαιο ενοικίου.pdf   ·   " + sizeGR(previewAttSize)}, -1, x, y, w, 40*p.sc()) + 6
			return p.muted(msgFilesInfo(1, previewAttSize), x, y, w, 3)
		}) + 12
		y = p.card(y, func(x, y, w float64) float64 {
			y = p.sec("Αποστολή", x, y, w) + gap
			lw := p.b.tw(dfBody, "Λήξη:") + 8
			p.b.text("Λήξη:", dfBody, uiInk, x, y+(p.fieldH()-p.b.lh(dfBody))/2, lw, alignLeft)
			p.combo("24 ώρες", x+lw, y, 150)
			p.check("Μία ανάγνωση", !modeA, x+lw+166, y+(p.fieldH()-p.b.lh(dfBody))/2, 200)
			y += p.fieldH() + 6
			// the same routing as the composer, for the scene's subject, text and attachment
			server, linkFiles, why := msgPlan(modeA, 1, previewAttSize, len(previewSubject), len(strings.Join(previewBody, "\r\n")))
			y = p.muted(msgRouteNote(modeA, server, linkFiles, why), x, y, w, 3) + 6
			lw = p.b.tw(dfBody, "Link:") + 8
			p.b.text("Link:", dfBody, uiInk, x, y+(p.fieldH()-p.b.lh(dfBody))/2, lw, alignLeft)
			val := core.MsgPageURL + "#s1.Qm9uZmlyZV9sYWdv"
			if modeA {
				val = ""
			}
			return p.field("θα εμφανιστεί εδώ μετά την αντιγραφή", val, x+lw, y, w-lw)
		}) + 10
		status := "Αντιγράφηκε: επικόλλησέ το στο email (Ctrl+V). Το πρόχειρο καθαρίζει σε 10 λεπτά. Τον κωδικό στείλ' τον από άλλο κανάλι."
		if modeA {
			status = "Συντόμευση: Ctrl + Alt + M, από οποιοδήποτε πρόγραμμα."
		}
		y = p.muted(status, p.x, y, p.w, 2) + 10
		lp := p.pills([]pl{{msgOpenReply, 0}, {"Ρυθμίσεις…", 0}}, p.x, y, p.w/2, false)
		p.pills([]pl{{msgCopyEmail, rolePrimary}, {"Κλείσιμο", 0}}, p.x, y, p.w, true)
		return lp
	})
}

func TestPreviewSecureMsg(t *testing.T) {
	m := newTextMeasure()
	renderScene(t, composerScene(m, false, 1), m, "/tmp/screen-securemsg.png")
	renderScene(t, composerScene(m, true, 1), m, "/tmp/screen-securemsg-contacts.png")
	renderScene(t, composerScene(m, false, 1.3), m, "/tmp/screen-securemsg-130.png")
	s := window("Άνοιγμα απάντησης ή κλειδωμένου μηνύματος", 640, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		y = p.muted("Επικόλλησε το link της απάντησης (…/m/#m1.… ή …/m/#s1.…), ολόκληρο το email ή ένα κλειδωμένο μήνυμα Zzip:", p.x, y, p.w, 2) + 8
		y = p.list([]string{"> 🔒 Σου απάντησα κλειδωμένα με το Zzip. Άνοιξέ το εδώ:", "> https://prantalosz-alt.github.io/zzip-send/m/#m1.WlpNU0cBAQEAAg", "> AAAwEAAAAAAAAH3kq1Vd0r6s0e7FbM1n4QWJx…", "> (με τον ίδιο κωδικό)"}, -1, p.x, y, p.w, 140) + 8
		y = p.field("Κωδικός (μόνο αν δεν είναι μήνυμα αυτής της συνεδρίας)", "", p.x, y, p.w) + 8
		y = p.muted("Σε αυτή τη συνεδρία θυμάμαι τους κωδικούς 2 μηνυμάτων: οι απαντήσεις τους ανοίγουν χωρίς κωδικό.", p.x, y, p.w, 2) + 10
		return p.pills([]pl{{"Άνοιγμα", rolePrimary}, {"Άκυρο", 0}}, p.x, y, p.w, true)
	})
	renderScene(t, s, m, "/tmp/screen-securemsg-reply.png")
	s = window(unlockedTitle("Re: Συμβόλαιο ενοικίου και ΑΦΜ"), 760, 1, m, uiPage, func(p *mockPage, y float64) float64 {
		y += p.b.text("Re: Συμβόλαιο ενοικίου και ΑΦΜ", dfSemi, uiInk, p.x, y, p.w, alignLeft) + 4
		y = p.muted("Απάντηση με κωδικό · στο «Συμβόλαιο ενοικίου και ΑΦΜ» · 23/11/2026 09:14", p.x, y, p.w, 1) + 8
		y = p.list([]string{"Ευχαριστώ! Τα πήρα.", "Θα σε πάρω τηλέφωνο αύριο για την υπογραφή.", "", "Μαρία"}, -1, p.x, y, p.w, 200) + 10
		lp := p.pills([]pl{{"Απάντηση κλειδωμένα…", 0}}, p.x, y, p.w/2, false)
		p.pills([]pl{{"Κλείσιμο", 0}}, p.x, y, p.w, true)
		return lp
	})
	renderScene(t, s, m, "/tmp/screen-securemsg-viewer.png")
}

// TestSecureMsgFits: the composer's texts stay inside the window at A+ sizes.
func TestSecureMsgFits(t *testing.T) {
	m := newTextMeasure()
	for _, fs := range []float64{1, 1.3} {
		for _, a := range []bool{false, true} {
			sceneFits(t, fmt.Sprintf("securemsg A=%v fs=%.1f", a, fs), composerScene(m, a, fs), m)
		}
	}
}
