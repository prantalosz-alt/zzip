package core

// The printable recovery kit (A4). The layout is written against pageWriter, so it can
// be drawn by any PDF writer (e.g. the one of the wipe certificate); RecoveryKitPDF is
// a small stand-alone writer that embeds the Go fonts (they include Greek).

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
)

// pageWriter draws on one A4 page in points (595.28 × 841.89), origin at the TOP-left,
// y growing downwards. Text: (x, y) is the start of the baseline. Rect and Image1bit:
// (x, y) is the top-left corner. Fill false = a 0.8 pt outline. bits[row][col], true = black.
type pageWriter interface {
	Text(x, y, size float64, bold bool, s string)
	Mono(x, y, size float64, s string)
	Rect(x, y, w, h float64, fill bool)
	Image1bit(x, y, w, h float64, bits [][]bool)
}

const (
	pageW = 595.28
	pageH = 841.89
)

// KitInfo is everything printed on a kit page.
type KitInfo struct {
	Created  time.Time
	Computer string   // e.g. the computer name
	FP       string   // kit fingerprint (8 hex)
	Groups   []string // the key or share, groups of 4
	QR       [][]bool // QR modules (no quiet zone)
	Stores   []string // what the kit opens, e.g. «Κωδικοί», «Ταυτότητα»
	Share    string   // "" for the whole key, else e.g. «Μερίδιο 1 από 3 · χρειάζονται 2»
	ShareK   int
}

// NewKitInfo describes the kit of rk.
func NewKitInfo(rk RecoveryKey, computer string, stores []string, now time.Time) (KitInfo, error) {
	qr, err := QRMatrix(rk.QRText())
	if err != nil {
		return KitInfo{}, err
	}
	return KitInfo{Created: now, Computer: computer, FP: rk.Fingerprint(), Groups: rk.Groups(), QR: qr, Stores: stores}, nil
}

// NewShareKitInfo describes a paper share (n = number of shares made).
func NewShareKitInfo(s RecoveryShare, n int, computer string, now time.Time) (KitInfo, error) {
	qr, err := QRMatrix(s.QRText())
	if err != nil {
		return KitInfo{}, err
	}
	return KitInfo{Created: now, Computer: computer, FP: s.Fingerprint(), Groups: s.Groups(), QR: qr, Share: s.Label(n), ShareK: int(s.K)}, nil
}

// ---------- text measurement (Go fonts, as embedded) ----------

const (
	fRegular = iota
	fBold
	fMono
)

var (
	kitFontsOnce sync.Once
	kitFonts     [3]*sfnt.Font
	kitFontsErr  error
	kitTTF       = [3][]byte{goregular.TTF, gobold.TTF, gomono.TTF}
)

func loadKitFonts() error {
	kitFontsOnce.Do(func() {
		for i, b := range kitTTF {
			if kitFonts[i], kitFontsErr = sfnt.Parse(b); kitFontsErr != nil {
				return
			}
		}
	})
	return kitFontsErr
}

// glyphs maps s to glyph ids and advances (in 1/1000 em).
func kitGlyphs(fi int, s string) ([]sfnt.GlyphIndex, []float64) {
	f := kitFonts[fi]
	var b sfnt.Buffer
	var gs []sfnt.GlyphIndex
	var ws []float64
	for _, r := range s {
		g, err := f.GlyphIndex(&b, r)
		if err != nil || g == 0 {
			g, _ = f.GlyphIndex(&b, '?')
		}
		adv, _ := f.GlyphAdvance(&b, g, fixed.I(1000), font.HintingNone)
		gs = append(gs, g)
		ws = append(ws, float64(adv)/64)
	}
	return gs, ws
}

func textWidth(bold bool, size float64, s string) float64 {
	if loadKitFonts() != nil {
		return float64(len([]rune(s))) * size * 0.55
	}
	fi := fRegular
	if bold {
		fi = fBold
	}
	_, ws := kitGlyphs(fi, s)
	t := 0.0
	for _, w := range ws {
		t += w
	}
	return t * size / 1000
}

func wrapText(bold bool, size, width float64, s string) []string {
	var lines []string
	cur := ""
	for _, w := range strings.Fields(s) {
		for textWidth(bold, size, w) > width { // a word wider than the line is cut
			rs := []rune(w)
			n := 1
			for n < len(rs) && textWidth(bold, size, string(rs[:n+1])) <= width {
				n++
			}
			if cur != "" {
				lines = append(lines, cur)
				cur = ""
			}
			lines = append(lines, string(rs[:n]))
			w = string(rs[n:])
		}
		if w == "" {
			continue
		}
		try := w
		if cur != "" {
			try = cur + " " + w
		}
		if cur != "" && textWidth(bold, size, try) > width {
			lines = append(lines, cur)
			cur = w
		} else {
			cur = try
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// ---------- layout ----------

// RenderRecoveryKit draws the kit (or a paper share) on one page.
func RenderRecoveryKit(pw pageWriter, kit KitInfo) {
	const left, right = 48.0, pageW - 48
	width := right - left
	isShare := kit.Share != ""
	y := 72.0
	title := msg("Κιτ ανάκτησης Zzip")
	sub := msg("Ανοίγει τα κρυπτογραφημένα σου αν ξεχάσεις τον κύριο κωδικό. Όποιος έχει αυτό το χαρτί, τα ανοίγει κι αυτός.")
	if isShare {
		title = msg("Μερίδιο ανάκτησης Zzip")
		sub = msgf("Ένα κομμάτι του κλειδιού ανάκτησης. Μόνο του δεν ανοίγει τίποτα: χρειάζονται %d μερίδια μαζί.", kit.ShareK)
	}
	pw.Text(left, y, 24, true, title)
	y += 22
	for _, l := range wrapText(false, 10.5, width, sub) {
		pw.Text(left, y, 10.5, false, l)
		y += 14
	}
	y += 2
	pw.Rect(left, y, width, 0.8, true)
	y += 20

	// details
	rows := [][2]string{
		{msg("Ημερομηνία:"), kit.Created.Local().Format("02/01/2006 15:04")},
		{msg("Υπολογιστής:"), kit.Computer},
	}
	if len(kit.Stores) > 0 {
		rows = append(rows, [2]string{msg("Ανοίγει:"), strings.Join(kit.Stores, ", ")})
	}
	if isShare {
		rows = append(rows, [2]string{msg("Μερίδιο:"), kit.Share})
	}
	for _, r := range rows {
		// long values (a long computer name, many stores) wrap; at most 3 lines, so
		// the kit stays on one page
		lines := wrapText(false, 10, width-92, r[1])
		if len(lines) > 3 {
			lines = lines[:3]
			last := []rune(lines[2])
			for len(last) > 0 && textWidth(false, 10, string(last)+"…") > width-92 {
				last = last[:len(last)-1]
			}
			lines[2] = string(last) + "…"
		}
		if len(lines) == 0 {
			lines = []string{""}
		}
		pw.Text(left, y, 10, true, r[0])
		for i, l := range lines {
			if i > 0 {
				y += 13
			}
			pw.Text(left+92, y, 10, false, l)
		}
		y += 16
	}
	pw.Text(left, y, 10, true, msg("Αποτύπωμα κιτ:"))
	pw.Mono(left+92, y, 11, FormatFingerprint(kit.FP))
	pw.Text(left+92+textWidth(false, 11, "0000-00000"), y, 9, false, msg("(το Zzip δείχνει ποιο κιτ ισχύει τώρα)"))
	y += 18

	// the key
	perRow := 7
	if len(kit.Groups) > 14 {
		perRow = 6
	}
	nrows := (len(kit.Groups) + perRow - 1) / perRow
	boxTop := y
	boxH := 30 + float64(nrows)*38
	pw.Rect(left, boxTop, width, boxH, false)
	label := msg("ΚΛΕΙΔΙ ΑΝΑΚΤΗΣΗΣ")
	if isShare {
		label = msg("ΜΕΡΙΔΙΟ ΚΛΕΙΔΙΟΥ ΑΝΑΚΤΗΣΗΣ")
	}
	pw.Text(left+12, boxTop+18, 9, true, label)
	slot := (width - 24) / float64(perRow)
	const monoSize = 19.0
	gw := 4 * 0.6 * monoSize // Go Mono: 600/1000 em per character
	for i, g := range kit.Groups {
		r, c := i/perRow, i%perRow
		x := left + 12 + float64(c)*slot + (slot-gw)/2
		gy := boxTop + 30 + float64(r)*38
		pw.Text(x, gy+6, 7, false, strconv.Itoa(i+1))
		pw.Mono(x, gy+28, monoSize, g)
	}
	y = boxTop + boxH + 22

	// QR + handwritten notes
	qrSize := 150.0
	if len(kit.QR) > 0 {
		pw.Image1bit(left+8, y+8, qrSize-16, qrSize-16, kit.QR)
		pw.Rect(left, y, qrSize, qrSize, false)
	}
	capLines := wrapText(false, 8, qrSize, msg("Αντί να το πληκτρολογήσεις: φωτογραφία του QR → «Ξέχασα τον κωδικό» → «Από εικόνα…»."))
	for i, l := range capLines {
		pw.Text(left, y+qrSize+12+float64(i)*10, 8, false, l)
	}
	nx := left + qrSize + 24
	nw := right - nx
	pw.Text(nx, y+10, 11, true, msg("Σημειώσεις με το χέρι (προαιρετικά)"))
	ny := y + 34
	lineAt := func(lbl string) {
		pw.Text(nx, ny, 10, false, lbl)
		lx := nx + textWidth(false, 10, lbl) + 6
		pw.Rect(lx, ny+2, right-lx, 0.6, true)
		ny += 24
	}
	if !isShare {
		lineAt(msg("Κύριος κωδικός:"))
		for i, l := range wrapText(false, 7.5, nw, msg("Μόνο αν θες. Αν τον γράψεις, το χαρτί ανοίγει τα πάντα χωρίς το κλειδί: φύλαξέ το ακόμα καλύτερα. Το Zzip δεν τυπώνει ποτέ τον κωδικό σου.")) {
			pw.Text(nx, ny-12+float64(i)*9, 7.5, false, l)
		}
		ny += 14
	}
	lineAt(msg("Λογαριασμός / email:"))
	lineAt(msg("Πού είναι τα αρχεία:"))
	lineAt(msg("Άλλο:"))
	y += qrSize + 12 + float64(len(capLines))*10 + 22

	// how to use, how to keep
	section := func(head string, items []string, numbered bool) {
		pw.Text(left, y, 13, true, head)
		y += 18
		for i, it := range items {
			mark := "•"
			if numbered {
				mark = strconv.Itoa(i+1) + "."
			}
			pw.Text(left, y, 9.5, true, mark)
			for _, l := range wrapText(false, 9.5, width-16, it) {
				pw.Text(left+16, y, 9.5, false, l)
				y += 12.5
			}
			y += 3
		}
		y += 8
	}
	if isShare {
		section(msg("Πώς χρησιμοποιείται"), []string{
			msgf("Μαζέψτε %d μερίδια του ίδιου κιτ (ίδιο αποτύπωμα %s).", kit.ShareK, FormatFingerprint(kit.FP)),
			msg("Στον υπολογιστή με τα αρχεία: Zzip → οθόνη ξεκλειδώματος → «Ξέχασα τον κωδικό»."),
			msg("Πληκτρολογήστε τα μερίδια ένα-ένα (κεφαλαία ή πεζά· παύλες και κενά δεν μετράνε). Αν γραφτεί κάτι λάθος, το Zzip λέει σε ποια ομάδα."),
			msg("Ορίστε νέο κύριο κωδικό. Μετά φτιάξτε νέο κιτ και νέα μερίδια."),
		}, true)
	} else {
		section(msg("Πώς το χρησιμοποιώ"), []string{
			msg("Στον υπολογιστή με τα αρχεία σου (ή σε άλλον, με αντίγραφό τους μαζί με τα αρχεία .zzrk που είναι δίπλα τους): Zzip → οθόνη ξεκλειδώματος → «Ξέχασα τον κωδικό»."),
			msg("Πληκτρολόγησε το κλειδί (κεφαλαία ή πεζά· παύλες και κενά δεν μετράνε). Αν γράψεις κάτι λάθος, το Zzip σου λέει σε ποια ομάδα."),
			msg("Διάλεξε νέο κύριο κωδικό. Μετά φτιάξε νέο κιτ: αυτό εδώ έχει πια χρησιμοποιηθεί."),
		}, true)
	}
	section(msg("Πώς το φυλάω"), []string{
		msg("Τύπωσέ το, βάλ' το σε φάκελο, σφράγισέ τον και φύλαξέ τον σε ασφαλές μέρος (π.χ. χρηματοκιβώτιο ή σε άνθρωπο που εμπιστεύεσαι)."),
		msg("ΜΗΝ το φωτογραφίζεις, μην το σκανάρεις, μην το στέλνεις με email ή μήνυμα και μην το κρατάς στο cloud ή στο κινητό. Σβήσε και το PDF αφού το τυπώσεις."),
		msg("Μην το φυλάς μαζί με τον υπολογιστή ή το στικάκι με τα αρχεία."),
		msg("Αν φτιάξεις νέο κιτ, αυτό παύει να ισχύει: καταστρέψέ το. Αν χαθεί ή το δει κάποιος, φτιάξε αμέσως νέο κιτ."),
	}, false)

	pw.Rect(left, pageH-46, width, 0.5, true)
	pw.Text(left, pageH-34, 8, false, msgf("Zzip · κιτ %s · %s", FormatFingerprint(kit.FP), kit.Created.Local().Format("02/01/2006")))
}

// ---------- a minimal PDF writer ----------

type kitPDF struct {
	buf  bytes.Buffer
	used [3]map[sfnt.GlyphIndex]rune
}

func pdfNum(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }

func (p *kitPDF) show(fi int, x, y, size float64, s string) {
	gs, _ := kitGlyphs(fi, s)
	if p.used[fi] == nil {
		p.used[fi] = map[sfnt.GlyphIndex]rune{}
	}
	rs := []rune(s)
	var hexs strings.Builder
	for i, g := range gs {
		if _, ok := p.used[fi][g]; !ok {
			p.used[fi][g] = rs[i]
		}
		fmt.Fprintf(&hexs, "%04X", uint16(g))
	}
	fmt.Fprintf(&p.buf, "BT /F%d %s Tf %s %s Td <%s> Tj ET\n", fi, pdfNum(size), pdfNum(x), pdfNum(pageH-y), hexs.String())
}

func (p *kitPDF) Text(x, y, size float64, bold bool, s string) {
	fi := fRegular
	if bold {
		fi = fBold
	}
	p.show(fi, x, y, size, s)
}

func (p *kitPDF) Mono(x, y, size float64, s string) { p.show(fMono, x, y, size, s) }

func (p *kitPDF) Rect(x, y, w, h float64, fill bool) {
	op := "S"
	if fill {
		op = "f"
	}
	fmt.Fprintf(&p.buf, "%s %s %s %s re %s\n", pdfNum(x), pdfNum(pageH-y-h), pdfNum(w), pdfNum(h), op)
}

func (p *kitPDF) Image1bit(x, y, w, h float64, bits [][]bool) {
	if len(bits) == 0 || len(bits[0]) == 0 {
		return
	}
	mw, mh := w/float64(len(bits[0])), h/float64(len(bits))
	for r, row := range bits {
		for c := 0; c < len(row); {
			if !row[c] {
				c++
				continue
			}
			s := c
			for c < len(row) && row[c] {
				c++
			}
			// a hair wider so neighbouring runs never leave white seams
			fmt.Fprintf(&p.buf, "%s %s %s %s re\n", pdfNum(x+float64(s)*mw), pdfNum(pageH-y-float64(r+1)*mh), pdfNum(float64(c-s)*mw+0.02), pdfNum(mh+0.02))
		}
	}
	p.buf.WriteString("f\n")
}

func zdeflate(b []byte) []byte {
	var out bytes.Buffer
	w, _ := zlib.NewWriterLevel(&out, zlib.BestCompression)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// RecoveryKitPDF renders the kit as a one-page A4 PDF.
func RecoveryKitPDF(kit KitInfo) ([]byte, error) {
	if err := loadKitFonts(); err != nil {
		return nil, err
	}
	p := &kitPDF{}
	p.buf.WriteString("0.8 w 0 g 0 G\n")
	RenderRecoveryKit(p, kit)
	return p.finish(msg("Κιτ ανάκτησης Zzip")), nil
}

func (p *kitPDF) finish(title string) []byte {
	var out bytes.Buffer
	var offs []int
	obj := func(body string) int {
		offs = append(offs, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offs), body)
		return len(offs)
	}
	stream := func(dict string, data []byte) int {
		offs = append(offs, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< %s /Filter /FlateDecode /Length %d >>\nstream\n", len(offs), dict, len(data))
		out.Write(data)
		out.WriteString("\nendstream\nendobj\n")
		return len(offs)
	}
	out.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	// fixed numbers: 1 catalog, 2 pages, 3 page, 4 contents, 5 info; fonts follow
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	next := 6
	var fontRefs strings.Builder
	type plan struct{ fi, type0 int }
	var plans []plan
	for fi := range kitFonts {
		if len(p.used[fi]) > 0 {
			plans = append(plans, plan{fi, next})
			fmt.Fprintf(&fontRefs, "/F%d %d 0 R ", fi, next)
			next += 5
		}
	}
	obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] /Resources << /Font << %s>> >> /Contents 4 0 R >>", pdfNum(pageW), pdfNum(pageH), fontRefs.String()))
	stream("", zdeflate(p.buf.Bytes()))
	obj("<< /Title " + pdfUTF16(title) + " /Producer (Zzip) /CreationDate (D:" + time.Now().UTC().Format("20060102150405") + "Z) >>")
	for _, pl := range plans {
		p.fontObjects(pl.fi, pl.type0, obj, stream)
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, xref)
	return out.Bytes()
}

func pdfUTF16(s string) string {
	var sb strings.Builder
	sb.WriteString("<FEFF")
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&sb, "%04X", u)
	}
	return sb.String() + ">"
}

// fontObjects writes Type0 (n), CIDFontType2 (n+1), descriptor (n+2), font file (n+3)
// and ToUnicode map (n+4): the whole TrueType font, Identity-H, CID = glyph id.
func (p *kitPDF) fontObjects(fi, n int, obj func(string) int, stream func(string, []byte) int) {
	f := kitFonts[fi]
	names := [3]string{"GoRegular", "GoBold", "GoMono"}
	var b sfnt.Buffer
	upem := float64(f.UnitsPerEm())
	scale := func(v fixed.Int26_6) int { return int(float64(v) / 64 * 1000 / upem) }
	ppem := fixed.Int26_6(f.UnitsPerEm()) << 6
	bounds, _ := f.Bounds(&b, ppem, font.HintingNone)
	m, _ := f.Metrics(&b, ppem, font.HintingNone)
	gids := make([]int, 0, len(p.used[fi]))
	for g := range p.used[fi] {
		gids = append(gids, int(g))
	}
	sort.Ints(gids)
	var w strings.Builder
	for _, g := range gids {
		adv, _ := f.GlyphAdvance(&b, sfnt.GlyphIndex(g), fixed.I(1000), font.HintingNone)
		fmt.Fprintf(&w, "%d [%d] ", g, int(float64(adv)/64+0.5))
	}
	flags := 32
	if fi == fMono {
		flags |= 1
	}
	capH := m.CapHeight
	if capH == 0 {
		capH = m.Ascent
	}
	obj(fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H /DescendantFonts [%d 0 R] /ToUnicode %d 0 R >>", names[fi], n+1, n+4))
	obj(fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /%s /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor %d 0 R /DW 1000 /W [%s] /CIDToGIDMap /Identity >>", names[fi], n+2, w.String()))
	obj(fmt.Sprintf("<< /Type /FontDescriptor /FontName /%s /Flags %d /FontBBox [%d %d %d %d] /ItalicAngle 0 /Ascent %d /Descent %d /CapHeight %d /StemV 80 /FontFile2 %d 0 R >>",
		names[fi], flags, scale(bounds.Min.X), -scale(bounds.Max.Y), scale(bounds.Max.X), -scale(bounds.Min.Y), scale(m.Ascent), -scale(m.Descent), scale(capH), n+3))
	stream(fmt.Sprintf("/Length1 %d", len(kitTTF[fi])), zdeflate(kitTTF[fi]))
	var cm strings.Builder
	cm.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for i := 0; i < len(gids); i += 100 {
		chunk := gids[i:min(i+100, len(gids))]
		fmt.Fprintf(&cm, "%d beginbfchar\n", len(chunk))
		for _, g := range chunk {
			var u strings.Builder
			for _, c := range utf16.Encode([]rune{p.used[fi][sfnt.GlyphIndex(g)]}) {
				fmt.Fprintf(&u, "%04X", c)
			}
			fmt.Fprintf(&cm, "<%04X> <%s>\n", g, u.String())
		}
		cm.WriteString("endbfchar\n")
	}
	cm.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	stream("", zdeflate([]byte(cm.String())))
}
