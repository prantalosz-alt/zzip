package core

// A small PDF writer for the wipe certificate: A4 pages, Go fonts (they have Greek)
// embedded whole as CIDFontType2 with Identity-H and a ToUnicode map, so the text can
// be searched and copied; the signed JSON is attached as an embedded file.

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
)

const (
	pdfW, pdfH   = 595.28, 841.89 // A4 in points
	pdfMargin    = 50.0
	pdfTop       = 64.0  // first line of the body (below the running header)
	pdfBottom    = 790.0 // last line of the body (above the footer)
	pdfBodyWidth = pdfW - 2*pdfMargin
)

// ---------- fonts ----------

type pdfFont struct {
	res  string // resource name: F1…
	base string // BaseFont
	ttf  []byte
	f    *sfnt.Font
	buf  sfnt.Buffer
	upem int
	gid  map[rune]uint16
	used map[uint16]rune // glyph → first rune drawn with it (ToUnicode)
	adv  map[uint16]int  // glyph → advance in 1/1000 em
}

func newPDFFont(res, base string, ttf []byte) (*pdfFont, error) {
	f, err := sfnt.Parse(ttf)
	if err != nil {
		return nil, err
	}
	return &pdfFont{res: res, base: base, ttf: ttf, f: f, upem: int(f.UnitsPerEm()),
		gid: map[rune]uint16{}, used: map[uint16]rune{}, adv: map[uint16]int{}}, nil
}

// glyph is the glyph of r ('?' when the font has none).
func (f *pdfFont) glyph(r rune) uint16 {
	if g, ok := f.gid[r]; ok {
		return g
	}
	gi, err := f.f.GlyphIndex(&f.buf, r)
	if (err != nil || gi == 0) && r != '?' {
		g := f.glyph('?')
		f.gid[r] = g
		return g
	}
	g := uint16(gi)
	f.gid[r] = g
	if _, ok := f.adv[g]; !ok {
		a, err := f.f.GlyphAdvance(&f.buf, gi, fixed.I(f.upem), font.HintingNone)
		if err != nil {
			a = 0
		}
		f.adv[g] = int((int64(a)*1000/64 + int64(f.upem)/2) / int64(f.upem))
	}
	return g
}

func (f *pdfFont) width(s string, size float64) float64 {
	w := 0
	for _, r := range s {
		w += f.adv[f.glyph(r)]
	}
	return float64(w) * size / 1000
}

// encode is s as hex glyph ids (and records the glyphs for the font's tables).
func (f *pdfFont) encode(s string) string {
	var b strings.Builder
	b.WriteByte('<')
	for _, r := range s {
		g := f.glyph(r)
		if _, ok := f.used[g]; !ok {
			if gi, _ := f.f.GlyphIndex(&f.buf, r); uint16(gi) == g {
				f.used[g] = r
			} else {
				f.used[g] = '?'
			}
		}
		fmt.Fprintf(&b, "%04X", g)
	}
	b.WriteByte('>')
	return b.String()
}

func (f *pdfFont) metric(v fixed.Int26_6) int {
	return int(int64(v) * 1000 / 64 / int64(f.upem))
}

// ---------- document ----------

type pdfDoc struct {
	fonts            []*pdfFont
	reg, bold, mono  *pdfFont
	pages            []*bytes.Buffer
	cur              *bytes.Buffer
	y                float64 // top-down position of the next line
	title, headerTxt string
	attachName       string
	attach           []byte
	created          time.Time
}

func newPDFDoc() (*pdfDoc, error) {
	d := &pdfDoc{}
	var err error
	if d.reg, err = newPDFFont("F1", "GoRegular", goregular.TTF); err != nil {
		return nil, err
	}
	if d.bold, err = newPDFFont("F2", "GoBold", gobold.TTF); err != nil {
		return nil, err
	}
	if d.mono, err = newPDFFont("F3", "GoMono", gomono.TTF); err != nil {
		return nil, err
	}
	d.fonts = []*pdfFont{d.reg, d.bold, d.mono}
	d.newPage()
	return d, nil
}

func (d *pdfDoc) newPage() {
	d.cur = &bytes.Buffer{}
	d.pages = append(d.pages, d.cur)
	d.y = pdfTop
}

// need starts a new page unless h points fit below the current position.
func (d *pdfDoc) need(h float64) bool {
	if d.y+h > pdfBottom {
		d.newPage()
		return true
	}
	return false
}

func pf(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }

// text draws s with its baseline at top-down y.
func (d *pdfDoc) text(f *pdfFont, size, x, y float64, s string, gray float64) {
	s = f.visible(s)
	if s == "" {
		return
	}
	fmt.Fprintf(d.cur, "BT %s g /%s %s Tf 1 0 0 1 %s %s Tm %s Tj ET\n", pf(gray), f.res, pf(size), pf(x), pf(pdfH-y), f.encode(s))
}

func (d *pdfDoc) line(x1, y1, x2, y2, w, gray float64) {
	fmt.Fprintf(d.cur, "%s G %s w %s %s m %s %s l S\n", pf(gray), pf(w), pf(x1), pf(pdfH-y1), pf(x2), pf(pdfH-y2))
}

func (d *pdfDoc) fillRect(x, y, w, h, gray float64) {
	fmt.Fprintf(d.cur, "%s g %s %s %s %s re f\n", pf(gray), pf(x), pf(pdfH-y-h), pf(w), pf(h))
}

// visible replaces every character the font cannot draw (emoji, Hebrew, Arabic, CJK…;
// the Go fonts have Latin, Greek and Cyrillic) by its code, «[U+05D0]», so nothing is
// lost as «?»; the JSON keeps the real characters. Control characters other than
// newline are written the same way.
func (f *pdfFont) visible(s string) string {
	ok := true
	for _, r := range s {
		if !f.has(r) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if f.has(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "[U+%04X]", r)
		}
	}
	return b.String()
}

// has: r can be drawn (newline and space are layout, not glyphs).
func (f *pdfFont) has(r rune) bool {
	if r == '\n' || r == ' ' {
		return true
	}
	if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == utf8.RuneError {
		return false
	}
	if _, ok := f.gid[r]; ok {
		return f.gid[r] != f.gid['?'] || r == '?'
	}
	gi, err := f.f.GlyphIndex(&f.buf, r)
	return err == nil && gi != 0
}

// wrap breaks s into lines no wider than w (long words, like paths, are cut anywhere).
func wrap(f *pdfFont, size, w float64, s string) []string {
	s = f.visible(s)
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := ""
		for _, word := range words {
			cand := word
			if line != "" {
				cand = line + " " + word
			}
			if f.width(cand, size) <= w {
				line = cand
				continue
			}
			if line != "" {
				out = append(out, line)
				line = ""
			}
			for f.width(word, size) > w { // cut a long word
				rs := []rune(word)
				n := 1
				for n < len(rs) && f.width(string(rs[:n+1]), size) <= w {
					n++
				}
				out = append(out, string(rs[:n]))
				word = string(rs[n:])
			}
			line = word
		}
		out = append(out, line)
	}
	return out
}

// para draws a wrapped paragraph, breaking pages as needed.
func (d *pdfDoc) para(f *pdfFont, size, x, w float64, s string, gray float64) {
	lead := size * 1.35
	for _, l := range wrap(f, size, w, s) {
		d.need(lead)
		d.y += lead
		d.text(f, size, x, d.y-size*0.28, l, gray)
	}
}

func (d *pdfDoc) heading(s string) {
	d.need(40)
	d.y += 14
	d.para(d.bold, 12.5, pdfMargin, pdfBodyWidth, msg(s), 0.1)
	d.line(pdfMargin, d.y+3, pdfMargin+pdfBodyWidth, d.y+3, 0.6, 0.6)
	d.y += 8
}

type pdfCol struct {
	title string
	width float64
	right bool
}

// table draws rows (header repeated on every page). font: regular 8.5 pt.
func (d *pdfDoc) table(cols []pdfCol, rows [][]string, zebra bool) {
	const size, lead, pad = 8.5, 11.0, 3.0
	header := func() {
		h := lead + 2*pad
		d.fillRect(pdfMargin, d.y, pdfBodyWidth, h, 0.88)
		x := pdfMargin
		for _, c := range cols {
			d.text(d.bold, size, x+pad, d.y+pad+size, c.title, 0.1)
			x += c.width
		}
		d.y += h
	}
	d.need(3 * lead)
	header()
	for i, r := range rows {
		cells := make([][]string, len(cols))
		n := 1
		for j, c := range cols {
			cells[j] = wrap(d.reg, size, c.width-2*pad, r[j])
			n = max(n, len(cells[j]))
		}
		// a row taller than the rest of the page continues on the next one(s), with
		// the header repeated; at least 3 lines (or the whole row) before a break
		if fit := int((pdfBottom - d.y - 2*pad) / lead); fit < min(n, 3) {
			d.newPage()
			header()
		}
		for start := 0; start < n; {
			fit := int((pdfBottom - d.y - 2*pad) / lead)
			if fit < 1 {
				d.newPage()
				header()
				continue
			}
			k := min(fit, n-start)
			h := float64(k)*lead + 2*pad
			if zebra && i%2 == 1 {
				d.fillRect(pdfMargin, d.y, pdfBodyWidth, h, 0.96)
			}
			x := pdfMargin
			for j, c := range cols {
				for li := start; li < min(start+k, len(cells[j])); li++ {
					l := cells[j][li]
					tx := x + pad
					if c.right {
						tx = x + c.width - pad - d.reg.width(l, size)
					}
					d.text(d.reg, size, tx, d.y+pad+size+float64(li-start)*lead, l, 0.12)
				}
				x += c.width
			}
			d.y += h
			start += k
			if start < n {
				d.line(pdfMargin, d.y, pdfMargin+pdfBodyWidth, d.y, 0.3, 0.9) // continues on the next page
				d.newPage()
				header()
			}
		}
		d.line(pdfMargin, d.y, pdfMargin+pdfBodyWidth, d.y, 0.3, 0.8)
	}
}

// kv draws label/value pairs in two columns.
func (d *pdfDoc) kv(pairs [][2]string) {
	const size, lead, lw = 9.5, 13.0, 150.0
	for _, p := range pairs {
		lines := wrap(d.reg, size, pdfBodyWidth-lw, p[1])
		d.need(float64(min(len(lines), 3)) * lead) // keep the label with a few lines
		d.text(d.bold, size, pdfMargin, d.y+size+1, msg(p[0]), 0.3)
		for _, l := range lines { // a value longer than the page continues on the next
			if d.need(lead) {
				d.text(d.bold, size, pdfMargin, d.y+size+1, msgf("%s (συν.)", msg(p[0])), 0.5)
			}
			d.text(d.reg, size, pdfMargin+lw, d.y+size+1, l, 0.1)
			d.y += lead
		}
		d.y += 2
	}
}

// ---------- serialisation ----------

func pdfTextString(s string) string { // UTF-16BE with BOM, as hex
	var b strings.Builder
	b.WriteString("<FEFF")
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&b, "%04X", u)
	}
	b.WriteByte('>')
	return b.String()
}

func deflate(b []byte) []byte {
	var out bytes.Buffer
	w, _ := zlib.NewWriterLevel(&out, zlib.BestCompression)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

type pdfWriter struct {
	out  bytes.Buffer
	offs []int // object n at offs[n-1]
}

func (w *pdfWriter) reserve() int {
	w.offs = append(w.offs, 0)
	return len(w.offs)
}

func (w *pdfWriter) obj(n int, body string) {
	w.offs[n-1] = w.out.Len()
	fmt.Fprintf(&w.out, "%d 0 obj\n%s\nendobj\n", n, body)
}

func (w *pdfWriter) stream(n int, dict string, data []byte) {
	w.offs[n-1] = w.out.Len()
	z := deflate(data)
	fmt.Fprintf(&w.out, "%d 0 obj\n<< %s /Filter /FlateDecode /Length %d >>\nstream\n", n, dict, len(z))
	w.out.Write(z)
	w.out.WriteString("\nendstream\nendobj\n")
}

func (f *pdfFont) toUnicode() []byte {
	gids := make([]int, 0, len(f.used))
	for g := range f.used {
		gids = append(gids, int(g))
	}
	sort.Ints(gids)
	var b bytes.Buffer
	b.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
		"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n" +
		"1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for i := 0; i < len(gids); i += 100 {
		chunk := gids[i:min(i+100, len(gids))]
		fmt.Fprintf(&b, "%d beginbfchar\n", len(chunk))
		for _, g := range chunk {
			var u strings.Builder
			for _, x := range utf16.Encode([]rune{f.used[uint16(g)]}) {
				fmt.Fprintf(&u, "%04X", x)
			}
			fmt.Fprintf(&b, "<%04X> <%s>\n", g, u.String())
		}
		b.WriteString("endbfchar\n")
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	return b.Bytes()
}

func (f *pdfFont) widths() string {
	gids := make([]int, 0, len(f.used))
	for g := range f.used {
		gids = append(gids, int(g))
	}
	sort.Ints(gids)
	var b strings.Builder
	b.WriteByte('[')
	for _, g := range gids {
		fmt.Fprintf(&b, " %d [%d]", g, f.adv[uint16(g)])
	}
	b.WriteString(" ]")
	return b.String()
}

// write the fonts; returns the Type0 object numbers by resource name.
func (w *pdfWriter) fonts(fs []*pdfFont) string {
	var res strings.Builder
	for _, f := range fs {
		t0, cid, desc, file, tu := w.reserve(), w.reserve(), w.reserve(), w.reserve(), w.reserve()
		var buf sfnt.Buffer
		bb, _ := f.f.Bounds(&buf, fixed.I(f.upem), font.HintingNone)
		m, _ := f.f.Metrics(&buf, fixed.I(f.upem), font.HintingNone)
		flags := 32
		if strings.Contains(f.base, "Mono") {
			flags |= 1
		}
		w.obj(t0, fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H /DescendantFonts [%d 0 R] /ToUnicode %d 0 R >>", f.base, cid, tu))
		w.obj(cid, fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /%s /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor %d 0 R /DW 600 /W %s /CIDToGIDMap /Identity >>", f.base, desc, f.widths()))
		// sfnt bounds are y-down
		w.obj(desc, fmt.Sprintf("<< /Type /FontDescriptor /FontName /%s /Flags %d /FontBBox [%d %d %d %d] /ItalicAngle 0 /Ascent %d /Descent %d /CapHeight %d /StemV 80 /FontFile2 %d 0 R >>",
			f.base, flags, f.metric(bb.Min.X), -f.metric(bb.Max.Y), f.metric(bb.Max.X), -f.metric(bb.Min.Y), f.metric(m.Ascent), -f.metric(m.Descent), f.metric(m.CapHeight), file))
		w.stream(file, fmt.Sprintf("/Length1 %d", len(f.ttf)), f.ttf)
		w.stream(tu, "", f.toUnicode())
		fmt.Fprintf(&res, " /%s %d 0 R", f.res, t0)
	}
	return res.String()
}

// finish adds header/footer to every page and serialises the document.
func (d *pdfDoc) finish() []byte {
	n := len(d.pages)
	for i, p := range d.pages {
		d.cur = p
		d.text(d.reg, 8, pdfMargin, 34, d.headerTxt, 0.45)
		d.line(pdfMargin, 40, pdfW-pdfMargin, 40, 0.5, 0.75)
		d.line(pdfMargin, pdfBottom+14, pdfW-pdfMargin, pdfBottom+14, 0.5, 0.75)
		foot := msgf("Σελίδα %d / %d", i+1, n)
		d.text(d.reg, 8, pdfW-pdfMargin-d.reg.width(foot, 8), pdfBottom+28, foot, 0.45)
		d.text(d.reg, 8, pdfMargin, pdfBottom+28, "Zzip · "+d.title, 0.45)
	}
	w := &pdfWriter{}
	w.out.WriteString("%PDF-1.7\n%\xE2\xE3\xCF\xD3\n")
	catalog, pages, info := w.reserve(), w.reserve(), w.reserve()
	fontRes := w.fonts(d.fonts)
	var kids []string
	for _, p := range d.pages {
		pg, ct := w.reserve(), w.reserve()
		w.stream(ct, "", p.Bytes())
		w.obj(pg, fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %s %s] /Resources << /Font <<%s >> >> /Contents %d 0 R >>", pages, pf(pdfW), pf(pdfH), fontRes, ct))
		kids = append(kids, fmt.Sprintf("%d 0 R", pg))
	}
	w.obj(pages, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(kids)))
	names := ""
	if d.attach != nil {
		ef, spec := w.reserve(), w.reserve()
		w.stream(ef, fmt.Sprintf("/Type /EmbeddedFile /Subtype /application#2Fjson /Params << /Size %d >>", len(d.attach)), d.attach)
		w.obj(spec, fmt.Sprintf("<< /Type /Filespec /F %s /UF %s /Desc %s /AFRelationship /Data /EF << /F %d 0 R /UF %d 0 R >> >>",
			pdfTextString(d.attachName), pdfTextString(d.attachName), pdfTextString(msg("Υπογεγραμμένο πιστοποιητικό (JSON)")), ef, ef))
		names = fmt.Sprintf(" /Names << /EmbeddedFiles << /Names [%s %d 0 R] >> >> /AF [%d 0 R]", pdfTextString(d.attachName), spec, spec)
	}
	w.obj(catalog, fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R%s >>", pages, names))
	_, off := d.created.Zone()
	tz := fmt.Sprintf("%+03d'%02d'", off/3600, abs(off%3600)/60)
	if off == 0 {
		tz = "Z"
	}
	w.obj(info, fmt.Sprintf("<< /Title %s /Producer (Zzip) /Creator (Zzip) /CreationDate (D:%s%s) >>", pdfTextString(d.title), d.created.Format("20060102150405"), tz))
	xref := w.out.Len()
	fmt.Fprintf(&w.out, "xref\n0 %d\n0000000000 65535 f \n", len(w.offs)+1)
	for _, o := range w.offs {
		fmt.Fprintf(&w.out, "%010d 00000 n \n", o)
	}
	sum := sha256.Sum256(append([]byte(d.headerTxt), d.attach...))
	idh := hex.EncodeToString(sum[:16])
	fmt.Fprintf(&w.out, "trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R /ID [<%s> <%s>] >>\nstartxref\n%d\n%%%%EOF\n", len(w.offs)+1, catalog, info, idh, idh, xref)
	return w.out.Bytes()
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// ---------- the certificate ----------

var certTargetNames = map[string]string{
	CertFiles:     "Οριστική διαγραφή αρχείων",
	CertFreeSpace: "Καθαρισμός ελεύθερου χώρου",
	CertTraces:    "Καθαρισμός ιχνών των Windows",
	CertLeftovers: "Υπολείμματα κλειδωμένων αρχείων",
	CertDisk:      "Σβήσιμο ολόκληρου δίσκου",
	CertDeepClean: "Βαθύς καθαρισμός",
}

// CertTargetName is the Greek name of a target kind.
func CertTargetName(t string) string {
	if n, ok := certTargetNames[t]; ok {
		return msg(n)
	}
	return t
}

func certResultName(r string) string {
	switch r {
	case ResOverwritten:
		return msg("Αντικαταστάθηκε και διαγράφηκε")
	case ResDeletedOnly:
		return msg("Μόνο διαγράφηκε (χωρίς αντικατάσταση)")
	case ResSkipped:
		return msg("Παραλείφθηκε")
	case ResDone:
		return msg("Ολοκληρώθηκε")
	}
	return msg("Απέτυχε")
}

func certDate(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Format("02/01/2006 15:04:05 (UTC-07:00)")
}

func certSize(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	f, i := float64(n), 0
	units := []string{"KB", "MB", "GB", "TB", "PB"}
	for f /= u; f >= u && i < len(units)-1; f /= u {
		i++
	}
	whole, frac, _ := strings.Cut(fmt.Sprintf("%.1f", f), ".")
	return msgf("%s,%s %s", whole, frac, units[i])
}

func certDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	if h > 0 {
		return msgf("%d ώρ. %d λεπ. %d δευτ.", h, m, s)
	}
	if m > 0 {
		return msgf("%d λεπ. %d δευτ.", m, s)
	}
	return msgf("%d δευτ.", s)
}

// certStatus is the one-line verdict.
func certStatus(c *WipeCertificate) string {
	t := c.Totals
	switch {
	case c.Cancelled:
		return msg("ΔΙΑΚΟΠΗΚΕ από τον χρήστη: καταγράφεται μόνο ό,τι έγινε μέχρι τη διακοπή")
	case t.Failed > 0 || len(c.Errors) > 0:
		return msg("ΟΛΟΚΛΗΡΩΘΗΚΕ ΜΕ ΣΦΑΛΜΑΤΑ: δες τα στοιχεία που απέτυχαν")
	case t.DeletedOnly > 0 || t.Skipped > 0:
		return msg("ΟΛΟΚΛΗΡΩΘΗΚΕ ΜΕ ΕΞΑΙΡΕΣΕΙΣ: κάποια στοιχεία δεν αντικαταστάθηκαν (δες τον πίνακα)")
	}
	return msg("ΟΛΟΚΛΗΡΩΘΗΚΕ ΕΠΙΤΥΧΩΣ")
}

func patternName(p string) string {
	if p == "random" {
		return msg("τυχαία δεδομένα")
	}
	return "0x" + p
}

// RenderCertificatePDF draws the signed certificate. jsonName is the name of the
// .json written next to the PDF (it is also attached inside the PDF).
func RenderCertificatePDF(s *SignedCertificate, jsonName string) ([]byte, error) {
	c := s.cert
	if c == nil {
		return nil, fmt.Errorf("λείπει το πιστοποιητικό")
	}
	d, err := newPDFDoc()
	if err != nil {
		return nil, err
	}
	const title = "Πιστοποιητικό οριστικής διαγραφής"
	d.title = title
	d.headerTxt = msgf("Πιστοποιητικό %s", c.ID)
	d.created = c.Created
	d.attachName = jsonName
	d.attach = s.JSON()

	// title block
	d.y = 58
	d.text(d.bold, 21, pdfMargin, d.y+21, msg(title), 0.08)
	d.y += 34
	d.text(d.reg, 10.5, pdfMargin, d.y+10, msgf("%s · Αρ. %s", CertTargetName(c.Target), c.ID), 0.3)
	d.y += 22
	st := certStatus(c)
	shade := 0.93
	d.fillRect(pdfMargin, d.y, pdfBodyWidth, 24, shade)
	d.text(d.bold, 10, pdfMargin+8, d.y+16, st, 0.1)
	d.y += 30

	// summary
	d.heading("Σύνοψη")
	// verifyShort is the same choice in the middle of a sentence («… με δείγματα»).
	verify, verifyShort := msg("Με δείγματα (ανάγνωση και σύγκριση τμημάτων μετά το τελευταίο πέρασμα)"), msg("με δείγματα")
	if c.Verify == "full" {
		verify, verifyShort = msg("Πλήρης (ανάγνωση και σύγκριση όλων των δεδομένων μετά το τελευταίο πέρασμα)"), msg("πλήρης")
	}
	names := msg("Εμφανίζονται")
	if c.NamesHidden {
		names = msg("Χωρίς ονόματα, με αποτύπωμα: για κάθε αρχείο υπάρχει μόνο ένα αποτύπωμα της διαδρομής του (HMAC-SHA256 με τυχαίο κλειδί γραμμένο σε αυτό το πιστοποιητικό)· μπορεί να επιβεβαιωθεί αν κάποιος μαντέψει τη διαδρομή («Έλεγχος αρχείου…» στο Zzip)")
		if c.NameSalt == "" {
			names = msg("Κρυμμένα: για κάθε αρχείο υπάρχει μόνο το SHA-256 της διαδρομής του")
		}
	}
	t := c.Totals
	pairs := [][2]string{
		{"Είδος", CertTargetName(c.Target)},
	}
	if c.Description != "" {
		pairs = append(pairs, [2]string{"Στόχος", c.Description})
	}
	pairs = append(pairs, [][2]string{
		{"Υπολογιστής", orDash(c.Computer)},
		{"Χρήστης", orDash(c.User)},
		{"Έκδοση Zzip", orDash(c.ZzipVersion)},
		{"Μέθοδος", msgf("%s (%d περάσματα)", msg(c.Method.Name), c.Method.Passes)},
		{"Επαλήθευση", verify},
		{"Έναρξη", certDate(c.Started)},
		{"Λήξη", certDate(c.Finished)},
		{"Διάρκεια", certDuration(c.Finished.Sub(c.Started))},
		{"Στοιχεία", msgf("%d συνολικά · %d αντικαταστάθηκαν · %d μόνο διαγράφηκαν · %d παραλείφθηκαν · %d απέτυχαν", t.Items, t.Overwritten+t.Done, t.DeletedOnly, t.Skipped, t.Failed)},
		{"Όγκος δεδομένων", certSize(t.Bytes)},
		{"Ονόματα αρχείων", names},
		{"Εκδόθηκε", certDate(c.Created)},
	}...)
	d.kv(pairs)

	if c.Disk != nil {
		d.heading("Δίσκος")
		d.kv([][2]string{
			{"Μοντέλο", orDash(c.Disk.Model)},
			{"Σειριακός αριθμός", orDash(c.Disk.Serial)},
			{"Χωρητικότητα", msgf("%s (%d bytes)", certSize(c.Disk.Size), c.Disk.Size)},
			{"Σύνδεση", orDash(c.Disk.Bus)},
		})
	}

	// items
	d.heading("Στοιχεία")
	nameTitle := msg("Στοιχείο")
	if c.NamesHidden {
		nameTitle = msg("Στοιχείο (αποτύπωμα διαδρομής για αρχεία)")
	}
	cols := []pdfCol{{"#", 30, true}, {nameTitle, 255, false}, {msg("Μέγεθος"), 60, true}, {msg("Αποτέλεσμα"), pdfBodyWidth - 345, false}}
	rows := make([][]string, 0, len(c.Items))
	for i, it := range c.Items {
		name := it.Name
		if name == "" && it.NameHMAC != "" {
			name = "HMAC " + it.NameHMAC
		} else if name == "" && it.NameSHA256 != "" {
			name = "SHA-256 " + it.NameSHA256
		}
		res := certResultName(it.Result)
		if it.Reason != "" {
			res += ": " + it.Reason
		}
		size := ""
		if it.Size > 0 {
			size = certSize(it.Size)
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), name, size, res})
	}
	if len(rows) == 0 {
		d.para(d.reg, 9.5, pdfMargin, pdfBodyWidth, msg("Δεν υπήρχε τίποτα για διαγραφή."), 0.3)
	} else {
		d.table(cols, rows, true)
	}
	if t.Omitted > 0 {
		d.y += 4
		d.para(d.reg, 9, pdfMargin, pdfBodyWidth, msgf("Ακόμα %d στοιχεία δεν εμφανίζονται ένα ένα· μετριούνται στα σύνολα της σύνοψης.", t.Omitted), 0.3)
	}
	if len(c.Errors) > 0 {
		d.heading("Σφάλματα")
		for _, e := range c.Errors {
			d.para(d.reg, 9, pdfMargin, pdfBodyWidth, "• "+e, 0.15)
		}
	}
	if len(c.Notes) > 0 {
		d.heading("Σημειώσεις")
		for _, e := range c.Notes {
			d.para(d.reg, 9, pdfMargin, pdfBodyWidth, "• "+e, 0.15)
		}
	}

	// method
	d.heading("Μέθοδος αντικατάστασης")
	var pl []string
	for i, p := range c.Method.Patterns {
		pl = append(pl, fmt.Sprintf("%d: %s", i+1, patternName(p)))
	}
	var expl string
	switch c.Target {
	case CertDisk:
		expl = msgf("Ολόκληρος ο δίσκος, από τον πρώτο ως τον τελευταίο τομέα, γράφτηκε από πάνω %d φορές· ο πίνακας διαμερισμάτων σβήστηκε μαζί.", c.Method.Passes)
	case CertFreeSpace:
		expl = msgf("Ο ελεύθερος χώρος του δίσκου γέμισε με αρχεία γεμίσματος, που γράφτηκαν από πάνω %d φορές και μετά σβήστηκαν· τα υπάρχοντα αρχεία δεν πειράχτηκαν.", c.Method.Passes)
	default:
		expl = msgf("Κάθε αρχείο γράφτηκε από πάνω %d φορές, σε όλο τον χώρο που του είχε δοθεί στον δίσκο, και μετά διαγράφηκε: πρώτα πήρε τυχαίο όνομα και ημερομηνίες 2000-01-01, ώστε να μη μείνει το όνομά του στον πίνακα αρχείων.", c.Method.Passes)
	}
	expl += msgf(" Περάσματα: %s.", strings.Join(pl, ", "))
	if c.Method.Shuffled {
		expl += msg(" Τα 27 σταθερά μοτίβα της μεθόδου Gutmann (περάσματα 5–31) χρησιμοποιούνται σε νέα τυχαία σειρά κάθε φορά.")
	}
	expl += msgf(" Μετά το τελευταίο πέρασμα τα δεδομένα διαβάστηκαν ξανά από τον δίσκο και συγκρίθηκαν με ό,τι γράφτηκε (%s).", verifyShort)
	d.para(d.reg, 9.5, pdfMargin, pdfBodyWidth, expl, 0.12)
	d.y += 4
	d.para(d.reg, 9, pdfMargin, pdfBodyWidth, msg("Όρια: η αντικατάσταση φτάνει μόνο τη θέση των δεδομένων σε αυτόν τον δίσκο. Αντίγραφα αλλού (Προηγούμενες εκδόσεις, cloud, αντίγραφα ασφαλείας) δεν καλύπτονται. Σε SSD και στικάκια ο ελεγκτής κρατά εφεδρικά κελιά που η αντικατάσταση δεν φτάνει με βεβαιότητα· εκεί η πλήρης λύση είναι το Secure Erase του κατασκευαστή ή η κρυπτογράφηση (BitLocker) από την αρχή. «Μόνο διαγράφηκε» σημαίνει ότι το αρχείο αφαιρέθηκε, αλλά τα δεδομένα του δεν γράφτηκαν από πάνω στη θέση τους (συμπιεσμένα, αραιά, αρχεία cloud, hard links)."), 0.35)

	// verification
	d.heading("Επαλήθευση γνησιότητας")
	d.para(d.reg, 9.5, pdfMargin, pdfBodyWidth, msgf("Το πιστοποιητικό υπογράφηκε ψηφιακά (Ed25519) με το κλειδί αυτής της εγκατάστασης του Zzip. Το υπογεγραμμένο κείμενο (JSON) είναι το αρχείο «%s» δίπλα σε αυτό το PDF και είναι επίσης συνημμένο μέσα στο PDF. Οποιαδήποτε αλλαγή στο JSON ακυρώνει την υπογραφή. Το Zzip το ελέγχει από την κάρτα «Οριστική διαγραφή» → «Πιστοποιητικό τελευταίας διαγραφής…» → «Έλεγχος πιστοποιητικού…». Η υπογραφή αποδεικνύει ότι το κείμενο δεν άλλαξε και ποια εγκατάσταση το εξέδωσε (σύγκρινε το αποτύπωμα του κλειδιού)· δεν είναι πιστοποίηση από τρίτο φορέα.", jsonName), 0.12)
	d.y += 6
	d.kv([][2]string{
		{"Αποτύπωμα κλειδιού", s.Fingerprint},
		{"SHA-256 του JSON", s.SHA256},
	})
	d.y += 2
	d.need(40)
	d.text(d.bold, 9.5, pdfMargin, d.y+10, msg("Δημόσιο κλειδί (Ed25519, base64)"), 0.3)
	d.y += 13
	d.para(d.mono, 8.5, pdfMargin, pdfBodyWidth, s.PublicKey, 0.1)
	d.y += 4
	d.need(40)
	d.text(d.bold, 9.5, pdfMargin, d.y+10, msg("Υπογραφή (base64)"), 0.3)
	d.y += 13
	d.para(d.mono, 8.5, pdfMargin, pdfBodyWidth, s.Signature, 0.1)

	// appendix: the signed JSON itself, when it is not huge
	d.newPage()
	d.heading("Παράρτημα: το υπογεγραμμένο κείμενο (JSON)")
	if len(s.Certificate) <= 48<<10 {
		d.para(d.reg, 8.5, pdfMargin, pdfBodyWidth, msgf("Η υπογραφή καλύπτει τη γραμμή «%s» και, στην επόμενη γραμμή, το παρακάτω κείμενο σε συμπαγή μορφή (χωρίς κενά εκτός κειμένων).", certFormat), 0.35)
		d.y += 4
		d.para(d.mono, 7, pdfMargin, pdfBodyWidth, string(s.Certificate), 0.1)
	} else {
		d.para(d.reg, 9.5, pdfMargin, pdfBodyWidth, msgf("Το κείμενο είναι μεγάλο (%s) και δεν τυπώνεται εδώ: βρίσκεται στο «%s» και στο συνημμένο του PDF.", certSize(int64(len(s.Certificate))), jsonName), 0.2)
	}
	return d.finish(), nil
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}
