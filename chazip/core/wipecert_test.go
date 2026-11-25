package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func withCertDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := lockedDir
	lockedDir = func() string { return dir }
	certKeyMu.Lock()
	oldKey := certKey
	certKey = nil
	certKeyMu.Unlock()
	t.Cleanup(func() {
		lockedDir = old
		certKeyMu.Lock()
		certKey = oldKey
		certKeyMu.Unlock()
	})
	return dir
}

func sampleCert() *WipeCertificate {
	c := NewWipeCertificate(CertFiles, WipeGutmann35, true, "2.1.0")
	c.Add(CertItem{Name: `C:\Users\Νίκος\Έγγραφα\φορολογικά 2025.pdf`, Size: 123456, Result: ResOverwritten, IsPath: true})
	c.Add(CertItem{Name: `C:\Users\Νίκος\Έγγραφα\cloud.docx`, Size: 99, Result: ResDeletedOnly, Reason: "αρχείο cloud", IsPath: true})
	c.Add(CertItem{Name: `C:\Users\Νίκος\open.xlsx`, Result: ResSkipped, Reason: "είναι ανοιχτό σε άλλο πρόγραμμα", IsPath: true})
	c.Add(CertItem{Name: "bad \xff utf8", Result: "weird", IsPath: true})
	c.Notes = append(c.Notes, "σημείωση <&>")
	c.Finish(false)
	return c
}

func TestWipeCertificateTotals(t *testing.T) {
	old := CertMaxItems
	CertMaxItems = 3
	defer func() { CertMaxItems = old }()
	c := sampleCert()
	tt := c.Totals
	if tt.Items != 4 || tt.Overwritten != 1 || tt.DeletedOnly != 1 || tt.Skipped != 1 || tt.Failed != 1 || tt.Omitted != 1 || tt.Bytes != 123555 {
		t.Fatalf("totals %+v", tt)
	}
	if len(c.Items) != 3 {
		t.Fatal(len(c.Items))
	}
	if c.Method.Passes != 35 || !c.Method.Shuffled || c.Method.Patterns[4] != "55" || c.Method.Patterns[0] != "random" {
		t.Fatalf("method %+v", c.Method)
	}
	d := certMethod(WipeDoD7)
	if d.Passes != 7 || strings.Join(d.Patterns, ",") != "00,FF,random,random,00,FF,random" {
		t.Fatalf("dod %+v", d)
	}
	if !regexp.MustCompile(`^[0-9A-F]{4}(-[0-9A-F]{4}){7}$`).MatchString(c.ID) {
		t.Fatal(c.ID)
	}
}

func TestWipeCertificateSignVerifyTamper(t *testing.T) {
	dir := withCertDir(t)
	c := sampleCert()
	s, err := SignCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	data := s.JSON()
	got, fp, err := VerifyCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != c.ID || got.Totals != c.Totals || len(got.Items) != len(c.Items) {
		t.Fatal("round trip differs")
	}
	mine, err := CertKeyFingerprint()
	if err != nil || fp != mine {
		t.Fatalf("fingerprint %q vs %q (%v)", fp, mine, err)
	}
	// the key is kept: a second load gives the same key
	certKeyMu.Lock()
	certKey = nil
	certKeyMu.Unlock()
	if again, _ := CertKeyFingerprint(); again != mine {
		t.Fatal("key not persisted")
	}
	if _, err := os.Stat(filepath.Join(dir, "wipecert.key")); err != nil {
		t.Fatal(err)
	}
	// compact JSON also verifies (indentation does not matter)
	var compact bytes.Buffer
	json.Compact(&compact, data)
	if _, _, err := VerifyCertificate(compact.Bytes()); err != nil {
		t.Fatal("compact:", err)
	}

	tamper := func(name string, f func(string) string) {
		t.Helper()
		bad := f(string(data))
		if bad == string(data) {
			t.Fatalf("%s: nothing changed", name)
		}
		if _, _, err := VerifyCertificate([]byte(bad)); err == nil {
			t.Fatalf("%s: tampering not detected", name)
		}
	}
	tamper("size", func(s string) string { return strings.Replace(s, `"size": 123456`, `"size": 123457`, 1) })
	tamper("result", func(s string) string { return strings.Replace(s, `"result": "skipped"`, `"result": "overwritten"`, 1) })
	tamper("name", func(s string) string { return strings.Replace(s, "φορολογικά", "φορολογικα", 1) })
	tamper("dup key", func(s string) string {
		return strings.Replace(s, `"computer":`, `"computer": "evil", "computer":`, 1)
	})
	tamper("extra field", func(s string) string { return strings.Replace(s, `"computer":`, `"x": 1, "computer":`, 1) })
	tamper("sha", func(s string) string {
		return strings.Replace(s, s[strings.Index(s, `"sha256": "`)+11:][:4], "0000", 1)
	})
	tamper("format", func(s string) string { return strings.Replace(s, certFormat, "zzip-wipe-certificate/2", 1) })

	// a re-signed certificate with ANOTHER key verifies, but shows another fingerprint
	_, other, _ := ed25519.GenerateKey(nil)
	s2, _ := signCertificateWith(c, other)
	_, fp2, err := VerifyCertificate(s2.JSON())
	if err != nil || fp2 == mine {
		t.Fatalf("other key: %v %q", err, fp2)
	}
	// changing only the public key breaks the signature
	tamper("pubkey", func(j string) string { return strings.Replace(j, s.PublicKey, s2.PublicKey, 1) })
}

func TestWipeCertificateRedacted(t *testing.T) {
	withCertDir(t)
	c := sampleCert()
	c.Add(CertItem{Name: "Ημερολόγια και ελεύθερος χώρος του C:", Result: ResDone, Size: 10})
	r := c.Redacted()
	if c.Items[0].Name == "" {
		t.Fatal("original changed")
	}
	if !r.NamesHidden || r.Items[0].Name != "" || len(r.Items[0].NameHMAC) != 64 || r.Items[0].NameSHA256 != "" || len(r.NameSalt) != 32 {
		t.Fatalf("%+v", r.Items[0])
	}
	// salted: the same path gives another value in another certificate, and is not
	// the plain SHA-256 of the path
	r2 := c.Redacted()
	if r2.NameSalt == r.NameSalt || r2.Items[0].NameHMAC == r.Items[0].NameHMAC {
		t.Fatal("salt is not per certificate")
	}
	plain := sha256.Sum256([]byte(c.Items[0].Name))
	if r.Items[0].NameHMAC == hex.EncodeToString(plain[:]) {
		t.Fatal("unsalted hash")
	}
	// a known path can be found (case and slashes do not matter, quotes are dropped)
	if got := CertFindPath(r, `"c:/users/νίκος/έγγραφα/ΦΟΡΟΛΟΓΙΚΆ 2025.pdf"`); len(got) != 1 || got[0] != 1 {
		t.Fatalf("find: %v", got)
	}
	if got := CertFindPath(r, `C:\Users\Νίκος\άλλο.pdf`); len(got) != 0 {
		t.Fatalf("false match: %v", got)
	}
	if got := CertFindPath(c, `c:\users\νίκος\open.xlsx`); len(got) != 1 || got[0] != 3 {
		t.Fatalf("find by name: %v", got)
	}
	if r.Items[4].Name == "" {
		t.Fatal("a step description was hidden")
	}
	s, err := SignCertificate(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s.JSON(), []byte("φορολογικά")) {
		t.Fatal("a file name is in the redacted JSON")
	}
	// the salt travels with the signed certificate, so lookups work after verifying
	vc, _, err := VerifyCertificate(s.JSON())
	if err != nil || vc.NameSalt != r.NameSalt || len(CertFindPath(vc, c.Items[1].Name)) != 1 {
		t.Fatalf("after verify: %v", err)
	}
	pdf, err := RenderCertificatePDF(s, "x.json")
	if err != nil {
		t.Fatal(err)
	}
	if txt := pdfText(t, pdf); txt != "" && strings.Contains(txt, "φορολογικά") {
		t.Fatal("a file name is in the redacted PDF")
	}
}

// pdfText runs pdftotext when it is installed ("" otherwise).
func pdfText(t *testing.T, pdf []byte) string {
	t.Helper()
	bin, err := exec.LookPath("pdftotext")
	if err != nil {
		return ""
	}
	p := filepath.Join(t.TempDir(), "c.pdf")
	os.WriteFile(p, pdf, 0o600)
	out, err := exec.Command(bin, "-enc", "UTF-8", p, "-").Output()
	if err != nil {
		t.Fatalf("pdftotext: %v", err)
	}
	return string(out)
}

// checkXref checks the cross-reference table: every offset points at "n 0 obj".
func checkXref(t *testing.T, pdf []byte) int {
	t.Helper()
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.7\n")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatal("not a PDF")
	}
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(pdf)
	if m == nil {
		t.Fatal("no startxref")
	}
	x, _ := strconv.Atoi(string(m[1]))
	if !bytes.HasPrefix(pdf[x:], []byte("xref\n0 ")) {
		t.Fatal("startxref does not point at xref")
	}
	lines := strings.Split(string(pdf[x:]), "\n")
	var n int
	if _, err := fmtSscanf(lines[1], &n); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < n; i++ {
		e := lines[2+i]
		off, _ := strconv.Atoi(e[:10])
		if !bytes.HasPrefix(pdf[off:], []byte(strconv.Itoa(i)+" 0 obj")) {
			t.Fatalf("xref entry %d → %q", i, pdf[off:off+12])
		}
	}
	return n - 1
}

func fmtSscanf(s string, n *int) (int, error) {
	f := strings.Fields(s)
	v, err := strconv.Atoi(f[1])
	*n = v
	return 1, err
}

func TestWipeCertificatePDF(t *testing.T) {
	dir := withCertDir(t)
	c := NewWipeCertificate(CertDisk, WipeDoD7, false, "2.1.0")
	c.Description = "Δίσκος 2"
	c.Disk = &CertDiskInfo{Model: "SanDisk Ultra", Serial: "4C530001230411", Size: 32_000_000_000, Bus: "USB"}
	c.Add(CertItem{Name: "Ολόκληρος ο δίσκος", Size: 32_000_000_000, Result: ResDone})
	for i := 0; i < 180; i++ { // several pages
		c.Add(CertItem{Name: `D:\φάκελος\υποφάκελος με πολύ μεγάλο όνομα που πρέπει να σπάσει σε γραμμές\αρχείο` + strconv.Itoa(i) + ".txt", Size: int64(i * 1000), Result: ResOverwritten, IsPath: true})
	}
	c.Errors = append(c.Errors, "δοκιμαστικό σφάλμα")
	c.Finish(false)
	pdfPath := filepath.Join(dir, "πιστοποιητικό.pdf")
	jp, err := SaveCertificate(c, pdfPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if jp != filepath.Join(dir, "πιστοποιητικό.json") {
		t.Fatal(jp)
	}
	pdf, _ := os.ReadFile(pdfPath)
	if n := checkXref(t, pdf); n < 10 {
		t.Fatalf("only %d objects", n)
	}
	js, _ := os.ReadFile(jp)
	got, _, err := VerifyCertificate(js)
	if err != nil || got.Disk == nil || got.Disk.Serial != "4C530001230411" {
		t.Fatalf("json next to the PDF: %v", err)
	}
	if !bytes.Contains(pdf, []byte("/EmbeddedFiles")) || !bytes.Contains(pdf, []byte("/Type /EmbeddedFile")) {
		t.Fatal("JSON not attached")
	}
	if c := bytes.Count(pdf, []byte("/Type /Page ")); c < 4 {
		t.Fatalf("%d pages", c)
	}
	txt := pdfText(t, pdf)
	if txt == "" {
		t.Skip("pdftotext not installed: Greek text extraction not checked")
	}
	for _, want := range []string{"Πιστοποιητικό οριστικής διαγραφής", "Σβήσιμο ολόκληρου δίσκου", "SanDisk Ultra", "4C530001230411",
		"αρχείο179.txt", "Επαλήθευση γνησιότητας", "Αντικαταστάθηκε και διαγράφηκε", "δοκιμαστικό σφάλμα", "ΟΛΟΚΛΗΡΩΘΗΚΕ ΜΕ ΣΦΑΛΜΑΤΑ", c.ID} {
		if !strings.Contains(txt, want) {
			t.Errorf("PDF text lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(txt[:min(len(txt), 3000)])
	}
	if q, err := exec.LookPath("qpdf"); err == nil {
		if out, err := exec.Command(q, "--check", pdfPath).CombinedOutput(); err != nil {
			t.Fatalf("qpdf --check: %v\n%s", err, out)
		}
	}
}

// A certificate made before the salt (unsalted SHA-256 of the path, no name_salt)
// still verifies, and its paths can still be looked up.
func TestWipeCertificateOldUnsalted(t *testing.T) {
	withCertDir(t)
	c := sampleCert()
	path := c.Items[0].Name
	c.NamesHidden = true
	for i := range c.Items {
		if c.Items[i].IsPath {
			h := sha256.Sum256([]byte(c.Items[i].Name))
			c.Items[i].NameSHA256, c.Items[i].Name = hex.EncodeToString(h[:]), ""
		}
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	s, err := signCertificateWith(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	data := s.JSON()
	if bytes.Contains(data, []byte("name_salt")) || bytes.Contains(data, []byte("name_hmac")) {
		t.Fatal("old-format fixture has new fields")
	}
	got, _, err := VerifyCertificate(data)
	if err != nil {
		t.Fatal("old certificate rejected:", err)
	}
	if n := CertFindPath(got, path); len(n) != 1 || n[0] != 1 {
		t.Fatalf("old lookup: %v", n)
	}
	if _, err := RenderCertificatePDF(s, "old.json"); err != nil {
		t.Fatal(err)
	}
}

// pdfWordBoxes returns the words of a PDF with their boxes (pdftotext -bbox).
func pdfWordBoxes(t *testing.T, pdf []byte) (words []string, xMax, yMax []float64, pageW, pageH float64) {
	t.Helper()
	bin, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext not installed")
	}
	p := filepath.Join(t.TempDir(), "b.pdf")
	os.WriteFile(p, pdf, 0o600)
	out, err := exec.Command(bin, "-bbox", "-enc", "UTF-8", p, "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	pg := regexp.MustCompile(`<page width="([\d.]+)" height="([\d.]+)">`).FindSubmatch(out)
	pageW, _ = strconv.ParseFloat(string(pg[1]), 64)
	pageH, _ = strconv.ParseFloat(string(pg[2]), 64)
	re := regexp.MustCompile(`<word xMin="[\d.]+" yMin="[\d.]+" xMax="([\d.]+)" yMax="([\d.]+)">([^<]*)</word>`)
	for _, m := range re.FindAllSubmatch(out, -1) {
		x, _ := strconv.ParseFloat(string(m[1]), 64)
		y, _ := strconv.ParseFloat(string(m[2]), 64)
		words = append(words, string(m[3]))
		xMax, yMax = append(xMax, x), append(yMax, y)
	}
	return
}

// QA #6/#7: rows and values longer than a page continue on the next pages (nothing
// is lost), and characters the fonts lack are printed as their code points.
func TestWipeCertificatePDFHostile(t *testing.T) {
	withCertDir(t)
	c := NewWipeCertificate(CertFiles, WipeDoD7, false, "2.1.0")
	longName := strings.Repeat("Ж", 10000)              // one 10,000-character "word"
	longPath := `\\?\C:\` + strings.Repeat(`Я\`, 16000) // a 32,000-character long path
	c.Description = strings.Repeat("Ю", 20000)          // a kv value longer than a page
	c.Add(CertItem{Name: longName, Size: 1, Result: ResOverwritten, IsPath: true})
	c.Add(CertItem{Name: longPath, Size: 2, Result: ResDeletedOnly, Reason: strings.Repeat("λόγος ", 2000), IsPath: true})
	c.Add(CertItem{Name: "😀 שלום مرحبا 漢字\x07.txt", Size: 3, Result: ResOverwritten, IsPath: true})
	for i := 0; i < 40; i++ {
		c.Add(CertItem{Name: "μικρό" + strconv.Itoa(i), Result: ResOverwritten})
	}
	c.Finish(false)
	s, err := SignCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Certificate) <= 48<<10 {
		t.Fatal("the JSON appendix would repeat the names: make them longer")
	}
	pdf, err := RenderCertificatePDF(s, "x.json")
	if err != nil {
		t.Fatal(err)
	}
	pdfPath := filepath.Join(t.TempDir(), "h.pdf")
	os.WriteFile(pdfPath, pdf, 0o600)
	checkXref(t, pdf)
	if q, err := exec.LookPath("qpdf"); err == nil {
		if out, err := exec.Command(q, "--check", pdfPath).CombinedOutput(); err != nil {
			t.Fatalf("qpdf --check: %v\n%s", err, out)
		}
	}
	txt := pdfText(t, pdf)
	if txt == "" {
		t.Skip("pdftotext not installed")
	}
	for _, w := range []struct {
		r    string
		want int
	}{{"Ж", 10000}, {"Я", 16000}, {"Ю", 20000}} {
		if got := strings.Count(txt, w.r); got != w.want {
			t.Errorf("%s: %d of %d characters in the text", w.r, got, w.want)
		}
	}
	if got := strings.Count(txt, "λόγος"); got != 2000 {
		t.Errorf("reason: %d of 2000 words", got)
	}
	for _, code := range []string{"[U+1F600]", "[U+05E9]", "[U+05DC]", "[U+0645]", "[U+6F22]", "[U+5B57]", "[U+0007]"} {
		if !strings.Contains(strings.Join(strings.Fields(txt), ""), code) {
			t.Errorf("%s not printed", code)
		}
	}
	if strings.Contains(txt, "?") && strings.Contains(txt, "? ש") {
		t.Error("a character printed as ?")
	}
	if !strings.Contains(txt, "μικρό39") {
		t.Error("rows after the long ones are missing")
	}
	// every word inside the page
	words, xMax, yMax, pw, ph := pdfWordBoxes(t, pdf)
	for i := range words {
		if xMax[i] > pw-pdfMargin+1 || yMax[i] > ph {
			t.Fatalf("%q outside the page: x %.1f y %.1f", words[i], xMax[i], yMax[i])
		}
	}
}

// QA #8: long «Υπολογιστής» and «Ανοίγει» values of the recovery kit wrap inside the page.
func TestRecoveryKitLongValues(t *testing.T) {
	rk := testKey(t)
	computer := strings.Repeat("ΥΠΟΛΟΓΙΣΤΗΣ-ΛΟΓΙΣΤΗΡΙΟΥ-", 4) // ~100 characters, no spaces
	var stores []string
	for i := 0; i < 12; i++ {
		stores = append(stores, "Φάκελος cloud με μεγάλο όνομα "+strconv.Itoa(i))
	}
	kit, err := NewKitInfo(rk, computer, stores, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := RecoveryKitPDF(kit)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("ZZIP_KIT_OUT") != "" {
		os.WriteFile(filepath.Join(os.Getenv("ZZIP_KIT_OUT"), "kit-long.pdf"), pdf, 0o600)
	}
	words, xMax, yMax, pw, ph := pdfWordBoxes(t, pdf)
	all := strings.Join(words, "")
	if !strings.Contains(all, strings.ReplaceAll(computer, " ", "")) {
		t.Error("the computer name is not whole")
	}
	for i := range words {
		if xMax[i] > pw-40 || yMax[i] > ph-20 {
			t.Fatalf("%q outside the page: x %.1f y %.1f", words[i], xMax[i], yMax[i])
		}
	}
	if !strings.Contains(all, "…") {
		t.Error("too many stores were not shortened with …")
	}
}
