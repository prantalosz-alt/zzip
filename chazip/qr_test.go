package main

import (
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chazip/core"

	"github.com/makiuchi-d/gozxing"
)

func TestQRRoundTrip(t *testing.T) {
	id, _ := core.NewIdentity("Μαρία Παπαδοπούλου")
	p := filepath.Join(t.TempDir(), "q.png")
	if err := saveQR(id.Invite(), p, 360); err != nil {
		t.Fatal(err)
	}
	got, err := readQRFile(p)
	if err != nil || got != id.Invite() {
		t.Fatalf("%q %v", got, err)
	}
	c, err := core.ParseInvite(got)
	if err != nil || c.Name != "Μαρία Παπαδοπούλου" {
		t.Fatal(err)
	}
}

func TestQRBigPhoto(t *testing.T) {
	// a 12 MP "photo" of a printed invite must still be read (after scaling down)
	p := t.TempDir() + "/big.png"
	if err := saveQR("ZZIP-CONTACT:2:test-big-photo", p, 3600); err != nil {
		t.Fatal(err)
	}
	got, err := readQRFile(p)
	if err != nil || got != "ZZIP-CONTACT:2:test-big-photo" {
		t.Fatal(got, err)
	}
}

// qrFalseFinderInvite is a real v4 invite whose QR code (version 32, level L) holds a
// data pattern that looks like a finder pattern: the plain gozxing reader stops at it,
// takes it for the third corner and fails ("dimension = 111"), although the code itself
// is valid. readQRFile must still read it (decodeQR falls back to the multi reader).
const qrFalseFinderInvite = "ZZIP-CONTACT:5:zpPOuc6szr3Ovc63z4I:kP2li9jRT1x0xQroS-6uqQa02jQVOYV2yLu-dcPuQFA:IB3a4KKE_-fZhwApKFY_xqX9B96JCt37Ko-prODYg04:awVB1xgxRhy46bW3kZMmBOMaIGCNywnB_WpYtbLPcrG2VuRnScCXnPO0dgtBVktQQtYTK2YSawBv6suKV-FAmWcJ85ys7pV0oYud4tnGxwt-MvdAS4poR3NpEJFHw2AVHaZikBmkazRteMyaY3N2wZjJpuANJgtnIFKzQMF65AcajWlSKpsz3VSgAZrMu3iWhHEtmQR6OoggD8kypyof-jO53VqgqvkwJ4cnX9JZ_4q7iWRrMfBHsRd9wGFMT5q95OIhrvaH7oGMKgIsdNOmClwl9GwugRuOGvw7cOBczCMNtVwySHA9j3hUQFJ7h0YYl4HBXyijH8GB4fVxNlRZMiZHBDiNWuOrqyoFicAD-HSAjINpXpKSIMq8lTmImoE-bxM0YOEjKeY0UpqTaGh3HeA7ThIXhjGZrENW-RU1tRMZSUnMtrO3sFsdAldfaHNNBsM58dnIJ5WzJPE4DkfP8ZDJHrizHNGjl_KCT7Qqt-pAyNoegApgxCOKjKzJN5mja4c0rDGkHwRnareIjtYdSXZAtgsi7sJ4kNqQytkv2ZG4yGcGbsqlViCeJdmET8o0RfGTc_kYWiIuZFydT-DFQ1tiUmg3rCY7sgxdcrp36BG61zNG1yOJmbUEo0woMCG7IUGaN5Mg22Ms9MKSNBUYItmNJoa9jtjMZoM12twysxGg5dlZTLW6nQpb7xM6h8RDmeu9gXhasFF0TbYvVwqJKgALuDSEUFfPQnoA9vDIV2oipLRD2FRIRuRFAWBImFSCRSWkA9KYsDGQmakBjKdrF4poGdCr5Du3Higj_xGArdBQ4BZOcqp7qrczn6VptDtu-Nh9vVxOLTJImcc_ByOnH0wH4vwcLbAPi3WGDFUgN8IIhgbOpcJl7IpJaCR2Hzh93-CLavA3LXEEIXkBknEgRiC8gsOSRAOyWaY6OHChiBWZZpo_3_UsnRd-ehZdPpcvTONhOdBwqitCCkWPhVMrrvCvsnFgvTa6SNMvSkNObmsvMFXC-kIWnNCYSffBbZg2suYtSPzMqBYKO4PPWjWQsNOLADxiVLeU1pA848oCPoNZEXsNMhooSYPOv1ZoqUh6mdkOTuthMHp8ASp_CdzI86BGEibCPwgL09it3ygcbpOW0XtYRxB69NCxqaemjdoAunZyjVYIPPG1Y2oGfDKsLbIxR3BvY_pknkqZK4QduiO3SavKLXUzwtAHcUrHMmUkSUYD4Jhbgdhp3FCID_U9oFylAHc2TTlsAbV7DcUjV0iJAPk8KTN1yAJAodet3bxBcQRPk9CjvOV3AJwQvrBU-BhHXQRkIVHPJWI_WjkxMwyjqHTOmilkZycrH6usY7mD99xmD6kE-BCqQJpjy_FwjjRPWpy9BCsp6jtoQ_uMJjK3ImsQewyH69xMnYCgcakwduQ4vde4TieW1iwv6Vya5XFHlZqgh-t-VZWQKuHI6cV0R8o4cnOBohAwGHkwkOXJkrBi_cdHuit3Pguy24ZrHNC6pdBUDgKwDcYoK_CYRqkHt8khv8IVtfhtBDtNPqRybaWtiRxF2WWQKaRYm0_s9JNRf39cydsWbPGXw9KGzu0:6BzzjoFwl-PWIDDtB1tgsdDYaFwMb33quPNTiuANPQDyOH1018AnAUxtVS17Oxg5HCbYS6SSetL7LkpibTkFDA:Iq-z9x3TzWrbwTnK7a7qkdec2QGEww1z7TR6yjqhQ73opJN_rv3FTlQhJlFpmnT-KRRshdAHc_uUQzUfkLghAg:tQztYQ"

// TestQRFalseFinderPattern: the code that made TestInviteV4QRRoundTrip fail about 1 run
// in 30 (each run makes a new random identity) reads back, as saved and as a photo-like
// scaled copy.
func TestQRFalseFinderPattern(t *testing.T) {
	if _, err := core.ParseInvite(qrFalseFinderInvite); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, size := range []int{540, 760} {
		p := filepath.Join(dir, fmt.Sprintf("qr%d.png", size))
		if err := saveQRLevel(qrFalseFinderInvite, p, size, "L"); err != nil {
			t.Fatal(err)
		}
		if got, err := readQRFile(p); err != nil || got != qrFalseFinderInvite {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}

// TestQRDecoderPanic: a picture that makes a decoder panic is an error, not a crash.
func TestQRDecoderPanic(t *testing.T) {
	old := qrDecodeFile
	defer func() { qrDecodeFile = old }()
	qrDecodeFile = func(string) (string, error) { panic("gozxing: index out of range") }
	if txt, err := readQRFile("x.png"); err == nil || txt != "" {
		t.Fatalf("panic gave %q %v", txt, err)
	}
}

// A v4 invite (~1,850 characters, post-quantum key + its signature) fits the invite dialog's
// QR (540 px, error correction L) and reads back from the saved picture.
func TestInviteV4QRRoundTrip(t *testing.T) {
	id, err := core.NewIdentity("Γιάννης")
	if err != nil {
		t.Fatal(err)
	}
	code := id.Invite()
	if len(code) < 1500 {
		t.Fatalf("expected a v4 invite, got %d characters", len(code))
	}
	p := filepath.Join(t.TempDir(), "qr.png")
	if err := saveQRLevel(code, p, 540, "L"); err != nil {
		t.Fatal(err)
	}
	got, err := readQRFile(p)
	if err != nil || got != code {
		t.Fatalf("read back: %v", err)
	}
	if c, err := core.ParseInvite(got); err != nil || len(c.KEM) == 0 {
		t.Fatalf("parse: %v", err)
	}
}

// finderGrid is the re-review's crafted picture (r45, H2): an n×n grid of squares that
// each look like a QR finder pattern, px pixels per module. The unbounded multi-code
// reader tried every right-angled triple of them and froze the window for minutes.
func finderGrid(n, px int) image.Image {
	cell := 9 * px
	w := n*cell + 2*px
	img := image.NewGray(image.Rect(0, 0, w, w))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for gy := 0; gy < n; gy++ {
		for gx := 0; gx < n; gx++ {
			ox, oy := px+gx*cell, px+gy*cell
			for y := 0; y < 7; y++ {
				for x := 0; x < 7; x++ {
					if x == 0 || x == 6 || y == 0 || y == 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4) {
						for dy := 0; dy < px; dy++ {
							for dx := 0; dx < px; dx++ {
								img.SetGray(ox+x*px+dx, oy+y*px+dy, color.Gray{0})
							}
						}
					}
				}
			}
		}
	}
	return img
}

// TestQRFinderGridDeadline: the crafted grid gives an error within the deadline, and the
// decode itself (which keeps running when given up on) ends soon too.
func TestQRFinderGridDeadline(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []int{6, 10, 14, 20} {
		p := filepath.Join(dir, fmt.Sprintf("grid%d.png", n))
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		png.Encode(f, finderGrid(n, 4))
		f.Close()
		st := time.Now()
		txt, err := readQRFile(p)
		if took := time.Since(st); took > qrDeadline+time.Second {
			t.Fatalf("n=%d: readQRFile took %v", n, took)
		}
		if err == nil || txt != "" {
			t.Fatalf("n=%d: %q %v", n, txt, err)
		}
		st = time.Now()
		if _, err := decodeQRFile(p); err == nil {
			t.Fatalf("n=%d: decoded", n)
		}
		if took := time.Since(st); took > qrDeadline {
			t.Fatalf("n=%d: the bounded decode itself took %v", n, took)
		}
		t.Logf("n=%d (%d squares): %v", n, n*n, time.Since(st))
	}
}

// TestQRDeadline: a decode slower than the deadline gives the Greek timeout error at the
// deadline, and a second picture is refused until the first decode has ended.
func TestQRDeadline(t *testing.T) {
	old, oldD := qrDecodeFile, qrDeadline
	defer func() { qrDecodeFile, qrDeadline = old, oldD }()
	release := make(chan struct{})
	ended := make(chan struct{})
	qrDecodeFile = func(string) (string, error) {
		defer close(ended)
		<-release
		return "late", nil
	}
	qrDeadline = 100 * time.Millisecond
	st := time.Now()
	if txt, err := readQRFile("x.png"); !errors.Is(err, errQRTimeout) || txt != "" {
		t.Fatalf("%q %v", txt, err)
	}
	if time.Since(st) > 2*time.Second {
		t.Fatal("did not give up at the deadline")
	}
	if _, err := readQRFile("y.png"); !errors.Is(err, errQRBusy) {
		t.Fatalf("second decode started next to the first: %v", err)
	}
	close(release)
	<-ended
	for i := 0; qrBusy.Load() && i < 100; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	qrDecodeFile = func(string) (string, error) { return "ok", nil }
	if txt, err := readQRFile("z.png"); err != nil || txt != "ok" {
		t.Fatalf("%q %v", txt, err)
	}
}

// TestQRTriplesFalseFinder: the bounded multi-code fallback alone still reads the code
// with the false finder pattern (the pure reader, tried before it, reads a saved PNG
// too, but not a photo of one).
func TestQRTriplesFalseFinder(t *testing.T) {
	for _, size := range []int{540, 760} {
		img, err := qrImageLevel(qrFalseFinderInvite, size, "L")
		if err != nil {
			t.Fatal(err)
		}
		bmp, err := gozxing.NewBinaryBitmapFromImage(img)
		if err != nil {
			t.Fatal(err)
		}
		hard := map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true}
		if txt, err := decodeQRTriples(bmp, hard); err != nil || txt != qrFalseFinderInvite {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}

// fix25 #6: a big photo is scanned well inside the deadline, so the decode is never
// given up on (which left an orphaned goroutine that blocked every next picture), and
// the «busy» message says how many seconds are left instead of «σε λίγα δευτερόλεπτα».
func TestQRBudgetAndBusyMessage(t *testing.T) {
	// the budget leaves a v4 invite (version 32: 153 modules with the quiet zone) about
	// 6 pixels a module
	if px := qrMaxPixels; px > 2_000_000 || px < 400_000 {
		t.Fatalf("qrMaxPixels %d", px)
	}
	p := t.TempDir() + "/big.png"
	if err := saveQR("ZZIP-CONTACT:2:test-budget", p, 3600); err != nil { // a 12 MP "photo"
		t.Fatal(err)
	}
	st := time.Now()
	got, err := decodeQRFile(p)
	took := time.Since(st)
	if err != nil || got != "ZZIP-CONTACT:2:test-budget" {
		t.Fatalf("%q %v", got, err)
	}
	if took > qrDeadline*3/4 {
		t.Fatalf("a 12 MP photo took %v of a %v deadline: the deadline will be hit", took, qrDeadline)
	}
	t.Logf("12 MP photo scanned in %v (deadline %v)", took, qrDeadline)

	// the busy error names the seconds left, and still is errQRBusy
	e := qrBusyErr{left: 4 * time.Second}
	if !errors.Is(e, errQRBusy) {
		t.Fatal("no longer errQRBusy")
	}
	if m := qrReadMsg(e); !strings.Contains(m, "4 δευτερόλεπτα") {
		t.Fatalf("%q", m)
	}
	if m := qrReadMsg(qrBusyErr{left: 900 * time.Millisecond}); !strings.Contains(m, "1 δευτερόλεπτο") {
		t.Fatalf("%q", m)
	}
	if m := qrReadMsg(qrBusyErr{}); !strings.Contains(m, "λίγα δευτερόλεπτα") {
		t.Fatalf("%q", m)
	}
	// a real second call while one runs is told a number too
	old, oldD := qrDecodeFile, qrDeadline
	defer func() { qrDecodeFile, qrDeadline = old, oldD }()
	release := make(chan struct{})
	ended := make(chan struct{})
	qrDecodeFile = func(string) (string, error) {
		defer close(ended)
		<-release
		return "late", nil
	}
	qrDeadline = 10 * time.Second
	first := make(chan struct{})
	go func() { defer close(first); readQRFile("x.png") }()
	defer func() { <-first }() // never restore qrDeadline while that one still reads it
	for i := 0; !qrBusy.Load() && i < 500; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	_, err = readQRFile("y.png")
	if !errors.Is(err, errQRBusy) {
		t.Fatalf("second decode: %v", err)
	}
	if !strings.Contains(err.Error(), "δευτερόλεπτ") {
		t.Fatalf("no seconds in %q", err)
	}
	close(release)
	<-ended
	for i := 0; qrBusy.Load() && i < 500; i++ {
		time.Sleep(10 * time.Millisecond)
	}
}
