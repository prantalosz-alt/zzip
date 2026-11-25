package main

import (
	"errors"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"sync/atomic"
	"time"

	_ "image/jpeg"

	xdraw "golang.org/x/image/draw"

	"github.com/makiuchi-d/gozxing"
	mdetector "github.com/makiuchi-d/gozxing/multi/qrcode/detector"
	"github.com/makiuchi-d/gozxing/qrcode"
	qrdecoder "github.com/makiuchi-d/gozxing/qrcode/decoder"
	qrdetector "github.com/makiuchi-d/gozxing/qrcode/detector"
)

// qrImageLevel renders text as a QR code (black on white, with a quiet zone) with an
// error-correction level ("L", "M", "Q", "H"): long codes (v4 invites) use "L" so the
// modules stay big enough to scan.
func qrImageLevel(text string, size int, level string) (image.Image, error) {
	hints := map[gozxing.EncodeHintType]interface{}{
		gozxing.EncodeHintType_ERROR_CORRECTION: level,
		gozxing.EncodeHintType_MARGIN:           4,
		gozxing.EncodeHintType_CHARACTER_SET:    "UTF-8",
	}
	m, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, size, size, hints)
	if err != nil {
		return nil, err
	}
	img := image.NewRGBA(image.Rect(0, 0, m.GetWidth(), m.GetHeight()))
	for y := 0; y < m.GetHeight(); y++ {
		for x := 0; x < m.GetWidth(); x++ {
			c := color.RGBA{255, 255, 255, 255}
			if m.Get(x, y) {
				c = color.RGBA{15, 23, 42, 255}
			}
			img.SetRGBA(x, y, c)
		}
	}
	return img, nil
}

func saveQR(text, path string, size int) error { return saveQRLevel(text, path, size, "M") }

func saveQRLevel(text, path string, size int, level string) error {
	img, err := qrImageLevel(text, size, level)
	if err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}

// errQRPanic: the picture made a decoder panic (a bug in it, or a crafted file).
var errQRPanic = errors.New("η εικόνα δεν διαβάστηκε (μη έγκυρο αρχείο εικόνας)")

// errQRTimeout / errQRBusy: a picture that takes too long to read (a crafted one, such
// as a grid of many finder-like squares) is given up on, so the window never freezes.
var (
	errQRTimeout = errors.New("η εικόνα δεν διαβάστηκε έγκαιρα: δεν μοιάζει με καθαρή φωτογραφία ενός κωδικού QR. Δοκίμασε μια πιο καθαρή εικόνα μόνο του κωδικού")
	errQRBusy    = errors.New("μια προηγούμενη εικόνα διαβάζεται ακόμα: δοκίμασε ξανά σε λίγα δευτερόλεπτα")
)

// qrReadMsg is the message shown when readQRFile fails.
func qrReadMsg(err error) string {
	switch {
	case errors.Is(err, errQRBusy):
		return "Μια προηγούμενη εικόνα διαβάζεται ακόμα. Δοκίμασε ξανά σε λίγα δευτερόλεπτα."
	case errors.Is(err, errQRTimeout):
		return "Η εικόνα δεν διαβάστηκε έγκαιρα: δεν μοιάζει με καθαρή εικόνα ενός κωδικού QR. Δοκίμασε πιο καθαρή φωτογραφία ή πληκτρολόγησε το κείμενο."
	}
	return "Δεν διαβάστηκε QR στην εικόνα. Δοκίμασε πιο καθαρή φωτογραφία ή πληκτρολόγησε το κείμενο."
}

// qrDeadline is how long the window waits for a picture to be read.
var qrDeadline = 3 * time.Second

// qrBusy: a decode still runs (one that was given up on keeps running to its end: the
// decoders cannot be stopped); a second one is not started next to it.
var qrBusy atomic.Bool

// readQRFile decodes a QR code from a picture (a photo or a screenshot of an invitation).
// It is called on the window thread, so the decode runs on its own goroutine and the
// window waits at most qrDeadline for it. A panic in the image or QR decoders (a crafted
// picture) is an error, never a crash of Zzip.
func readQRFile(path string) (txt string, err error) {
	if !qrBusy.CompareAndSwap(false, true) {
		return "", errQRBusy
	}
	type result struct {
		txt string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer qrBusy.Store(false)
		var r result
		if !endStep("qr decode", func() { r.txt, r.err = qrDecodeFile(path) }) {
			r = result{"", errQRPanic}
		}
		ch <- r
	}()
	t := time.NewTimer(qrDeadline)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.txt, r.err
	case <-t.C:
		return "", errQRTimeout
	}
}

// qrDecodeFile is decodeQRFile (tests make it panic).
var qrDecodeFile = decodeQRFile

func decodeQRFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	// refuse "image bombs" (tiny files that declare gigantic dimensions)
	cfg, _, err := image.DecodeConfig(f)
	if err != nil {
		return "", err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > 25_000_000 || cfg.Width > 12000 || cfg.Height > 12000 {
		return "", errors.New("Η εικόνα είναι υπερβολικά μεγάλη")
	}
	if _, err := f.Seek(0, 0); err != nil {
		return "", err
	}
	img, _, err := image.Decode(f)
	if err != nil {
		return "", err
	}
	// a QR code needs far fewer pixels: scale big photos down (fast, little memory)
	if b := img.Bounds(); b.Dx()*b.Dy() > 4_000_000 {
		scale := math.Sqrt(4_000_000 / float64(b.Dx()*b.Dy()))
		small := image.NewGray(image.Rect(0, 0, int(float64(b.Dx())*scale), int(float64(b.Dy())*scale)))
		xdraw.ApproxBiLinear.Scale(small, small.Bounds(), img, b, xdraw.Src, nil)
		img = small
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return "", err
	}
	return decodeQR(bmp)
}

// qrMaxTriples bounds the fallback reader below: how many layouts of three finder-like
// squares it tries to decode (each try is a full sampling and decode). A real picture of
// one code has a handful; a crafted grid of finder-like squares has thousands.
const qrMaxTriples = 12

// qrMaxCenters: with more finder-like squares than this, the fallback is not tried at
// all (picking the triples alone grows with the cube of their number).
const qrMaxCenters = 24

// decodeQR reads one QR code. The plain reader stops looking for finder patterns once
// it has three that agree in size, and a large code (a v4 invite is version 32) can hold
// a data pattern that looks like one: then it picks the wrong three and fails (about 1
// in 30 v4 invites, even as a perfect PNG). So on failure it tries the reader for a
// clean, straight picture of nothing but the code (a saved PNG or a screenshot), and
// last a bounded multi-code search, which keeps every candidate and tries each triple
// (decodeQRTriples).
func decodeQR(bmp *gozxing.BinaryBitmap) (string, error) {
	hard := map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true}
	res, err := qrcode.NewQRCodeReader().Decode(bmp, hard)
	if err == nil {
		return res.GetText(), nil
	}
	if r, e := qrcode.NewQRCodeReader().Decode(bmp, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true}); e == nil {
		return r.GetText(), nil
	}
	if txt, e := decodeQRTriples(bmp, hard); e == nil {
		return txt, nil
	}
	return "", err
}

// decodeQRTriples is gozxing's multi-code reader with bounds: at most qrMaxCenters
// finder-like squares and qrMaxTriples triples of them are tried; the first that decodes
// wins (an invitation picture holds one code).
func decodeQRTriples(bmp *gozxing.BinaryBitmap, hints map[gozxing.DecodeHintType]interface{}) (string, error) {
	matrix, err := bmp.GetBlackMatrix()
	if err != nil {
		return "", err
	}
	if n := countQRCenters(matrix, hints); n > qrMaxCenters {
		return "", gozxing.NewNotFoundException("too many finder-like patterns (%d)", n)
	}
	infos, err := mdetector.NewMultiFinderPatternFinder(matrix, nil).FindMulti(hints)
	if err != nil {
		return "", err
	}
	det, dec := qrdetector.NewDetector(matrix), qrdecoder.NewDecoder()
	for i, info := range infos {
		if i >= qrMaxTriples {
			break
		}
		r, err := det.ProcessFinderPatternInfo(info)
		if err != nil {
			continue
		}
		d, err := dec.Decode(r.GetBits(), hints)
		if err == nil && d.GetText() != "" {
			return d.GetText(), nil
		}
	}
	return "", gozxing.NewNotFoundException()
}

// countQRCenters counts the finder-like squares of the picture the way the multi-code
// finder scans for them (every row, TRY_HARDER), without picking triples of them.
func countQRCenters(matrix *gozxing.BitMatrix, hints map[gozxing.DecodeHintType]interface{}) int {
	f := qrdetector.NewFinderPatternFinder(matrix, nil)
	skip := qrdetector.FinderPatternFinder_MIN_SKIP
	if _, hard := hints[gozxing.DecodeHintType_TRY_HARDER]; !hard {
		skip = max((3*matrix.GetHeight())/(4*qrdetector.FinderPatternFinder_MAX_MODULES), skip)
	}
	sc := make([]int, 5)
	for i := skip - 1; i < matrix.GetHeight(); i += skip {
		qrdetector.FinderPatternFinder_doClearCounts(sc)
		state := 0
		for j := 0; j < matrix.GetWidth(); j++ {
			switch {
			case matrix.Get(j, i):
				if state&1 == 1 {
					state++
				}
				sc[state]++
			case state&1 == 1:
				sc[state]++
			case state == 4:
				if qrdetector.FinderPatternFinder_foundPatternCross(sc) && f.HandlePossibleCenter(sc, i, j) {
					state = 0
					qrdetector.FinderPatternFinder_doClearCounts(sc)
				} else {
					qrdetector.FinderPatternFinder_doShiftCounts2(sc)
					state = 3
				}
			default:
				state++
				sc[state]++
			}
		}
		if qrdetector.FinderPatternFinder_foundPatternCross(sc) {
			f.HandlePossibleCenter(sc, i, matrix.GetWidth())
		}
		if len(f.GetPossibleCenters()) > qrMaxCenters {
			break
		}
	}
	return len(f.GetPossibleCenters())
}
