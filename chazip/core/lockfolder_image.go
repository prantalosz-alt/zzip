package core

// Images of the locked folders: decoded only in memory (viewer, thumbnails), EXIF
// orientation applied, thumbnails kept in an encrypted cache inside the vault
// (<folder>\.zzipvault\thumbs.zzt) so nothing reaches the Windows thumbnail cache.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/image/bmp"
	xdraw "golang.org/x/image/draw"
	"golang.org/x/image/tiff"
	"golang.org/x/image/webp"
)

const (
	// LFThumbSize is the longest side of a thumbnail, in pixels.
	LFThumbSize = 192
	// MaxImagePixels: bigger images are refused (the viewer holds 4 bytes/pixel).
	MaxImagePixels = 64_000_000
	// MaxImageFile: the biggest image file decoded in memory.
	MaxImageFile = 256 << 20
	// maxDecodeBytes: what a decoder may allocate for one image (by colour model, bit
	// depth, JPEG sampling and progressive coefficients, PNG interlacing).
	maxDecodeBytes = 256 << 20
	// maxViewBytes: decoder + the upright NRGBA copy the viewer keeps.
	maxViewBytes = 512 << 20
	// maxAmplify + 64 × file size: the most a file may make the decoder allocate
	maxAmplify = 64 << 20
	// maxThumbAmplify + 64 × file size: the same for the THUMBNAIL path, which is the
	// one that runs by itself over a whole folder and (unlike the viewer) was never
	// asked for by the user picture by picture. It is a quarter of maxAmplify: for a
	// real photo the 64 × file size term is what decides (a JPEG holds about 0,3 bytes
	// per pixel and costs about 3, so 64 × its size is ~20 × its cost), and the fixed
	// term only ever matters for a tiny file claiming a huge picture — exactly the bomb.
	// Without it, DecodeImage and MakeThumb on the same 49 bytes of "progressive JPEG"
	// allocated 64 MiB each, 102 MB in all, for one thumbnail of 192 px.
	maxThumbAmplify = 16 << 20
	// decodeTimeout: a decoder still reading its input after this fails.
	decodeTimeout = 8 * time.Second
	maxJPEGScans  = 64   // progressive scans (each one walks every block)
	maxThumbSide  = 2048 // an embedded EXIF thumbnail bigger than this is ignored
	lfThumbMagic  = "ZZLT"
	lfThumbMax    = 1 << 20
)

var (
	errNotImage = errors.New("δεν είναι εικόνα που ανοίγει μέσα στο Zzip")
	errTooSlow  = errors.New("η εικόνα αργεί υπερβολικά να αποκωδικοποιηθεί (ίσως είναι αλλοιωμένη)")
)

// lfDecoders: explicit, so no other registered format is ever tried on vault data.
// gif.Decode keeps only the first frame (it stops reading there), and Go refuses a
// frame bigger than the logical screen, so frames × size is the screen size.
var lfDecoders = map[string]struct {
	decode func(io.Reader) (image.Image, error)
	config func(io.Reader) (image.Config, error)
}{
	"jpeg": {jpeg.Decode, jpeg.DecodeConfig},
	"png":  {png.Decode, png.DecodeConfig},
	"gif":  {gif.Decode, gif.DecodeConfig},
	"bmp":  {bmp.Decode, bmp.DecodeConfig},
	"webp": {webp.Decode, webp.DecodeConfig},
	"tiff": {tiff.Decode, tiff.DecodeConfig},
}

// IsViewableImage reports whether name opens in Zzip's image viewer.
func IsViewableImage(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".gif", ".bmp", ".dib", ".webp", ".tif", ".tiff":
		return true
	}
	return false
}

// imageFormat sniffs the format from the first bytes (never from the name).
func imageFormat(b []byte) string {
	switch {
	case len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return "jpeg"
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "png"
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return "gif"
	case bytes.HasPrefix(b, []byte("BM")):
		return "bmp"
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "webp"
	case bytes.HasPrefix(b, []byte("II*\x00")), bytes.HasPrefix(b, []byte("MM\x00*")):
		return "tiff"
	}
	return ""
}

// ImageInfo is what the header of an image says, and what decoding it would cost.
type ImageInfo struct {
	Format string
	Width  int
	Height int
	Cost   int64 // bytes the decoder allocates (estimate, on the safe side)
}

// ImageHeader reads only the header of an image (data may be just its first bytes):
// format, size and decoding cost. It is the one check every decode path goes through
// (viewer, thumbnails, EXIF thumbnails, the scan's «too small» rule).
func ImageHeader(data []byte) (ImageInfo, error) {
	f := imageFormat(data)
	d, ok := lfDecoders[f]
	if !ok {
		return ImageInfo{}, errNotImage
	}
	c, err := d.config(bytes.NewReader(data))
	if err != nil {
		return ImageInfo{}, err
	}
	in := ImageInfo{Format: f, Width: c.Width, Height: c.Height}
	if c.Width <= 0 || c.Height <= 0 {
		return in, errNotImage
	}
	px := int64(c.Width) * int64(c.Height)
	switch f {
	case "jpeg":
		cost, ok := jpegCost(data, c.Width, c.Height)
		if !ok {
			return in, errors.New("αλλοιωμένο ή ασυνήθιστο JPEG")
		}
		in.Cost = cost
	case "png":
		in.Cost = px * modelBytes(c.ColorModel)
		if len(data) > 28 && data[28] == 1 { // Adam7: every pass is a separate image too
			in.Cost *= 2
		}
	case "webp":
		in.Cost = px * modelBytes(c.ColorModel) * 2 // lossless: ARGB words, then NRGBA
	default:
		in.Cost = px * modelBytes(c.ColorModel)
	}
	return in, nil
}

// ReadImageHeader reads from r only as much as the header needs (4 KB, then 16, 64…
// up to max bytes, until ImageHeader succeeds) and returns what ImageHeader says.
func ReadImageHeader(r io.Reader, max int) (ImageInfo, error) {
	buf := make([]byte, 0, 4<<10)
	want := 4 << 10
	for {
		n, err := io.ReadFull(r, buf[len(buf):min(want, max)])
		buf = buf[:len(buf)+n]
		in, herr := ImageHeader(buf)
		if herr == nil || err != nil || len(buf) >= max {
			return in, herr
		}
		want *= 4
		nb := make([]byte, len(buf), min(want, max))
		copy(nb, buf)
		buf = nb
	}
}

// modelBytes: bytes per pixel of the image a decoder returns for this colour model
// (unknown: 8, the widest Go has).
func modelBytes(m color.Model) int64 {
	if _, ok := m.(color.Palette); ok {
		return 1
	}
	switch m {
	case color.GrayModel, color.AlphaModel:
		return 1
	case color.Gray16Model, color.Alpha16Model:
		return 2
	case color.YCbCrModel:
		return 3
	case color.RGBAModel, color.NRGBAModel, color.CMYKModel, color.NYCbCrAModel:
		return 4
	}
	return 8 // RGBA64, NRGBA64 (16-bit PNG/TIFF) and anything else
}

// jpegCost reads the frame header (SOFn) and counts what image/jpeg allocates: the
// padded YCbCr (or Gray) planes for its sampling factors, the K plane and the CMYK
// result of 4-component files, and 256 bytes per 8×8 block per component for
// progressive files. More than maxJPEGScans scans: refused (each walks every block).
func jpegCost(data []byte, w, h int) (int64, bool) {
	scans := bytes.Count(data, []byte{0xFF, 0xDA})
	if scans > maxJPEGScans {
		return 0, false
	}
	for i := 2; i+4 <= len(data); {
		if data[i] != 0xFF {
			return 0, false
		}
		m := data[i+1]
		if m == 0xFF {
			i++
			continue
		}
		if m == 0xD8 || m == 0x01 || (m >= 0xD0 && m <= 0xD7) {
			i += 2
			continue
		}
		n := int(binary.BigEndian.Uint16(data[i+2:]))
		if n < 2 || i+2+n > len(data) || m == 0xDA || m == 0xD9 {
			return 0, false
		}
		if m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC {
			seg := data[i+4 : i+2+n]
			if len(seg) < 6 {
				return 0, false
			}
			nc := int(seg[5])
			if nc != 1 && nc != 3 && nc != 4 || len(seg) < 6+3*nc {
				return 0, false
			}
			prog := m == 0xC2 || m == 0xC6 || m == 0xCA || m == 0xCE
			var hs, vs [4]int64
			var maxH, maxV int64 = 1, 1
			for k := 0; k < nc; k++ {
				hs[k], vs[k] = int64(seg[7+3*k]>>4), int64(seg[7+3*k]&0x0F)
				if hs[k] < 1 || vs[k] < 1 || hs[k] > 4 || vs[k] > 4 {
					return 0, false
				}
				maxH, maxV = max(maxH, hs[k]), max(maxV, vs[k])
			}
			if nc == 1 {
				maxH, maxV = 1, 1
			}
			mxx := (int64(w) + 8*maxH - 1) / (8 * maxH)
			myy := (int64(h) + 8*maxV - 1) / (8 * maxV)
			area := 64 * maxH * maxV * mxx * myy
			cost := area // Y (or Gray)
			if nc >= 3 {
				cost += 2 * area // Cb, Cr: full size in Go's "flex" mode, the safe side
			}
			if nc == 4 {
				cost += 64*hs[3]*vs[3]*mxx*myy + 4*int64(w)*int64(h) // K, then CMYK
			}
			if prog {
				for k := 0; k < nc; k++ {
					cost += mxx * myy * hs[k] * vs[k] * 256
				}
			}
			return cost, true
		}
		i += 2 + n
	}
	return 0, false
}

// deadlineReader fails reads after a deadline, so a decoder stuck in a crafted file
// stops (decoders read their input as they go).
type deadlineReader struct {
	r     *bytes.Reader
	until time.Time
}

func (d *deadlineReader) Read(p []byte) (int, error) {
	if time.Now().After(d.until) {
		return 0, errTooSlow
	}
	if len(p) > 64<<10 {
		p = p[:64<<10] // check the clock at least every 64 KB
	}
	return d.r.Read(p)
}

// decodeImage is the only place that decodes an image: header first, the size and
// cost limits, then the decoder with a deadline; the result must have the size the
// header announced. extra: what the caller allocates on top (the viewer's upright
// copy). Besides the absolute caps, the cost may not exceed amplify + 64 × the file's
// size: a tiny file claiming a huge picture (a few bytes of "progressive JPEG" or of
// zero-filled 16-bit PNG) is refused before anything is allocated. amplify is
// maxAmplify for the viewer and the tighter maxThumbAmplify for thumbnails.
func decodeImage(data []byte, budget, extra, amplify int64) (image.Image, ImageInfo, error) {
	in, err := ImageHeader(data)
	if err != nil {
		return nil, in, err
	}
	if int64(in.Width)*int64(in.Height) > MaxImagePixels || in.Cost > min(budget, maxDecodeBytes) ||
		in.Cost+extra > amplify+64*int64(len(data)) {
		return nil, in, errors.New(msgf("η εικόνα είναι πολύ μεγάλη για να ανοίξει μέσα στο Zzip (%d×%d)· χρησιμοποίησε «Άνοιγμα με πρόγραμμα»", in.Width, in.Height))
	}
	img, err := lfDecoders[in.Format].decode(&deadlineReader{r: bytes.NewReader(data), until: time.Now().Add(decodeTimeout)})
	if err != nil {
		return nil, in, err
	}
	if b := img.Bounds(); b.Dx() > in.Width || b.Dy() > in.Height {
		ZeroImage(img)
		return nil, in, errors.New("η εικόνα δεν έχει το μέγεθος που δηλώνει")
	}
	return img, in, nil
}

// DecodeImage decodes an image from memory for the viewer, refusing ones that are
// too big or too costly, and turns it upright by its EXIF orientation (JPEG, TIFF).
func DecodeImage(data []byte) (image.Image, error) {
	orient := 1
	if f := imageFormat(data); f == "jpeg" || f == "tiff" {
		orient = ExifOrientation(data)
	}
	in, err := ImageHeader(data)
	if err != nil {
		return nil, err
	}
	keep, extra := 4*int64(in.Width)*int64(in.Height), int64(0) // the viewer's bitmap
	if orient > 1 {
		extra = 8 * int64(in.Width) * int64(in.Height) // NRGBA copy + turned copy
	}
	img, _, err := decodeImage(data, maxViewBytes-keep-extra, extra, maxAmplify)
	if err != nil {
		return nil, err
	}
	return Orient(img, orient), nil
}

// ---- EXIF ----

// ExifOrientation returns the EXIF orientation (1..8) of a JPEG or TIFF, 1 if none.
func ExifOrientation(data []byte) int {
	tiffData := exifTIFF(data)
	if tiffData == nil {
		return 1
	}
	o, _, _ := parseExif(tiffData)
	if o < 1 || o > 8 {
		return 1
	}
	return o
}

// exifTIFF finds the TIFF structure: a whole TIFF file, or a JPEG's APP1 "Exif" block.
func exifTIFF(data []byte) []byte {
	if imageFormat(data) == "tiff" {
		return data
	}
	if imageFormat(data) != "jpeg" {
		return nil
	}
	i := 2
	for i+4 <= len(data) {
		if data[i] != 0xFF {
			return nil
		}
		m := data[i+1]
		if m == 0xD8 || m == 0x01 || (m >= 0xD0 && m <= 0xD7) {
			i += 2
			continue
		}
		if m == 0xDA || m == 0xD9 { // image data starts: no EXIF before it
			return nil
		}
		n := int(binary.BigEndian.Uint16(data[i+2:]))
		if n < 2 || i+2+n > len(data) {
			return nil
		}
		seg := data[i+4 : i+2+n]
		if m == 0xE1 && len(seg) > 6 && string(seg[:6]) == "Exif\x00\x00" {
			return seg[6:]
		}
		i += 2 + n
	}
	return nil
}

// parseExif reads IFD0's orientation and IFD1's embedded JPEG thumbnail.
func parseExif(t []byte) (orient int, thumbOff, thumbLen int) {
	if len(t) < 8 {
		return 0, 0, 0
	}
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 0, 0, 0
	}
	ifd := int(bo.Uint32(t[4:]))
	for n := 0; n < 2 && ifd > 0 && ifd+2 <= len(t); n++ {
		cnt := int(bo.Uint16(t[ifd:]))
		if cnt > 1000 || ifd+2+cnt*12+4 > len(t) {
			return
		}
		for k := 0; k < cnt; k++ {
			e := t[ifd+2+k*12:]
			tag, typ := bo.Uint16(e), bo.Uint16(e[2:])
			val := func() int {
				if typ == 3 { // SHORT
					return int(bo.Uint16(e[8:]))
				}
				return int(bo.Uint32(e[8:]))
			}
			switch {
			case n == 0 && tag == 0x0112:
				orient = val()
			case n == 1 && tag == 0x0201:
				thumbOff = val()
			case n == 1 && tag == 0x0202:
				thumbLen = val()
			}
		}
		ifd = int(bo.Uint32(t[ifd+2+cnt*12:]))
	}
	if thumbOff <= 0 || thumbLen <= 0 || thumbOff+thumbLen > len(t) {
		thumbOff, thumbLen = 0, 0
	}
	return
}

// exifThumbnail returns the JPEG thumbnail a camera embedded (nil if none).
func exifThumbnail(data []byte) []byte {
	t := exifTIFF(data)
	if t == nil {
		return nil
	}
	_, off, n := parseExif(t)
	if n == 0 || imageFormat(t[off:off+n]) != "jpeg" {
		return nil
	}
	return t[off : off+n]
}

// ---- orientation ----

// Orient turns img by EXIF orientation o (1 = as is; 6 = 90° clockwise; 8 = 90°
// anticlockwise; 3 = 180°; 2, 4, 5, 7 = mirrored variants).
func Orient(img image.Image, o int) image.Image {
	if o <= 1 || o > 8 {
		return img
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	swap := o >= 5
	dw, dh := w, h
	if swap {
		dw, dh = h, w
	}
	src := toNRGBA(img)
	dst := image.NewNRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var dx, dy int
			switch o {
			case 2:
				dx, dy = w-1-x, y
			case 3:
				dx, dy = w-1-x, h-1-y
			case 4:
				dx, dy = x, h-1-y
			case 5:
				dx, dy = y, x
			case 6:
				dx, dy = h-1-y, x
			case 7:
				dx, dy = h-1-y, w-1-x
			case 8:
				dx, dy = y, w-1-x
			}
			si := y*src.Stride + x*4
			di := dy*dst.Stride + dx*4
			copy(dst.Pix[di:di+4], src.Pix[si:si+4])
		}
	}
	if src != img {
		ZeroImage(src)
	}
	return dst
}

// Rotate90 turns an image a quarter clockwise (cw) or anticlockwise (viewer buttons).
func Rotate90(img image.Image, cw bool) image.Image {
	if cw {
		return Orient(img, 6)
	}
	return Orient(img, 8)
}

func toNRGBA(img image.Image) *image.NRGBA {
	if n, ok := img.(*image.NRGBA); ok && n.Rect.Min == (image.Point{}) {
		return n
	}
	b := img.Bounds()
	n := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(n, n.Rect, img, b.Min, draw.Src)
	return n
}

// ZeroImage clears the pixels of a decoded image (best effort: common types).
func ZeroImage(img image.Image) {
	switch m := img.(type) {
	case *image.NRGBA:
		clear(m.Pix)
	case *image.RGBA:
		clear(m.Pix)
	case *image.YCbCr:
		clear(m.Y)
		clear(m.Cb)
		clear(m.Cr)
	case *image.Gray:
		clear(m.Pix)
	case *image.Paletted:
		clear(m.Pix)
	case *image.CMYK:
		clear(m.Pix)
	case *image.NYCbCrA:
		clear(m.Y)
		clear(m.Cb)
		clear(m.Cr)
		clear(m.A)
	}
}

// ---- thumbnails ----

// FitSize scales w×h to fit inside max×max (never enlarges).
func FitSize(w, h, maxSide int) (int, int) {
	if w <= maxSide && h <= maxSide {
		return w, h
	}
	if w >= h {
		return maxSide, max(1, h*maxSide/w)
	}
	return max(1, w*maxSide/h), maxSide
}

// Scale draws img into a new image of w×h (bilinear).
func Scale(img image.Image, w, h int) *image.NRGBA {
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	xdraw.ApproxBiLinear.Scale(dst, dst.Rect, img, img.Bounds(), xdraw.Src, nil)
	return dst
}

// MakeThumb makes a JPEG thumbnail (longest side size) of an image file in memory.
// A camera's embedded EXIF thumbnail is used when it is big enough (fast for big
// libraries); the result is upright.
func MakeThumb(data []byte, size int) ([]byte, error) {
	f := imageFormat(data)
	if f == "" {
		return nil, errNotImage
	}
	orient := 1
	if f == "jpeg" || f == "tiff" {
		orient = ExifOrientation(data)
	}
	var img image.Image
	if et := exifThumbnail(data); et != nil { // same checks as any image
		if in, err := ImageHeader(et); err == nil && in.Format == "jpeg" &&
			max(in.Width, in.Height) >= size*3/4 && max(in.Width, in.Height) <= maxThumbSide {
			if m, _, err := decodeImage(et, maxDecodeBytes, 0, maxThumbAmplify); err == nil {
				img = m
			}
		}
	}
	if img == nil {
		m, _, err := decodeImage(data, maxDecodeBytes, 0, maxThumbAmplify)
		if err != nil {
			return nil, err
		}
		img = m
	}
	b := img.Bounds()
	w, h := FitSize(b.Dx(), b.Dy(), size)
	small := Scale(img, w, h)
	ZeroImage(img)
	up := Orient(small, orient)
	var buf bytes.Buffer
	err := jpeg.Encode(&buf, up, &jpeg.Options{Quality: 82})
	ZeroImage(small)
	ZeroImage(up)
	return buf.Bytes(), err
}

// ---- the encrypted thumbnail cache ----

// lfThumbs is an append-only file of sealed records [u32 length][sealed(file \0 jpeg)],
// read once into memory on first use. Stale records (files gone) are dropped by
// compaction.
type lfThumbs struct {
	f      *LockedFolder
	mu     sync.Mutex
	loaded bool
	m      map[string][]byte
	dead   int
}

func (t *lfThumbs) path() string { return filepath.Join(LFBox(t.f.Root), lfThumbsName) }

func (t *lfThumbs) loadLocked() {
	if t.loaded {
		return
	}
	t.loaded, t.m, t.dead = true, map[string][]byte{}, 0
	b, err := os.ReadFile(t.path())
	if err != nil {
		return
	}
	defer clear(b)
	for len(b) >= 4 {
		n := int(binary.BigEndian.Uint32(b))
		if n <= 0 || n > lfThumbMax || 4+n > len(b) {
			break // a record cut by a crash: the rest is rewritten by compaction
		}
		pt, err := cvOpen32(t.f.tAEAD, lfThumbMagic, t.f.V.vid, b[4:4+n])
		b = b[4+n:]
		if err != nil {
			t.dead++
			continue
		}
		name, jp, ok := bytes.Cut(pt, []byte{0})
		if !ok {
			t.dead++
			continue
		}
		if _, dup := t.m[string(name)]; dup {
			t.dead++
		}
		t.m[string(name)] = jp
	}
}

func (t *lfThumbs) get(file string) ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.f.Closed() {
		return nil, false
	}
	t.loadLocked()
	b, ok := t.m[file]
	return b, ok
}

func (t *lfThumbs) put(file string, jp []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.f.Closed() {
		return ErrCVLocked
	}
	t.loadLocked()
	rec, err := cvSeal32(t.f.tAEAD, lfThumbMagic, t.f.V.vid, append([]byte(file+"\x00"), jp...))
	if err != nil {
		return err
	}
	fh, err := os.OpenFile(t.path(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer fh.Close()
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(rec)))
	if _, err := fh.Write(append(n[:], rec...)); err != nil {
		return err
	}
	t.m[file] = jp
	return nil
}

func (t *lfThumbs) drop(file string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.m[file]; ok {
		clear(t.m[file])
		delete(t.m, file)
		t.dead++
	}
}

// forget zeroes the thumbnails in memory (lock).
func (t *lfThumbs) forget() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, b := range t.m {
		clear(b)
	}
	t.m, t.loaded = nil, false
}

// compact rewrites the cache without stale records (files no longer in the vault).
func (t *lfThumbs) compact(live map[string]bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.f.Closed() {
		return ErrCVLocked
	}
	t.loadLocked()
	for k, b := range t.m {
		if !live[k] {
			clear(b)
			delete(t.m, k)
			t.dead++
		}
	}
	if t.dead == 0 {
		return nil
	}
	var out bytes.Buffer
	for k, jp := range t.m {
		rec, err := cvSeal32(t.f.tAEAD, lfThumbMagic, t.f.V.vid, append([]byte(k+"\x00"), jp...))
		if err != nil {
			return err
		}
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(rec)))
		out.Write(n[:])
		out.Write(rec)
	}
	if err := cvWriteAtomic(t.path(), out.Bytes()); err != nil {
		return err
	}
	t.dead = 0
	return nil
}

// Thumb returns the JPEG thumbnail of an image of the folder, from the encrypted cache
// or made now in memory (and cached). Not for videos/HEIC/RAW (errNotImage).
func (f *LockedFolder) Thumb(ctx context.Context, e CVEntry) ([]byte, error) {
	if b, ok := f.thumbs.get(e.File); ok {
		return b, nil
	}
	if !IsViewableImage(e.Path) {
		return nil, errNotImage
	}
	data, _, err := f.V.ReadAll(ctx, e.File, MaxImageFile)
	if err != nil {
		return nil, err
	}
	jp, err := MakeThumb(data, LFThumbSize)
	Zero(data)
	if err != nil {
		return nil, err
	}
	f.thumbs.put(e.File, jp)
	return jp, nil
}

// CompactThumbs drops thumbnails of files no longer in the folder.
func (f *LockedFolder) CompactThumbs() error {
	live := map[string]bool{}
	for _, e := range f.Entries() {
		live[e.File] = true
	}
	return f.thumbs.compact(live)
}
