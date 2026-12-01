package core

// «Στείλε με link»: files are encrypted here with a random 32-byte key and only
// the ciphertext is uploaded (Supabase function "zzip-send" + private bucket).
// The link is <page>#<id>.<key>: the key sits in the URL fragment, which
// browsers never send to any server, so the server cannot read the files.
//
// The format is built from what WebCrypto has (the recipient may have only a
// browser), so AES-256-GCM, not XChaCha20:
//
//	header = "ZZSEND" | version (1) | log2(chunk) (1) | prefix (8) | metaLen (4, BE) | metaCt
//	metaCt = AES-GCM(key, nonce = prefix | FFFFFFFF, aad = the 20 bytes before it, meta JSON)
//	chunk i = AES-GCM(key, nonce = prefix | BE32(i), aad = header | BE32(i) | final, ≤1 MiB)
//
// Every chunk but the last carries exactly 1 MiB; the last (final = 1) carries
// 0..1 MiB, so cutting the stream anywhere, reordering or swapping chunks, or
// touching the header makes decryption fail. The meta JSON is padded with
// spaces to a multiple of 256 bytes so it doesn't reveal the exact name length.
//
// Version 2 (2.4) also pads the CONTENT before encryption, so the stored object (and
// the size the server, the network and the download page see) reveals only a size
// bucket (SendPaddedSize: the next power of two from 1 KiB up to 1 MiB, then whole
// MiB): the plaintext stream is the content followed by meta.pad zero bytes, and the
// real length is meta.size, inside the encrypted metadata. Readers strip the padding;
// version 1 links (no padding, pad absent) still decode.
// Several files travel as one standard (stored) .zip inside the stream.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	SendChunk      = 1 << 20
	sendChunkLog   = 20
	sendMagic      = "ZZSEND"
	sendVersion    = 2 // written; 1 (no content padding) is still read
	sendVersionV1  = 1
	sendFixedLen   = len(sendMagic) + 1 + 1 + 8 + 4
	sendMetaMax    = 64 << 10
	sendMetaPad    = 256
	SendMaxCipher  = 50 << 20 // Supabase free plan: 50 MB per object (keep in step with the function)
	SendMaxPlain   = 49 << 20 // padded to whole MiB, plus header and tags: under SendMaxCipher
	sendKindFile   = "file"
	sendKindZip    = "zip"
	sendTagSize    = 16
	sendMetaNonce  = 0xFFFFFFFF
	sendDefaultAPI = "https://jvdjxywtpztyvzovbssj.supabase.co"
	// The publishable key: public by design, it only lets requests reach the gateway.
	sendDefaultKey = "sb_publishable_PUgYLwIYdjsO_c1W2wMX_w_NKf00o9l"
)

var (
	ErrSendCorrupt  = errors.New("Το αρχείο του link είναι αλλοιωμένο ή το κλειδί λάθος (αντιγράφηκε όλο το link;)")
	ErrSendTooBig   = fmt.Errorf("Μέχρι %d MB συνολικά ανά link", SendMaxPlain>>20)
	ErrSendBadLink  = errors.New("Δεν είναι έγκυρο link του Zzip (πρέπει να τελειώνει σε #…κωδικός…)")
	ErrSendGone     = errors.New("Το link έληξε, ακυρώθηκε ή χρησιμοποιήθηκε ήδη όσες φορές επέτρεπε")
	ErrSendNotReady = errors.New("Ο αποστολέας δεν έχει τελειώσει ακόμα το ανέβασμα· δοκίμασε σε λίγο")
)

// SendMeta travels encrypted inside the header.
type SendMeta struct {
	Kind  string     `json:"kind"` // "file" or "zip"
	Name  string     `json:"name"` // name to save as
	Size  int64      `json:"size"` // plaintext size
	Files []SendFile `json:"files,omitempty"`
	// Pad: zero bytes after the content in the encrypted stream (version 2; set by
	// SendEncrypt, stripped by SendDecrypt).
	Pad int64 `json:"pad,omitempty"`
}

// SendPaddedSize is the size bucket a content of n bytes is padded to: the next power
// of two, at least 1 KiB, up to 1 MiB; above that the next whole MiB.
func SendPaddedSize(n int64) int64 {
	if n <= 1<<10 {
		return 1 << 10
	}
	if n <= SendChunk {
		p := int64(1 << 10)
		for p < n {
			p <<= 1
		}
		return p
	}
	return (n + SendChunk - 1) / SendChunk * SendChunk
}

// zeroReader gives n zero bytes.
type zeroReader struct{ n int64 }

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.n {
		p = p[:z.n]
	}
	clear(p)
	z.n -= int64(len(p))
	return len(p), nil
}

type sendCount struct {
	r io.Reader
	n int64
}

func (c *sendCount) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type SendFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func sendAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("send: key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func sendNonce(prefix []byte, ctr uint32) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[8:], ctr)
	return n
}

func sendAAD(header []byte, i uint32, final bool) []byte {
	a := make([]byte, len(header)+5)
	copy(a, header)
	binary.BigEndian.PutUint32(a[len(header):], i)
	if final {
		a[len(a)-1] = 1
	}
	return a
}

// SendCipherSize is the exact ciphertext size for a plaintext of n bytes and a
// header of headerLen bytes.
func SendCipherSize(headerLen int, n int64) int64 {
	chunks := n / SendChunk
	if n%SendChunk != 0 || n == 0 {
		chunks++
	}
	return int64(headerLen) + n + chunks*sendTagSize
}

// SendEncrypt writes header and chunks for the plaintext read from r (which
// must deliver exactly meta.Size bytes), padded to SendPaddedSize(meta.Size).
func SendEncrypt(w io.Writer, key []byte, meta SendMeta, r io.Reader) error {
	aead, err := sendAEAD(key)
	if err != nil {
		return err
	}
	if meta.Size < 0 {
		return errors.New("send: negative size")
	}
	meta.Pad = SendPaddedSize(meta.Size) - meta.Size
	real := &sendCount{r: r}
	r = io.MultiReader(io.LimitReader(real, meta.Size), &zeroReader{meta.Pad})
	mj, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if pad := (sendMetaPad - len(mj)%sendMetaPad) % sendMetaPad; pad > 0 {
		mj = append(mj, bytes.Repeat([]byte(" "), pad)...)
	}
	if len(mj) > sendMetaMax-sendTagSize {
		return errors.New("Πάρα πολλά ή πολύ μεγάλα ονόματα αρχείων για ένα link")
	}
	prefix := make([]byte, 8)
	if _, err := rand.Read(prefix); err != nil {
		return err
	}
	fixed := make([]byte, 0, sendFixedLen)
	fixed = append(fixed, sendMagic...)
	fixed = append(fixed, sendVersion, sendChunkLog)
	fixed = append(fixed, prefix...)
	fixed = binary.BigEndian.AppendUint32(fixed, uint32(len(mj)+sendTagSize))
	header := aead.Seal(fixed, sendNonce(prefix, sendMetaNonce), mj, bytes.Clone(fixed))
	if _, err := w.Write(header); err != nil {
		return err
	}

	// One chunk of look-ahead: a chunk is final only if nothing follows it.
	cur := make([]byte, SendChunk)
	next := make([]byte, SendChunk)
	n, err := io.ReadFull(r, cur)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	var total int64
	out := make([]byte, 0, SendChunk+sendTagSize)
	for i := uint32(0); ; i++ {
		if i == sendMetaNonce {
			return ErrSendTooBig
		}
		final := n < SendChunk
		m := 0
		if !final {
			m, err = io.ReadFull(r, next)
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return err
			}
			final = m == 0
		}
		total += int64(n)
		out = aead.Seal(out[:0], sendNonce(prefix, i), cur[:n], sendAAD(header, i, final))
		if _, err := w.Write(out); err != nil {
			return err
		}
		if final {
			break
		}
		cur, next, n = next, cur, m
	}
	clear(cur)
	clear(next)
	if extra, _ := real.r.Read(make([]byte, 1)); total != meta.Size+meta.Pad || real.n != meta.Size || extra != 0 {
		return errors.New(msgf("send: read %d bytes, expected %d (το αρχείο άλλαξε στο μεταξύ;)", real.n+int64(extra), meta.Size))
	}
	return nil
}

// SendDecrypt checks and decrypts a whole ciphertext held in memory.
func SendDecrypt(ct, key []byte) (SendMeta, []byte, error) {
	var meta SendMeta
	aead, err := sendAEAD(key)
	if err != nil {
		return meta, nil, err
	}
	if len(ct) < sendFixedLen || string(ct[:len(sendMagic)]) != sendMagic {
		return meta, nil, ErrSendCorrupt
	}
	if ct[6] != sendVersion && ct[6] != sendVersionV1 {
		return meta, nil, errors.New("Το link φτιάχτηκε από νεότερη έκδοση του Zzip· ενημέρωσε το Zzip")
	}
	if ct[7] != sendChunkLog {
		return meta, nil, ErrSendCorrupt
	}
	prefix := ct[8:16]
	ml := int(binary.BigEndian.Uint32(ct[16:20]))
	if ml < sendTagSize || ml > sendMetaMax || len(ct) < sendFixedLen+ml {
		return meta, nil, ErrSendCorrupt
	}
	header := ct[:sendFixedLen+ml]
	mj, err := aead.Open(nil, sendNonce(prefix, sendMetaNonce), header[sendFixedLen:], header[:sendFixedLen])
	if err != nil {
		return meta, nil, ErrSendCorrupt
	}
	if err := json.Unmarshal(bytes.TrimRight(mj, " "), &meta); err != nil {
		return meta, nil, ErrSendCorrupt
	}
	body := ct[len(header):]
	if meta.Size < 0 || meta.Pad < 0 || (ct[6] == sendVersionV1 && meta.Pad != 0) || meta.Size > SendMaxCipher || meta.Pad > SendMaxCipher {
		return meta, nil, ErrSendCorrupt
	}
	stream := meta.Size + meta.Pad
	if SendCipherSize(len(header), stream) != int64(len(ct)) {
		return meta, nil, ErrSendCorrupt
	}
	plain := make([]byte, 0, stream)
	for i := uint32(0); ; i++ {
		n := min(len(body), SendChunk+sendTagSize)
		final := n == len(body)
		plain, err = aead.Open(plain, sendNonce(prefix, i), body[:n], sendAAD(header, i, final))
		if err != nil {
			clear(plain)
			return meta, nil, ErrSendCorrupt
		}
		body = body[n:]
		if final {
			break
		}
	}
	if int64(len(plain)) != stream {
		clear(plain)
		return meta, nil, ErrSendCorrupt
	}
	clear(plain[meta.Size:]) // the padding (zeros anyway): never handed out
	plain = plain[:meta.Size:meta.Size]
	meta.Pad = 0
	meta.Name = SafeSendName(meta.Name, meta.Kind)
	return meta, plain, nil
}

var badNameChars = regexp.MustCompile(`[<>:"/\\|?*]`)

// invisibleRune: the characters core.safeJoin refuses in archive names:
// control (C0, C1), format (bidi overrides like U+202E, zero-width joiners,
// BOM…), line/paragraph separators, private use, and U+FFFD. They can make
// «photo\u202Egpj.exe» look like «photoexe.jpg».
func invisibleRune(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) || r == utf8.RuneError
}

// SafeSendName turns the (sender-chosen) name into a plain Windows file name,
// with the rules of core.safeJoin/isReservedWin but repairing instead of
// refusing: suspicious characters become "_", reserved device names (CON,
// AUX.txt, COM1.tar.gz, also their NFKC look-alikes) get a "_" prefix, a name
// that would end in a dot or space (also after NFKC) gets a "_" suffix. The
// page's safeName (web/send/index.html) does exactly the same;
// TestSendJSInterop checks they agree.
func SafeSendName(name, kind string) string {
	name = strings.Map(func(r rune) rune {
		if invisibleRune(r) {
			return '_'
		}
		return r
	}, strings.ToValidUTF8(name, "_"))
	name = strings.ReplaceAll(name, "\\", "/")
	name = name[strings.LastIndexByte(name, '/')+1:]
	name = strings.TrimSpace(badNameChars.ReplaceAllString(name, "_"))
	name = strings.TrimRight(name, ". ")
	if name == "" {
		name = msg("αρχείο")
	}
	if utf8.RuneCountInString(name) > 120 {
		r := []rune(name)
		ext := []rune(filepath.Ext(name))
		if len(ext) > 16 {
			ext = nil
		}
		name = strings.TrimRight(string(r[:120-len(ext)]), ". ") + string(ext)
	}
	if kind == sendKindZip && !strings.EqualFold(filepath.Ext(name), ".zip") {
		name += ".zip"
	}
	k := norm.NFKC.String(name)
	if isReservedWin(name) || isReservedWin(k) {
		name = "_" + name
	}
	if strings.HasSuffix(k, ".") || strings.HasSuffix(k, " ") {
		name += "_"
	}
	return name
}

// sendRiskyExt: extensions Windows runs (or that run something) on a double-click.
var sendRiskyExt = map[string]bool{
	".exe": true, ".scr": true, ".com": true, ".bat": true, ".cmd": true, ".ps1": true, ".psm1": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".wsf": true, ".wsh": true, ".hta": true,
	".msi": true, ".msp": true, ".lnk": true, ".url": true, ".reg": true, ".cpl": true, ".jar": true, ".pif": true,
	".dll": true, ".msc": true, ".scf": true, ".inf": true, ".chm": true, ".docm": true, ".xlsm": true, ".pptm": true,
	".iso": true, ".img": true, ".vhd": true, ".vhdx": true, ".appref-ms": true, ".gadget": true, ".xll": true,
	".sct": true, ".jnlp": true, ".cab": true, ".html": true, ".htm": true, ".svg": true,
}

// SendRiskyName reports whether a (safe) file name is a program or script.
func SendRiskyName(name string) bool {
	return sendRiskyExt[strings.ToLower(filepath.Ext(name))]
}

// Risky lists the names in the link that are programs or scripts: the file
// itself, or the entries of the .zip.
func (m SendMeta) Risky() []string {
	var out []string
	if SendRiskyName(m.Name) {
		out = append(out, m.Name)
	}
	for _, f := range m.Files {
		if n := SafeSendName(f.Name, sendKindFile); SendRiskyName(n) {
			out = append(out, n)
		}
	}
	return out
}

// SendZoneIdentifier is the Mark-of-the-Web written on a received file, as a
// browser would: zone Internet, with the page's origin (never the #key).
func SendZoneIdentifier(page string) []byte {
	z := "[ZoneTransfer]\r\nZoneId=3\r\n"
	if u, err := url.Parse(page); err == nil && u.Scheme == "https" && u.Host != "" {
		origin := "https://" + u.Host + "/"
		z += "ReferrerUrl=" + origin + "\r\nHostUrl=" + origin + "\r\n"
	}
	return []byte(z)
}

// ---------- packing ----------

// SendPack reads the chosen files into one plaintext: the file itself when
// there is one, a standard stored .zip when there are several.
func SendPack(ctx context.Context, paths []string) (SendMeta, []byte, error) {
	var meta SendMeta
	if len(paths) == 0 {
		return meta, nil, errors.New("Διάλεξε τουλάχιστον ένα αρχείο")
	}
	var sum int64
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return meta, nil, err
		}
		if !st.Mode().IsRegular() {
			return meta, nil, errors.New(msgf("«%s» δεν είναι απλό αρχείο", filepath.Base(p)))
		}
		sum += st.Size()
		if sum > SendMaxPlain {
			return meta, nil, ErrSendTooBig
		}
	}
	if len(paths) == 1 {
		data, err := readCapped(paths[0], SendMaxPlain)
		if err != nil {
			return meta, nil, err
		}
		meta = SendMeta{Kind: sendKindFile, Name: SafeSendName(filepath.Base(paths[0]), sendKindFile), Size: int64(len(data))}
		return meta, data, nil
	}
	// Reserve the whole zip up front (contents + headers), so the buffer is not
	// regrown by doubling; each file is streamed into it twice-read (CRC, then copy).
	var buf bytes.Buffer
	buf.Grow(int(min(sum+int64(len(paths))*1024+1024, SendMaxPlain+64<<10)))
	zw := zip.NewWriter(&buf)
	used := map[string]bool{}
	meta = SendMeta{Kind: sendKindZip, Name: "Zzip-" + time.Now().Format("2006-01-02") + ".zip"}
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return meta, nil, err
		}
		name := uniqueZipName(filepath.Base(p), used)
		n, err := zipStoreFile(zw, p, name)
		if err != nil {
			return meta, nil, err
		}
		meta.Files = append(meta.Files, SendFile{Name: name, Size: n})
		if buf.Len() > SendMaxPlain {
			return meta, nil, ErrSendTooBig
		}
	}
	if err := zw.Close(); err != nil {
		return meta, nil, err
	}
	if buf.Len() > SendMaxPlain {
		return meta, nil, ErrSendTooBig
	}
	meta.Size = int64(buf.Len())
	return meta, buf.Bytes(), nil
}

// zipStoreFile adds p as a stored entry with sizes and CRC in the local header
// (no data descriptor): one pass computes the CRC, a second streams the bytes
// into the zip and must see the same bytes.
func zipStoreFile(zw *zip.Writer, p, name string) (int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	h := crc32.NewIEEE()
	n, err := io.Copy(h, io.LimitReader(f, SendMaxPlain+1))
	if err != nil {
		return 0, err
	}
	if n > SendMaxPlain {
		return 0, ErrSendTooBig
	}
	fh := &zip.FileHeader{Name: name, Method: zip.Store, CRC32: h.Sum32(), CompressedSize64: uint64(n), UncompressedSize64: uint64(n)}
	if st, err := f.Stat(); err == nil {
		fh.ModifiedDate, fh.ModifiedTime = dosTime(st.ModTime())
	}
	if !isASCII(name) {
		fh.Flags |= 0x800 // UTF-8 names (Greek)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	w, err := zw.CreateRaw(fh)
	if err != nil {
		return 0, err
	}
	h2 := crc32.NewIEEE()
	m, err := io.Copy(io.MultiWriter(w, h2), io.LimitReader(f, n))
	if err != nil {
		return 0, err
	}
	if m != n || h2.Sum32() != fh.CRC32 {
		return 0, errors.New(msgf("Το «%s» άλλαξε όσο διαβαζόταν· δοκίμασε ξανά", filepath.Base(p)))
	}
	return n, nil
}

func readCapped(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	if st, err := f.Stat(); err == nil && st.Size() <= max {
		buf.Grow(int(st.Size()) + 512) // exact, not doubled
	}
	_, err = buf.ReadFrom(io.LimitReader(f, max+1))
	if err == nil && int64(buf.Len()) > max {
		err = ErrSendTooBig
	}
	return buf.Bytes(), err
}

func uniqueZipName(base string, used map[string]bool) string {
	name := SafeSendName(base, sendKindFile)
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 2; used[strings.ToLower(name)]; i++ {
		name = fmt.Sprintf("%s (%d)%s", stem, i, ext)
	}
	used[strings.ToLower(name)] = true
	return name
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func dosTime(t time.Time) (date, tm uint16) {
	if t.Year() < 1980 {
		t = time.Date(1980, 1, 1, 0, 0, 0, 0, time.Local)
	}
	date = uint16(t.Day() + int(t.Month())<<5 + (t.Year()-1980)<<9)
	tm = uint16(t.Second()/2 + t.Minute()<<5 + t.Hour()<<11)
	return
}

// ---------- links ----------

// NewSendKey returns a fresh random 32-byte key.
func NewSendKey() ([]byte, error) {
	k := make([]byte, 32)
	_, err := rand.Read(k)
	return k, err
}

var sendIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)

// SendLinkURL builds page#id.key.
func SendLinkURL(page, id string, key []byte) string {
	return page + "#" + id + "." + base64.RawURLEncoding.EncodeToString(key)
}

// ParseSendLink accepts a whole link, or only its "id.key" part.
func ParseSendLink(s string) (id string, key []byte, err error) {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '#'); i >= 0 {
		s = s[i+1:]
	}
	id, k, ok := strings.Cut(s, ".")
	if !ok || !sendIDRe.MatchString(id) {
		return "", nil, ErrSendBadLink
	}
	key, err = base64.RawURLEncoding.DecodeString(k)
	if err != nil || len(key) != 32 {
		return "", nil, ErrSendBadLink
	}
	return id, key, nil
}

// ---------- server ----------

// SendClient talks to the zzip-send function. Base is the project URL
// (https://<ref>.supabase.co); every URL the function hands back must live under it.
type SendClient struct {
	Base   string
	APIKey string
	HTTP   *http.Client
}

func DefaultSendClient() *SendClient {
	return &SendClient{Base: sendDefaultAPI, APIKey: sendDefaultKey, HTTP: newUpdateClient(15 * time.Minute)}
}

// SendLink is what the sender keeps to share or cancel a link.
type SendLink struct {
	ID          string
	Key         []byte
	DeleteToken string
	ExpiresAt   time.Time
}

type sendStatusErr struct {
	code int
	body string
}

func (e *sendStatusErr) Error() string {
	switch e.code {
	case http.StatusNotFound:
		return ErrSendGone.Error()
	case http.StatusConflict:
		return ErrSendNotReady.Error()
	case http.StatusTooManyRequests:
		return msg("Έφτιαξες πολλά links σε λίγη ώρα· δοκίμασε ξανά σε μία ώρα")
	case http.StatusInsufficientStorage:
		return msg("Ο χώρος για links είναι προσωρινά γεμάτος· δοκίμασε αργότερα")
	case http.StatusRequestEntityTooLarge:
		return ErrSendTooBig.Error()
	}
	return msgf("Ο διακομιστής απάντησε %d", e.code)
}

func (c *SendClient) fn(route string) string {
	return c.Base + "/functions/v1/zzip-send/" + route
}

func (c *SendClient) do(ctx context.Context, method, rawURL string, body io.Reader, size int64, ctype string, out any, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return err
	}
	if !secureURL(req.URL) {
		return errors.New("μόνο HTTPS")
	}
	if body != nil {
		req.ContentLength = size
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("apikey", c.APIKey)
	req.Header.Set("User-Agent", "Zzip")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &sendStatusErr{resp.StatusCode, string(b)}
	}
	if w, ok := out.(io.Writer); ok {
		n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
		if err == nil && n > limit {
			err = ErrSendCorrupt
		}
		return err
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out)
}

func (c *SendClient) postJSON(ctx context.Context, route string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, c.fn(route), bytes.NewReader(b), int64(len(b)), "application/json", out, 0)
}

// ownsURL reports whether u is an HTTPS URL on our project below path prefix.
func (c *SendClient) ownsURL(u, prefix string) bool {
	pu, err := url.Parse(u)
	if err != nil || !secureURL(pu) {
		return false
	}
	base, _ := url.Parse(c.Base)
	return pu.Host == base.Host && pu.Scheme == base.Scheme && strings.HasPrefix(pu.Path, prefix) && !strings.Contains(pu.Path, "..")
}

type progressReader struct {
	r          io.Reader
	done, size int64
	prog       Progress
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.done += int64(n)
	if p.prog != nil {
		p.prog(p.done, p.size)
	}
	return n, err
}

// SendUpload registers a link and uploads the ciphertext.
func (c *SendClient) SendUpload(ctx context.Context, ct []byte, key []byte, expiresIn time.Duration, maxDownloads int, prog Progress) (SendLink, error) {
	var l SendLink
	if len(ct) > SendMaxCipher {
		return l, ErrSendTooBig
	}
	var res struct {
		ID          string `json:"id"`
		UploadURL   string `json:"uploadUrl"`
		DeleteToken string `json:"deleteToken"`
		ExpiresAt   string `json:"expiresAt"`
	}
	in := map[string]any{"size": len(ct), "expiresIn": int(expiresIn / time.Second), "maxDownloads": maxDownloads}
	if err := c.postJSON(ctx, "create", in, &res); err != nil {
		return l, err
	}
	if !sendIDRe.MatchString(res.ID) || !c.ownsURL(res.UploadURL, "/storage/v1/object/upload/sign/zzip-send/"+res.ID) {
		return l, errors.New("Μη αναμενόμενη απάντηση από τον διακομιστή")
	}
	l = SendLink{ID: res.ID, Key: key, DeleteToken: res.DeleteToken}
	l.ExpiresAt, _ = time.Parse(time.RFC3339, res.ExpiresAt)
	pr := &progressReader{r: bytes.NewReader(ct), size: int64(len(ct)), prog: prog}
	if err := c.do(ctx, http.MethodPut, res.UploadURL, pr, int64(len(ct)), "application/octet-stream", nil, 0); err != nil {
		c.SendDelete(context.Background(), l) // best effort: don't leave a half link behind
		return SendLink{}, err
	}
	return l, nil
}

// SendDelete cancels a link (object and counter are removed).
func (c *SendClient) SendDelete(ctx context.Context, l SendLink) error {
	return c.postJSON(ctx, "delete", map[string]string{"id": l.ID, "deleteToken": l.DeleteToken}, nil)
}

// SendInfo is what /meta tells about a live link (nothing secret).
type SendInfo struct {
	Size      int64     `json:"size"`
	ExpiresAt time.Time `json:"expiresAt"`
	Remaining int       `json:"remaining"`
	Ready     bool      `json:"ready"`
}

func (c *SendClient) SendMetaInfo(ctx context.Context, id string) (SendInfo, error) {
	var i SendInfo
	if !sendIDRe.MatchString(id) {
		return i, ErrSendBadLink
	}
	err := c.do(ctx, http.MethodGet, c.fn("meta?id="+id), nil, 0, "", &i, 0)
	return i, err
}

// SendReceive uses one download of the link and decrypts it in memory.
func (c *SendClient) SendReceive(ctx context.Context, link string, prog Progress) (SendMeta, []byte, error) {
	var meta SendMeta
	id, key, err := ParseSendLink(link)
	if err != nil {
		return meta, nil, err
	}
	defer clear(key)
	var res struct {
		URL  string `json:"url"`
		Size int64  `json:"size"`
	}
	if err := c.do(ctx, http.MethodGet, c.fn("download?id="+id), nil, 0, "", &res, 0); err != nil {
		return meta, nil, err
	}
	if res.Size <= 0 || res.Size > SendMaxCipher || !c.ownsURL(res.URL, "/storage/v1/object/sign/zzip-send/"+id) {
		return meta, nil, errors.New("Μη αναμενόμενη απάντηση από τον διακομιστή")
	}
	buf := bytes.NewBuffer(make([]byte, 0, res.Size))
	w := &progressWriter{w: buf, size: res.Size, prog: prog}
	if err := c.do(ctx, http.MethodGet, res.URL, nil, 0, "", w, res.Size); err != nil {
		return meta, nil, err
	}
	if int64(buf.Len()) != res.Size {
		return meta, nil, ErrSendCorrupt
	}
	return SendDecrypt(buf.Bytes(), key)
}

type progressWriter struct {
	w          io.Writer
	done, size int64
	prog       Progress
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.done += int64(n)
	if p.prog != nil {
		p.prog(p.done, p.size)
	}
	return n, err
}
