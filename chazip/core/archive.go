package core

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/text/unicode/norm"
	"io"
	"io/fs"
	"math"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/klauspost/compress/zstd"
)

// Limits against hostile archives (zip bombs, millions of tiny entries).
const (
	MaxEntries  = 500_000
	diskReserve = 512 << 20 // always leave this much free space
	ErrTooMany  = errStr("Το αρχείο έχει υπερβολικά πολλά στοιχεία (πιθανή επίθεση)")
	ErrNoSpace  = errStr("Δεν υπάρχει αρκετός χώρος στον δίσκο για την αποσυμπίεση")
)

// ErrCancelled: the user stopped the operation. It is a sentinel rather than a fresh
// errors.New of the same text at each site so that code can recognise it with
// errors.Is instead of matching its Greek text, which the UI translates.
const ErrCancelled = errStr("Ακυρώθηκε")

// ErrUnsafeName: a name inside an archive that would escape the destination («..»,
// an absolute path, a device name). The offending name is wrapped around it.
const ErrUnsafeName = errStr("Μη ασφαλές όνομα μέσα στο αρχείο")

type errStr string

func (e errStr) Error() string { return string(e) }

// Progress receives bytes done and total. It may be nil.
type Progress func(done, total int64)

// Entry is one item inside an archive.
type Entry struct {
	Name  string
	Size  int64
	IsDir bool
}

type item struct {
	src  string // path on disk
	name string // name inside the archive (forward slashes)
	info fs.FileInfo
}

// Result describes a finished archive.
type Result struct {
	Files   int
	Skipped []string // links, devices and unreadable items that were not packed
}

// readable reports whether a non-directory entry should be packed as a file.
// Cloud "files on demand" (OneDrive, Dropbox, Google Drive) are reparse points that Go
// reports as ModeIrregular: they are real files and reading them downloads them.
func readable(m fs.FileMode) bool {
	if m.IsDir() {
		return false
	}
	return m&(fs.ModeSymlink|fs.ModeDevice|fs.ModeCharDevice|fs.ModeNamedPipe|fs.ModeSocket) == 0
}

// Options tune createWith.
type Options struct {
	Fast    bool                               // normal zstd level instead of maximum (big folders)
	Exclude func(name string, isDir bool) bool // skip entries by archive name
}

func collect(inputs []string, skipSame fs.FileInfo, excl func(string, bool) bool) ([]item, int64, []string, error) {
	var items []item
	var skipped []string
	var total int64
	used := map[string]bool{}
	add := func(src, name string, info fs.FileInfo) {
		if skipSame != nil && os.SameFile(info, skipSame) {
			return // never pack the archive into itself
		}
		items = append(items, item{src, name, info})
		if !info.IsDir() {
			total += info.Size()
		}
	}
	for _, in := range inputs {
		in = filepath.Clean(in)
		st, err := os.Lstat(in)
		if err != nil {
			return nil, 0, nil, err
		}
		base := uniqueName(filepath.Base(in), used)
		if !st.IsDir() {
			if readable(st.Mode()) {
				add(in, base, st)
			} else {
				skipped = append(skipped, in)
			}
			continue
		}
		err = filepath.WalkDir(in, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				skipped = append(skipped, p)
				if d != nil && d.IsDir() && p != in {
					return fs.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				skipped = append(skipped, p)
				return nil
			}
			if !info.IsDir() && !readable(info.Mode()) {
				skipped = append(skipped, p)
				return nil
			}
			rel, err := filepath.Rel(in, p)
			if err != nil {
				return err
			}
			name := base
			if rel != "." {
				name = base + "/" + filepath.ToSlash(rel)
			}
			if excl != nil && rel != "." && excl(name, info.IsDir()) {
				if info.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			add(p, name, info)
			return nil
		})
		if err != nil {
			return nil, 0, nil, err
		}
	}
	if len(items) == 0 {
		return nil, 0, skipped, errors.New("Δεν υπάρχουν αρχεία για συμπίεση")
	}
	return items, total, skipped, nil
}

func uniqueName(base string, used map[string]bool) string {
	name := base
	for i := 2; used[strings.ToLower(name)]; i++ {
		ext := path.Ext(base)
		name = fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(base, ext), i, ext)
	}
	used[strings.ToLower(name)] = true
	return name
}

type ctxCopy struct {
	ctx   context.Context
	done  int64
	total int64
	prog  Progress
}

func (c *ctxCopy) copy(dst io.Writer, src io.Reader) error {
	buf := make([]byte, 256<<10)
	defer clear(buf) // plaintext passed through it
	for {
		if err := c.ctx.Err(); err != nil {
			return ErrCancelled
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
			c.done += int64(n)
			if c.prog != nil {
				c.prog(c.done, c.total)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Create writes an encrypted archive of inputs (files and folders) to outPath.
// It writes to a temporary file in the same folder and replaces outPath only on success,
// so a failed or cancelled run never destroys an existing archive.
func Create(ctx context.Context, outPath string, inputs []string, password string, p Params, prog Progress) (res Result, err error) {
	if err := CheckNewPassword(password); err != nil {
		return res, err
	}
	if p.Deniable { // every archive in the deniable format (setting)
		return CreateDeniable(ctx, outPath, inputs, password, nil, "", p, prog)
	}
	return createWith(ctx, outPath, inputs, func(w io.Writer) (io.WriteCloser, error) { return NewEncryptWriter(w, password, p) }, prog, Options{})
}

// CreateShared makes an archive that each of the given public keys can open
// with their own identity (you + up to 5 people).
func CreateShared(ctx context.Context, outPath string, inputs []string, recipients [][]byte, sender *Identity, prog Progress) (Result, error) {
	if len(uniqueKeys(recipients)) > MaxRecipients {
		return Result{}, ErrTooManyRecp
	}
	return CreateSharedOpt(ctx, outPath, inputs, recipients, sender, prog, Options{})
}

// CreateSharedOpt is CreateShared with options (fast compression, exclusions).
func CreateSharedOpt(ctx context.Context, outPath string, inputs []string, recipients [][]byte, sender *Identity, prog Progress, o Options) (Result, error) {
	if len(uniqueKeys(recipients)) > MaxRecipients {
		return Result{}, ErrTooManyRecp
	}
	return createWith(ctx, outPath, inputs, func(w io.Writer) (io.WriteCloser, error) { return NewEncryptWriterTo(w, recipients, sender) }, prog, o)
}

func createWith(ctx context.Context, outPath string, inputs []string, newWriter func(io.Writer) (io.WriteCloser, error), prog Progress, o Options) (res Result, err error) {
	f, err := os.CreateTemp(filepath.Dir(outPath), "."+filepath.Base(outPath)+".*.tmp")
	if err != nil {
		return res, err
	}
	tmp := f.Name()
	defer func() {
		if f != nil {
			f.Close()
		}
		if err != nil {
			os.Remove(tmp)
		}
	}()
	self, _ := f.Stat()
	bw := bufio.NewWriterSize(f, 1<<20)
	if res, err = archiveTo(ctx, bw, self, inputs, newWriter, prog, o); err != nil {
		return res, err
	}
	if err := bw.Flush(); err != nil {
		return res, err
	}
	if err := f.Sync(); err != nil {
		return res, err
	}
	if err := f.Close(); err != nil {
		f = nil
		return res, err
	}
	f = nil
	unlock := lockArchive(outPath) // never in the middle of a save of the archive it replaces
	defer unlock()
	return res, os.Rename(tmp, outPath) // atomic replace on the same volume
}

// archiveTo writes inputs as tar -> zstd -> the encrypting writer newWriter(w) makes.
// skipSame is the file being written (never archived into itself).
func archiveTo(ctx context.Context, w io.Writer, skipSame fs.FileInfo, inputs []string, newWriter func(io.Writer) (io.WriteCloser, error), prog Progress, o Options) (res Result, err error) {
	items, total, skipped, err := collect(inputs, skipSame, o.Exclude)
	if err != nil {
		return res, err
	}
	res.Skipped = skipped
	enc, err := newWriter(w)
	if err != nil {
		return res, err
	}
	defer func() {
		if err != nil {
			wipe(enc) // abandoned: no plaintext or key left in the writer
		}
	}()
	level := zstd.SpeedBestCompression
	if o.Fast {
		level = zstd.SpeedDefault
	}
	zw, err := zstd.NewWriter(enc,
		zstd.WithEncoderLevel(level),
		zstd.WithEncoderConcurrency(runtime.NumCPU()),
		zstd.WithWindowSize(8<<20))
	if err != nil {
		return res, err
	}
	defer func() {
		if err != nil {
			zw.Reset(io.Discard) // stop zstd workers before the deferred wipe(enc) runs
		}
	}()
	tw := tar.NewWriter(zw)
	cc := &ctxCopy{ctx: ctx, total: total, prog: prog}
	for _, it := range items {
		hdr := &tar.Header{Name: it.name, ModTime: it.info.ModTime(), Format: tar.FormatPAX}
		if it.info.IsDir() {
			hdr.Typeflag, hdr.Name, hdr.Mode = tar.TypeDir, it.name+"/", 0o755
			if err := tw.WriteHeader(hdr); err != nil {
				return res, err
			}
			continue
		}
		src, err := os.Open(it.src)
		if err != nil {
			res.Skipped = append(res.Skipped, it.src)
			continue
		}
		st, err := src.Stat() // size after open: on-demand cloud files may change
		if err != nil {
			src.Close()
			return res, err
		}
		hdr.Typeflag, hdr.Mode, hdr.Size = tar.TypeReg, 0o644, st.Size()
		if err := tw.WriteHeader(hdr); err != nil {
			src.Close()
			return res, err
		}
		n, err := copyWipe(&ctxWriter{cc: cc, w: tw}, io.LimitReader(src, st.Size()))
		src.Close()
		if err != nil {
			return res, err
		}
		if n != st.Size() {
			return res, errors.New(msgf("Το αρχείο άλλαξε όσο διαβαζόταν: %s", it.src))
		}
		res.Files++
	}
	if err := tw.Close(); err != nil {
		return res, err
	}
	if err := zw.Close(); err != nil {
		return res, err
	}
	return res, enc.Close()
}

// ctxWriter writes through to w, counting progress and honouring cancel.
type ctxWriter struct {
	cc *ctxCopy
	w  io.Writer
}

func (c *ctxWriter) Write(p []byte) (int, error) {
	if c.cc.ctx.Err() != nil {
		return 0, ErrCancelled
	}
	n, err := c.w.Write(p)
	c.cc.done += int64(n)
	if c.cc.prog != nil {
		c.cc.prog(c.cc.done, c.cc.total)
	}
	return n, err
}

type countReader struct {
	r io.Reader
	n int64
	f func(int64)
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.f != nil {
		c.f(c.n)
	}
	return n, err
}

func openTar(archive string, password string, prog Progress) (*tar.Reader, func() error, func(), error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, nil, nil, err
	}
	return openTarFile(f, password, prog)
}

// openTarFile is openTar on an already opened file (it takes ownership of f).
func openTarFile(f *os.File, password string, prog Progress) (*tar.Reader, func() error, func(), error) {
	var err error
	st, _ := f.Stat()
	cr := &countReader{r: f}
	if prog != nil {
		total := st.Size()
		cr.f = func(n int64) { prog(n, total) }
	}
	var dr io.Reader
	if isDeniableFile(f) { // decoy/hidden archive: the part this password opens
		dr, err = openDeniable(f, password, cr.f)
	} else {
		dr, err = NewDecryptReader(cr, password)
	}
	if err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	zr, err := zstd.NewReader(dr, zstd.WithDecoderMaxWindow(16<<20), zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderConcurrency(1))
	if err != nil {
		wipe(dr)
		f.Close()
		return nil, nil, nil, err
	}
	// finish reads everything after the tar end marker, so the authenticated final
	// chunk is always verified (no silently ignored trailing or missing data).
	finish := func() error {
		if _, err := copyWipe(io.Discard, zr); err != nil {
			return wrapErr(err)
		}
		if _, err := copyWipe(io.Discard, dr); err != nil {
			return wrapErr(err)
		}
		return nil
	}
	return tar.NewReader(zr), finish, func() { zr.Close(); wipe(dr); f.Close() }, nil
}

func wrapErr(err error) error {
	for _, known := range []error{ErrWrongPassword, ErrCorrupt, ErrTruncated, ErrNotArchive, ErrKDFBelowFloor} {
		if errors.Is(err, known) {
			return known
		}
	}
	if err != nil && !errors.Is(err, ErrCancelled) && !errors.Is(err, ErrUnsafeName) {
		return fmt.Errorf("%w (%v)", ErrCorrupt, err)
	}
	return err
}

// List returns the contents of an archive.
func List(archive, password string) ([]Entry, error) {
	tr, finish, closeFn, err := openTar(archive, password, nil)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	var out []Entry
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, finish()
		}
		if len(out) >= MaxEntries {
			return nil, ErrTooMany
		}
		if err != nil {
			return nil, wrapErr(err)
		}
		if _, err := safeJoin(string(filepath.Separator)+"x", h.Name); err != nil {
			return nil, err // the same names Extract would refuse are never shown either
		}
		out = append(out, Entry{Name: strings.TrimSuffix(h.Name, "/"), Size: h.Size, IsDir: h.Typeflag == tar.TypeDir})
	}
}

// maxNameLen: no real path inside an archive is longer (Windows' own limit is 32767
// characters for a whole path); hostile archives use megabyte-long names to exhaust memory.
const maxNameLen = 4096

// safeJoin maps an archive name to a path inside dest, or fails.
func safeJoin(dest, name string) (string, error) {
	bad := func() (string, error) {
		return "", fmt.Errorf("%w: %q", ErrUnsafeName, name)
	}
	if len(name) > maxNameLen {
		return bad()
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.ContainsAny(n, ":*?\"<>|\x00") || strings.HasPrefix(n, "/") {
		return bad()
	}
	n = strings.TrimSuffix(n, "/")
	if n == "" {
		return bad()
	}
	for _, part := range strings.Split(n, "/") {
		// NFKC folds look-alikes ("ｃｏｎ", "CON" + no-break space) before the checks
		k := norm.NFKC.String(part)
		if part == "" || part == "." || part == ".." || strings.HasSuffix(k, ".") || strings.HasSuffix(k, " ") ||
			strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") ||
			isReservedWin(part) || isReservedWin(k) || utf16Len(part) > 255 { // NTFS: 255 UTF-16 units
			return bad()
		}
		for _, r := range part {
			// control, invisible and direction-changing characters ("invoice\u202Efdp.exe"
			// shows as "invoiceexe.pdf"), line/paragraph separators, private use
			if r < 32 || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) || r == 0xFFFD {
				return bad()
			}
		}
	}
	target := filepath.Join(dest, filepath.FromSlash(n))
	if !strings.HasPrefix(target, filepath.Clean(dest)+string(filepath.Separator)) {
		return bad()
	}
	return target, nil
}

func isReservedWin(s string) bool {
	u := strings.ToUpper(s)
	if i := strings.IndexByte(u, '.'); i >= 0 {
		u = u[:i]
	}
	u = strings.TrimRight(u, " ")
	switch u {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(u) >= 4 && (strings.HasPrefix(u, "COM") || strings.HasPrefix(u, "LPT")) {
		switch u[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return true
		}
	}
	return false
}

// Extract decrypts archive into dest, which must not exist yet. Everything is first
// written to a hidden temporary folder next to dest and moved into place only after
// the whole archive has been verified, so a damaged or cancelled extraction leaves nothing.
func Extract(ctx context.Context, archive, password, dest string, prog Progress) (err error) {
	_, err = extract(ctx, archive, password, dest, prog, false)
	return err
}

// ExtractedFile is one regular file Extract wrote.
type ExtractedFile struct {
	Entry  string // name inside the archive
	Path   string // where it is now (under dest)
	Size   int64
	SHA256 string // of what was written
}

// ExtractList is Extract that also returns exactly the files it wrote, with the
// SHA-256 of what was written (computed while writing, not read back from the disk).
func ExtractList(ctx context.Context, archive, password, dest string, prog Progress) ([]ExtractedFile, error) {
	return extract(ctx, archive, password, dest, prog, true)
}

func extract(ctx context.Context, archive, password, dest string, prog Progress, list bool) (files []ExtractedFile, err error) {
	var restored []*fingerprinter
	dest = filepath.Clean(dest)
	if _, err := os.Lstat(dest); err == nil {
		return nil, errors.New(msgf("Ο φάκελος υπάρχει ήδη: %s", dest))
	}
	tr, finish, closeFn, err := openTar(archive, password, prog)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	// private from the moment it exists: unlocked files are readable only by you
	tmp, err := mkdirTempPrivate(filepath.Dir(dest), "."+filepath.Base(dest)+".partial-")
	if err != nil {
		return nil, err
	}
	// recorded (sealed list, partial.go) BEFORE anything is written into it: if Zzip is
	// stopped halfway, the next start shreds it
	if err := notePartial(tmp); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	defer func() {
		if err != nil {
			shredTree(tmp) // what was already unlocked is destroyed, not just deleted
		}
		// moved into place or destroyed (kept listed if still there). A list that
		// cannot be written is worth reporting: the leftover would be shredded at the
		// next start, but the user should know the disk refused the write.
		if derr := donePartial(tmp); derr != nil && err == nil {
			err = derr
		}
	}()
	cc := &ctxCopy{ctx: ctx}
	seen := map[string]bool{}
	free, ferr := diskFree(filepath.Dir(dest))
	budget := int64(-1) // unknown: no limit
	if ferr == nil {
		budget = int64(free) - diskReserve
		if budget < 0 {
			return nil, ErrNoSpace // the disk is already (almost) full
		}
	}
	entries := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, wrapErr(err)
		}
		if entries++; entries > MaxEntries {
			return nil, ErrTooMany
		}
		if budget >= 0 && h.Typeflag == tar.TypeReg {
			if h.Size > budget {
				return nil, ErrNoSpace // checked before writing: a bomb never fills the disk
			}
			budget -= h.Size
		}
		target, err := safeJoin(tmp, h.Name)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(target)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			if seen[key] {
				return nil, errors.New(msgf("Διπλό όνομα μέσα στο αρχείο: %q", h.Name))
			}
			seen[key] = true
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return nil, err
			}
			fp := newFingerprinter(h.Size, false) // to withdraw it once restored (locked.go)
			sum := sha256.New()
			err = cc.copy(io.MultiWriter(out, fp.writer(), sum), tr)
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, wrapErr(err)
			}
			if fp != nil {
				restored = append(restored, fp)
			}
			os.Chtimes(target, h.ModTime, h.ModTime)
			if list {
				rel, _ := filepath.Rel(tmp, target)
				files = append(files, ExtractedFile{Entry: strings.TrimSuffix(h.Name, "/"), Path: filepath.Join(dest, rel), Size: h.Size, SHA256: hex.EncodeToString(sum.Sum(nil))})
			}
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return nil, err
	}
	for _, fp := range restored { // restored files are never "leftovers"
		fp.commitForget()
	}
	return files, nil
}

const (
	lower   = "abcdefghijkmnopqrstuvwxyz" // no l
	upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"  // no I, O
	digits  = "23456789"                  // no 0, 1
	symbols = "!@#$%^&*()-_=+[]{};:,.?/~"
)

// GeneratePassword returns a random password of n characters (n >= 20)
// with at least one lowercase, uppercase, digit and symbol.
func GeneratePassword(n int) (string, error) {
	for {
		p, err := generateOnce(n)
		if err != nil || StrengthBits(p) >= MinStrengthBits+20 {
			return p, err
		}
	}
}

func generateOnce(n int) (string, error) {
	if n < MinPasswordLen {
		n = MinPasswordLen
	}
	all := lower + upper + digits + symbols
	for {
		b := make([]byte, n)
		for i := range b {
			k, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
			if err != nil {
				return "", err
			}
			b[i] = all[k.Int64()]
		}
		s := string(b)
		if strings.ContainsAny(s, lower) && strings.ContainsAny(s, upper) &&
			strings.ContainsAny(s, digits) && strings.ContainsAny(s, symbols) {
			return s, nil
		}
	}
}

var commonWords = []string{
	"password", "passw0rd", "qwerty", "123456", "admin", "welcome", "letmein", "iloveyou", "monkey",
	"dragon", "football", "abc123", "trustno", "master", "shadow", "sunshine", "princess", "secret",
	"κωδικος", "κωδικός", "αγαπη", "αγάπη", "ελλαδα", "ελλάδα", "zzip", "summer", "winter", "google",
}

// keyboard rows, alphabets and number lines: neighbours here count as a "sequence"
var sequences = []string{
	"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz",
	"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", ";ςερτυθιοπ", "ασδφγηξκλ", "ζχψωβνμ",
	"αβγδεζηθικλμνξοπρστυφχψω", "!@#$%^&*()",
	"1q2w3e4r5t6y7u8i9o0p", "!q@w#e$r%t^y&u*i(o)p", "qawsedrftgyhujikolp", "zaqxswcdevfrbgtnhymju",
}

var leet = map[rune]rune{'@': 'a', '4': 'a', '0': 'o', '1': 'i', '!': 'i', '3': 'e', '$': 's', '5': 's', '7': 't', '+': 't', '8': 'b', '9': 'g'}

func isVowel(r rune) bool {
	return strings.ContainsRune("aeiouyαεηιουωάέήίόύώϊϋΐΰ", r)
}

// MinStrengthBits: Zzip refuses new passwords weaker than this (by StrengthBits).
const MinStrengthBits = 70

// ErrWeakPassword: a new archive or message would be locked with a password that is long
// enough but easy to guess (StrengthBits below MinStrengthBits).
var ErrWeakPassword = fmt.Errorf("Ο κωδικός είναι μακρύς αλλά εύκολος να μαντευτεί (χρειάζονται τουλάχιστον %d bit)", MinStrengthBits)

// CheckNewPassword is the core's check for a password that locks something new: at least
// MinPasswordLen characters and StrengthBits >= MinStrengthBits. Opening never uses it,
// so files made with older, weaker passwords still open.
func CheckNewPassword(password string) error {
	if PasswordLen(password) < MinPasswordLen {
		return ErrShortPassword
	}
	if StrengthBits(password) < MinStrengthBits {
		return ErrWeakPassword
	}
	return nil
}

// StrengthBits estimates a password's entropy, deliberately conservatively.
// Random characters count fully; dictionary-like words, keyboard walks, sequences,
// repeated blocks and leet-speak ("P@ssw0rd") count very little.
func StrengthBits(pw string) float64 {
	r := []rune(pw)
	if len(r) > 200 {
		r = r[:200] // longer is plenty anyway; keeps the meter fast on huge pastes
	}
	if len(r) == 0 {
		return 0
	}
	var lo, up, di, sy, other bool
	for _, c := range r {
		switch {
		case c < 128 && unicode.IsLower(c):
			lo = true
		case c < 128 && unicode.IsUpper(c):
			up = true
		case unicode.IsDigit(c):
			di = true
		case c < 128:
			sy = true
		default:
			other = true
		}
	}
	pool := 0
	for _, x := range []struct {
		on bool
		n  int
	}{{lo, 26}, {up, 26}, {di, 10}, {sy, 33}, {other, 48}} {
		if x.on {
			pool += x.n
		}
	}
	full := math.Log2(float64(pool))
	cost := make([]float64, len(r))
	for i := range cost {
		cost[i] = full
	}
	// normalised copy: lower case, leet undone
	n := make([]rune, len(r))
	for i, c := range r {
		c = unicode.ToLower(c)
		if v, ok := leet[c]; ok {
			c = v
		}
		n[i] = c
	}
	low := string(n)
	// 1. repeated blocks (also partial: "Trustno1Trustno1Trus")
	for i := 4; i <= len(n); i++ {
		if strings.Contains(string(n[:i-1]), string(n[i-4:i])) {
			for k := i - 4; k < i; k++ {
				cost[k] = math.Min(cost[k], 0.5)
			}
		}
	}
	// 2. sequences and keyboard walks of 3+ characters, in either direction
	//    (two neighbours happen by chance in random passwords; three rarely do)
	step := func(a, b rune) bool {
		for _, sq := range sequences {
			ia, ib := strings.IndexRune(sq, a), strings.IndexRune(sq, b)
			if ia >= 0 && ib >= 0 && (ib-ia == 1 || ia-ib == 1) {
				return true
			}
		}
		return false
	}
	for i := 2; i < len(n); i++ {
		if step(n[i-2], n[i-1]) && step(n[i-1], n[i]) {
			cost[i-1] = math.Min(cost[i-1], 1)
			cost[i] = math.Min(cost[i], 1)
		}
		if n[i] == n[i-1] && n[i-1] == n[i-2] {
			cost[i], cost[i-1] = math.Min(cost[i], 0.5), math.Min(cost[i-1], 0.5)
		}
	}
	// 3. word-like letter runs: pronounceable and normally capitalised → dictionary words.
	//    CamelCase is split ("ΑθηναΘεσσαλονικη" = two words).
	for i := 0; i < len(r); {
		j := i
		for j < len(r) && unicode.IsLetter(n[j]) {
			if j > i && unicode.IsUpper(r[j]) && unicode.IsLower(r[j-1]) {
				break
			}
			j++
		}
		if j-i >= 4 {
			run := r[i:j]
			vowels, caps, cluster, maxCluster := 0, 0, 0, 0
			for k, c := range run {
				if isVowel(n[i+k]) {
					vowels++
					cluster = 0
				} else if cluster++; cluster > maxCluster {
					maxCluster = cluster
				}
				if unicode.IsUpper(c) && k > 0 {
					caps++
				}
			}
			ratio := float64(vowels) / float64(len(run))
			normalCase := caps == 0 || caps == len(run)-1
			if ratio >= 0.25 && ratio <= 0.65 && normalCase && maxCluster <= 4 {
				for k := i; k < j; k++ {
					cost[k] = math.Min(cost[k], 2.3)
				}
			}
		}
		if j == i {
			j++
		}
		i = j
	}
	// 4. very common passwords
	for _, w := range commonWords {
		if idx := strings.Index(low, w); idx >= 0 {
			start := len([]rune(low[:idx]))
			for k := start; k < start+len([]rune(w)) && k < len(cost); k++ {
				cost[k] = math.Min(cost[k], 0.3)
			}
		}
	}
	total := tokenCaps(r, n, cost)
	return total
}

// tokenCaps applies what a real guessing attacker knows about structure. The password is
// split into tokens (letter runs, CamelCase parts, digit runs, symbol/space runs) and each
// token costs at most what an attacker needs to guess it from a list:
//   - a pronounceable word or name (any language, greeklish too): 5–17 bits, whatever its length
//   - a year (1900–2099): 7 bits; a date like 25/12/1985 or 25121985: 15 bits; other digits 3.3 bits each
//   - separators between words (space, tab, - _ . · – —, any run of them): 0 bits, since
//     CanonMsgPassword makes them all «-»; another single separator (/ ! …): 3 bits
//   - a token seen before in the same password: 1 bit
//
// Random-looking runs keep their full per-character cost.
func tokenCaps(r, n []rune, cost []float64) float64 {
	type tok struct {
		i, j int
		kind byte // 'w' letters, 'd' digits, 's' other
	}
	class := func(k int) byte {
		switch c := r[k]; {
		case unicode.IsLetter(c):
			return 'w'
		case unicode.IsDigit(c):
			return 'd'
		}
		return 's'
	}
	var toks []tok
	for i := 0; i < len(r); {
		k := class(i)
		end := i + 1
		for end < len(r) && class(end) == k {
			end++
		}
		alt := k == 'w' && alternatingCase(string(r[i:end])) // aLtErNaTiNg: still one word
		j := i + 1
		for j < len(r) && class(j) == k {
			if k == 'w' && !alt && unicode.IsUpper(r[j]) && unicode.IsLower(r[j-1]) {
				break // CamelCase: a new word
			}
			j++
		}
		toks = append(toks, tok{i, j, k})
		i = j
	}
	sum := func(t tok) float64 {
		x := 0.0
		for k := t.i; k < t.j; k++ {
			x += cost[k]
		}
		return x
	}
	seen := map[string]bool{}
	total := 0.0
	free := 0 // word separators: no part of the template either
	for ti, t := range toks {
		raw := string(r[t.i:t.j])
		norm := string(n[t.i:t.j])
		c := sum(t)
		ln := t.j - t.i
		switch t.kind {
		case 'w':
			if dictWords[strings.ToLower(deLeet(norm))] {
				c = math.Min(c, 7) // a very common word, whatever its letters look like
			} else if wordLike(n[t.i:t.j]) {
				w := 5.0 // two-letter words: a few hundred
				switch {
				case ln == 3:
					w = 7
				case ln >= 9:
					w = 17
				case ln >= 6:
					w = 14
				case ln >= 4:
					w = 12
				}
				if dictWords[strings.ToLower(deLeet(norm))] {
					w = 6 // among the few thousand words everybody uses
				}
				// capitalisation: all lower, all upper, First-upper and aLtErNaTiNg are
				// standard cracking rules (a couple of bits); anything else a bit more
				if raw == strings.ToLower(raw) || raw == strings.ToUpper(raw) ||
					[]rune(raw)[0] == unicode.ToUpper([]rune(raw)[0]) && string([]rune(raw)[1:]) == strings.ToLower(string([]rune(raw)[1:])) {
					w++
				} else if alternatingCase(raw) {
					w += 2
				} else {
					w += math.Min(float64(ln), 6)
				}
				c = math.Min(c, w)
			}
		case 'd':
			d := 3.33 * float64(ln)
			if ln == 4 && (strings.HasPrefix(raw, "19") || strings.HasPrefix(raw, "20")) {
				d = 7
			}
			if ln == 6 || ln == 8 {
				d = math.Min(d, 15) // ddmmyy, ddmmyyyy, yyyymmdd
			}
			// dd/mm/yyyy, 12.03.85, 2024-01-31: digits joined by single separators
			if ti >= 2 && toks[ti-1].kind == 's' && toks[ti-1].j-toks[ti-1].i == 1 && toks[ti-2].kind == 'd' && toks[ti-2].j-toks[ti-2].i <= 4 {
				d = math.Min(d, 4)
			}
			c = math.Min(c, d)
		case 's':
			if ti > 0 && isWordSep(r[t.i:t.j]) {
				// space, «-», «_», «.» … between (or after) words: CanonMsgPassword turns
				// any run of them into one «-», so they add nothing an attacker must guess
				c = 0
				free++
			} else if ln == 1 && ti > 0 {
				c = math.Min(c, 3) // another single separator or a trailing "!"
			}
		}
		if seen[norm] && ln > 1 {
			c = math.Min(c, 1)
		}
		seen[norm] = true
		total += c
	}
	if len(toks)-free > 1 {
		total += math.Log2(float64(len(toks) - free)) // the order/template itself
	}
	return total
}

// isWordSep reports whether every rune of s is a phrase separator (msgSep).
func isWordSep(s []rune) bool {
	for _, c := range s {
		if !strings.ContainsRune(" \t-_.\u00B7\u00A0\u2013\u2014", c) {
			return false
		}
	}
	return len(s) > 0
}

// deLeet undoes the usual digit/symbol-for-letter swaps.
func deLeet(s string) string {
	return strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s").Replace(s)
}

func alternatingCase(s string) bool {
	r := []rune(s)
	if len(r) < 3 {
		return false
	}
	for i := 1; i < len(r); i++ {
		if unicode.IsUpper(r[i]) == unicode.IsUpper(r[i-1]) {
			return false
		}
	}
	return true
}

// dictWords: very common words (English, Greek, greeklish), colours, numbers, love and
// family words, famous example passwords. A phrase made only of these is weak.
var dictWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
the be to of and a in that have i it for not on with he as you do at this but his by from they we say her she or an
will my one all would there their what so up out if about who get which go me when make can like time no just him
know take people into year your good some could them see other than then now look only come its over think also back
after use two how our work first well way even new want because any these give day most us is are was were been has
had did love life world home house family friend friends dear much very really baby girl boy man woman mother father
mom dad sister brother son daughter king queen prince princess angel heart sweet happy hello welcome secret password
pass word money power star sun moon sky sea water fire earth wind light dark night morning summer winter spring autumn
red orange yellow green blue purple pink black white brown grey gray silver gold one two three four five six seven
eight nine ten hundred thousand dog cat horse lion tiger bear eagle wolf fish bird apple orange banana cherry lemon
correct horse battery staple monkey dragon master shadow football soccer basket music guitar piano game games player
best better big small long short old young great little right left high low open close free blue green city country
street road car bike train phone computer internet email google facebook instagram windows office love you forever
always never together everything nothing something someone everyone beautiful pretty nice cool hot cold fast slow
god jesus christ lord church heaven hell death life live alive dream dreams hope faith peace war army team club
kalimera kalispera kalinixta agapi agapimou agapw sagapw mou sou kardia kardoula zoi zwh ellada hellas athens athina
thessaloniki patra kriti mama mpampas babas giagia pappous filos fili spiti thalassa ilios fegari ouranos nero
olympiakos panathinaikos paok aek aris ofi
καλημέρα καλησπέρα καληνύχτα αγάπη αγαπώ σαγαπώ μου σου καρδιά ζωή ελλάδα αθήνα θεσσαλονίκη μαμά μπαμπάς γιαγιά παππούς
φίλος φίλη σπίτι θάλασσα ήλιος φεγγάρι ουρανός νερό και το τα η ο οι να με σε για από πολύ ευτυχία χαρά γάτα σκύλος
κόκκινο πράσινο μπλε κίτρινο άσπρο μαύρο ένα δύο τρία τέσσερα πέντε έξι επτά οκτώ εννιά δέκα κωδικός κωδικος μυστικό`) {
		m[strings.ToLower(w)] = true
	}
	return m
}()

// wordLike: pronounceable letters, as words and names are (in any language).
func wordLike(w []rune) bool {
	if len(w) < 2 {
		return false
	}
	vowels, cluster, maxCluster := 0, 0, 0
	for _, c := range w {
		if isVowel(c) {
			vowels++
			cluster = 0
		} else if cluster++; cluster > maxCluster {
			maxCluster = cluster
		}
	}
	ratio := float64(vowels) / float64(len(w))
	return vowels > 0 && ratio >= 0.2 && ratio <= 0.7 && maxCluster <= 3
}
