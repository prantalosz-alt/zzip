package core

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// ExtractEntry writes one file of the archive to destPath (which must not exist).
func ExtractEntry(archive, password, name, destPath string) (err error) {
	if _, err := safeJoin(string(filepath.Separator)+"x", name); err != nil {
		return err
	}
	tr, finish, closeFn, err := openTar(archive, password, nil)
	if err != nil {
		return err
	}
	defer closeFn()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return errors.New(msgf("Δεν βρέθηκε το %q μέσα στο αρχείο", name))
		}
		if err != nil {
			return wrapErr(err)
		}
		if strings.TrimSuffix(h.Name, "/") != name {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return ErrDuplicateEntry // a folder (or anything else) with the file's name
		}
		out, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		fp := newFingerprinter(h.Size, false) // to withdraw it once restored (locked.go)
		_, err = copyWipe(io.MultiWriter(out, fp.writer()), tr)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		for err == nil { // the rest of the archive: the same name again is refused, as ReadEntry does
			var nh *tar.Header
			if nh, err = tr.Next(); err == io.EOF {
				err = finish() // make sure the whole archive is authentic
				break
			}
			if err == nil && strings.TrimSuffix(nh.Name, "/") == name {
				err = ErrDuplicateEntry
			}
		}
		if err != nil {
			if _, serr := ShredFileEx(destPath); serr != nil {
				os.Remove(destPath)
			}
			return wrapErr(err)
		}
		fp.commitForget()
		os.Chtimes(destPath, h.ModTime, h.ModTime)
		return nil
	}
}

// Replace rewrites the archive with the entry `name` taking the contents of srcPath.
// Everything else is copied unchanged. The new archive gets a fresh salt and nonces,
// and replaces the old one atomically only when complete.
func Replace(ctx context.Context, archive, password, name, srcPath string, p Params) (err error) {
	return ReplaceChecked(ctx, archive, password, name, srcPath, p, nil)
}

// ErrArchiveSwapped: the archive on disk is no longer the one the file was opened from.
var ErrArchiveSwapped = errors.New("το αρχείο .zzip άλλαξε στο μεταξύ από κάποιον άλλον· οι αλλαγές ΔΕΝ γράφτηκαν σε αυτό")

// HeaderID identifies one exact version of an archive: a hash of its header, which holds
// fresh random salt/nonces (and, for shared archives, keys and recipients) every time an
// archive is written. Nobody without the key can make a valid archive with the same header.
func HeaderID(archive string) ([]byte, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h, err := readHeader(bufio.NewReader(f))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(h.raw)
	return sum[:], nil
}

// ReplaceChecked is Replace that refuses to touch the archive unless it is still exactly
// the version identified by want (from HeaderID when the entry was opened). This stops an
// attacker who swaps the .zzip while you edit from receiving your changes. nil skips it.
func ReplaceChecked(ctx context.Context, archive, password, name, srcPath string, p Params, want []byte) (err error) {
	return replaceEntriesFrom(ctx, archive, password, map[string]entrySource{name: openPathSource(srcPath)}, p, want, false)
}

// entrySource opens the new contents of an entry: a reader, its size and mtime.
type entrySource func() (io.ReadCloser, int64, time.Time, error)

func openPathSource(srcPath string) entrySource {
	return func() (io.ReadCloser, int64, time.Time, error) {
		f, err := os.Open(srcPath)
		if err != nil {
			return nil, 0, time.Time{}, err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, 0, time.Time{}, err
		}
		return f, st.Size(), st.ModTime(), nil
	}
}

// handleSource reads the new contents through an already open (and checked) file, so a
// path swapped meanwhile (links in parent folders) can never change what is written.
func handleSource(f *os.File) entrySource {
	return func() (io.ReadCloser, int64, time.Time, error) {
		st, err := f.Stat()
		if err != nil {
			return nil, 0, time.Time{}, err
		}
		return io.NopCloser(io.NewSectionReader(f, 0, st.Size())), st.Size(), st.ModTime(), nil
	}
}

// replaceEntriesFrom rewrites the archive ONCE with every entry in srcs replaced (one
// rewrite and one key derivation for many edited files). reuseSalt: a password archive
// rewritten with the same settings keeps its salt, so the key is the same one (from the
// session cache: no new 1 GiB Argon2). Its nonces stay unique: every rewrite gets a fresh
// random 128-bit nonce prefix (192-bit XChaCha nonces = prefix + chunk counter).
func replaceEntriesFrom(ctx context.Context, archive, password string, srcs map[string]entrySource, p Params, want []byte, reuseSalt bool) (err error) {
	// One writer per archive from the check to the rename (archlock.go).
	unlock := lockArchive(archive)
	defer unlock()
	// The archive is opened ONCE, with other writers locked out. Its identity (HeaderID),
	// its kind and its recipients all come from that same handle and the same header that
	// is then decrypted, so nobody can swap it (or just its header) halfway through.
	af, err := openDenyWrite(archive)
	if err != nil {
		return err
	}
	h, err := readHeader(bufio.NewReader(af))
	if err != nil {
		af.Close()
		return err
	}
	sum := sha256.Sum256(h.raw)
	names := make([]string, 0, len(srcs))
	for n := range srcs {
		names = append(names, n)
	}
	if err := checkLineage(archive, sum[:], want, names); err != nil {
		af.Close()
		return err
	}
	var newID []byte
	defer func() {
		if err == nil {
			noteRewrite(archive, sum[:], newID, names)
		}
	}()
	shared := h.shared()
	var recipients [][]byte
	for _, st := range h.recip {
		recipients = append(recipients, append([]byte{}, st.pub...))
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		af.Close()
		return err
	}
	if shared && !strings.HasPrefix(password, signerToken) {
		password = ""
	}
	if !shared && (password == "" || strings.HasPrefix(password, signerToken)) {
		af.Close()
		return ErrNeedsPassword
	}
	if h.version == VersionDeniable { // only the part this password opens is rewritten
		newID, err = rewriteDeniable(ctx, af, archive, password, denReplaceEntries(ctx, srcs))
		return err
	}
	tr, finish, closeFn, err := openTarFile(af, password, nil)
	if err != nil {
		return err
	}
	defer closeFn()
	f, err := os.CreateTemp(filepath.Dir(archive), "."+filepath.Base(archive)+".*.tmp")
	if err != nil {
		return err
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
	bw := bufio.NewWriterSize(f, 1<<20)
	var enc io.WriteCloser
	switch {
	case shared:
		enc, err = reencryptWriter(bw, h, editorIdentity(recipients)) // same people, signed by the editor
	case reuseSalt && h.version == Version && sameKDF(h.params, p):
		enc, err = newEncryptWriterSalt(bw, password, h.params, h.salt)
	default:
		enc, err = NewEncryptWriter(bw, password, p)
	}
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(enc, zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithEncoderConcurrency(runtime.NumCPU()), zstd.WithWindowSize(8<<20))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	found := map[string]bool{}
	for {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return wrapErr(err)
		}
		if name := strings.TrimSuffix(h.Name, "/"); h.Typeflag == tar.TypeReg && srcs[name] != nil {
			if found[name] {
				return ErrDuplicateEntry
			}
			found[name] = true
			if err := writeEntryFrom(tw, h.Name, name, srcs[name]); err != nil {
				return err
			}
			continue
		}
		h.Format = tar.FormatPAX
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := copyWipe(tw, tr); err != nil {
			return wrapErr(err)
		}
	}
	if err := finish(); err != nil {
		return err
	}
	if err := allFound(srcs, found); err != nil {
		return err
	}
	for _, c := range []io.Closer{tw, zw, enc} {
		if err := c.Close(); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		f = nil
		return err
	}
	f = nil
	if newID, err = fileHeaderID(tmp); err != nil {
		return err
	}
	closeFn() // release the old archive before replacing it (Windows locks open files)
	return os.Rename(tmp, archive)
}

// writeEntryFrom writes entry tarName with the contents src opens.
func writeEntryFrom(tw *tar.Writer, tarName, name string, src entrySource) error {
	rc, size, mod, err := src()
	if err != nil {
		return err
	}
	defer rc.Close()
	nh := &tar.Header{Name: tarName, Typeflag: tar.TypeReg, Mode: 0o644, Size: size, ModTime: mod, Format: tar.FormatPAX}
	if err := tw.WriteHeader(nh); err != nil {
		return err
	}
	n, err := copyWipe(tw, io.LimitReader(rc, size))
	if err != nil {
		return err
	}
	if n != size {
		return errors.New(msgf("Το αρχείο άλλαξε όσο διαβαζόταν: %s", name))
	}
	return nil
}

// allFound: every entry to replace was in the archive.
func allFound(srcs map[string]entrySource, found map[string]bool) error {
	for name := range srcs {
		if !found[name] {
			return errors.New(msgf("Δεν βρέθηκε το %q μέσα στο αρχείο", name))
		}
	}
	return nil
}

// sameKDF: the same Argon2 settings (so the same password gives the same key).
func sameKDF(a, b Params) bool {
	return a.MemKiB == b.MemKiB && a.Time == b.Time && a.Threads == b.Threads
}

// EncryptFileInPlace locks a single file as file.ext.zzip next to it, verifies the result
// by decrypting it completely, and only then (if removeOriginal) deletes the original.
func EncryptFileInPlace(ctx context.Context, path, password string, p Params, removeOriginal bool) (string, error) {
	return EncryptFileInPlaceAs(ctx, path, "", password, p, removeOriginal)
}

// EncryptFileInPlaceAs is EncryptFileInPlace with a chosen output name ("" = path + ".zzip").
func EncryptFileInPlaceAs(ctx context.Context, path, out, password string, p Params, removeOriginal bool) (string, error) {
	if out == "" {
		out = path + ".zzip"
	}
	if _, err := os.Lstat(out); err == nil {
		return "", errors.New(msgf("Υπάρχει ήδη: %s", out))
	}
	if _, err := Create(ctx, out, []string{path}, password, p, nil); err != nil {
		return "", err
	}
	if !removeOriginal {
		if err := Verify(out, password, map[string]string{filepath.Base(path): path}); err != nil {
			os.Remove(out)
			return "", fmt.Errorf("%s: %w", msg("Η επαλήθευση απέτυχε, το πρωτότυπο κρατήθηκε"), err)
		}
		return out, nil
	}
	res, err := ShredVerified(ctx, out, password, []string{path}, nil)
	if err != nil {
		if errors.Is(err, ErrNotVerified) {
			os.Remove(out)
			return "", fmt.Errorf("%s: %w", msg("Η επαλήθευση απέτυχε, το πρωτότυπο κρατήθηκε"), err)
		}
		return out, err
	}
	if len(res.Shredded)+len(res.DeletedOnly) == 0 {
		return out, errors.New("Κλειδώθηκε, αλλά το πρωτότυπο δεν σβήστηκε (είναι ανοιχτό ή άλλαξε στο μεταξύ)")
	}
	return out, nil
}

// Verify decrypts the whole archive and compares the given entries with files on disk.
func Verify(archive, password string, expect map[string]string) error {
	tr, finish, closeFn, err := openTar(archive, password, nil)
	if err != nil {
		return err
	}
	defer closeFn()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return wrapErr(err)
		}
		src, ok := expect[strings.TrimSuffix(h.Name, "/")]
		if !ok || h.Typeflag != tar.TypeReg {
			continue
		}
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		same, err := sameContent(f, tr)
		f.Close()
		if err != nil {
			return err
		}
		if !same {
			return errors.New("τα περιεχόμενα διαφέρουν")
		}
		delete(expect, strings.TrimSuffix(h.Name, "/"))
	}
	if len(expect) > 0 {
		return errors.New("λείπουν αρχεία")
	}
	return finish()
}

func sameContent(a, b io.Reader) (bool, error) {
	ba, bb := make([]byte, 64<<10), make([]byte, 64<<10)
	for {
		na, ea := io.ReadFull(a, ba)
		nb, eb := io.ReadFull(b, bb)
		if na != nb || string(ba[:na]) != string(bb[:nb]) {
			return false, nil
		}
		if ea == io.EOF || ea == io.ErrUnexpectedEOF {
			return eb == io.EOF || eb == io.ErrUnexpectedEOF, nil
		}
		if ea != nil {
			return false, ea
		}
		if eb != nil && eb != io.EOF && eb != io.ErrUnexpectedEOF {
			return false, eb
		}
	}
}

// WipeAndRemove shreds a file (see Shred), falling back to a plain delete. On SSDs and cloud
// folders the old blocks may survive elsewhere; this is a best effort, not a guarantee.
func WipeAndRemove(path string) error {
	if err := Shred(path); err != nil {
		return os.Remove(path)
	}
	return nil
}

// editorIdentity is the unlocked key that is one of the recipients (it signs the new version).
func editorIdentity(recipients [][]byte) *Identity {
	for _, id := range keyring() {
		for _, r := range recipients {
			if string(r) == string(id.Public()) {
				return id
			}
		}
	}
	return nil
}
