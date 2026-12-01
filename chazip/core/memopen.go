package core

// Open one entry of an archive in memory only (for Zzip's own text and PDF viewers),
// and write an edited version back from memory. Nothing is written to disk in clear.

import (
	"archive/tar"
	"bufio"
	"bytes"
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

// Size limits for entries opened in memory.
const (
	MaxMemText = 50 << 20  // text files
	MaxMemPDF  = 200 << 20 // PDF files
)

// ErrEntryTooBig: the entry is larger than the limit for opening it in memory.
var ErrEntryTooBig = errors.New("το αρχείο είναι πολύ μεγάλο για να ανοίξει μέσα στο Zzip")

// ErrDuplicateEntry: the archive holds the same name twice, so which one is "the" file
// is ambiguous (a crafted archive could show one and save over the other).
var ErrDuplicateEntry = errors.New("το αρχείο .zzip έχει δύο αρχεία με το ίδιο όνομα· δεν ανοίγει μέσα στο Zzip")

// Zero overwrites b with zeros (for decrypted data that is no longer needed).
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ReadEntry decrypts the regular file `name` of the archive into memory (at most max
// bytes) and returns it with the HeaderID of exactly the archive version it came from
// (for ReplaceEntryBytes). The whole archive is authenticated before anything is returned.
func ReadEntry(ctx context.Context, archive, password, name string, max int64) (data, id []byte, err error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, nil, err
	}
	h, err := readHeader(bufio.NewReader(f))
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	sum := sha256.Sum256(h.raw)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, nil, err
	}
	tr, finish, closeFn, err := openTarFile(f, password, nil) // takes f
	if err != nil {
		return nil, nil, err
	}
	defer closeFn()
	for {
		if err := ctx.Err(); err != nil {
			Zero(data)
			return nil, nil, err
		}
		th, err := tr.Next()
		if err == io.EOF {
			if data == nil {
				return nil, nil, errors.New(msgf("Δεν βρέθηκε το %q μέσα στο αρχείο", name))
			}
			if err := finish(); err != nil { // the whole archive must be authentic
				Zero(data)
				return nil, nil, err
			}
			return data, sum[:], nil
		}
		if err != nil {
			Zero(data)
			return nil, nil, wrapErr(err)
		}
		if strings.TrimSuffix(th.Name, "/") != name {
			continue
		}
		if data != nil || th.Typeflag != tar.TypeReg {
			Zero(data)
			return nil, nil, ErrDuplicateEntry
		}
		if th.Size < 0 || th.Size > max {
			return nil, nil, fmt.Errorf("%w %s", ErrEntryTooBig, msgf("(πάνω από %d MB)", max>>20))
		}
		buf := make([]byte, th.Size)
		if _, err := io.ReadFull(tr, buf); err != nil {
			Zero(buf)
			return nil, nil, wrapErr(err)
		}
		data = buf
	}
}

// ReplaceEntryBytes is ReplaceChecked with the new contents of `name` taken from memory.
func ReplaceEntryBytes(ctx context.Context, archive, password, name string, data []byte, p Params, wantID []byte) error {
	_, err := ReplaceEntryBytesID(ctx, archive, password, name, data, p, wantID)
	return err
}

// ReplaceEntryBytesID is ReplaceEntryBytes that also returns the HeaderID of the new
// archive (read from the file Zzip itself wrote, before it replaces the old one), so the
// next save can check the archive was not swapped in between.
// It follows ReplaceChecked (edit.go) step by step; only the source of the entry differs.
func ReplaceEntryBytesID(ctx context.Context, archive, password, name string, data []byte, p Params, wantID []byte) (newID []byte, err error) {
	// one writer per archive from the check to the rename (archlock.go)
	unlock := lockArchive(archive)
	defer unlock()
	af, err := openDenyWrite(archive)
	if err != nil {
		return nil, err
	}
	h, err := readHeader(bufio.NewReader(af))
	if err != nil {
		af.Close()
		return nil, err
	}
	sum := sha256.Sum256(h.raw)
	if err := checkLineage(archive, sum[:], wantID, []string{name}); err != nil {
		af.Close()
		return nil, err
	}
	defer func() {
		if err == nil {
			noteRewrite(archive, sum[:], newID, []string{name})
		}
	}()
	shared := h.shared()
	var recipients [][]byte
	for _, st := range h.recip {
		recipients = append(recipients, append([]byte{}, st.pub...))
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		af.Close()
		return nil, err
	}
	if shared && !strings.HasPrefix(password, signerToken) {
		password = ""
	}
	if !shared && (password == "" || strings.HasPrefix(password, signerToken)) {
		af.Close()
		return nil, ErrNeedsPassword
	}
	if h.version == VersionDeniable { // only the part this password opens is rewritten
		return rewriteDeniable(ctx, af, archive, password, denReplaceEntry(ctx, name, func() (io.ReadCloser, int64, time.Time, error) {
			return io.NopCloser(bytes.NewReader(data)), int64(len(data)), time.Now(), nil
		}))
	}
	tr, finish, closeFn, err := openTarFile(af, password, nil)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	f, err := os.CreateTemp(filepath.Dir(archive), "."+filepath.Base(archive)+".*.tmp")
	if err != nil {
		return nil, err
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
	if shared {
		enc, err = reencryptWriter(bw, h, editorIdentity(recipients))
	} else {
		enc, err = NewEncryptWriter(bw, password, p)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			wipe(enc)
		}
	}()
	zw, err := zstd.NewWriter(enc, zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithEncoderConcurrency(runtime.NumCPU()), zstd.WithWindowSize(8<<20))
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	found := false
	for {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		th, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, wrapErr(err)
		}
		if strings.TrimSuffix(th.Name, "/") == name {
			if found || th.Typeflag != tar.TypeReg {
				return nil, ErrDuplicateEntry
			}
			found = true
			nh := &tar.Header{Name: th.Name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data)), ModTime: time.Now(), Format: tar.FormatPAX}
			if err := tw.WriteHeader(nh); err != nil {
				return nil, err
			}
			if _, err := tw.Write(data); err != nil {
				return nil, err
			}
			continue
		}
		th.Format = tar.FormatPAX
		if err := tw.WriteHeader(th); err != nil {
			return nil, err
		}
		if _, err := copyWipe(tw, tr); err != nil {
			return nil, wrapErr(err)
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New(msgf("Δεν βρέθηκε το %q μέσα στο αρχείο", name))
	}
	for _, c := range []io.Closer{tw, zw, enc} {
		if err := c.Close(); err != nil {
			return nil, err
		}
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	nhd, err := readHeader(bufio.NewReader(f))
	if err != nil {
		return nil, err
	}
	nsum := sha256.Sum256(nhd.raw)
	if err := f.Close(); err != nil {
		f = nil
		return nil, err
	}
	f = nil
	if ctx.Err() != nil { // closed or panic key meanwhile: the old archive stays
		return nil, ErrCancelled
	}
	closeFn() // release the old archive before replacing it (Windows locks open files)
	if err := os.Rename(tmp, archive); err != nil {
		return nil, err
	}
	return nsum[:], nil
}
