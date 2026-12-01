package core

// «Νέα αρχεία στον φάκελο εξαγωγής» (pentest #3): an editor that saves under a NEW name
// in the extraction folder («Αποθήκευση ως», .doc → .docx, «αρχείο (1).docx»,
// AutoRecover copies) leaves plaintext that the tracker never knew about. At relock
// every recorded extraction folder is scanned (links never followed, bounded) for
// regular files that are not tracked and are newer than the extraction; they are only
// REPORTED (RelockReport.NewFiles). The user decides: LockNewFiles («Κλείδωσέ τα») or
// ShredNewFiles («Σβήσ' τα»). Nothing is ever done to them silently.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// NewFile is an untracked file found in an extraction folder at relock.
type NewFile struct {
	Path    string
	Size    int64
	ModTime time.Time // the newest of its modification / creation (change) times
	Root    string    // the extraction folder it is in
}

const (
	maxNewFileScan = 20000 // entries looked at per extraction folder
	maxNewFiles    = 200   // reported at most (RelockReport.NewFilesMore beyond)
	// newFileSlack: files from a few seconds before the extraction was recorded count
	// too (an editor writing while Zzip was still extracting).
	newFileSlack = 5 * time.Second
	// NewFilesTitle is the heading the UI shows for RelockReport.NewFiles.
	NewFilesTitle = "Νέα αρχεία στον φάκελο εξαγωγής"
)

// extractRoots: each recorded extraction folder with the earliest extraction time in it.
func extractRoots(files []TrackedFile) map[string]NewFile {
	roots := map[string]NewFile{}
	for _, f := range files {
		if f.Root == "" || f.Added.IsZero() {
			continue
		}
		k := pathKey(f.Root)
		if r, ok := roots[k]; !ok || f.Added.Before(r.ModTime) {
			roots[k] = NewFile{Root: filepath.Clean(f.Root), ModTime: f.Added}
		}
	}
	return roots
}

// scanNewFiles lists the regular files under each root that are newer than its
// extraction time and not in skip (pathKey). Links, junctions and other reparse points
// are never followed or listed; Zzip archives (encrypted) are not listed. more: the
// list was cut at maxNewFiles or a folder at maxNewFileScan entries.
func scanNewFiles(roots map[string]NewFile, skip map[string]bool) (out []NewFile, more bool) {
	keys := make([]string, 0, len(roots))
	for k := range roots {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	seen := map[string]bool{}
	for _, k := range keys {
		r := roots[k]
		since := r.ModTime.Add(-newFileSlack)
		n := 0
		filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() && p != r.Root {
					return filepath.SkipDir
				}
				return nil
			}
			if n++; n > maxNewFileScan {
				more = true
				return filepath.SkipAll
			}
			if p == r.Root || !d.Type().IsRegular() { // directories are walked, nothing else
				return nil
			}
			pk := pathKey(p)
			if skip[pk] || seen[pk] || !under(r.Root, p) {
				return nil
			}
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() {
				return nil
			}
			t := newestTime(fi)
			if !t.After(since) || isZzipFile(p) {
				return nil
			}
			if len(out) == maxNewFiles {
				more = true
				return filepath.SkipAll
			}
			seen[pk] = true
			out = append(out, NewFile{Path: p, Size: fi.Size(), ModTime: t, Root: r.Root})
			return nil
		})
	}
	return out, more
}

// isZzipFile: the file starts with the Zzip magic (an archive Zzip or the user made: it
// is encrypted, not a leak).
func isZzipFile(p string) bool {
	f, err := openNoFollow(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, len(Magic))
	_, err = io.ReadFull(f, b)
	return err == nil && string(b) == Magic
}

// ErrNewFileChanged: the file is no longer the one that was reported.
var ErrNewFileChanged = errors.New("το αρχείο άλλαξε ή μετακινήθηκε από τη στιγμή που εμφανίστηκε στη λίστα· δεν το άγγιξα")

// openNewFile opens a reported file exclusively, without following a link, and checks
// it is still a regular file inside its extraction folder (and, if strict, of the same
// size and time as reported).
func openNewFile(nf NewFile, strict bool) (*os.File, error) {
	if nf.Root == "" || !under(nf.Root, nf.Path) {
		return nil, errors.New("έξω από τον φάκελο εξαγωγής· δεν το άγγιξα")
	}
	fi, err := os.Lstat(nf.Path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNewFileChanged
	}
	f, err := openExclusive(nf.Path)
	if err != nil {
		if isSharingViolation(err) {
			return nil, errors.New(reasonInUse)
		}
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, fi) ||
		(strict && (st.Size() != nf.Size || !newestTime(fi).Equal(nf.ModTime))) {
		f.Close()
		return nil, ErrNewFileChanged
	}
	return f, nil
}

// LockNewFiles locks each reported file into a new .zzip next to it with the main
// session password (env.WithMainPassword; refused if it is too weak, as for relock),
// verifies it, then shreds the plaintext. locked: the new .zzip files; kept: files
// left as they were, with why.
func LockNewFiles(ctx context.Context, env RelockEnv, files []NewFile) (locked []string, kept []KeptFile) {
	for _, nf := range files {
		if ctx.Err() != nil {
			kept = append(kept, KeptFile{nf.Path, msg("ακυρώθηκε")})
			continue
		}
		f, err := openNewFile(nf, false)
		if err != nil {
			kept = append(kept, KeptFile{nf.Path, err.Error()})
			continue
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			f.Close()
			kept = append(kept, KeptFile{nf.Path, msgf("δεν διαβάζεται: %s", err.Error())})
			continue
		}
		hd := held{TrackedFile: TrackedFile{Path: nf.Path, Root: nf.Root}, f: f, sum: hex.EncodeToString(h.Sum(nil)), n: n}
		into, err := lockBeside(ctx, env, hd)
		if err != nil {
			f.Close()
			kept = append(kept, KeptFile{nf.Path, err.Error()})
			continue
		}
		locked = append(locked, into)
		if env.OnShred != nil {
			env.OnShred(nf.Path)
		}
		if err := shredHandle(f, nf.Path); err != nil {
			kept = append(kept, KeptFile{nf.Path, msgf("κλειδώθηκε στο %s, αλλά το ξεκλείδωτο δεν σβήστηκε: %s", into, err.Error())})
		}
	}
	return locked, kept
}

// ShredNewFiles shreds the reported files, each only if it is still exactly the file
// that was reported (same file, size and time: the user agreed to delete what they saw).
func ShredNewFiles(files []NewFile, onShred func(string)) (shredded []string, kept []KeptFile) {
	for _, nf := range files {
		f, err := openNewFile(nf, true)
		if err != nil {
			kept = append(kept, KeptFile{nf.Path, err.Error()})
			continue
		}
		if onShred != nil {
			onShred(nf.Path)
		}
		if err := shredHandle(f, nf.Path); err != nil {
			kept = append(kept, KeptFile{nf.Path, msgf("δεν σβήστηκε: %s", err.Error())})
			continue
		}
		shredded = append(shredded, nf.Path)
	}
	return shredded, kept
}

// AllLocked reports whether the relock left nothing behind: nothing kept, missing or
// new in an extraction folder, and nothing waiting. Only then may the UI say «Όλα
// κλειδώθηκαν».
func (r RelockReport) AllLocked() bool {
	return len(r.Kept) == 0 && len(r.Gone) == 0 && len(r.NewFiles) == 0 && !r.NewFilesMore && r.Waiting == 0
}

// NewFilesText is the Greek warning about r.NewFiles for the session-end summary ("" if
// none): the heading, up to 5 paths with sizes, and what the user can do.
func (r RelockReport) NewFilesText() string {
	if len(r.NewFiles) == 0 && !r.NewFilesMore {
		return ""
	}
	s := msgf("⚠ %s: %d ξεκλείδωτα αρχεία που δεν άνοιξε το Zzip (π.χ. «Αποθήκευση ως» με νέο όνομα) έμειναν ως έχουν:", msg(NewFilesTitle), len(r.NewFiles))
	for i, f := range r.NewFiles {
		if i == 5 {
			s += msgf("\n… και άλλα %d", len(r.NewFiles)-5)
			break
		}
		s += fmt.Sprintf("\n• %s (%s)", f.Path, humanSize(f.Size))
	}
	if r.NewFilesMore {
		s += msg("\n… και ίσως κι άλλα (ο φάκελος είναι πολύ μεγάλος για πλήρη έλεγχο).")
	}
	return s + msg("\nΔιάλεξε «Κλείδωσέ τα» (σε .zzip με τον κωδικό της συνεδρίας) ή «Σβήσ' τα».")
}

func humanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}

// StillNewFile reports whether nf is still exactly the file that was reported: a regular
// file (not a link or other reparse point) at that name inside its extraction folder,
// with the same size and time. A list kept from an earlier session end is checked with
// it before it is shown again.
func StillNewFile(nf NewFile) bool {
	if nf.Root == "" || !under(nf.Root, nf.Path) {
		return false
	}
	fi, err := os.Lstat(nf.Path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() == nf.Size && newestTime(fi).Equal(nf.ModTime)
}
