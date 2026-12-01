package core

// The «Αυτόματο κλείδωμα νέων αρχείων» watcher, and the journal of files exported
// from a locked folder (relocked at the session end).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// LFWatcher locks new files of a folder some time after they stopped changing.
type LFWatcher struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Watch starts the watcher: it wakes on changes in the folder (Windows change
// notifications; polling elsewhere) and at least every poll, and locks the files that
// have not changed for quiet and that no program holds open. report is called (from
// the watcher's goroutine) after a run that locked or failed something.
func (f *LockedFolder) Watch(quiet time.Duration, inUse func(string) bool, report func(LockReport, error)) *LFWatcher {
	ctx, cancel := context.WithCancel(context.Background())
	w := &LFWatcher{cancel: cancel, done: make(chan struct{})}
	poll := min(max(quiet/4, 15*time.Second), time.Minute)
	go func() {
		defer close(w.done)
		ch, _ := NewLFChanges(f.Root)
		defer ch.Close()
		stab := NewLFStability()
		for ctx.Err() == nil && !f.Closed() {
			rep, err := f.Lock(ctx, LockOptions{Quiet: quiet, Stability: stab, InUse: inUse})
			if err == ErrLFBusy { // a session-end or manual job is running
				err = nil
			}
			if report != nil && ctx.Err() == nil && (len(rep.Locked) > 0 || len(rep.Failed) > 0 || err != nil) {
				report(rep, err)
			}
			if ch.Wait(poll) { // changed: let a burst of writes settle first
				time.Sleep(3 * time.Second)
				for ch.Wait(0) {
				}
			}
		}
	}()
	return w
}

// Stop stops the watcher and waits for a running lock to stop (at its next check).
func (w *LFWatcher) Stop() {
	if w == nil {
		return
	}
	w.cancel()
	<-w.done
}

// ---- exports ----

// LFExport is a file exported (decrypted) from a locked folder onto the disk.
type LFExport struct {
	Path   string    `json:"path"`
	Root   string    `json:"root"`  // the locked folder
	Entry  string    `json:"entry"` // its path inside the folder's vault
	Size   int64     `json:"size"`
	SHA256 string    `json:"sha256"`
	Added  time.Time `json:"added"`
	// the file's identity when it was written: volume serial + file ID (dev + inode
	// elsewhere) and the final path the system resolves for it. Relock touches only
	// this very file, reached through no link.
	Vol   uint64 `json:"vol"`
	ID    uint64 `json:"id"`
	Final string `json:"final"`
}

// LFExports is the list of exported files, kept in a protected journal (DPAPI on
// Windows) so a crash does not forget them.
type LFExports struct {
	mu    sync.Mutex
	path  string
	prot  JournalProtector
	files []LFExport
}

// OpenLFExports loads the journal at path (missing: empty).
func OpenLFExports(p string, prot JournalProtector) (*LFExports, error) {
	e := &LFExports{path: p, prot: prot}
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return e, nil
	}
	if err != nil {
		return e, err
	}
	pt, err := prot.Unprotect(b)
	if err != nil {
		return e, err
	}
	defer clear(pt)
	return e, json.Unmarshal(pt, &e.files)
}

func (e *LFExports) saveLocked() error {
	if len(e.files) == 0 {
		os.Remove(e.path)
		return nil
	}
	pt, err := json.Marshal(e.files)
	if err != nil {
		return err
	}
	defer clear(pt)
	b, err := e.prot.Protect(pt)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(e.path), 0o700); err != nil {
		return err
	}
	return cvWriteAtomic(e.path, b)
}

// Add records exported files (paths[i] came from entries[i] of the folder root),
// with their identity on the disk (lfIdentity).
func (e *LFExports) Add(root string, paths, entries []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i, p := range paths {
		fh, err := lfOpenNoFollow(p)
		if err != nil {
			return err
		}
		vol, id, final, ierr := lfIdentity(fh)
		h := sha256.New()
		n, herr := io.Copy(h, fh)
		fh.Close()
		if err := errors.Join(ierr, herr); err != nil {
			return err
		}
		x := LFExport{Path: p, Root: root, Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), Added: now, Vol: vol, ID: id, Final: final}
		if i < len(entries) {
			x.Entry = entries[i]
		}
		e.files = append(e.files, x)
	}
	return e.saveLocked()
}

// Pending lists the exported files not relocked yet.
func (e *LFExports) Pending() []LFExport {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]LFExport(nil), e.files...)
}

// LFReasonMoved: an exported file is no longer the file Zzip wrote at that path (it
// was replaced, or a folder on the way became a link): it is never touched.
const LFReasonMoved = "δεν είναι πια το αρχείο που εξήχθη (αντικαταστάθηκε ή ο φάκελός του έγινε σύνδεσμος)· δεν αγγίχτηκε"

// Relock handles each exported file through ONE handle opened without following
// links (as shredMatching): it must be the same file (volume + file ID) at the same
// final path as when it was exported, else it is left alone. Through that handle:
// gone → forgotten; unchanged → shredded (the vault still has it); changed → imported
// back into its folder next to the original («name (2)»), verified, then shredded.
// open returns the unlocked folder of a root (nil: not unlocked now, the file stays in
// the journal). Files in use stay too.
func (e *LFExports) Relock(ctx context.Context, open func(root string) *LockedFolder) (done int, kept []LFSkip) {
	for _, x := range e.Pending() {
		if ctx.Err() != nil {
			kept = append(kept, LFSkip{x.Path, ctx.Err().Error()})
			continue
		}
		ok, reason := lfRelockOne(ctx, x, open)
		if !ok {
			kept = append(kept, LFSkip{x.Path, reason})
		}
		if ok {
			done++
			e.mu.Lock()
			for i := range e.files {
				if e.files[i].Path == x.Path && e.files[i].Added.Equal(x.Added) {
					e.files = append(e.files[:i], e.files[i+1:]...)
					break
				}
			}
			e.saveLocked()
			e.mu.Unlock()
		}
	}
	return done, kept
}

func lfRelockOne(ctx context.Context, x LFExport, open func(root string) *LockedFolder) (bool, string) {
	if _, err := os.Lstat(x.Path); os.IsNotExist(err) {
		return true, "" // moved away or deleted by the user
	}
	same := func(h *os.File) bool {
		vol, id, final, err := lfIdentity(h)
		return err == nil && x.Final != "" && vol == x.Vol && id == x.ID && strings.EqualFold(final, x.Final)
	}
	// no link followed for the name itself, and a read-only file is made writable only
	// through a handle already checked to be the exported file (never chmod by path)
	fh, keep, err := openForShred(x.Path, same)
	if errors.Is(err, errShredSwapped) {
		return false, LFReasonMoved
	}
	if err != nil {
		return false, LFReasonInUse
	}
	if !same(fh) {
		keep()
		fh.Close() // the parents are checked by the final path: a junction on the way changes it
		return false, LFReasonMoved
	}
	h := sha256.New()
	n, err := io.Copy(h, fh)
	if err != nil {
		keep()
		fh.Close()
		return false, LFReasonInUse
	}
	if _, err := fh.Seek(0, io.SeekStart); err != nil {
		keep()
		fh.Close()
		return false, LFReasonInUse
	}
	if n != x.Size || hex.EncodeToString(h.Sum(nil)) != x.SHA256 { // edited: back into the vault first
		f := open(x.Root)
		if f == nil {
			keep()
			fh.Close()
			return false, "ο κλειδωμένος φάκελος δεν είναι ξεκλείδωτος"
		}
		if err := f.importOpen(ctx, fh, x.Entry); err != nil {
			keep()
			fh.Close()
			return false, LFReasonNotVerified
		}
	}
	if _, err := shredOpenEx(fh, x.Path); err != nil { // the same handle (closes it)
		return false, LFReasonShredFailed
	}
	return true, ""
}

// importOpen encrypts the already opened file fh into the vault next to entry (a new
// name if taken), then decrypts it again and compares it with fh. fh is left at 0.
func (f *LockedFolder) importOpen(ctx context.Context, fh *os.File, entry string) error {
	v := f.V
	if err := v.begin(); err != nil {
		return err
	}
	defer v.end()
	defer v.commit()
	st, err := fh.Stat()
	if err != nil {
		return err
	}
	p, err := CVCleanPath(entry)
	if err != nil || p == "" {
		return errors.New(msgf("μη έγκυρο όνομα: %q", entry))
	}
	r, err := v.writeNew(ctx, v.uniquePath(p), false, st.Size(), st.ModTime(), fh, nil)
	if err != nil {
		return err
	}
	if _, err := fh.Seek(0, io.SeekStart); err != nil {
		f.removeRec(r)
		return err
	}
	rf, cr, err := v.openRec(r)
	if err != nil {
		f.removeRec(r)
		return err
	}
	same, err := sameContent(fh, cr)
	if err == nil && same {
		err = cr.finish()
	}
	cr.close()
	rf.Close()
	if err == nil && !same {
		err = errors.New("τα περιεχόμενα διαφέρουν")
	}
	if err != nil {
		f.removeRec(r)
		return err
	}
	_, err = fh.Seek(0, io.SeekStart)
	return err
}
