package main

// «Προστατευμένο LibreOffice»: Word, Excel, PowerPoint and OpenDocument files from a
// .zzip open in the user's installed LibreOffice, served from memory over a loopback
// WebDAV server (core.ServeDoc), never extracted to a file by Zzip. LibreOffice runs
// with a private, throw-away profile (its own temporary files go there), in a job
// object that kills it if Zzip goes away. Every save is locked straight back into the
// archive; closing LibreOffice, the panic key or a screen lock ends the session, zeroes
// the document in memory and shreds the profile.
//
// Microsoft Office is used only when LibreOffice is not installed (openEntryFile).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// libreOfficeNote explains the protected LibreOffice to the user. One string, not a
// sum of lines, so that the whole note is a single catalogue key (as securityText is);
// whoever shows it translates it with T.
const libreOfficeNote = `Τα έγγραφα Word, Excel, PowerPoint και OpenDocument ανοίγουν στο «Προστατευμένο LibreOffice».

• Το Zzip δεν γράφει το έγγραφο ξεκλείδωτο σε αρχείο: το δίνει στο LibreOffice απευθείας από τη μνήμη.
• Το LibreOffice τρέχει με δικό του ιδιωτικό προφίλ (κρυπτογραφημένο με EFS όπου τα Windows το υποστηρίζουν), χωρίς λίστα πρόσφατων, χωρίς αντίγραφα ασφαλείας και με τις μακροεντολές απενεργοποιημένες. Τα προσωρινά του αρχεία μένουν μόνο εκεί.
• Κάθε «Αποθήκευση» κλειδώνεται αμέσως μέσα στο .zzip.
• Όταν κλείσεις το LibreOffice ή πατήσεις το κουμπί πανικού, το έγγραφο κλείνει, η μνήμη μηδενίζεται και το ιδιωτικό προφίλ σβήνεται οριστικά. Ό,τι δεν είχες αποθηκεύσει χάνεται.
• Μη χρησιμοποιείς «Αποθήκευση ως…» σε φάκελο του υπολογιστή: εκεί το αντίγραφο θα είναι ξεκλείδωτο.`

// libreOfficeMissingNote is shown where LibreOffice is not installed. One string, so
// that it is one catalogue key: the download address is written out in it (it is also
// libreOfficeDownloadURL, which the links use).
const libreOfficeMissingNote = `Για να ανοίγουν τα έγγραφα Office με προστασία χρειάζεται το δωρεάν LibreOffice, που δεν βρέθηκε σε αυτόν τον υπολογιστή.

Κατέβασέ το από: https://www.libreoffice.org/download/download-libreoffice/

Μέχρι τότε τα έγγραφα ανοίγουν με το Microsoft Office: ξεκλειδώνονται προσωρινά σε ιδιωτικό φάκελο και ξανακλειδώνονται όταν τα κλείσεις.`

const libreOfficeDownloadURL = "https://www.libreoffice.org/download/download-libreoffice/"

// libreOfficeOldNote: LibreOffice is installed but older than loMinVersion. A function
// (not a const sum): the version and the address go into one format string, which is
// what a translator can work with.
func libreOfficeOldNote() string {
	return Tf("Η έκδοση του LibreOffice είναι παλιά — ενημέρωσέ τη.\n\nΤο Προστατευμένο LibreOffice χρειάζεται έκδοση τουλάχιστον %s, που λαμβάνει ακόμα ενημερώσεις ασφαλείας. Κατέβασε τη νεότερη από: %s\n\nΜέχρι τότε τα έγγραφα ανοίγουν με τον παλιό τρόπο: ξεκλειδώνονται προσωρινά σε ιδιωτικό φάκελο και ξανακλειδώνονται όταν τα κλείσεις.",
		loMinVersionText, libreOfficeDownloadURL)
}

// loMinVersion is the oldest LibreOffice the protected mode accepts: the oldest branch
// The Document Foundation still ships security fixes for. 26.2 is supported until
// 30 Nov 2026 (26.8 until 13 Jun 2027; https://endoflife.date/libreoffice): raise this
// to 26.8 in the first release after 30 Nov 2026, and so on with each branch's EOL.
var loMinVersion = [2]int{26, 2}

const loMinVersionText = "26.2"

// maxLODoc is the largest entry opened in the protected LibreOffice.
const maxLODoc = 200 << 20

// loPublishers sign genuine LibreOffice builds (verifyPublisher, sigcheck_windows.go).
var loPublishers = []string{"The Document Foundation"}

// isLibreOfficeDoc: the entry opens in the protected LibreOffice (when installed).
// CSV stays in Zzip's own text viewer.
func isLibreOfficeDoc(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf":
		return true
	}
	return false
}

// ---- finding a genuine LibreOffice ----

type loState int

const (
	loMissing loState = iota // no genuine LibreOffice the user cannot modify
	loTooOld                 // genuine, but older than loMinVersion
	loOK
)

var loFound struct {
	sync.Mutex
	exe   string
	ver   [2]int
	state loState
}

// findLibreOffice returns the soffice.exe of a LibreOffice usable for the protected
// mode (libreOfficeState: loOK).
func findLibreOffice() (exe string, ok bool) {
	exe, _, st := libreOfficeState()
	return exe, st == loOK
}

// libreOfficeState looks for a LibreOffice that is
//   - installed for the machine (HKLM or Program Files: never per-user registry
//     entries or folders, which any program of the user could point elsewhere),
//   - in folders and files the user cannot write to (loNotUserWritable),
//   - signed by The Document Foundation (soffice.exe and soffice.bin),
//   - at least loMinVersion.
//
// A usable answer is remembered while the file exists; others are checked again.
func libreOfficeState() (exe string, ver [2]int, st loState) {
	loFound.Lock()
	defer loFound.Unlock()
	if loFound.state == loOK {
		if fi, err := os.Stat(loFound.exe); err == nil && fi.Mode().IsRegular() {
			return loFound.exe, loFound.ver, loOK
		}
		loFound.state = loMissing
	}
	st = loMissing
	for _, c := range loCandidates() {
		bin := filepath.Join(filepath.Dir(c), "soffice.bin")
		if loInstallWritable(c) != nil || verifyPublisher(c, loPublishers) != nil || verifyPublisher(bin, loPublishers) != nil {
			continue
		}
		v, known := loVersionOf(c)
		if !known || v[0] < loMinVersion[0] || v[0] == loMinVersion[0] && v[1] < loMinVersion[1] {
			exe, ver, st = c, v, loTooOld // keep looking: a newer one may be installed too
			continue
		}
		loFound.exe, loFound.ver, loFound.state = c, v, loOK
		return c, v, loOK
	}
	return exe, ver, st
}

// loVersionOf: major.minor of the LibreOffice of soffice.exe, from the version resource
// of the signed soffice.bin (falling back to soffice.exe, then program\version.ini).
func loVersionOf(exe string) (v [2]int, ok bool) {
	for _, f := range []string{filepath.Join(filepath.Dir(exe), "soffice.bin"), exe} {
		if v, ok := fileProductVersion(f); ok {
			return v, true
		}
	}
	return loVersionINI(filepath.Dir(exe))
}

func fileProductVersion(path string) (v [2]int, ok bool) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return v, false
	}
	buf := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])) != nil {
		return v, false
	}
	var fi *windows.VS_FIXEDFILEINFO
	var n uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fi), &n) != nil || fi == nil || n < uint32(unsafe.Sizeof(*fi)) || fi.Signature != 0xFEEF04BD {
		return v, false
	}
	v = [2]int{int(fi.ProductVersionMS >> 16), int(fi.ProductVersionMS & 0xffff)}
	return v, v[0] > 0
}

// loVersionINI reads "MsiProductVersion=26.2.x.y" from program\version.ini.
func loVersionINI(progDir string) (v [2]int, ok bool) {
	b, err := os.ReadFile(filepath.Join(progDir, "version.ini"))
	if err != nil {
		return v, false
	}
	m := regexp.MustCompile(`(?m)^\s*MsiProductVersion\s*=\s*(\d+)\.(\d+)`).FindSubmatch(b)
	if m == nil {
		return v, false
	}
	v[0], _ = strconv.Atoi(string(m[1]))
	v[1], _ = strconv.Atoi(string(m[2]))
	return v, v[0] > 0
}

// loCandidates: soffice.exe paths from HKLM (UNO\InstallPath, 64- and 32-bit views)
// and the machine's Program Files folders, existing ones only.
func loCandidates() []string {
	var dirs []string
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		for _, path := range []string{`SOFTWARE\LibreOffice\UNO\InstallPath`, `SOFTWARE\WOW6432Node\LibreOffice\UNO\InstallPath`} {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|view)
			if err != nil {
				continue
			}
			names, _ := k.ReadValueNames(-1)
			names = append([]string{""}, names...)
			for _, n := range names {
				if v, _, err := k.GetStringValue(n); err == nil && v != "" {
					dirs = append(dirs, v)
				}
			}
			k.Close()
		}
	}
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFilesX64, windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" { // not %ProgramFiles%: the environment is the user's
			dirs = append(dirs, filepath.Join(p, "LibreOffice", "program"))
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, d := range dirs {
		d = filepath.Clean(strings.Trim(strings.TrimSpace(d), `"`))
		if !filepath.IsAbs(d) {
			continue
		}
		if strings.EqualFold(filepath.Base(d), "soffice.exe") { // a value may name the program itself
			d = filepath.Dir(d)
		}
		exe := filepath.Join(d, "soffice.exe")
		key := strings.ToLower(exe)
		if seen[key] {
			continue
		}
		seen[key] = true
		if st, err := os.Stat(exe); err == nil && st.Mode().IsRegular() {
			out = append(out, exe)
		}
	}
	return out
}

// ---- sessions ----

type loSession struct {
	a         *app
	arc, pw   string
	name      string // entry name in the archive
	shown     string // name LibreOffice sees
	ctx       context.Context
	cancel    context.CancelFunc
	shared    *loArc
	profile   string
	stop      func()
	served    atomic.Bool // LibreOffice connected at least once
	endOnce   sync.Once
	mu        sync.Mutex // guards the fields below
	gone      bool       // discarded or ended: no more saves
	discarded bool
	job       windows.Handle
	proc      windows.Handle
	progDir   string  // the verified LibreOffice program folder
	clipOwned bool    // the clipboard was last seen owned by this LibreOffice…
	clipSeq   uintptr // …at this clipboard sequence number
	onEnd     func()  // UI thread, when the session ended (closing Zzip waits: exitSave)
}

// loArc is shared by the sessions of one archive: their saves run one at a time
// and each starts from the archive version the previous one wrote.
type loArc struct {
	mu   sync.Mutex
	id   []byte
	refs int
}

var (
	loSessions []*loSession // UI thread only
	loArcsMu   sync.Mutex
	loArcs     = map[string]*loArc{}
	loActiveMu sync.Mutex
	loActive   = map[string]bool{} // profile folders in use
)

func loArcKey(arc string) string {
	if p, err := filepath.Abs(arc); err == nil {
		arc = p
	}
	return strings.ToLower(filepath.Clean(arc))
}

func loArcGet(arc string, id []byte) *loArc {
	loArcsMu.Lock()
	defer loArcsMu.Unlock()
	k := loArcKey(arc)
	s := loArcs[k]
	if s == nil {
		s = &loArc{}
		loArcs[k] = s
	}
	if s.refs++; s.refs == 1 {
		// first session on this archive: the version just read. Otherwise the shared
		// ID stays: it follows Zzip's own saves, which change only other entries.
		s.id = append([]byte{}, id...)
	}
	return s
}

func loArcPut(arc string, s *loArc) {
	loArcsMu.Lock()
	defer loArcsMu.Unlock()
	if s.refs--; s.refs <= 0 {
		delete(loArcs, loArcKey(arc))
	}
}

// openEntryInLibreOffice is the router's entry point (openEntry): true when the entry
// was handled here (opened, or the user cancelled / was told why), false when the old
// flow (openEntryFile) should run: not an office document, or no LibreOffice.
func (a *app) openEntryInLibreOffice(name string) (handled bool) {
	if !isLibreOfficeDoc(name) {
		return false
	}
	if !a.libreOfficeUsable() {
		return false
	}
	arc, pw, ok := a.checkExtractInputs()
	if !ok {
		return true
	}
	return a.tryOpenWithLibreOffice(arc, pw, name)
}

// tryOpenWithLibreOffice decrypts the entry into memory and opens it in the protected
// LibreOffice. false (nothing done) if it is not an office document or LibreOffice is
// not installed: the caller then falls back to the old flow.
func (a *app) tryOpenWithLibreOffice(archive, password, entry string) (handled bool) {
	if !isLibreOfficeDoc(entry) {
		return false
	}
	if !a.libreOfficeUsable() {
		return false
	}
	key := loArcKey(archive)
	for _, s := range loSessions {
		if s.name == entry && loArcKey(s.arc) == key && !s.isGone() {
			s.bringToFront()
			a.setStatus(Tf("Το «%s» είναι ήδη ανοιχτό στο Προστατευμένο LibreOffice.", filepath.Base(entry)))
			return true
		}
	}
	gen := a.lockGen
	var data, id []byte
	a.runThen(T("Ξεκλείδωμα στη μνήμη για το LibreOffice…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var err error
		data, id, err = core.ReadEntry(ctx, archive, password, entry, maxLODoc)
		if errors.Is(err, core.ErrEntryTooBig) {
			return "", errors.New(Tf("Το «%s» είναι πολύ μεγάλο για το Προστατευμένο LibreOffice (όριο %d MB). Αποσυμπίεσέ το με «Ξεκλείδωμα σε φάκελο…».", filepath.Base(entry), maxLODoc>>20))
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + Tf("Το «%s» ανοίγει στο Προστατευμένο LibreOffice. Κάθε αποθήκευση κλειδώνεται αμέσως μέσα στο .zzip.", filepath.Base(entry)), nil
	}, func() {
		if gen != a.lockGen { // panic / screen lock meanwhile: never open it
			core.Zero(data)
			return
		}
		if err := a.openInLibreOffice(archive, password, entry, data, id); err != nil {
			core.Zero(data)
			a.fail(err)
		}
	})
	return true
}

var loOldWarned bool // UI thread

// libreOfficeUsable: the protected LibreOffice can be used. When LibreOffice is
// there but too old, says so (once per run as a message, always in the status line);
// the caller then falls back to the old flow.
func (a *app) libreOfficeUsable() bool {
	_, ver, st := libreOfficeState()
	if st == loTooOld {
		found := T("άγνωστη")
		if ver[0] > 0 {
			found = strconv.Itoa(ver[0]) + "." + strconv.Itoa(ver[1])
		}
		a.setStatus(Tf("Η έκδοση του LibreOffice είναι παλιά — ενημέρωσέ τη (βρέθηκε %s, χρειάζεται %s).", found, loMinVersionText))
		if !loOldWarned {
			loOldWarned = true
			a.warn(libreOfficeOldNote())
		}
	}
	return st == loOK
}

// msgNoLibreOffice is the text of errNoLibreOffice and a catalogue key; the error
// itself is a sentinel other files return, so errText translates it where it is shown.
const msgNoLibreOffice = `Δεν βρέθηκε γνήσιο LibreOffice σε αυτόν τον υπολογιστή.

Κατέβασέ το από: https://www.libreoffice.org/download/download-libreoffice/`

var errNoLibreOffice = errors.New(msgNoLibreOffice)

// openInLibreOffice (UI thread) serves data (the decrypted entry, read from the archive
// version wantID) to a new, isolated LibreOffice. From here on the session owns data
// and zeroes it; on error the caller may zero it as well.
func (a *app) openInLibreOffice(archive, password, entry string, data []byte, wantID []byte) (err error) {
	exe, ok := findLibreOffice()
	if !ok {
		return errNoLibreOffice
	}
	progDir := filepath.Dir(exe)
	go wipeLibreOfficeLeftovers()
	werExcludeViewers() // a crash report must not carry the document (wer_windows.go)

	s := &loSession{a: a, arc: archive, pw: password, name: entry, progDir: progDir}
	s.shown = filepath.Base(filepath.FromSlash(entry))
	if !loNameOK(s.shown) {
		s.shown = T("Έγγραφο") + strings.ToLower(filepath.Ext(entry))
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.shared = loArcGet(archive, wantID)
	var cleanup []func()
	defer func() {
		if err != nil {
			for i := len(cleanup) - 1; i >= 0; i-- {
				cleanup[i]()
			}
		}
	}()
	cleanup = append(cleanup, s.cancel, func() { loArcPut(archive, s.shared) })

	s.profile, err = makeLOProfile(progDir)
	if err != nil {
		return fmt.Errorf(T("Δεν φτιάχτηκε ο ιδιωτικός φάκελος του LibreOffice: %w"), err)
	}
	cleanup = append(cleanup, func() { go wipeLOProfile(s.profile) })

	s.job, err = newKillJob()
	if err != nil {
		return fmt.Errorf(T("Δεν ξεκίνησε το LibreOffice: %w"), err)
	}
	cleanup = append(cleanup, func() { windows.CloseHandle(s.job) })

	url, stop, err := core.ServeDocWith(s.ctx, s.shown, data, s.save, core.DocServerOptions{AllowConn: loPeerCheck(progDir, s.job, &s.served)})
	if err != nil {
		return fmt.Errorf(T("Δεν ξεκίνησε η τοπική σύνδεση με το LibreOffice: %w"), err)
	}
	s.stop = stop
	cleanup = append(cleanup, stop)

	args := []string{
		"-env:UserInstallation=" + fileURL(s.profile),
		"--nologo", "--norestore", "--nodefault", "--nolockcheck",
		"vnd.sun.star.webdav://" + strings.TrimPrefix(url, "http://"),
	}
	tmp := filepath.Join(s.profile, "tmp")
	s.proc, err = startInJob(exe, args, loEnv(tmp), progDir, s.job)
	if err != nil {
		return fmt.Errorf(T("Δεν ξεκίνησε το LibreOffice: %w"), err)
	}
	loSessions = append(loSessions, s)
	addViewer(s) // the panic key, screen lock, sleep and exit close it (closeViewers / exitSave)
	go s.watch()
	return nil
}

// loNameOK: a file name LibreOffice can be given in a URL path segment.
func loNameOK(n string) bool {
	if n == "" || n == "." || n == ".." || len(n) > 200 || strings.ContainsAny(n, `/\:*?"<>|%#`) {
		return false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (s *loSession) isGone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gone
}

// save is the WebDAV onSave: the new bytes go straight into the archive.
func (s *loSession) save(newData []byte) error {
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return errors.New("closed")
	}
	viewerSaves.Add(1) // before discard() returns, so the panic key waits for it
	s.mu.Unlock()
	defer viewerSaves.Done()

	s.shared.mu.Lock()
	newID, err := core.ReplaceEntryBytesID(s.ctx, s.arc, s.pw, s.name, newData, core.MaxParams, s.shared.id)
	if err == nil {
		s.shared.id = newID
	}
	s.shared.mu.Unlock()

	name := filepath.Base(s.name)
	s.a.mw.Synchronize(func() {
		s.mu.Lock()
		discarded := s.discarded
		s.mu.Unlock()
		if discarded { // the panic key / lock reports by itself
			return
		}
		a := s.a
		if err != nil {
			msg := Tf("Οι αλλαγές στο «%s» ΔΕΝ αποθηκεύτηκαν μέσα στο .zzip: %s", name, saveErrText(err))
			var elsewhere *core.ErrEntrySavedElsewhere
			if errors.Is(err, core.ErrArchiveSwapped) && !errors.As(err, &elsewhere) {
				msg += "\n\n" + T("Το .zzip άλλαξε από άλλο πρόγραμμα. Αποθήκευσε το έγγραφο αλλού μόνο αν είναι απαραίτητο και κλείδωσέ το ξανά.")
			}
			a.setStatus(Tf("Σφάλμα: %s", strings.ReplaceAll(msg, "\n\n", " ")))
			if a.tray != nil {
				a.tray.ShowError(appName, msg)
			} else {
				a.warn(msg)
			}
			return
		}
		a.setStatus(Tf("«%s»: Αποθηκεύτηκε και κλειδώθηκε %s.", name, time.Now().Format("15:04")))
		if a.tray != nil {
			a.tray.ShowInfo(appName, Tf("Αποθηκεύτηκε και κλειδώθηκε: «%s»", name))
		}
	})
	return err
}

// watch waits until every process of the session (soffice.exe, soffice.bin, restarts)
// has exited, then ends the session.
// Other programs LibreOffice starts (a browser for a clicked link) do not keep the
// session open and are not killed with it.
func (s *loSession) watch() {
	for {
		time.Sleep(500 * time.Millisecond)
		s.mu.Lock()
		alive := false
		if s.job != 0 {
			if dir := s.progDirLocked(); dir != "" {
				pids := sofficePIDs(s.job, dir)
				alive = len(pids) > 0
				s.noteClipboard(pids)
				markUnlockedTitles(pids)
			} else { // folder unknown: any process of the job keeps it open
				n, err := jobActiveProcesses(s.job)
				alive = err == nil && n > 0
			}
		}
		s.mu.Unlock()
		if !alive {
			break
		}
	}
	s.end()
}

// progDirLocked (s.mu held): the LibreOffice program folder. Sessions built elsewhere
// (cvOpenLO) may not set it: then it is the verified install's.
func (s *loSession) progDirLocked() string {
	if s.progDir == "" {
		if exe, ok := findLibreOffice(); ok {
			s.progDir = filepath.Dir(exe)
		}
	}
	return s.progDir
}

// noteClipboard (s.mu held) remembers whether LibreOffice owns the clipboard now. A
// copy in LibreOffice puts the decrypted text there; at the end it is cleared if it
// is still that copy.
func (s *loSession) noteClipboard(pids []uint32) {
	owner, _, _ := procLOGetClipboardOwner.Call()
	if owner == 0 { // no owner (or LibreOffice is flushing it on exit): unchanged
		return
	}
	var pid uint32
	windows.GetWindowThreadProcessId(windows.HWND(owner), &pid)
	mine := false
	for _, p := range pids {
		mine = mine || p == pid
	}
	s.clipOwned = mine
	if mine {
		s.clipSeq, _, _ = procGetClipboardSeqNumber.Call()
	}
}

// clipboardToClear: the clipboard still holds what this LibreOffice copied (same
// sequence number, or its owner is gone with LibreOffice and nobody copied since).
func (s *loSession) clipboardToClear() (uintptr, bool) {
	if !s.clipOwned {
		return 0, false
	}
	seq, _, _ := procGetClipboardSeqNumber.Call()
	owner, _, _ := procLOGetClipboardOwner.Call()
	if seq == s.clipSeq || owner == 0 {
		return seq, true
	}
	return 0, false
}

// end: server off (document zeroed), anything left in the job killed, profile shredded.
func (s *loSession) end() {
	s.endOnce.Do(func() {
		s.mu.Lock()
		s.gone = true
		discarded := s.discarded
		if s.job != 0 {
			if dir := s.progDirLocked(); dir != "" {
				killSoffice(s.job, dir)
			} else {
				windows.TerminateJobObject(s.job, 1)
			}
			// other programs it started (a browser) survive: closing the job must not
			// kill them (KILL_ON_JOB_CLOSE stays only while Zzip runs, for crashes)
			if n, err := jobActiveProcesses(s.job); err == nil && n > 0 {
				setJobLimits(s.job, windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK)
			}
			windows.CloseHandle(s.job)
		}
		s.job = 0
		if s.proc != 0 {
			windows.CloseHandle(s.proc)
			s.proc = 0
		}
		clipSeq, clearClip := s.clipboardToClear()
		s.mu.Unlock()
		s.stop()
		s.cancel()
		loArcPut(s.arc, s.shared)
		served := s.served.Load()
		wipeLOProfile(s.profile)
		s.pw = ""
		s.a.mw.Synchronize(func() {
			if now, _, _ := procGetClipboardSeqNumber.Call(); clearClip && now == clipSeq && win.OpenClipboard(s.a.mw.Handle()) {
				win.EmptyClipboard() // a copy from the document; Win+V history keeps its own entry
				win.CloseClipboard()
			}
			removeViewer(s)
			if f := s.onEnd; f != nil {
				s.onEnd = nil
				f()
			}
			var keep []*loSession
			for _, o := range loSessions {
				if o != s {
					keep = append(keep, o)
				}
			}
			loSessions = keep
			if discarded {
				return // the panic key / lock reports by itself
			}
			name := filepath.Base(s.name)
			if !served {
				s.a.setStatus(Tf("Το LibreOffice έκλεισε χωρίς να ανοίξει το «%s». Τα προσωρινά του αρχεία σβήστηκαν.", name))
				return
			}
			s.a.setStatus(Tf("Το «%s» έκλεισε. Ό,τι αποθήκευσες είναι κλειδωμένο στο .zzip· τα προσωρινά αρχεία του LibreOffice σβήστηκαν οριστικά.", name))
		})
	})
}

// discard (memViewer; panic key, screen lock, sleep): LibreOffice is killed at once
// WITHOUT saving, the document is zeroed; the profile is shredded in the background.
func (s *loSession) discard() {
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return
	}
	s.gone, s.discarded = true, true
	if s.job != 0 {
		if dir := s.progDirLocked(); dir != "" {
			s.noteClipboard(sofficePIDs(s.job, dir)) // last look before it is gone
			killSoffice(s.job, dir)
		} else {
			windows.TerminateJobObject(s.job, 1)
		}
	}
	s.mu.Unlock()
	s.cancel() // a save still running gives up (the archive keeps its previous version)
	s.stop()
	// watch() now sees no LibreOffice left and calls end()
}

// exitSave (memViewer; Zzip closes): Zzip asks nothing. LibreOffice is asked to close
// (WM_CLOSE): without unsaved changes it just closes; with them LibreOffice itself
// offers to save (Zzip cannot press its Ctrl+S), and every save goes straight into the
// .zzip. done runs when it has closed; closing Zzip waits for it a while, then ends it
// (saveViewersThen).
func (s *loSession) exitSave(done func(err error)) bool {
	if s.isGone() {
		return false
	}
	s.onEnd = func() { done(nil) }
	s.requestClose()
	return true
}

// requestClose asks LibreOffice to close its windows (it offers to save first).
func (s *loSession) requestClose() {
	for _, h := range s.windows() {
		win.PostMessage(win.HWND(h), win.WM_CLOSE, 0, 0)
	}
}

func (s *loSession) bringToFront() {
	if w := s.windows(); len(w) > 0 {
		h := win.HWND(w[0])
		if win.IsIconic(h) {
			win.ShowWindow(h, win.SW_RESTORE)
		}
		win.SetForegroundWindow(h)
	}
}

// windows: the visible top-level windows of the session's processes.
func (s *loSession) windows() []windows.HWND {
	s.mu.Lock()
	pids := jobPIDs(s.job)
	s.mu.Unlock()
	if len(pids) == 0 {
		return nil
	}
	return topWindowsOf(pids)
}

// ---- the private profile ----

func zzipLocalDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip")
}

// makeLOProfile creates %LOCALAPPDATA%\Zzip\lo-<random>: only this user may enter,
// hidden, not indexed, EFS-encrypted where Windows has it (before anything is written
// in it, so everything LibreOffice writes there is encrypted), with the settings below.
func makeLOProfile(progDir string) (string, error) {
	base := zzipLocalDir()
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	dir := filepath.Join(base, "lo-"+randomName())
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	loActiveMu.Lock()
	loActive[strings.ToLower(dir)] = true
	loActiveMu.Unlock()
	core.MakePrivate(dir)
	setFileAttrs(dir, windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
	if p, err := windows.UTF16PtrFromString(dir); err == nil {
		procEncryptFileW.Call(uintptr(unsafe.Pointer(p)))
	}
	for _, sub := range []string{"user", "tmp"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			wipeLOProfile(dir)
			return "", err
		}
	}
	ver := ""
	if v, ok := loVersionOf(filepath.Join(progDir, "soffice.exe")); ok { // for ooSetupLastVersion: no "what's new" bar
		ver = strconv.Itoa(v[0]) + "." + strconv.Itoa(v[1])
	}
	xcu := loRegistryXCU(ver)
	if err := os.WriteFile(filepath.Join(dir, "user", "registrymodifications.xcu"), []byte(xcu), 0o600); err != nil {
		wipeLOProfile(dir)
		return "", err
	}
	return dir, nil
}

// loRegistryXCU: the profile's settings. Unknown keys (older LibreOffice versions)
// are ignored by LibreOffice.
func loRegistryXCU(version string) string {
	type prop struct{ path, name, value string }
	props := []prop{
		// no recent documents, no thumbnails of them
		{"/org.openoffice.Office.Common/History", "PickListSize", "0"},
		{"/org.openoffice.Office.Common/History", "HelpBookmarkSize", "0"},
		{"/org.openoffice.Office.Common/History", "RecentDocsThumbnail", "false"},
		// no backup copies, no autosave, no autorecovery copies (the profile is wiped
		// anyway); save Office formats without the "keep format?" question
		{"/org.openoffice.Office.Common/Save/Document", "CreateBackup", "false"},
		{"/org.openoffice.Office.Common/Save/Document", "UserAutoSave", "false"},
		{"/org.openoffice.Office.Common/Save/Document", "WarnAlienFormat", "false"},
		{"/org.openoffice.Office.Recovery/AutoSave", "Enabled", "false"},
		{"/org.openoffice.Office.Recovery/RecoveryInfo", "Enabled", "false"},
		// no crash reports, no usage data, no tip of the day / first run
		{"/org.openoffice.Office.Common/Misc", "CrashReport", "false"},
		{"/org.openoffice.Office.Common/Misc", "CollectUsageInformation", "false"},
		{"/org.openoffice.Office.Common/Misc", "ShowTipOfTheDay", "false"},
		{"/org.openoffice.Office.Common/Misc", "FirstRun", "false"},
		// macros never run; no active content, no OLE automation, no untrusted links
		{"/org.openoffice.Office.Common/Security/Scripting", "MacroSecurityLevel", "3"},
		{"/org.openoffice.Office.Common/Security/Scripting", "DisableMacrosExecution", "true"},
		{"/org.openoffice.Office.Common/Security/Scripting", "DisableActiveContent", "true"},
		{"/org.openoffice.Office.Common/Security/Scripting", "DisableOLEAutomation", "true"},
		{"/org.openoffice.Office.Common/Security/Scripting", "BlockUntrustedRefererLinks", "true"},
		{"/org.openoffice.Office.Common/Security/Scripting", "HyperlinksWithCtrlClick", "true"},
		// links to other files / remote content are never updated on load. The enums
		// differ (officecfg schema): Writer Content/Update/Link 0 Always, 1 On request,
		// 2 Never; Calc Content/Update/Link 0 Always, 1 Never, 2 On request. Floating
		// frames (IFrames) follow this setting since the CVE-2023-2255 fix (7.4.7/7.5.3);
		// OLE/DDE active content is off through DisableActiveContent (24.8+).
		{"/org.openoffice.Office.Writer/Content/Update", "Link", "2"},
		{"/org.openoffice.Office.Calc/Content/Update", "Link", "1"},
		// no update check, which is also what checks for extension updates; no
		// automatic download; no extension installs into this throw-away profile
		{"/org.openoffice.Office.Jobs/Jobs/org.openoffice.Office.Jobs:Job['UpdateCheck']/Arguments", "AutoCheckEnabled", "false"},
		{"/org.openoffice.Office.Jobs/Jobs/org.openoffice.Office.Jobs:Job['UpdateCheck']/Arguments", "AutoDownloadEnabled", "false"},
		{"/org.openoffice.Office.ExtensionManager/ExtensionSecurity", "DisableExtensionInstallation", "true"},
		// no first-start wizard, no settings migration from the user's normal profile
		{"/org.openoffice.Setup/Office", "FirstStartWizardCompleted", "true"},
		{"/org.openoffice.Setup/Office", "MigrationCompleted", "true"},
		// never through a proxy (the document is on 127.0.0.1)
		{"/org.openoffice.Inet/Settings", "ooInetProxyType", "0"},
	}
	if version != "" {
		props = append(props, prop{"/org.openoffice.Setup/Product", "ooSetupLastVersion", version})
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` + "\n")
	for _, p := range props {
		fmt.Fprintf(&b, `<item oor:path="%s"><prop oor:name="%s" oor:op="fuse"><value>%s</value></prop></item>`+"\n",
			xmlAttr(p.path), xmlAttr(p.name), xmlAttr(p.value))
	}
	b.WriteString("</oor:items>\n")
	return b.String()
}

func xmlAttr(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s) // attributes are in "…"
}

// fileURL turns C:\Users\Νίκος\x into file:///C:/Users/%CE%9D.../x.
func fileURL(path string) string {
	p := strings.ReplaceAll(path, `\`, "/")
	var b strings.Builder
	b.WriteString("file:///")
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~/:", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// loEnv is Zzip's environment with TEMP and TMP pointing into the private profile.
func loEnv(tmp string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "TEMP") || strings.EqualFold(k, "TMP") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "TEMP="+tmp, "TMP="+tmp)
	sort.SliceStable(env, func(i, j int) bool { return strings.ToUpper(env[i]) < strings.ToUpper(env[j]) })
	return env
}

// wipeLOProfile shreds every file of a profile and removes it (retried: files may be
// held for a moment after LibreOffice exits, e.g. by an antivirus).
func wipeLOProfile(dir string) {
	if dir == "" {
		return
	}
	for i := 0; i < 10; i++ {
		filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if core.Shred(p) != nil {
					os.Remove(p)
				}
			}
			return nil
		})
		os.RemoveAll(dir)
		if _, err := os.Lstat(dir); os.IsNotExist(err) {
			break
		}
		time.Sleep(time.Second)
	}
	loActiveMu.Lock()
	delete(loActive, strings.ToLower(dir))
	loActiveMu.Unlock()
}

var loSweeping atomic.Bool

// wipeLibreOfficeLeftovers shreds profiles left by a crash or power cut (none of
// their LibreOffice can still run: the job object kills it when Zzip goes away).
func wipeLibreOfficeLeftovers() {
	if !loSweeping.CompareAndSwap(false, true) {
		return
	}
	defer loSweeping.Store(false)
	base := zzipLocalDir()
	ents, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "lo-") {
			continue
		}
		dir := filepath.Join(base, e.Name())
		loActiveMu.Lock()
		active := loActive[strings.ToLower(dir)]
		loActiveMu.Unlock()
		if !active {
			wipeLOProfile(dir)
		}
	}
}

// ---- the process and its job object ----

var (
	loKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procLOIsProcessInJob    = loKernel32.NewProc("IsProcessInJob")
	procLOGetExtendedTcpTbl = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")
	procLOGetClipboardOwner = user32.NewProc("GetClipboardOwner")
)

// newKillJob: a job object whose processes all die when it is closed (also when Zzip
// itself ends or crashes) and never show a crash dialog.
func newKillJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	// BREAKAWAY_OK: a program LibreOffice starts asking to leave the job (as browsers
	// and ShellExecute targets may) can. Not SILENT_BREAKAWAY_OK: that would let
	// soffice.exe's own soffice.bin out of the job too.
	if err := setJobLimits(job, windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION|windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func setJobLimits(job windows.Handle, flags uint32) error {
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = flags
	_, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	return err
}

// sofficeProcs opens the processes of the job that are soffice.exe / soffice.bin of the
// verified LibreOffice folder (checked on the opened handle, so a reused PID is never
// mistaken for one). The caller closes the handles.
func sofficeProcs(job windows.Handle, progDir string) []windows.Handle {
	var out []windows.Handle
	for _, pid := range jobPIDs(job) {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
		if err != nil {
			continue
		}
		if procInJob(h, job) && isSofficeImage(h, progDir) {
			out = append(out, h)
		} else {
			windows.CloseHandle(h)
		}
	}
	return out
}

func sofficePIDs(job windows.Handle, progDir string) []uint32 {
	var pids []uint32
	for _, h := range sofficeProcs(job, progDir) {
		if pid, err := windows.GetProcessId(h); err == nil {
			pids = append(pids, pid)
		}
		windows.CloseHandle(h)
	}
	return pids
}

// killSoffice ends LibreOffice's own processes in the job (and waits briefly for them).
func killSoffice(job windows.Handle, progDir string) {
	hs := sofficeProcs(job, progDir)
	for _, h := range hs {
		windows.TerminateProcess(h, 1)
	}
	for _, h := range hs {
		windows.WaitForSingleObject(h, 500)
		windows.CloseHandle(h)
	}
}

func procInJob(h, job windows.Handle) bool {
	var in int32
	r, _, _ := procLOIsProcessInJob.Call(uintptr(h), uintptr(job), uintptr(unsafe.Pointer(&in)))
	return r != 0 && in != 0
}

// isSofficeImage: the process runs soffice.bin or soffice.exe from progDir.
func isSofficeImage(h windows.Handle, progDir string) bool {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return false
	}
	img := windows.UTF16ToString(buf[:n])
	switch strings.ToLower(filepath.Base(img)) {
	case "soffice.bin", "soffice.exe":
	default:
		return false
	}
	a, err1 := os.Stat(filepath.Dir(img))
	b, err2 := os.Stat(progDir)
	return err1 == nil && err2 == nil && os.SameFile(a, b)
}

// ---- trusting the install: nothing the user (or a program of theirs) can change ----

// loInstallWritable returns an error if the user could change what LibreOffice runs:
// soffice.exe, soffice.bin, the files directly in program\, the program folder, the
// install folder and the folder holding it (rename/replace), judged by their owners
// and access lists against this process's user and enabled groups (Administrators,
// SYSTEM and TrustedInstaller excepted: whoever is those can change anything anyway).
func loInstallWritable(exe string) error {
	prog := filepath.Dir(exe)
	root := filepath.Dir(prog)
	paths := []string{exe, filepath.Join(prog, "soffice.bin"), prog, root, filepath.Dir(root)}
	if ents, err := os.ReadDir(prog); err == nil {
		for _, e := range ents {
			if e.Type().IsRegular() {
				paths = append(paths, filepath.Join(prog, e.Name()))
			}
		}
	} else {
		return err
	}
	me, err := loTokenSIDs()
	if err != nil {
		return err
	}
	for _, p := range paths {
		if userCanWrite(p, me) {
			// never shown to anyone: libreOfficeState only looks at whether it is nil
			return fmt.Errorf("the user can modify %s", p)
		}
	}
	return nil
}

// loTokenSIDs: this process's user and its enabled (not deny-only) groups.
func loTokenSIDs() ([]*windows.SID, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sids := []*windows.SID{u.User.Sid}
	g, err := tok.GetTokenGroups()
	if err != nil {
		return nil, err
	}
	for _, x := range g.AllGroups() {
		if x.Attributes&windows.SE_GROUP_ENABLED != 0 && x.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			sids = append(sids, x.Sid)
		}
	}
	// copies: the token buffers are not kept alive by the SIDs
	out := make([]*windows.SID, 0, len(sids))
	for _, s := range sids {
		if c, err := s.Copy(); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

var loPrivilegedSIDs = []string{
	"S-1-5-32-544", // Administrators
	"S-1-5-18",     // SYSTEM
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
}

func isPrivilegedSID(sid *windows.SID) bool {
	str := sid.String()
	for _, p := range loPrivilegedSIDs {
		if str == p {
			return true
		}
	}
	return false
}

// userCanWrite: one of me owns path or is allowed to write, delete or re-permission it.
// Anything unreadable or unusual counts as writable (the install is then refused).
func userCanWrite(path string, me []*windows.SID) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return true
	}
	isMe := func(sid *windows.SID) bool {
		if sid == nil || isPrivilegedSID(sid) {
			return false
		}
		for _, m := range me {
			if m.Equals(sid) {
				return true
			}
		}
		return false
	}
	if owner, _, err := sd.Owner(); err != nil || isMe(owner) { // owners may always re-permission
		return true
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil { // no DACL: everyone has full access
		return true
	}
	const writeMask = 0x2 | 0x4 | 0x40 | // FILE_WRITE_DATA/ADD_FILE, FILE_APPEND_DATA/ADD_SUBDIRECTORY, FILE_DELETE_CHILD
		0x10000 | 0x40000 | 0x80000 | // DELETE, WRITE_DAC, WRITE_OWNER
		0x02000000 | 0x10000000 | 0x40000000 // MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_WRITE
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil {
			return true
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue // applies to children only (they are checked themselves)
		}
		switch ace.Header.AceType {
		case 0, 9: // ACCESS_ALLOWED, ACCESS_ALLOWED_CALLBACK
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if uint32(ace.Mask)&writeMask != 0 && isMe(sid) {
				return true
			}
		case 1, 10, 0x11: // denied, callback denied, mandatory label: never grant
		default: // object ACEs and others do not belong on files
			return true
		}
	}
	return false
}

// startInJob starts exe suspended, puts it in the job and only then lets it run, so
// every process it starts (soffice.bin) is in the job too.
func startInJob(exe string, args, env []string, dir string, job windows.Handle) (windows.Handle, error) {
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	cmd, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	if err != nil {
		return 0, err
	}
	wd, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var block []uint16
	for _, kv := range env {
		if strings.IndexByte(kv, 0) >= 0 {
			continue
		}
		block = append(block, windows.StringToUTF16(kv)...) // with its NUL
	}
	block = append(block, 0)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	pi := &windows.ProcessInformation{}
	if err := windows.CreateProcess(app, cmd, nil, nil, false,
		windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT, &block[0], wd, si, pi); err != nil {
		return 0, err
	}
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Thread)
		windows.CloseHandle(pi.Process)
		return 0, err
	}
	windows.ResumeThread(pi.Thread)
	windows.CloseHandle(pi.Thread)
	return pi.Process, nil
}

// jobActiveProcesses: how many processes of the job are still running.
func jobActiveProcesses(job windows.Handle) (uint32, error) {
	if job == 0 {
		return 0, nil
	}
	var info struct { // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
		TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime int64
		TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses     uint32
	}
	const jobObjectBasicAccountingInformation = 1
	if err := windows.QueryInformationJobObject(job, jobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil {
		return 0, err
	}
	return info.ActiveProcesses, nil
}

// jobPIDs: the process IDs in the job (up to 64).
func jobPIDs(job windows.Handle) []uint32 {
	if job == 0 {
		return nil
	}
	var list struct { // JOBOBJECT_BASIC_PROCESS_ID_LIST
		Assigned, InList uint32
		IDs              [64]uintptr
	}
	const jobObjectBasicProcessIDList = 3
	err := windows.QueryInformationJobObject(job, jobObjectBasicProcessIDList, uintptr(unsafe.Pointer(&list)), uint32(unsafe.Sizeof(list)), nil)
	if err != nil && err != windows.ERROR_MORE_DATA {
		return nil
	}
	var out []uint32
	for i := uint32(0); i < list.InList && i < uint32(len(list.IDs)); i++ {
		out = append(out, uint32(list.IDs[i]))
	}
	return out
}

var (
	topWinMu   sync.Mutex
	topWinPIDs map[uint32]bool
	topWinOut  []windows.HWND
	topWinCB   = syscall.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
		var pid uint32
		windows.GetWindowThreadProcessId(h, &pid)
		if topWinPIDs[pid] && windows.IsWindowVisible(h) {
			topWinOut = append(topWinOut, h)
		}
		return 1
	})
)

func topWindowsOf(pids []uint32) []windows.HWND {
	topWinMu.Lock()
	defer topWinMu.Unlock()
	topWinPIDs = map[uint32]bool{}
	for _, p := range pids {
		topWinPIDs[p] = true
	}
	topWinOut = nil
	windows.EnumWindows(topWinCB, nil)
	out := topWinOut
	topWinPIDs, topWinOut = nil, nil
	return out
}

// ---- who is on the other end of a loopback connection ----

// loPeerCheck allows a connection only from soffice.bin / soffice.exe of the verified
// LibreOffice folder that is in this session's job object.
func loPeerCheck(progDir string, job windows.Handle, served *atomic.Bool) func(remote, local *net.TCPAddr) bool {
	return func(remote, local *net.TCPAddr) bool {
		pid, ok := tcpClientPID(remote, local)
		if !ok || pid == uint32(os.Getpid()) {
			return false
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			return false
		}
		defer windows.CloseHandle(h)
		if !procInJob(h, job) || !isSofficeImage(h, progDir) {
			return false
		}
		served.Store(true)
		return true
	}
}

// tcpClientPID finds the process owning the client end of the IPv4 loopback
// connection client -> server (GetExtendedTcpTable, TCP_TABLE_OWNER_PID_CONNECTIONS).
func tcpClientPID(client, server *net.TCPAddr) (uint32, bool) {
	c4, s4 := client.IP.To4(), server.IP.To4()
	if c4 == nil || s4 == nil {
		return 0, false
	}
	const afInet, tcpTableOwnerPIDConnections = 2, 4
	size := uint32(64 << 10)
	for try := 0; try < 4; try++ {
		buf := make([]byte, size)
		r, _, _ := procLOGetExtendedTcpTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDConnections, 0)
		if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			size += 16 << 10
			continue
		}
		if r != 0 || len(buf) < 4 {
			return 0, false
		}
		type row struct{ State, LocalAddr, LocalPort, RemoteAddr, RemotePort, PID uint32 } // MIB_TCPROW_OWNER_PID
		count := *(*uint32)(unsafe.Pointer(&buf[0]))
		rowSize := uint32(unsafe.Sizeof(row{}))
		if uint64(count)*uint64(rowSize)+4 > uint64(len(buf)) {
			return 0, false
		}
		ip := func(v uint32) [4]byte { return [4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
		port := func(v uint32) int { return int(v&0xff)<<8 | int(v>>8&0xff) }
		want := func(b net.IP) [4]byte { return [4]byte{b[0], b[1], b[2], b[3]} }
		for i := uint32(0); i < count; i++ {
			rw := (*row)(unsafe.Pointer(&buf[4+i*rowSize]))
			if ip(rw.LocalAddr) == want(c4) && port(rw.LocalPort) == client.Port &&
				ip(rw.RemoteAddr) == want(s4) && port(rw.RemotePort) == server.Port {
				return rw.PID, true
			}
		}
		return 0, false
	}
	return 0, false
}

// markUnlockedTitles keeps «🔓 … — ξεκλείδωτο από το Zzip (κλειδώνει όταν το κλείσεις)»
// in the titles of the protected LibreOffice's windows (LibreOffice rewrites its title
// on every change; this runs every half second from watch).
func markUnlockedTitles(pids []uint32) {
	buf := make([]uint16, 512)
	for _, h := range topWindowsOf(pids) {
		n, _, _ := procGetWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		t := windows.UTF16ToString(buf[:n])
		if t == "" || hasUnlockedMarker(t) {
			continue
		}
		doc, app := t, ""
		if i := strings.LastIndex(t, " - "); i > 0 { // «έγγραφο.docx - LibreOffice Writer»
			doc, app = t[:i], t[i:]
		}
		if p, err := windows.UTF16PtrFromString(unlockedTitle(doc) + app); err == nil {
			const wmSetText, smtoAbortIfHung = 0x000C, 0x0002 // never wait on a hung LibreOffice
			var res uintptr
			procSendMessageTimeoutW.Call(uintptr(h), wmSetText, 0, uintptr(unsafe.Pointer(p)), smtoAbortIfHung, 500, uintptr(unsafe.Pointer(&res)))
		}
	}
}

var procSendMessageTimeoutW = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")
