package main

// Open a Word/Excel/PDF file from inside a .zzip, and lock it again when it is closed.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

type openSession struct {
	arc, pw, name, path, dir string
	id                       []byte // HeaderID of the archive version that was opened
	sha                      string // SHA-256 of the copy as unlocked (relock journal on exit)
	size                     int64
	mod                      time.Time
	opened                   time.Time
	done                     bool
	proc                     windows.Handle // the program Windows started for it (0 if one was running)
	rule                     sessionState   // see sessionrule.go
}

// openRoot is the private folder for temporarily unlocked files.
func openRoot() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", ".zzip-open")
}

// isLocked reports whether another program has the file open (Word and Excel do).
func isLocked(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return err == windows.ERROR_SHARING_VIOLATION || err == windows.ERROR_LOCK_VIOLATION
	}
	windows.CloseHandle(h)
	// Office keeps an owner file "~$name" (Excel) or "~$" + name minus 2 letters (Word) while open
	base := []rune(filepath.Base(path))
	cands := []string{"~$" + string(base)}
	if len(base) > 2 {
		cands = append(cands, "~$"+string(base[2:]))
	}
	for _, c := range cands {
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), c)); err == nil {
			return true
		}
	}
	return false
}

func shellOpen(path string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	file, _ := windows.UTF16PtrFromString(path)
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}

func randomName() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// openEntryFile unlocks one entry to a private folder and opens it with its program
// (Word, Excel…; text and PDF open in memory instead: openEntry in memview_windows.go).
func (a *app) openEntryFile(name string) {
	if isProgramFile(name) && walk.MsgBox(a.mw, appName, Tf("Το «%s» είναι πρόγραμμα ή σενάριο εντολών.\n\nΑυτό είναι πρόγραμμα. Άνοιγμα μόνο αν εμπιστεύεσαι τον αποστολέα.\n\nΆνοιγμα;", filepath.Base(name)),
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	arc, pw, ok := a.checkExtractInputs()
	if !ok {
		return
	}
	// the private folder first (EFS on): a copy is never written before encryption is on
	prepareOpenRoot()
	if !openRootEncrypted() && !efsWarned {
		efsWarned = true
		if walk.MsgBox(a.mw, appName, T(efsMissingNote)+"\n\n"+T("Συνέχεια;"), walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
	}
	foreign := sharedFromOther(arc, a.identity)
	if isImageName(name) {
		a.sess.thumbs = true // its program may add it to the thumbnail cache
	}
	dir := filepath.Join(openRoot(), randomName())
	// a neutral random name: Word/Excel/Windows record the names of opened files
	// (recent lists, jump lists, MRU), so the real name never reaches them
	path := filepath.Join(dir, openCopyPrefix+randomName()[:6]+filepath.Ext(name))
	gen := a.lockGen
	a.run(T("Ξεκλείδωμα για άνοιγμα…"), func(ctx context.Context, prog core.Progress) (string, error) {
		prepareOpenRoot() // again: the root may have been wiped meanwhile (before the folder is made)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		setFileAttrs(dir, windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
		id, err := core.HeaderID(arc)
		if err != nil {
			return "", err
		}
		if err := core.ExtractEntry(arc, pw, name, path); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
		if id2, err := core.HeaderID(arc); err != nil || string(id2) != string(id) {
			wipeDir(dir)
			return "", core.ErrArchiveSwapped
		}
		copyMOTW(arc, path)
		if foreign || policyForTempOpen(name).markWeb {
			// someone else's file, or any program/script: Protected View / SmartScreen as if downloaded
			markFromInternet(path)
		}
		staleCh := make(chan bool, 1)
		a.mw.Synchronize(func() { staleCh <- gen != a.lockGen })
		if ctx.Err() != nil || <-staleCh { // panic / screen lock meanwhile: never open it
			wipeDir(dir)
			return "", errors.New(T("ακυρώθηκε"))
		}
		st, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		sum, err := copySHA256(path)
		if err != nil {
			return "", err
		}
		s := &openSession{arc: arc, pw: pw, id: id, sha: sum, name: name, path: path, dir: dir, size: st.Size(), mod: st.ModTime(), opened: time.Now()}
		a.mw.Synchronize(func() { a.sessions = append(a.sessions, s); a.refreshSessions() })
		proc, err := shellOpenProc(path)
		if err != nil {
			return "", err
		}
		a.mw.Synchronize(func() { s.proc = proc })
		return quietPrefix + Tf("Άνοιξε το «%s». Όταν το κλείσεις, ξανακλειδώνεται αυτόματα μέσα στο αρχείο.", filepath.Base(name)), nil
	})
}

// watchSessions runs on the UI thread every 2 s and locks files back once their
// program closed them (rule in sessionrule.go): within seconds when it is clear the
// file was closed, and after one minute at the latest when nothing shows it open.
func (a *app) watchSessions() {
	if a.busy {
		return
	}
	for _, s := range a.sessions {
		if s.done {
			continue
		}
		signs := sessionSigns{
			inUse:  isLocked(s.path),
			titled: len(windowsShowing(titleKeys(s.path))) > 0,
			ageSec: time.Since(s.opened).Seconds(),
		}
		if procAlive(s.proc) {
			signs.procAlive = true
			signs.procWin = procHasWindow(s.proc)
		} else if s.proc != 0 {
			windows.CloseHandle(s.proc)
			s.proc = 0
		}
		if !s.rule.step(signs) {
			continue
		}
		// still being written (autosave on close): wait for it
		if st, err := os.Stat(s.path); err == nil && time.Since(st.ModTime()) < 3*time.Second {
			continue
		}
		a.finishSession(s)
		return // one at a time
	}
}

// finishSession locks the (possibly edited) file back into the archive and wipes the copy.
func (a *app) finishSession(s *openSession) {
	s.done = true
	exited := true // Office leftovers are shredded only once its program exited
	if s.proc != 0 {
		exited = !procAlive(s.proc)
		windows.CloseHandle(s.proc)
		s.proc = 0
	}
	a.run(Tf("Ξανακλείδωμα του «%s»…", filepath.Base(s.name)), func(ctx context.Context, prog core.Progress) (string, error) {
		st, err := os.Stat(s.path)
		changed := err == nil && (st.Size() != s.size || !st.ModTime().Equal(s.mod))
		msg := Tf("Το «%s» έκλεισε χωρίς αλλαγές· το προσωρινό αντίγραφο σβήστηκε.", filepath.Base(s.name))
		if changed {
			if err := core.ReplaceChecked(ctx, s.arc, s.pw, s.name, s.path, core.MaxParams, s.id); err != nil {
				s.done = errors.Is(err, core.ErrArchiveSwapped) // keep the copy so no edits are lost; retry later unless swapped
				return "", fmt.Errorf(T("Οι αλλαγές ΔΕΝ αποθηκεύτηκαν στο .zzip (το αρχείο μένει ανοιχτό στο %s): %s"), s.dir, saveErrText(err))
			}
			msg = Tf("Οι αλλαγές στο «%s» κλειδώθηκαν ξανά μέσα στο αρχείο.", filepath.Base(s.name))
			if !openRootEncrypted() { // no EFS (e.g. Windows Home): old versions may be on the disk in clear
				msg += Tf("\n\nΤο πρόγραμμα που το επεξεργάστηκε ίσως άφησε παλιές εκδόσεις στον δίσκο, που έχουν σβηστεί μόνο κανονικά. Προτείνεται «Καθαρισμός ελεύθερου χώρου» του δίσκου %s (καρτέλα «Έλεγχος & διαγραφή»).", filepath.VolumeName(s.dir))
			}
		}
		wipeDir(s.dir)
		if exited { // a program still running may still need its AutoRecover copy
			officeLeftovers.add(s.path)
		}
		officeLeftovers.shred() // what Office kept of it (AutoRecover, owner files)
		scrubOpenTracesSoon()
		a.mw.Synchronize(func() { a.removeSession(s) })
		return msg, nil
	})
}

func (a *app) removeSession(s *openSession) {
	var keep []*openSession
	for _, o := range a.sessions {
		if o != s {
			keep = append(keep, o)
		}
	}
	a.sessions = keep
	a.refreshSessions()
}

func (a *app) refreshSessions() {
	if len(a.sessions) == 0 {
		a.sessionBar.SetVisible(false)
		return
	}
	names := make([]string, 0, len(a.sessions))
	for _, s := range a.sessions {
		names = append(names, filepath.Base(s.name))
	}
	a.sessionLbl.SetText(Tf("Ανοιχτά ξεκλείδωτα: %s", strings.Join(names, ", ")))
	a.sessionBar.SetVisible(true)
}

// finishAll is the «Τελείωσα» button and the on-exit path.
func (a *app) finishAll() {
	for _, s := range a.sessions {
		if !s.done {
			if isLocked(s.path) {
				walk.MsgBox(a.mw, appName, Tf("Το «%s» είναι ακόμα ανοιχτό. Αποθήκευσέ το και κλείσε το πρώτα.", filepath.Base(s.name)), walk.MsgBoxIconWarning)
				return
			}
			a.finishSession(s)
			return
		}
	}
}

func wipeDir(dir string) {
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			core.WipeAndRemove(p)
		}
		return nil
	})
	os.RemoveAll(dir)
}

// leftoverOpenFiles finds unlocked copies left by a crash or power cut (not those in
// the relock journal: tracked says so; they are offered with the journal instead).
func leftoverOpenFiles(tracked func(path string) bool) []string {
	var out []string
	filepath.Walk(openRoot(), func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() && !strings.HasPrefix(info.Name(), "~$") && (tracked == nil || !tracked(p)) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// efsWarned: the «no EFS» note was shown in this run.
var efsWarned bool

// openCopyPrefix starts the name of the temporary copy. It is an identifier, not a
// label: officeclean.go finds Office's leftovers of our copies by it, so it is the same
// in every language and never translated.
const openCopyPrefix = "Έγγραφο-"

// One literal, so that it is one catalogue key (T(efsMissingNote) at its call site).
const efsMissingNote = `Σε Windows Home το προσωρινό αντίγραφο δεν κρυπτογραφείται από τα Windows· προτίμησε BitLocker/Κρυπτογράφηση συσκευής.

Το αντίγραφο γράφεται ΞΕΚΛΕΙΔΩΤΟ σε κρυφό ιδιωτικό φάκελο και σβήνεται οριστικά μόλις το κλείσεις· ό,τι γράψει όμως το πρόγραμμα στον δίσκο μπορεί να ανακτηθεί χωρίς κρυπτογράφηση δίσκου.`

// copySHA256 is the hex SHA-256 of a temporary copy as it was unlocked.
func copySHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sharedFromOther: arc is a shared archive signed by someone other than me.
func sharedFromOther(arc string, me *core.Identity) bool {
	info, err := core.Inspect(arc)
	if err != nil || !info.Shared {
		return false
	}
	return me == nil || string(info.Signer) != string(me.SignPublic())
}

// ---- the private folder for unlocked copies: hidden, not indexed, encrypted ----

var (
	openRootEFS      atomic.Bool
	procEncryptFileW = windows.NewLazySystemDLL("advapi32.dll").NewProc("EncryptFileW")
)

func setFileAttrs(path string, add uint32) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	if a, err := windows.GetFileAttributes(p); err == nil {
		windows.SetFileAttributes(p, a|add)
	}
}

// prepareOpenRoot (before every unlock; the folder may have been wiped): only this user may enter, hidden and system (out of
// Explorer's view), never indexed by Windows Search, and encrypted with EFS where
// Windows has it, so whatever Office writes there (temporary files, old versions) is
// written encrypted.
func prepareOpenRoot() {
	root := openRoot()
	os.MkdirAll(root, 0o700)
	core.MakePrivate(root)
	setFileAttrs(root, windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM|windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
	p, _ := windows.UTF16PtrFromString(root)
	r, _, _ := procEncryptFileW.Call(uintptr(unsafe.Pointer(p)))
	openRootEFS.Store(r != 0)
}

// openRootEncrypted: EFS protects the private folder (false on Windows Home).
func openRootEncrypted() bool { return openRootEFS.Load() }

// ---- traces Windows and Office keep of the opened copies ----

var (
	scrubMu       sync.Mutex
	scrubWatching atomic.Bool
)

func scrubOpenTraces() {
	scrubMu.Lock()
	defer scrubMu.Unlock()
	core.ScrubOpenTraces(openRoot())
}

// scrubOpenTracesSoon removes now the traces of opened copies (recent lists, jump
// lists, Office MRU) and once more when Word, Excel, PowerPoint and Notepad have exited
// (they write their lists on exit): checked every 10 s, for at most 10 minutes.
func scrubOpenTracesSoon() {
	go scrubOpenTraces()
	if !scrubWatching.CompareAndSwap(false, true) {
		return
	}
	safeGo("scrub open traces", func() {
		defer scrubWatching.Store(false)
		for i := 0; i < 60; i++ {
			time.Sleep(10 * time.Second)
			if !editorsRunning() {
				scrubOpenTraces()
				return
			}
		}
		scrubOpenTraces()
	})
}

// editorsRunning: Word, Excel, PowerPoint or Notepad is running for anyone.
func editorsRunning() bool {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		switch strings.ToLower(windows.UTF16ToString(pe.ExeFile[:])) {
		case "winword.exe", "excel.exe", "powerpnt.exe", "notepad.exe":
			return true
		}
	}
	return false
}

// leftoverOpenDialog: unlocked copies left by a crash or power cut. They cannot be
// matched to their .zzip any more (the names are random), so: wipe them, keep them for
// now (asked again next time), or move them out to a folder the user picks.
func (a *app) leftoverOpenDialog(left []string) {
	var dlg *walk.Dialog
	var keepBtn *walk.PushButton
	choice := 0 // 0 keep, 1 wipe, 2 move
	items := make([]string, len(left))
	for i, p := range left {
		st, err := os.Stat(p)
		when := ""
		if err == nil {
			when = "  ·  " + st.ModTime().Format("02/01/2006 15:04") + "  ·  " + sizeGR(st.Size())
		}
		items[i] = filepath.Base(p) + when
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:        T("Zzip — ξεκλείδωτα αντίγραφα από προηγούμενη φορά"),
		CancelButton: &keepBtn,
		MinSize:      Size{Width: 620, Height: 360},
		Layout:       VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: T("Βρέθηκαν ξεκλείδωτα αντίγραφα που έμειναν ανοιχτά (π.χ. διακοπή ρεύματος)."), Font: Font{Family: fontSemibold, PointSize: 12}},
			TextLabel{Text: T("Τα πρωτότυπα είναι ακόμα κλειδωμένα στα .zzip τους· εδώ υπάρχουν μόνο τα αντίγραφα, με ουδέτερα ονόματα. Αν είχες κάνει αλλαγές που θέλεις να κρατήσεις, μετέφερέ τα σε έναν φάκελο και κλείδωσέ τα ξανά."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 560}},
			ListBox{Model: items, MinSize: Size{Height: 140}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					PushButton{Text: T("Οριστική διαγραφή"), OnClicked: func() { choice = 1; dlg.Accept() }},
					PushButton{Text: T("Μεταφορά σε φάκελο…"), OnClicked: func() { choice = 2; dlg.Accept() }},
					HSpacer{},
					PushButton{AssignTo: &keepBtn, Text: T("Κράτησε προς το παρόν"), OnClicked: func() { choice = 0; dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil {
		return
	}
	switch choice {
	case 1:
		for _, p := range left { // only these: copies in the relock journal stay for it
			if d := filepath.Dir(p); !strings.EqualFold(filepath.Clean(d), filepath.Clean(openRoot())) {
				wipeDir(d)
			} else {
				core.WipeAndRemove(p)
			}
		}
		scrubOpenTracesSoon()
		a.setStatus(T("Τα ξεκλείδωτα αντίγραφα σβήστηκαν οριστικά."))
	case 2:
		fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Πού να μεταφερθούν; (θα είναι ΞΕΚΛΕΙΔΩΤΑ εκεί)")}
		if ok, _ := fd.ShowBrowseFolder(a.mw); !ok {
			return
		}
		if r, err := resolvePath(fd.FilePath); err == nil {
			if o, err := resolvePath(openRoot()); err == nil && underPath(r, o) {
				a.warn(T("Διάλεξε φάκελο έξω από τον κρυφό φάκελο των αντιγράφων."))
				return
			}
		}
		// copied, flushed and checked (size, SHA-256); only those originals are destroyed
		copied, kept := rescueCopies(left, fd.FilePath)
		for _, p := range copied {
			core.WipeAndRemove(p)
		}
		if len(kept) == 0 && len(leftoverOpenFiles(nil)) == 0 {
			wipeDir(openRoot()) // only Office's "~$" lock files are left
		}
		scrubOpenTracesSoon()
		msg := Tf("Αντιγράφηκαν και ελέγχθηκαν %s στο %s (όπου υπήρχε ήδη ίδιο όνομα, το αντίγραφο πήρε όνομα «… (2)»). Είναι ΞΕΚΛΕΙΔΩΤΑ: κλείδωσέ τα ξανά και σβήσε τα αντίγραφα.",
			Tn(len(copied), "%d αρχείο", "%d αρχεία"), fd.FilePath)
		if len(kept) > 0 {
			msg += "\n\n" + Tn(len(kept), "%d αρχείο ΔΕΝ μεταφέρθηκε (η αντιγραφή απέτυχε ή δεν επαληθεύτηκε, π.χ. γέμισε ο δίσκος) και κρατήθηκε ως είχε· θα ερωτηθείς ξανά την επόμενη φορά.",
				"%d αρχεία ΔΕΝ μεταφέρθηκαν (η αντιγραφή απέτυχε ή δεν επαληθεύτηκε, π.χ. γέμισε ο δίσκος) και κρατήθηκαν ως έχουν· θα ερωτηθείς ξανά την επόμενη φορά.")
		}
		a.warn(msg)
	}
}
