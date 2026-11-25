package main

// crashlog: a crash that ends Zzip (a panic on the UI thread, a Go fatal error) used to
// close the window with no word. Now the Go runtime writes its report to
// %LOCALAPPDATA%\Zzip\crash.txt.new (local only, never sent anywhere); the next start
// moves it to crash.txt, removes what may hold the user's data from it
// (sanitizeCrashReport) and says so once.
//
// The file is made safely: never when Zzip runs elevated (an administrator's Zzip would
// write where this user's programs can point it), never through a link (the Zzip folder
// and the file itself must not be reparse points, the file must have one name only),
// created new with a security descriptor that lets only this user in. Reports older
// than 30 days are shredded at start; the panic key and «Αναφορές σφαλμάτων» of the
// trace cleaner shred them at once.

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

const crashKeepDays = 30

func crashLogPath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" || !filepath.IsAbs(base) {
		return ""
	}
	return filepath.Join(base, "Zzip", "crash.txt")
}

// crashLogOff: an elevated Zzip keeps no crash report.
func crashLogOff() bool { return windows.GetCurrentProcessToken().IsElevated() }

// crashDirOK: dir exists and is a real folder (not a junction or symbolic link).
func crashDirOK(dir string) bool {
	fi, err := os.Lstat(dir)
	return err == nil && fi.IsDir() && !isReparseFI(fi)
}

func isReparseFI(fi os.FileInfo) bool {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return fi.Mode()&os.ModeSymlink != 0
}

// crashFileOK checks an open handle: a plain file, not a reparse point, one name only.
func crashFileOK(h windows.Handle) bool {
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return false
	}
	return fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) == 0 && fi.NumberOfLinks == 1
}

// openCrashFile opens an existing report without following a link and checks it.
func openCrashFile(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	if !crashFileOK(h) {
		windows.CloseHandle(h)
		return 0, errors.New("crash report: not a plain file")
	}
	return h, nil
}

// createCrashFile creates path anew (never an existing file, never through a link) with
// a security descriptor that lets only this user in.
func createCrashFile(path string) (windows.Handle, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return 0, err
	}
	sid := tu.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return 0, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ, sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	if !crashFileOK(h) {
		windows.CloseHandle(h)
		return 0, errors.New("crash report: not a plain file")
	}
	return h, nil
}

// startCrashLog points the runtime's crash report at crash.txt.new. It returns the time
// of the previous crash report, if a new one appeared since it was last shown.
func startCrashLog() (prev time.Time) {
	p := crashLogPath()
	if p == "" || crashLogOff() {
		return
	}
	dir := filepath.Dir(p)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		_ = os.MkdirAll(dir, 0o700)
	}
	if !crashDirOK(dir) {
		return
	}
	if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && !isReparseFI(fi) && fi.Size() > 0 &&
		getSetting("CrashSeen") != fi.ModTime().UTC().Format(time.RFC3339) {
		prev = fi.ModTime()
	}
	nw := p + ".new"
	if fi, err := os.Lstat(nw); err == nil {
		if fi.Mode().IsRegular() && !isReparseFI(fi) && fi.Size() > 0 {
			return // a report promoteCrashLog could not move: never overwritten
		}
		if os.Remove(nw) != nil { // empty, or a link: only the link goes
			return
		}
	}
	h, err := createCrashFile(nw)
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(h), nw)
	defer f.Close() // SetCrashOutput keeps its own duplicate; an empty .new never replaces crash.txt
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	return
}

// promoteCrashLog moves a non-empty crash.txt.new (written by a run that crashed) to
// crash.txt, or, if that fails, to crash-<time>.txt. Called first thing at start,
// before startCrashLog; it also shreds reports older than 30 days.
func promoteCrashLog() {
	p := crashLogPath()
	if p == "" || crashLogOff() || !crashDirOK(filepath.Dir(p)) {
		return
	}
	pruneCrashLogs(time.Now())
	nw := p + ".new"
	fi, err := os.Lstat(nw)
	if err != nil {
		return
	}
	if !fi.Mode().IsRegular() || isReparseFI(fi) {
		os.Remove(nw) // not ours: the link itself goes, never what it points to
		return
	}
	if fi.Size() == 0 || os.Rename(nw, p) == nil {
		return
	}
	kept := filepath.Join(filepath.Dir(p), "crash-"+fi.ModTime().Format("20060102-150405")+".txt")
	if os.Rename(nw, kept) == nil {
		sanitizeCrashFile(kept)
	}
}

// crashReports lists the reports in the Zzip folder (crash.txt, crash-*.txt and, if
// withNew, a non-empty crash.txt.new). Nothing if the folder is a link.
func crashReports(withNew bool) []string {
	p := crashLogPath()
	if p == "" || !crashDirOK(filepath.Dir(p)) {
		return nil
	}
	list := []string{p}
	more, _ := filepath.Glob(filepath.Join(filepath.Dir(p), "crash-*.txt"))
	list = append(list, more...)
	if fi, err := os.Lstat(p + ".new"); withNew && err == nil && fi.Size() > 0 {
		list = append(list, p+".new") // an empty one is only this run's open output
	}
	var out []string
	for _, f := range list {
		if fi, err := os.Lstat(f); err == nil && !fi.IsDir() {
			out = append(out, f)
		}
	}
	return out
}

// shredCrashReport destroys one report (a link: only the link is removed).
func shredCrashReport(f string) bool {
	fi, err := os.Lstat(f)
	if err != nil {
		return false
	}
	if !fi.Mode().IsRegular() || isReparseFI(fi) {
		return os.Remove(f) == nil
	}
	return core.Shred(f) == nil
}

// pruneCrashLogs shreds reports older than crashKeepDays.
func pruneCrashLogs(now time.Time) {
	for _, f := range crashReports(false) {
		if fi, err := os.Lstat(f); err == nil && now.Sub(fi.ModTime()) > crashKeepDays*24*time.Hour {
			shredCrashReport(f)
		}
	}
}

// wipeCrashLogs shreds every crash report now (panic key, trace cleaner). It returns
// how many were destroyed.
func wipeCrashLogs() int {
	n := 0
	for _, f := range crashReports(true) {
		if shredCrashReport(f) {
			n++
		}
	}
	return n
}

// cleanTraces is core.CleanTraces; «Αναφορές σφαλμάτων» ("crash") also takes Zzip's
// own crash reports.
func cleanTraces(ctx context.Context, ids []string, prog core.Progress) (core.TraceResult, error) {
	res, err := core.CleanTraces(ctx, ids, prog)
	for _, id := range ids {
		if id == "crash" && ctx.Err() == nil {
			res.Cleaned += wipeCrashLogs()
		}
	}
	return res, err
}

// sanitizeCrashFile rewrites the report in place through sanitizeCrashReport, keeping
// its time (the notice is tied to it). false: it could not be done.
func sanitizeCrashFile(path string) bool {
	h, err := openCrashFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var ft windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &ft) != nil {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCrashReport+1))
	if err != nil {
		return false
	}
	out := sanitizeCrashReport(b)
	if string(out) == string(b) {
		return true
	}
	if _, err := f.WriteAt(out, 0); err != nil {
		return false
	}
	if err := f.Truncate(int64(len(out))); err != nil {
		return false
	}
	windows.SetFileTime(h, nil, nil, &ft.LastWriteTime)
	return f.Sync() == nil
}

// showCrashNotice tells the user, once, that the previous run crashed.
func showCrashNotice(at time.Time) {
	if at.IsZero() {
		return
	}
	setSetting("CrashSeen", at.UTC().Format(time.RFC3339))
	what := "Περιέχει μόνο το σημείο του κώδικα που χάλασε· το κείμενο του σφάλματος (που μπορεί να είχε ονόματα αρχείων) και οι τιμές της μνήμης αφαιρέθηκαν."
	if !sanitizeCrashFile(crashLogPath()) {
		what = "ΔΕΝ καθαρίστηκε από το κείμενο του σφάλματος: μπορεί να έχει ονόματα αρχείων σου. Δες τη πριν τη στείλεις."
	}
	walk.MsgBox(nil, appName, "Το Zzip έκλεισε απρόσμενα την προηγούμενη φορά ("+at.Format("02/01 15:04")+").\n\n"+
		"Η αναφορά σφάλματος είναι στο:\n"+crashLogPath()+"\n\n"+what+" Στείλε τη στην υποστήριξη για να διορθωθεί· σβήνεται μόνη της σε "+strconv.Itoa(crashKeepDays)+" ημέρες.",
		walk.MsgBoxIconWarning)
}
