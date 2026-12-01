package main

import (
	"time"
	"unsafe"

	"chazip/core"

	"golang.org/x/sys/windows"
)

var (
	procGetLastInputInfo = windows.NewLazySystemDLL("user32.dll").NewProc("GetLastInputInfo")
	procGetTickCount     = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount")
)

// idleLockAfter: with no keyboard/mouse use for this long, Zzip forgets what it can.
const idleLockAfter = 10 * time.Minute

// systemIdle: time since the last keyboard or mouse input anywhere in this session.
func systemIdle() time.Duration {
	var li struct{ cbSize, dwTime uint32 }
	li.cbSize = uint32(unsafe.Sizeof(li))
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&li))); r == 0 {
		return 0
	}
	now, _, _ := procGetTickCount.Call()
	return time.Duration(uint32(now)-li.dwTime) * time.Millisecond
}

// idleLock clears the password boxes and locks the sharing identity after inactivity.
// The identity stays unlocked while a shared file is open for editing (it is needed to
// lock the edits back in) and while a job is running.
func (a *app) idleLock() {
	if systemIdle() < idleLockAfter {
		return
	}
	if len(openViewers) > 0 { // in-memory text/PDF windows: closed unsaved, memory zeroed
		closeViewers()
		a.setStatus(T("Τα ανοιχτά κείμενα και PDF έκλεισαν αυτόματα μετά από 10 λεπτά αδράνειας."))
	}
	if a.vaultPw != nil { // the passwords lock even while a job runs
		a.pwLock()
		a.setStatus(T("Οι κωδικοί κλειδώθηκαν αυτόματα μετά από 10 λεπτά αδράνειας."))
	}
	if a.sessionActive() {
		return // the cloud folder and the identity follow the session (its own idle limit)
	}
	if cvs.v != nil { // «Φάκελος cloud»: locks even while a job runs (the job stops)
		a.cvLock(T("Ο φάκελος cloud κλειδώθηκε αυτόματα μετά από 10 λεπτά αδράνειας."))
	}
	if a.busy {
		return
	}
	a.clearPasswordFields()
	if a.identity != nil && len(a.sessions) == 0 {
		core.SetActiveIdentity(nil)
		a.identity, a.identityPw = nil, ""
		a.refreshIdentity()
		a.setStatus(T("Η ταυτότητα κλειδώθηκε αυτόματα μετά από 10 λεπτά αδράνειας."))
	}
}
