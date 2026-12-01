package main

import (
	"errors"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

var (
	user32                    = windows.NewLazySystemDLL("user32.dll")
	procRegisterClipboardFmt  = user32.NewProc("RegisterClipboardFormatW")
	procGetClipboardSeqNumber = user32.NewProc("GetClipboardSequenceNumber")
)

func clipFormat(name string) uint32 {
	p, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procRegisterClipboardFmt.Call(uintptr(unsafe.Pointer(p)))
	return uint32(r)
}

func globalBytes(b []byte) win.HANDLE {
	h := win.GlobalAlloc(win.GMEM_MOVEABLE, uintptr(len(b)))
	if h == 0 {
		return 0
	}
	p := win.GlobalLock(h)
	copy(unsafe.Slice((*byte)(p), len(b)), b)
	win.GlobalUnlock(h)
	return win.HANDLE(h)
}

// secureCopy puts text on the clipboard marked so Windows keeps it out of the
// Win+V history and cloud clipboard sync, and clears it after `ttl` if unchanged.
func secureCopy(owner walk.Form, text string, ttl time.Duration) error {
	return secretToClipboard(owner, ttl, func() error {
		u, err := windows.UTF16FromString(text)
		if err != nil {
			return err
		}
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
		if win.SetClipboardData(win.CF_UNICODETEXT, globalBytes(raw)) == 0 {
			return errors.New(T("Η αντιγραφή απέτυχε"))
		}
		return nil
	})
}

// secretToClipboard empties the clipboard, lets put add the data, marks it so Windows
// keeps it out of the Win+V history, clipboard monitors and cloud sync, and closes the
// clipboard. The sequence number is read only AFTER CloseClipboard (Windows may count
// the change when the clipboard is closed): it is what the timed clear after ttl and
// clearOurClipboard (lock, exit) compare with, so they clear exactly this copy.
func secretToClipboard(owner walk.Form, ttl time.Duration, put func() error) error {
	if !win.OpenClipboard(owner.Handle()) {
		return errors.New(T("Δεν άνοιξε το πρόχειρο"))
	}
	win.EmptyClipboard()
	if err := put(); err != nil {
		win.CloseClipboard()
		return err
	}
	zero := []byte{0, 0, 0, 0}
	win.SetClipboardData(clipFormat("ExcludeClipboardContentFromMonitorProcessing"), globalBytes(zero))
	win.SetClipboardData(clipFormat("CanIncludeInClipboardHistory"), globalBytes(zero))
	win.SetClipboardData(clipFormat("CanUploadToCloudClipboard"), globalBytes(zero))
	win.CloseClipboard()
	seq, _, _ := procGetClipboardSeqNumber.Call()
	lastSecureSeq = seq
	time.AfterFunc(ttl, func() {
		owner.Synchronize(func() {
			if now, _, _ := procGetClipboardSeqNumber.Call(); now != seq {
				return // the user copied something else since: leave it
			}
			if win.OpenClipboard(owner.Handle()) {
				win.EmptyClipboard()
				win.CloseClipboard()
			}
		})
	})
	return nil
}

// lastSecureSeq: clipboard sequence number right after Zzip's last secret copy.
var lastSecureSeq uintptr

// clearOurClipboard empties the clipboard now if it still holds Zzip's last secret
// (called when the passwords lock and when Zzip exits).
func clearOurClipboard(owner walk.Form) {
	if lastSecureSeq == 0 {
		return
	}
	now, _, _ := procGetClipboardSeqNumber.Call()
	if now != lastSecureSeq {
		return
	}
	var h win.HWND
	if owner != nil {
		h = owner.Handle()
	}
	if win.OpenClipboard(h) {
		win.EmptyClipboard()
		win.CloseClipboard()
	}
	lastSecureSeq = 0
}
