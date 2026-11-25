package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Many programs (PDF in Edge/Chrome, SumatraPDF, image viewers, Notepad) read a file
// and let it go: the file is not "in use" while it is shown. For those, the window
// that shows the file is the sign: Windows programs put the file name in the title.

var (
	shell32           = windows.NewLazySystemDLL("shell32.dll")
	procShellExecExW  = shell32.NewProc("ShellExecuteExW")
	user32w           = windows.NewLazySystemDLL("user32.dll")
	procGetWindowText = user32w.NewProc("GetWindowTextW")
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.HWND
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskFlagNoUI       = 0x00000400
)

// shellOpenProc opens path with its program and returns that program's process if
// Windows started a new one (0 when an already running program took the file).
func shellOpenProc(path string) (windows.Handle, error) {
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	sei := shellExecuteInfo{fMask: seeMaskNoCloseProcess, lpVerb: verb, lpFile: file, nShow: windows.SW_SHOWNORMAL}
	sei.cbSize = uint32(unsafe.Sizeof(sei))
	if r, _, e := procShellExecExW.Call(uintptr(unsafe.Pointer(&sei))); r == 0 {
		if e != nil && e != syscall.Errno(0) {
			return 0, e
		}
		return 0, syscall.EINVAL
	}
	return sei.hProcess, nil
}

// procAlive reports whether process h is still running.
func procAlive(h windows.Handle) bool {
	if h == 0 {
		return false
	}
	ev, err := windows.WaitForSingleObject(h, 0)
	return err == nil && ev == uint32(windows.WAIT_TIMEOUT)
}

// titleKeys are the texts a window title shows for this file: "report.pdf", and
// "report" (Word, Excel and others drop the extension) when long enough to be specific.
func titleKeys(path string) []string {
	base := strings.ToLower(filepath.Base(path))
	keys := []string{base}
	if stem := strings.TrimSuffix(base, filepath.Ext(base)); stem != base && len([]rune(stem)) >= 4 {
		keys = append(keys, stem)
	}
	return keys
}

// Window search state. Callbacks made by syscall.NewCallback are never freed, so
// there is one, made once; windowsShowing runs on the UI thread only.
var (
	wsPIDs  map[uint32]bool // when set, every visible window's process is collected
	wsKeys  []string
	wsFound map[windows.HWND]bool
	wsBuf   = make([]uint16, 512)
	wsOwn   = uint32(os.Getpid())
	wsCB    = syscall.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
		if !windows.IsWindowVisible(h) {
			return 1
		}
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(h, &pid); err != nil || pid == wsOwn {
			return 1
		}
		if wsPIDs != nil {
			wsPIDs[pid] = true
			return 1
		}
		n, _, _ := procGetWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(&wsBuf[0])), uintptr(len(wsBuf)))
		if n == 0 {
			return 1
		}
		t := strings.ToLower(windows.UTF16ToString(wsBuf[:n]))
		for _, k := range wsKeys {
			if strings.Contains(t, k) {
				wsFound[h] = true
				break
			}
		}
		return 1
	})
)

// windowsShowing returns the visible top-level windows of other programs whose
// title contains one of keys.
func windowsShowing(keys []string) map[windows.HWND]bool {
	wsKeys, wsFound = keys, map[windows.HWND]bool{}
	windows.EnumWindows(wsCB, nil)
	found := wsFound
	wsKeys, wsFound = nil, nil
	return found
}

// procHasWindow reports whether process h shows a visible top-level window.
func procHasWindow(h windows.Handle) bool {
	pid, err := windows.GetProcessId(h)
	if err != nil {
		return false
	}
	wsPIDs = map[uint32]bool{}
	windows.EnumWindows(wsCB, nil)
	has := wsPIDs[pid]
	wsPIDs = nil
	return has
}
