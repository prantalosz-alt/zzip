package main

// One Zzip at a time: right-clicking 20 files starts Zzip 20 times; every extra copy
// hands its paths to the running one through a small inbox folder and exits.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"chazip/core"

	"golang.org/x/sys/windows"
)

func inboxDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "inbox")
}

// claimSingleInstance returns false only if another Zzip is really running: a mutex
// created by some other program (to block Zzip) is not enough, its window must exist.
func claimSingleInstance() bool {
	name, _ := windows.UTF16PtrFromString(`Local\Zzip-single-instance`)
	_, err := windows.CreateMutex(nil, false, name) // handle intentionally kept for the process lifetime
	if err != windows.ERROR_ALREADY_EXISTS {
		return true
	}
	return !zzipWindowExists()
}

// zzipWindowExists: a Zzip main window of any version is open («Zzip 2.4.0 — …»; the
// title has the version, so an update must still find the older one that is closing).
// A window counts only if its process is Zzip itself (zzipProcess): any program can
// open a window with that title to keep Zzip from starting.
func zzipWindowExists() bool {
	zzipWinFound = false
	windows.EnumWindows(zzipWinCB, nil)
	return zzipWinFound
}

// one callback for the process (callbacks are a limited resource); main thread only
var (
	zzipWinFound bool
	zzipWinCB    = windows.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
		buf := make([]uint16, 256)
		n, _, _ := procGetWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 && isZzipMainTitle(windows.UTF16ToString(buf[:n])) {
			var pid uint32
			if _, err := windows.GetWindowThreadProcessId(h, &pid); err == nil && zzipProcess(pid) {
				zzipWinFound = true
				return 0 // stop
			}
		}
		return 1
	})
)

// sendToRunning writes the paths (or "show") for the running Zzip.
func sendToRunning(paths []string) {
	os.MkdirAll(inboxDir(), 0o700)
	body := "show"
	if len(paths) > 0 {
		body = strings.Join(paths, "\n")
	}
	tmp := filepath.Join(inboxDir(), fmt.Sprintf("%d-%d.tmp", time.Now().UnixNano(), os.Getpid()))
	if os.WriteFile(tmp, []byte(body), 0o600) == nil {
		os.Rename(tmp, strings.TrimSuffix(tmp, ".tmp")+".txt")
	}
}

// readInbox collects and removes waiting requests: paths, and whether to show the window.
func readInbox() (paths []string, show bool) {
	files, _ := filepath.Glob(filepath.Join(inboxDir(), "*.txt"))
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		core.WipeAndRemove(f)
		if err != nil {
			continue
		}
		show = true
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && l != "show" {
				paths = append(paths, l)
			}
		}
	}
	return paths, show
}

// zzipProcess: process pid runs as this user from this very Zzip.exe (isOurExe), or
// from its path, or from the Zzip.exe.old an update left while the old one closes
// (QueryFullProcessImageName).
func zzipProcess(pid uint32) bool {
	if pid == 0 || pid == windows.GetCurrentProcessId() || !sameUser(pid) {
		return false
	}
	if isOurExe(pid) {
		return true
	}
	img, own := processImage(pid), exePath()
	if img == "" || own == "" {
		return false
	}
	img, own = filepath.Clean(img), filepath.Clean(own)
	return strings.EqualFold(img, own) || strings.EqualFold(img, own+".old")
}
