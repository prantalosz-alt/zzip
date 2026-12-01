package main

// The Windows part of «Παγίδες»: file IDs, reparse points and the folders Zzip never
// writes into.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// honeyIsReparse: a symlink, junction, mount point or cloud placeholder.
func honeyIsReparse(fi os.FileInfo) bool {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

// honeyOpen opens for reading without following a reparse point and sharing
// everything (also delete), so watching never stands in anyone's way.
func honeyOpen(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// honeyHandleID: volume serial number + file index of the open file. A file written
// in its place under the same name has another index.
func honeyHandleID(f *os.File) string {
	var bhfi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &bhfi) != nil {
		return ""
	}
	return fmt.Sprintf("%08x-%08x%08x", bhfi.VolumeSerialNumber, bhfi.FileIndexHigh, bhfi.FileIndexLow)
}

// honeySystemDir: Windows, Program Files, ProgramData, the AppData folders (program
// settings, Zzip's own included) and network paths.
func honeySystemDir(dir string) bool {
	d := strings.ToLower(filepath.Clean(dir))
	if strings.HasPrefix(d, `\\`) {
		return true // UNC / \\?\ : no stable file IDs, not "a folder of this PC"
	}
	under := func(base string) bool {
		if base == "" {
			return false
		}
		b := strings.ToLower(filepath.Clean(base))
		return d == b || strings.HasPrefix(d, strings.TrimRight(b, `\`)+`\`)
	}
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Windows, windows.FOLDERID_System,
		windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86, windows.FOLDERID_ProgramFilesX64,
		windows.FOLDERID_ProgramData, windows.FOLDERID_LocalAppData, windows.FOLDERID_RoamingAppData} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && under(p) {
			return true
		}
	}
	for _, env := range []string{"SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
		"ProgramData", "APPDATA", "LOCALAPPDATA"} {
		if under(os.Getenv(env)) {
			return true
		}
	}
	return false
}
