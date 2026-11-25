//go:build windows

package core

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// protectKey encrypts the fingerprint key for the current user (DPAPI).
func protectKey(k []byte) ([]byte, error) {
	if len(k) == 0 {
		return nil, errors.New("empty key")
	}
	in := windows.DataBlob{Size: uint32(len(k)), Data: &k[0]}
	var out windows.DataBlob
	desc, _ := windows.UTF16PtrFromString("Zzip")
	if err := windows.CryptProtectData(&in, desc, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func unprotectKey(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty key")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		var en windows.Errno
		if errors.As(err, &en) {
			switch uint32(en) {
			case 13, 0x80090005, 0x8009000B: // ERROR_INVALID_DATA, NTE_BAD_DATA, NTE_BAD_KEY_STATE
				return nil, errKeyUndecryptable
			}
		}
		return nil, err // anything else may be temporary: keep the key
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// createPrivateFile opens/creates a file that only this user (and SYSTEM) can open,
// private from the moment it is created.
func createPrivateFile(path string, flag int) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var sa *windows.SecurityAttributes
	if sd, err := privateSD(); err == nil {
		sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	}
	disp := uint32(windows.OPEN_EXISTING)
	switch {
	case flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		disp = windows.CREATE_NEW
	case flag&os.O_CREATE != 0:
		disp = windows.OPEN_ALWAYS
	}
	access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE)
	if flag&os.O_APPEND != 0 { // every write goes to the end, whatever happens
		access = windows.FILE_APPEND_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ, sa, disp,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// defaultLeftoverRoots: the user's profile, the temp folder, and every other local drive
// (removable or fixed, but not the Windows drive).
func defaultLeftoverRoots() []string {
	var out []string
	if p := envDir("USERPROFILE"); p != "" {
		out = append(out, p)
	}
	if temp, local := envDir("TEMP"), envDir("LOCALAPPDATA"); tempRootOK(temp, local, envDir("SystemRoot"), knownFolders()) {
		out = append(out, temp)
	}
	sys := strings.TrimSuffix(os.Getenv("SystemDrive"), `\`)
	for _, d := range localDrives() {
		if sys != "" && !strings.EqualFold(strings.TrimSuffix(d, `\`), sys) {
			out = append(out, d)
		}
	}
	return out
}

func defaultLeftoverPlaces() leftoverPlaces {
	var pl leftoverPlaces
	if sid := userSID(); strings.HasPrefix(sid, "S-1-") {
		for _, d := range localDrives() {
			pl.recycle = append(pl.recycle, filepath.Join(d, "$Recycle.Bin", sid))
		}
	}
	if app := envDir("APPDATA"); app != "" {
		pl.recent = filepath.Join(app, `Microsoft\Windows\Recent`)
		for _, a := range []string{"Word", "Excel", "PowerPoint"} {
			pl.autoRec = append(pl.autoRec, filepath.Join(app, "Microsoft", a))
		}
	}
	return pl
}

// isNTFS: the volume holding dir is NTFS (names and small files live in its MFT).
func isNTFS(dir string) bool {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false
	}
	root := make([]uint16, windows.MAX_PATH+1)
	if windows.GetVolumePathName(p, &root[0], uint32(len(root))) != nil {
		return false
	}
	fs := make([]uint16, 32)
	if windows.GetVolumeInformation(&root[0], nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil {
		return false
	}
	return strings.EqualFold(windows.UTF16ToString(fs), "NTFS")
}

// createTiny creates a new small filler file, written through to the disk.
func createTiny(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func defaultLeftoverProfile() string { return envDir("USERPROFILE") }

// isRemovablePath: p is on a removable drive (USB stick, card).
func isRemovablePath(p string) bool {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	root := make([]uint16, windows.MAX_PATH+1)
	if windows.GetVolumePathName(u, &root[0], uint32(len(root))) != nil {
		return false
	}
	return windows.GetDriveType(&root[0]) == windows.DRIVE_REMOVABLE
}

// defaultRecycleLocal: only "C:\…" paths from a $I file are ever looked at.
func defaultRecycleLocal(orig string) (string, bool) {
	if !validRecyclePath(orig) {
		return "", false
	}
	return orig, true
}

// isSystemVolume: dir is on the Windows volume.
func isSystemVolume(dir string) bool {
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		return true // unknown: be careful
	}
	a, b := volumeGUID(dir), volumeGUID(win)
	return a == "" || strings.EqualFold(a, b)
}

// mftRecordSize: the NTFS file record size of dir's volume (1024 if unknown).
func mftRecordSize(dir string) int {
	g := volumeGUID(dir)
	if g == "" {
		return 1024
	}
	h, err := openVolume(g, 0) // query-only handle: no administrator rights needed
	if err != nil {
		return 1024
	}
	defer windows.CloseHandle(h)
	out := make([]byte, 128)
	if n, err := ioctl(h, windows.FSCTL_GET_NTFS_VOLUME_DATA, nil, out); err == nil && n >= 52 {
		if s := int(binary.LittleEndian.Uint32(out[48:])); s >= 1024 && s <= 65536 {
			return s
		}
	}
	return 1024
}

// defaultFillerParents: where interrupted free-space wipes may have left filler folders.
func defaultFillerParents() []string {
	out := localDrives()
	if l := envDir("LOCALAPPDATA"); l != "" {
		out = append(out, l)
	}
	return out
}
