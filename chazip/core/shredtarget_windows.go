package core

import (
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openAttrs opens path itself (a link or junction as itself, a folder too) for its
// attributes only, with access extra besides; others may keep using it.
func openAttrs(path string, extra uint32) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES|extra,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// identifyPath: the volume serial + file index of path itself and its real path
// (GetFinalPathNameByHandle), by a handle that follows no link at its own name.
func identifyPath(path string) (id, final string, err error) {
	f, err := openAttrs(path, 0)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	return fileIdentity(f)
}

// deleteTarget deletes the recorded name (a link as itself) through a handle checked
// to be the recorded file, never by path.
func deleteTarget(t ShredTarget) error {
	if !t.parentsOK() {
		return errShredSwapped
	}
	f, err := openAttrs(t.Path, windows.DELETE)
	if err != nil {
		return err
	}
	defer f.Close()
	if !t.is(f) {
		return errShredSwapped
	}
	del := byte(1)
	return windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileDispositionInfo, &del, 1)
}

// clearReadOnly clears the read-only attribute of the recorded file through a handle
// checked to be that file (never by path, so a swapped folder changes nothing else).
func clearReadOnly(t ShredTarget) error {
	f, err := openAttrs(t.Path, windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer f.Close()
	if !t.is(f) {
		return errShredSwapped
	}
	h := windows.Handle(f.Fd())
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_READONLY == 0 {
		return nil
	}
	attrs := fi.FileAttributes &^ windows.FILE_ATTRIBUTE_READONLY
	if attrs == 0 {
		attrs = windows.FILE_ATTRIBUTE_NORMAL
	}
	bi := struct { // FILE_BASIC_INFO: zero times are left unchanged
		Creation, LastAccess, LastWrite, Change int64
		Attributes                              uint32
		_                                       uint32
	}{Attributes: attrs}
	return windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
}

// sameFileHandle: two handles are the same file (named streams of one file share it).
func sameFileHandle(a, b windows.Handle) bool {
	var x, y windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(a, &x) != nil || windows.GetFileInformationByHandle(b, &y) != nil {
		return false
	}
	return x.VolumeSerialNumber == y.VolumeSerialNumber && x.FileIndexHigh == y.FileIndexHigh && x.FileIndexLow == y.FileIndexLow
}
