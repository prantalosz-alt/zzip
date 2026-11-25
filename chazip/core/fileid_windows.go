package core

import (
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// openNoFollow opens a file for reading without following a link at its own name
// (FILE_FLAG_OPEN_REPARSE_POINT); others may keep using it.
func openNoFollow(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// GetFinalPathNameByHandle flags (not in x/sys).
const (
	volumeNameDOS = 0x0 // C:\folder\file, \\server\share\file
	volumeNameNT  = 0x2 // \Device\HarddiskVolume3\folder\file
)

// finalPathAs is the path Windows resolves the handle to, in the given form (\\?\ and
// \\?\UNC\ prefixes removed from the DOS form).
func finalPathAs(h windows.Handle, flags uint32) (string, error) {
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), flags)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			final := windows.UTF16ToString(buf[:n])
			if flags == volumeNameDOS {
				switch {
				case strings.HasPrefix(final, `\\?\UNC\`):
					final = `\\` + final[len(`\\?\UNC\`):]
				case strings.HasPrefix(final, `\\?\`):
					final = final[len(`\\?\`):]
				}
			}
			return final, nil
		}
		buf = make([]uint16, n+1)
	}
}

// handleFinal: the DOS path of the handle, or, on a volume that has none (no drive
// letter, some virtual or network file systems), its NT path (\Device\...). The same
// handle always gets the same form, and isNTPath tells which one it is.
func handleFinal(h windows.Handle) (string, error) {
	if final, err := finalPathAs(h, volumeNameDOS); err == nil {
		return final, nil
	}
	final, err := finalPathAs(h, volumeNameNT)
	if err != nil {
		return "", fmt.Errorf("%w (%v)", errNoIdentity, err)
	}
	return final, nil
}

// fileIdentity is the open file's volume serial + file index, and the path Windows
// resolves the handle to (handleFinal): a link anywhere in the parent folders shows
// up as a different final path. Unreadable identity: errNoIdentity.
func fileIdentity(f *os.File) (id, final string, err error) {
	h := windows.Handle(f.Fd())
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return "", "", fmt.Errorf("%w (%v)", errNoIdentity, err)
	}
	id = fmt.Sprintf("%08x:%08x%08x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow)
	final, err = handleFinal(h)
	if err != nil {
		return "", "", err
	}
	return id, final, nil
}

// realDir is the real path of a folder, every link and junction on the way (itself
// included) resolved: its DOS form and its NT form ("" for a form Windows cannot give).
func realDir(dir string) (realRoot, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return realRoot{}, err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return realRoot{}, &fs.PathError{Op: "open", Path: dir, Err: err}
	}
	defer windows.CloseHandle(h)
	var r realRoot
	r.dos, _ = finalPathAs(h, volumeNameDOS)
	r.nt, _ = finalPathAs(h, volumeNameNT)
	if r.dos == "" && r.nt == "" {
		return realRoot{}, errNoIdentity
	}
	return r, nil
}

// isNTPath: a final path in the NT form (see handleFinal).
func isNTPath(p string) bool { return strings.HasPrefix(p, `\Device\`) }

// isSharingViolation: another program holds the file.
func isSharingViolation(err error) bool {
	return err == windows.ERROR_SHARING_VIOLATION || err == windows.ERROR_LOCK_VIOLATION
}
