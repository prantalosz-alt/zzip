//go:build windows

package core

import (
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// runDir is the helper's open run folder.
type runDir struct {
	h       windows.Handle
	lastLen int
}

// hardenHelper: an elevated helper never follows a link (junction, mount point,
// symbolic link) that a non-administrator created (ProcessRedirectionTrustPolicy,
// Windows 10 21H2+ / 11; older Windows refuses it and the error is ignored).
func hardenHelper() {
	const processRedirectionTrustPolicy = 16
	const enforceRedirectionTrust = 1
	flags := uint32(enforceRedirectionTrust)
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetProcessMitigationPolicy")
	if proc.Find() != nil {
		return
	}
	proc.Call(processRedirectionTrustPolicy, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags))
}

// openRunDirHandle opens the folder itself (never what a link points to) and checks,
// by the handle: a folder, not a link, at exactly the path that was checked, owned by
// this user.
func openRunDirHandle(dir string) (*runDir, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p,
		windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(h)
		}
	}()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, errRunFileUnsafe
	}
	if !sameRunPath(h, dir) {
		return nil, errRunFileUnsafe // a link above the folder was swapped after the check
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	if owner, _, err := sd.Owner(); err != nil || !ownerIsMe(owner) {
		return nil, errRunFileUnsafe
	}
	ok = true
	return &runDir{h: h}, nil
}

// sameRunPath: the open folder's real path is dir (as given, or with its short 8.3
// names expanded); a link swapped above the folder after the check makes them differ.
func sameRunPath(h windows.Handle, dir string) bool {
	final, err := finalPath(h)
	if err != nil {
		return false
	}
	final = filepath.Clean(final)
	if strings.EqualFold(final, filepath.Clean(dir)) {
		return true
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
	return err == nil && int(n) < len(buf) && strings.EqualFold(final, filepath.Clean(windows.UTF16ToString(buf[:n])))
}

// openRel opens name inside the run folder (a plain name, never a path), never
// following a link: a link is opened as itself.
func (r *runDir) openRel(name string, access, share, disposition, options uint32) (windows.Handle, error) {
	if name == "" || strings.ContainsAny(name, `\/:`) || name == "." || name == ".." {
		return 0, errRunFileUnsafe
	}
	u, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: r.h, ObjectName: u, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		if st, ok := err.(windows.NTStatus); ok {
			return 0, st.Errno()
		}
		return 0, err
	}
	return h, nil
}

// writeFile writes b over the start of name (created if missing) and cuts it there.
// It refuses a link, a folder and a file with other names (hard links), and never
// truncates before it has checked that.
func (r *runDir) writeFile(name string, b []byte) error {
	h, err := r.openRel(name, windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || fi.NumberOfLinks != 1 {
		return errRunFileUnsafe
	}
	if _, err := windows.Seek(h, 0, 0); err != nil {
		return err
	}
	for len(b) > 0 {
		var n uint32
		if err := windows.WriteFile(h, b, &n, nil); err != nil {
			return err
		}
		b = b[n:]
	}
	return windows.SetEndOfFile(h)
}

// exists: name is in the run folder (a link counts too; it is never followed).
func (r *runDir) exists(name string) bool {
	h, err := r.openRel(name, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0)
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}

func (r *runDir) Close() {
	if r.h != 0 {
		windows.CloseHandle(r.h)
		r.h = 0
	}
}
