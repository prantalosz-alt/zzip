package core

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// bkLong adds the \\?\ prefix to a long absolute path for the raw Windows calls (Go's
// os package does this itself).
func bkLong(p string) string {
	if len(p) < 248 || strings.HasPrefix(p, `\\?\`) {
		return p
	}
	if strings.HasPrefix(p, `\\`) {
		return `\\?\UNC\` + p[2:]
	}
	if len(p) >= 3 && p[1] == ':' && p[2] == '\\' {
		return `\\?\` + p
	}
	return p
}

// bkOpenSource opens a source file for reading while other programs keep it open (they
// may read, write and delete it), without following a link at its name.
func bkOpenSource(p string) (*os.File, error) { return openNoFollow(bkLong(p)) }

// bkLockedErr: another program holds the file exclusively (no VSS: skipped, counted).
func bkLockedErr(err error) bool {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return isSharingViolation(err)
}

// bkMeta: the attributes and creation time of a listed file.
func bkMeta(info fs.FileInfo) (attrs uint32, ctime int64) {
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes & bkAttrMask, d.CreationTime.Nanoseconds()
	}
	return 0, 0
}

// The attributes a restore sets again.
const bkAttrMask = windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM |
	windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED

// bkApplyMeta sets the times and attributes of a restored file or folder.
func bkApplyMeta(p string, e *BackupEntry) error {
	lp, err := windows.UTF16PtrFromString(bkLong(p))
	if err != nil {
		return err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if e.IsDir() {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(lp, windows.FILE_WRITE_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return err
	}
	mt := windows.NsecToFiletime(e.MTime)
	var ct *windows.Filetime
	if e.CTime > 0 {
		c := windows.NsecToFiletime(e.CTime)
		ct = &c
	}
	err = windows.SetFileTime(h, ct, nil, &mt)
	windows.CloseHandle(h)
	if a := e.Attrs & bkAttrMask; a != 0 {
		if aerr := windows.SetFileAttributes(lp, a); err == nil {
			err = aerr
		}
	}
	return err
}

// bkMakeWritable clears the read-only attribute before a file is replaced.
func bkMakeWritable(p string) {
	lp, err := windows.UTF16PtrFromString(bkLong(p))
	if err != nil {
		return
	}
	if a, err := windows.GetFileAttributes(lp); err == nil && a&windows.FILE_ATTRIBUTE_READONLY != 0 {
		windows.SetFileAttributes(lp, a&^windows.FILE_ATTRIBUTE_READONLY)
	}
}

// bkRepoLock holds the repository's lock file: opened with no sharing and deleted on
// close, so a crash releases it and a second Zzip gets ErrBKBusy.
func bkRepoLock(p string) (func(), error) {
	lp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(lp, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, nil,
		windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		if isSharingViolation(err) || err == windows.ERROR_ACCESS_DENIED {
			return nil, ErrBKBusy
		}
		return nil, err
	}
	return func() { windows.CloseHandle(h) }, nil
}

// bkRepoLockShared holds the lock file p shared: any number of holders may read it
// together, while bkRepoLock (no sharing, write and delete access) on the same file
// fails with ErrBKBusy until the last of them closes it, and the other way round.
func bkRepoLockShared(p string) (func(), error) {
	lp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(lp, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if isSharingViolation(err) || err == windows.ERROR_ACCESS_DENIED {
			return nil, ErrBKBusy
		}
		return nil, err
	}
	return func() { windows.CloseHandle(h) }, nil
}

// bkIsLink: p (as Lstat saw it) is a symlink, junction, mount point or another reparse
// point that leads elsewhere. A OneDrive folder or file is a reparse point too (a cloud
// tag), and is not a link.
func bkIsLink(p string, info fs.FileInfo) bool {
	if info.Mode()&fs.ModeSymlink != 0 {
		return true
	}
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		tag, ok := lfReparseTag(bkLong(p))
		return !ok || tag&lfTagCloudMask != lfTagCloud
	}
	return false
}

// bkRenameNoReplace moves tmp to target only if target does not exist (MoveFileEx
// without MOVEFILE_REPLACE_EXISTING): a file that appeared meanwhile is never replaced.
func bkRenameNoReplace(tmp, target string) error {
	from, err := windows.UTF16PtrFromString(bkLong(tmp))
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(bkLong(target))
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if err == windows.ERROR_ALREADY_EXISTS || err == windows.ERROR_FILE_EXISTS {
			return errBKAppeared
		}
		return err
	}
	return nil
}

// ---- the remembered key (DPAPI, this Windows account) ----

// bkKeyEntropy binds a remembered key to its repository and to this use: a blob sealed
// for another repository, or by another part of Zzip, does not open here (and this one
// does not open there).
func bkKeyEntropy(repoID string) []byte {
	return []byte("zzip-backup-remembered-key-v1\x00" + strings.ToLower(repoID))
}

// SealBackupKey seals the master key of repository repoID for this Windows account
// (DPAPI, with backup-specific entropy bound to the repo id).
func SealBackupKey(repoID string, mk []byte) ([]byte, error) {
	if len(mk) == 0 || repoID == "" {
		return nil, errors.New("κενό κλειδί")
	}
	ent := bkKeyEntropy(repoID)
	in := windows.DataBlob{Size: uint32(len(mk)), Data: &mk[0]}
	eb := windows.DataBlob{Size: uint32(len(ent)), Data: &ent[0]}
	var out windows.DataBlob
	desc, _ := windows.UTF16PtrFromString("Zzip backup")
	if err := windows.CryptProtectData(&in, desc, &eb, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// OpenBackupKey opens what SealBackupKey sealed for repoID.
func OpenBackupKey(repoID string, blob []byte) ([]byte, error) {
	if len(blob) == 0 || repoID == "" {
		return nil, errors.New("κενό κλειδί")
	}
	ent := bkKeyEntropy(repoID)
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	eb := windows.DataBlob{Size: uint32(len(ent)), Data: &ent[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &eb, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	plain := unsafe.Slice(out.Data, out.Size)
	mk := append([]byte(nil), plain...)
	clear(plain)
	return mk, nil
}

// ---- drives ----

// BackupDrives lists the mounted drives that could hold a backup (not the Windows
// drive, not network or CD drives).
func BackupDrives() []BackupDrive {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	sys := strings.ToUpper(os.Getenv("SystemDrive"))
	var out []BackupDrive
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		if strings.HasPrefix(root, sys) && sys != "" {
			continue
		}
		rp, _ := windows.UTF16PtrFromString(root)
		t := windows.GetDriveType(rp)
		if t != windows.DRIVE_REMOVABLE && t != windows.DRIVE_FIXED {
			continue
		}
		if d, ok := BackupDriveInfo(root); ok {
			d.Removable = t == windows.DRIVE_REMOVABLE
			out = append(out, d)
		}
	}
	return out
}

// BackupDriveInfo reads the identity of the volume mounted at root ("E:\").
func BackupDriveInfo(root string) (BackupDrive, bool) {
	rp, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return BackupDrive{}, false
	}
	d := BackupDrive{Root: root}
	var guid [64]uint16
	if windows.GetVolumeNameForVolumeMountPoint(rp, &guid[0], uint32(len(guid))) == nil {
		d.GUID = windows.UTF16ToString(guid[:])
	}
	var label, fsName [64]uint16
	var serial, maxLen, flags uint32
	if err := windows.GetVolumeInformation(rp, &label[0], uint32(len(label)), &serial, &maxLen, &flags, &fsName[0], uint32(len(fsName))); err != nil {
		return BackupDrive{}, false
	}
	d.Serial, d.Label, d.FS = serial, windows.UTF16ToString(label[:]), windows.UTF16ToString(fsName[:])
	var free, total, totalFree uint64
	if windows.GetDiskFreeSpaceEx(rp, &free, &total, &totalFree) == nil {
		d.Size, d.Free = total, free
	}
	return d, true
}

// ---- «Αποσύνδεσε τον δίσκο με ασφάλεια» ----

var (
	cfgmgr32                = windows.NewLazySystemDLL("cfgmgr32.dll")
	procCMGetParent         = cfgmgr32.NewProc("CM_Get_Parent")
	procCMRequestDeviceEjct = cfgmgr32.NewProc("CM_Request_Device_EjectW")
)

type storageDeviceNumber struct {
	DeviceType      uint32
	DeviceNumber    uint32
	PartitionNumber uint32
}

func deviceNumber(path string) (storageDeviceNumber, error) {
	var n storageDeviceNumber
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return n, err
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return n, err
	}
	defer windows.CloseHandle(h)
	var got uint32
	err = windows.DeviceIoControl(h, ioctlStorageGetDeviceNumber, nil, 0, (*byte)(unsafe.Pointer(&n)), uint32(unsafe.Sizeof(n)), &got, nil)
	return n, err
}

// EjectBackupDrive asks Windows to prepare the disk at root ("E:\") for removal, as the
// «Ασφαλής κατάργηση» icon does. A program that keeps a file open on it vetoes; the
// error then names it.
func EjectBackupDrive(root string) error {
	if len(root) < 2 || root[1] != ':' {
		return errors.New("μη έγκυρος δίσκος")
	}
	vol, err := deviceNumber(`\\.\` + root[:2])
	if err != nil {
		return err
	}
	guid := windows.GUID{Data1: 0x53f56307, Data2: 0xb6bf, Data3: 0x11d0, Data4: [8]byte{0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}} // GUID_DEVINTERFACE_DISK
	set, err := windows.SetupDiGetClassDevsEx(&guid, "", 0, windows.DIGCF_PRESENT|windows.DIGCF_DEVICEINTERFACE, 0, "")
	if err != nil {
		return err
	}
	defer windows.SetupDiDestroyDeviceInfoList(set)
	for i := 0; ; i++ {
		data, err := windows.SetupDiEnumDeviceInfo(set, i)
		if err != nil {
			break
		}
		v, err := windows.SetupDiGetDeviceRegistryProperty(set, data, windows.SPDRP_PHYSICAL_DEVICE_OBJECT_NAME)
		pdo, ok := v.(string)
		if err != nil || !ok || pdo == "" {
			continue
		}
		n, err := deviceNumber(`\\?\GLOBALROOT` + pdo)
		if err != nil || n.DeviceNumber != vol.DeviceNumber || n.DeviceType != vol.DeviceType {
			continue
		}
		var parent uint32
		target := uint32(data.DevInst)
		if r, _, _ := procCMGetParent.Call(uintptr(unsafe.Pointer(&parent)), uintptr(data.DevInst), 0); r == 0 {
			target = parent
		}
		var veto int32
		name := make([]uint16, windows.MAX_PATH)
		for try := 0; try < 3; try++ {
			r, _, _ := procCMRequestDeviceEjct.Call(uintptr(target), uintptr(unsafe.Pointer(&veto)), uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)), 0)
			if r == 0 && veto == 0 {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		if who := windows.UTF16ToString(name); who != "" {
			return errors.New(msgf("Τα Windows δεν άφησαν την αποσύνδεση: κάτι χρησιμοποιεί ακόμα τον δίσκο (%s). Κλείσε ό,τι έχει ανοιχτά αρχεία του και ξαναδοκίμασε.", who))
		}
		return errors.New("Τα Windows δεν άφησαν την αποσύνδεση: κάτι χρησιμοποιεί ακόμα τον δίσκο. Κλείσε ό,τι έχει ανοιχτά αρχεία του και ξαναδοκίμασε.")
	}
	return errors.New("δεν βρέθηκε η συσκευή του δίσκου")
}

// bkDiskFull: the disk has no room left (ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL).
func bkDiskFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL)
}
