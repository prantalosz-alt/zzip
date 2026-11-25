package core

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	lfAttrRecallOnOpen = 0x00040000
	lfAttrPinned       = 0x00080000
	lfAttrUnpinned     = 0x00100000
	lfAttrRecallOnData = 0x00400000
	lfTagCloudMask     = 0xFFFF0FFF
	lfTagCloud         = 0x9000001A // IO_REPARSE_TAG_CLOUD and its CLOUD_1…F variants
	lfThreadBgBegin    = 0x00010000 // THREAD_MODE_BACKGROUND_BEGIN
	lfThreadBgEnd      = 0x00020000
)

var procSetThreadPriority = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadPriority")

// lfClassify reads the attributes Windows gave the directory listing (no file is
// opened, nothing is downloaded); only a reparse point is opened, without following
// it, to read its tag: a hydrated OneDrive file is a reparse point too.
func lfClassify(p string, d fs.DirEntry) lfClass {
	var attrs uint32
	if info, err := d.Info(); err == nil {
		if a, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
			attrs = a.FileAttributes
		}
	}
	switch {
	case attrs&(lfAttrRecallOnData|lfAttrRecallOnOpen|windows.FILE_ATTRIBUTE_OFFLINE) != 0:
		return lfPlaceholder
	case attrs&windows.FILE_ATTRIBUTE_SYSTEM != 0 && !d.IsDir():
		return lfSystem
	case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		if tag, ok := lfReparseTag(p); ok && tag&lfTagCloudMask == lfTagCloud {
			return lfPlain
		}
		return lfLink
	case d.Type()&fs.ModeSymlink != 0:
		return lfLink
	}
	return lfPlain
}

func lfReparseTag(p string) (uint32, bool) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, false
	}
	h, err := windows.CreateFile(ptr, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var info struct{ Attrs, Tag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return 0, false
	}
	return info.Tag, true
}

// lfOpenRead opens a file to encrypt it: others may keep reading it, nobody may write,
// rename or delete it meanwhile. A writer that has it open makes this fail (postponed).
func lfOpenRead(p string) (*os.File, error) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(h), p), nil
}

func lfSharing(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// lfBackground runs the calling goroutine's thread in background mode (low CPU and
// disk I/O priority) until the returned function is called.
func lfBackground() func() {
	runtime.LockOSThread()
	th, _ := windows.GetCurrentThread()
	procSetThreadPriority.Call(uintptr(th), lfThreadBgBegin)
	return func() {
		procSetThreadPriority.Call(uintptr(th), lfThreadBgEnd)
		runtime.UnlockOSThread()
	}
}

// lfHideBox: hidden + system (Explorer does not show it by default), not indexed by
// Windows Search, and «always keep on this device» inside OneDrive (so the cloud
// never turns the encrypted files into placeholders).
func lfHideBox(box string) {
	ptr, err := windows.UTF16PtrFromString(box)
	if err != nil {
		return
	}
	a, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return
	}
	a |= windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
	if windows.SetFileAttributes(ptr, (a|lfAttrPinned)&^lfAttrUnpinned) != nil {
		windows.SetFileAttributes(ptr, a)
	}
}

func lfUnhide(dir string) {
	if ptr, err := windows.UTF16PtrFromString(dir); err == nil {
		windows.SetFileAttributes(ptr, windows.FILE_ATTRIBUTE_DIRECTORY)
	}
}

// LFChanges wakes the watcher when something changes in a folder tree.
type LFChanges struct{ h windows.Handle }

// NewLFChanges watches root and everything under it (names, sizes, writes).
func NewLFChanges(root string) (*LFChanges, error) {
	h, err := windows.FindFirstChangeNotification(root, true,
		windows.FILE_NOTIFY_CHANGE_FILE_NAME|windows.FILE_NOTIFY_CHANGE_DIR_NAME|windows.FILE_NOTIFY_CHANGE_SIZE|windows.FILE_NOTIFY_CHANGE_LAST_WRITE)
	if err != nil {
		return nil, err
	}
	return &LFChanges{h}, nil
}

// Wait returns true when something changed, false after d without changes.
func (c *LFChanges) Wait(d time.Duration) bool {
	if c == nil || c.h == 0 {
		time.Sleep(d)
		return false
	}
	ev, err := windows.WaitForSingleObject(c.h, uint32(d/time.Millisecond))
	if err != nil || ev != windows.WAIT_OBJECT_0 {
		return false
	}
	windows.FindNextChangeNotification(c.h)
	return true
}

// Close stops watching.
func (c *LFChanges) Close() {
	if c != nil && c.h != 0 {
		windows.FindCloseChangeNotification(c.h)
		c.h = 0
	}
}

// lfOpenNoFollow opens a file to read its identity: links are not followed, others may
// keep using it.
func lfOpenNoFollow(p string) (*os.File, error) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(h), p), nil
}

// lfIdentity: volume serial, file ID and the final path Windows resolves for an open
// handle (every junction or link on the way resolved). A reparse point other than a
// hydrated cloud file is refused.
func lfIdentity(f *os.File) (vol, id uint64, final string, err error) {
	h := windows.Handle(f.Fd())
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		return 0, 0, "", err
	}
	if bi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		var tag struct{ Attrs, Tag uint32 }
		if windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))) != nil ||
			tag.Tag&lfTagCloudMask != lfTagCloud {
			return 0, 0, "", errors.New("σύνδεσμος ή σημείο προσάρτησης")
		}
	}
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) // normalized, DOS volume name
		if err != nil {
			return 0, 0, "", err
		}
		if int(n) < len(buf) {
			final = windows.UTF16ToString(buf[:n])
			break
		}
		buf = make([]uint16, n+1)
	}
	switch {
	case strings.HasPrefix(final, `\\?\UNC\`):
		final = `\\` + final[8:]
	case strings.HasPrefix(final, `\\?\`):
		final = final[4:]
	}
	return uint64(bi.VolumeSerialNumber), uint64(bi.FileIndexHigh)<<32 | uint64(bi.FileIndexLow), final, nil
}

// scrubCreate makes an empty scrub dummy (core/scrub.go) that Windows deletes when its
// handle closes: release closes it. If Zzip is killed during the scrub, Windows closes
// the handle and the dummy is gone, so no dummy is ever left in the user's folders.
func scrubCreate(p string) (release func(), err error) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_WRITE|windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: p, Err: err}
	}
	return func() { windows.CloseHandle(h) }, nil
}

// lfSyncDir makes a folder's entries (a rename into it) durable: FlushFileBuffers on
// the folder handle flushes its metadata on NTFS (syncDir does nothing on Windows).
func lfSyncDir(dir string) error {
	ptr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil // e.g. no write access to the folder handle: best effort, as before
	}
	defer windows.CloseHandle(h)
	if err := windows.FlushFileBuffers(h); err != nil && err != windows.ERROR_ACCESS_DENIED && err != windows.ERROR_INVALID_FUNCTION {
		return err
	}
	return nil
}

// lfBoxSDDL: only this user, SYSTEM and Administrators, for the box and everything in
// it; inheritance from the parent off (D:P).
func lfBoxSDDL() (string, *windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", nil, err
	}
	me := tu.User.Sid
	return "D:P(A;OICI;FA;;;" + me.String() + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", me, nil
}

// lfMakeBoxPrivate gives the box its own access list (owner + SYSTEM + Administrators,
// not inherited): on D:\ or other folders outside the profile, other users of the PC
// could otherwise delete or replace the vault. Done only when it is not private yet
// (setting it walks every file inside). Best effort: FAT/exFAT have no access lists.
func lfMakeBoxPrivate(box string) error {
	if lfIsPrivate(box) {
		return nil
	}
	sddl, _, err := lfBoxSDDL()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(box, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// lfIsPrivate: dir's access list is protected and grants nothing to other users.
func lfIsPrivate(dir string) bool {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	ctl, _, err := sd.Control()
	if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	return !lfOthersCanRead(dir)
}

// lfTrusted: this user, SYSTEM, Administrators, CREATOR OWNER, OWNER RIGHTS, services.
func lfTrusted(sid, me *windows.SID) bool {
	if sid.Equals(me) {
		return true
	}
	s := sid.String()
	switch s {
	case "S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4":
		return true
	}
	return strings.HasPrefix(s, "S-1-5-80-") // NT SERVICE\… (TrustedInstaller)
}

// lfOthersCanRead: an allowed ACE of dir lets another user read data (files inside
// inherit it), or dir has no access list at all (everyone may).
func lfOthersCanRead(dir string) bool {
	_, me, err := lfBoxSDDL()
	if err != nil {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false // no access lists here (FAT/exFAT, some shares): nothing to tell
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false
	}
	if dacl == nil {
		return true // NULL DACL: full access for everyone
	}
	const read = 0x0001 | 0x80000000 | 0x10000000 // FILE_READ_DATA, GENERIC_READ, GENERIC_ALL
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if uint32(ace.Mask)&read == 0 {
			continue
		}
		if !lfTrusted((*windows.SID)(unsafe.Pointer(&ace.SidStart)), me) {
			return true
		}
	}
	return false
}

// lfForeignOwner: dir belongs to someone other than this user, SYSTEM or Administrators.
func lfForeignOwner(dir string) bool {
	_, me, err := lfBoxSDDL()
	if err != nil {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	o, _, err := sd.Owner()
	return err == nil && o != nil && !lfTrusted(o, me)
}
