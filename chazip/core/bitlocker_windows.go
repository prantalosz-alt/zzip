package core

// What «Προστασία δίσκου» reads from Windows, all WITHOUT administrator rights.
//
// BitLocker: the shell property System.Volume.BitLockerProtection of the drive root
// (what Explorer uses for the padlock on the drive icon), read through
// SHGetPropertyStoreFromParsingName + IPropertyStore::GetValue. Its values are not in
// Microsoft's documentation; the mapping in BitLockerFromShell follows the answers in
// https://stackoverflow.com/a/47192128 (1 on, 2 off, 3 encrypting, 4 decrypting,
// 5 suspended, 6 locked, 8 waiting for activation). Win32_EncryptableVolume (WMI)
// would be documented but needs an elevated process.
//
// The property key is looked up by its name only (PSGetPropertyKeyFromName). There is
// no hard-coded fallback: the one used before ({9B174B35-40FF-11D2-A27E-00C04FC30871},
// 4) is System.Volume.FileSystem (FMTID_Volume, PID 4), and the real key of
// System.Volume.BitLockerProtection could not be confirmed from a published source.
// Where the name is not registered (or the drive does not report it) the state is
// BLUnknown: the card says «BitLocker: άγνωστο — έλεγξε στις Ρυθμίσεις» and the
// drive's score is capped (DiskScoreCapBitLockerUnknown), so an unencrypted disk
// cannot look well protected.
//
// SSD: IOCTL_STORAGE_QUERY_PROPERTY / StorageDeviceSeekPenaltyProperty on the volume
// opened with no access rights (no seek penalty = solid state).

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modPropsys  = windows.NewLazySystemDLL("propsys.dll")
	modOle32    = windows.NewLazySystemDLL("ole32.dll")
	procSHGetPS = modShell32.NewProc("SHGetPropertyStoreFromParsingName")
	procPSKey   = modPropsys.NewProc("PSGetPropertyKeyFromName")
	procPVClear = modOle32.NewProc("PropVariantClear")
)

type propertyKey struct {
	fmtid windows.GUID
	pid   uint32
}

// propVariant is big enough for PROPVARIANT on 386 and amd64 (only scalars are read).
type propVariant struct {
	vt  uint16
	_   [3]uint16
	val [2]uint64
}

type iPropertyStore struct{ vtbl *[8]uintptr }

var (
	iidPropertyStore = windows.GUID{Data1: 0x886D8EEB, Data2: 0x8CF2, Data3: 0x4446, Data4: [8]byte{0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99}}
)

// sFalse: S_FALSE from CoInitializeEx (COM was already initialised on this thread;
// it still has to be balanced by CoUninitialize).
const sFalse = syscall.Errno(1)

// FixedDriveLetters: the drives Windows calls fixed ("C:", "D:"…). Some of them are
// not disks of this PC: DriveSkipReason tells which (it touches each drive, so the
// caller runs it with a time limit).
func FixedDriveLetters() []string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		d := string(rune('A'+i)) + ":"
		p, _ := windows.UTF16PtrFromString(d + `\`)
		if windows.GetDriveType(p) == windows.DRIVE_FIXED {
			out = append(out, d)
		}
	}
	return out
}

// DriveSkipReason: why a "fixed" drive is not a disk of this PC for «Προστασία δίσκου»
// ("" = it is): a SUBST letter (a folder of another drive), a VeraCrypt / TrueCrypt
// volume, a mounted VHD / VHDX, or a disk on the USB bus. Without administrator rights:
// QueryDosDevice, and IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty) on the
// volume opened with no access rights. Unknown answers keep the drive.
func DriveSkipReason(drive string) string {
	if t := dosDeviceTarget(drive); t != "" {
		if why := DosTargetSkip(t); why != "" {
			return why
		}
	}
	switch driveBusType(drive) {
	case busTypeUsb:
		return "usb"
	case busTypeFileBackedVirtual:
		return "vhd"
	}
	return ""
}

// dosDeviceTarget: what the drive letter points at (QueryDosDevice), "" if unknown.
func dosDeviceTarget(drive string) string {
	name, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return ""
	}
	buf := make([]uint16, 1024)
	n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// STORAGE_BUS_TYPE values (winioctl.h).
const (
	busTypeUnknown           = 0
	busTypeUsb               = 7
	busTypeFileBackedVirtual = 15
)

// driveBusType: the STORAGE_BUS_TYPE of the disk under the drive (busTypeUnknown if
// it cannot be read).
func driveBusType(drive string) uint32 {
	p, _ := windows.UTF16PtrFromString(`\\.\` + drive)
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return busTypeUnknown
	}
	defer windows.CloseHandle(h)
	const ioctlStorageQueryProperty = 0x2D1400
	query := struct {
		PropertyID, QueryType uint32 // StorageDeviceProperty, PropertyStandardQuery
		Extra                 [4]byte
	}{}
	// STORAGE_DEVICE_DESCRIPTOR: BusType is the DWORD at offset 28; the strings and raw
	// properties follow, so the buffer is larger than the fixed part.
	var buf [512]byte
	var n uint32
	if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty, (*byte)(unsafe.Pointer(&query)), uint32(unsafe.Sizeof(query)),
		&buf[0], uint32(len(buf)), &n, nil); err != nil || n < 32 {
		return busTypeUnknown
	}
	return uint32(buf[28]) | uint32(buf[29])<<8 | uint32(buf[30])<<16 | uint32(buf[31])<<24
}

// BitLockerStatuses reads the BitLocker state of each drive ("C:").
func BitLockerStatuses(drives []string) map[string]BitLockerState {
	out := map[string]BitLockerState{}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil || errors.Is(err, sFalse) {
		defer windows.CoUninitialize() // S_OK and S_FALSE both count (RPC_E_CHANGED_MODE does not)
	}
	key, known := propertyKey{}, false
	if procPSKey.Find() == nil {
		name, _ := windows.UTF16PtrFromString("System.Volume.BitLockerProtection")
		if hr, _, _ := procPSKey.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&key))); hr == 0 {
			known = true
		}
	}
	for _, d := range drives {
		if !known {
			out[d] = BLUnknown
			continue
		}
		v, ok := shellIntProperty(d+`\`, key)
		out[d] = BitLockerFromShell(v, ok)
	}
	return out
}

// shellIntProperty reads an integer shell property of a parsing name.
func shellIntProperty(path string, key propertyKey) (int, bool) {
	if procSHGetPS.Find() != nil {
		return 0, false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var ps *iPropertyStore
	hr, _, _ := procSHGetPS.Call(uintptr(unsafe.Pointer(p)), 0, 0, uintptr(unsafe.Pointer(&iidPropertyStore)), uintptr(unsafe.Pointer(&ps)))
	if hr != 0 || ps == nil {
		return 0, false
	}
	defer syscall.SyscallN(ps.vtbl[2], uintptr(unsafe.Pointer(ps))) // Release
	var pv propVariant
	hr, _, _ = syscall.SyscallN(ps.vtbl[5], uintptr(unsafe.Pointer(ps)), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&pv))) // GetValue
	if hr != 0 {
		return 0, false
	}
	defer procPVClear.Call(uintptr(unsafe.Pointer(&pv)))
	switch pv.vt {
	case 2, 18: // VT_I2, VT_UI2
		return int(int16(pv.val[0])), true
	case 3, 19, 22, 23: // VT_I4, VT_UI4, VT_INT, VT_UINT
		return int(int32(pv.val[0])), true
	case 16, 17: // VT_I1, VT_UI1
		return int(uint8(pv.val[0])), true
	}
	return 0, false // VT_EMPTY: not reported for this volume
}

// DriveSSD: the drive has no seek penalty (solid state).
func DriveSSD(drive string) Tri {
	p, _ := windows.UTF16PtrFromString(`\\.\` + drive)
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return TriUnknown
	}
	defer windows.CloseHandle(h)
	const ioctlStorageQueryProperty = 0x2D1400
	query := struct {
		PropertyID, QueryType uint32 // StorageDeviceSeekPenaltyProperty, PropertyStandardQuery
		Extra                 [4]byte
	}{PropertyID: 7}
	var desc struct {
		Version, Size     uint32
		IncursSeekPenalty byte
		_                 [3]byte
	}
	var n uint32
	if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty, (*byte)(unsafe.Pointer(&query)), uint32(unsafe.Sizeof(query)),
		(*byte)(unsafe.Pointer(&desc)), uint32(unsafe.Sizeof(desc)), &n, nil); err != nil || n < 9 {
		return TriUnknown
	}
	return TriOf(desc.IncursSeekPenalty == 0)
}

// FileExistsTri: whether a (system, hidden) file exists, without opening it.
func FileExistsTri(path string) Tri {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return TriUnknown
	}
	_, err = windows.GetFileAttributes(p)
	switch {
	case err == nil:
		return TriYes
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return TriNo
	}
	return TriUnknown
}

func regDWORD(root registry.Key, path, name string) (uint64, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return v, err == nil
}

// PagefileCleared: «ClearPageFileAtShutdown» (readable by every user).
func PagefileCleared() Tri {
	v, ok := regDWORD(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management`, "ClearPageFileAtShutdown")
	if !ok {
		return TriNo // the default: not cleared
	}
	return TriOf(v == 1)
}

// SystemRestoreOn: System Protection of the system drive. Without administrator rights
// the restore points cannot be listed; the SystemRestore key says whether it is on
// (RPSessionInterval 1) or turned off (DisableSR 1). Unknown otherwise.
func SystemRestoreOn() Tri {
	const key = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore`
	if v, ok := regDWORD(registry.LOCAL_MACHINE, key, "DisableSR"); ok && v == 1 {
		return TriNo
	}
	if v, ok := regDWORD(registry.LOCAL_MACHINE, key, "RPSessionInterval"); ok {
		return TriOf(v != 0)
	}
	return TriUnknown
}

// SearchIndexing: the Windows Search service runs (it indexes the user's libraries).
func SearchIndexing() Tri {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return TriUnknown
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString("WSearch")
	s, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return TriNo
	}
	if err != nil {
		return TriUnknown
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(s, &st) != nil {
		return TriUnknown
	}
	return TriOf(st.CurrentState == windows.SERVICE_RUNNING)
}

// ThumbCacheBytes: the size of Explorer's thumbnail cache (−1 unknown).
func ThumbCacheBytes() int64 {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return -1
	}
	files, err := filepath.Glob(filepath.Join(base, "Microsoft", "Windows", "Explorer", "thumbcache_*.db"))
	if err != nil {
		return -1
	}
	var n int64
	for _, f := range files {
		if st, err := os.Lstat(f); err == nil && st.Mode().IsRegular() {
			n += st.Size()
		}
	}
	return n
}
