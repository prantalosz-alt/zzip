//go:build windows

package core

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const (
	ioctlStorageQueryProperty   = 0x2D1400 // CTL_CODE(0x2D, 0x500, BUFFERED, ANY)
	ioctlStorageGetDeviceNumber = 0x2D1080 // CTL_CODE(0x2D, 0x420, BUFFERED, ANY)
	ioctlDiskGetLengthInfo      = 0x7405C  // CTL_CODE(7, 0x17, BUFFERED, READ)
	ioctlDiskGetDriveGeometryEx = 0x700A0  // CTL_CODE(7, 0x28, BUFFERED, ANY)
	ioctlDiskGetDriveLayoutEx   = 0x70050  // CTL_CODE(7, 0x14, BUFFERED, ANY)
	ioctlDiskUpdateProperties   = 0x70140  // CTL_CODE(7, 0x50, BUFFERED, ANY)
	ioctlVolumeGetDiskExtents   = 0x560000 // CTL_CODE(0x56, 0, BUFFERED, ANY)
	fsctlLockVolume             = 0x90018  // CTL_CODE(9, 6, BUFFERED, ANY)
	fsctlDismountVolume         = 0x90020  // CTL_CODE(9, 8, BUFFERED, ANY)
)

// STORAGE_BUS_TYPE
var busNames = map[uint32]string{
	1: "SCSI", 2: "ATAPI", 3: "ATA", 4: "1394", 5: "SSA", 6: "Fibre", 7: "USB", 8: "RAID",
	9: "iSCSI", 10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 14: "Virtual", 15: "Virtual",
	16: "Spaces", 17: "NVMe", 18: "SCM", 19: "UFS",
}

// externalBus: the only buses whose disks may be wiped (USB, 1394, SD, MMC).
func externalBus(b uint32) bool { return b == 4 || b == 7 || b == 12 || b == 13 }

type diskInfo struct {
	model, serial string
	bus           uint32
	removable     bool
	size          int64
	sector        uint32
	descOK        bool
	layout        driveLayout
	layoutOK      bool
}

func diskPath(n int) string { return fmt.Sprintf(`\\.\PhysicalDrive%d`, n) }

func openDisk(n int, access, flags uint32) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(diskPath(n))
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, flags, 0)
}

func ioctl(h windows.Handle, code uint32, in []byte, out []byte) (int, error) {
	var n uint32
	var ip, op *byte
	if len(in) > 0 {
		ip = &in[0]
	}
	if len(out) > 0 {
		op = &out[0]
	}
	err := windows.DeviceIoControl(h, code, ip, uint32(len(in)), op, uint32(len(out)), &n, nil)
	return int(n), err
}

// queryDisk reads model, serial, bus (STORAGE_DEVICE_DESCRIPTOR), size/sector size
// (DISK_GEOMETRY_EX) and the partition table of an open disk; all work with a
// query-only handle.
func queryDisk(h windows.Handle) diskInfo {
	var di diskInfo
	q := make([]byte, 12) // STORAGE_PROPERTY_QUERY{StorageDeviceProperty, PropertyStandardQuery}
	out := make([]byte, 4096)
	if n, err := ioctl(h, ioctlStorageQueryProperty, q, out); err == nil && n >= 36 {
		str := func(at int) string {
			off := int(binary.LittleEndian.Uint32(out[at:]))
			if off <= 0 || off >= n {
				return ""
			}
			e := off
			for e < n && out[e] != 0 {
				e++
			}
			return strings.TrimSpace(string(out[off:e]))
		}
		di.removable = out[10] != 0
		di.bus = binary.LittleEndian.Uint32(out[28:])
		di.model = strings.TrimSpace(str(12) + " " + str(16))
		di.serial = str(24)
		di.descOK = true
	}
	g := make([]byte, 256)
	if n, err := ioctl(h, ioctlDiskGetDriveGeometryEx, nil, g); err == nil && n >= 32 {
		di.sector = binary.LittleEndian.Uint32(g[20:])
		di.size = int64(binary.LittleEndian.Uint64(g[24:]))
	}
	for size := layoutHeader + 128*layoutEntry; size <= layoutHeader+8192*layoutEntry; size *= 4 {
		lb := make([]byte, size)
		n, err := ioctl(h, ioctlDiskGetDriveLayoutEx, nil, lb)
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || errors.Is(err, windows.ERROR_MORE_DATA) {
			continue
		}
		if err == nil {
			di.layout, err = parseDriveLayout(lb[:n])
			di.layoutOK = err == nil
		}
		break
	}
	return di
}

type volInfo struct {
	volFacts
	guid  string   // \\?\Volume{…}\
	paths []string // mount points: "E:\", folders
}

// volumeGUID: the volume (\\?\Volume{…}\) holding path, or "".
func volumeGUID(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil || path == "" {
		return ""
	}
	mount := make([]uint16, windows.MAX_PATH+1)
	if windows.GetVolumePathName(p, &mount[0], uint32(len(mount))) != nil {
		return ""
	}
	g := make([]uint16, 64)
	if windows.GetVolumeNameForVolumeMountPoint(&mount[0], &g[0], uint32(len(g))) != nil {
		return ""
	}
	return windows.UTF16ToString(g)
}

func mountPaths(guid string) []string {
	g, _ := windows.UTF16PtrFromString(guid)
	buf := make([]uint16, 1024)
	var n uint32
	if windows.GetVolumePathNamesForVolumeName(g, &buf[0], uint32(len(buf)), &n) != nil {
		return nil
	}
	return splitMulti(buf)
}

func openVolume(guid string, access uint32) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(strings.TrimSuffix(guid, `\`))
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
}

// volumeExtents: where a volume lies (VOLUME_DISK_EXTENTS); nil if unknown.
func volumeExtents(guid string) []volExtent {
	h, err := openVolume(guid, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	out := make([]byte, 8+24*128)
	n, err := ioctl(h, ioctlVolumeGetDiskExtents, nil, out)
	if err != nil || n < 8 {
		return nil
	}
	cnt := int(binary.LittleEndian.Uint32(out))
	var ext []volExtent
	for i := 0; i < cnt && 8+24*(i+1) <= n; i++ {
		e := out[8+24*i:]
		ext = append(ext, volExtent{
			disk:   int(binary.LittleEndian.Uint32(e)),
			start:  int64(binary.LittleEndian.Uint64(e[8:])),
			length: int64(binary.LittleEndian.Uint64(e[16:])),
		})
	}
	return ext
}

// listVolumes places every volume on its disks and marks the system ones: Windows, the
// system drive, Zzip.exe, and any volume with a page, swap or hibernation file. ok is
// false when the Windows volume (or any system volume) could not be placed on a disk:
// then no disk may be treated as safe to wipe. Volumes whose extents cannot be read are
// left out (a disk with a partition not covered by a placed volume is then refused).
func listVolumes() (vols []volInfo, ok bool) {
	sys := map[string]string{}
	winDir, _ := windows.GetWindowsDirectory()
	sysWin, _ := windows.GetSystemWindowsDirectory()
	exe, _ := os.Executable()
	sd := os.Getenv("SystemDrive")
	if sd != "" {
		sd += `\`
	}
	for _, p := range []string{winDir, sysWin, sd, os.Getenv("SystemRoot"), os.Getenv("windir")} {
		if g := volumeGUID(p); g != "" {
			sys[strings.ToLower(g)] = reasonWindows
		}
	}
	if g := strings.ToLower(volumeGUID(exe)); g != "" && sys[g] == "" {
		sys[g] = reasonExe
	}
	winG := strings.ToLower(volumeGUID(winDir))
	buf := make([]uint16, 64)
	fh, err := windows.FindFirstVolume(&buf[0], uint32(len(buf)))
	if err != nil || winG == "" {
		return nil, false
	}
	defer windows.FindVolumeClose(fh)
	winFound, bad := false, false
	for {
		g := windows.UTF16ToString(buf)
		v := volInfo{guid: g, paths: mountPaths(g)}
		v.reason = sys[strings.ToLower(g)]
		for _, p := range v.paths {
			for _, f := range []string{"pagefile.sys", "swapfile.sys", "hiberfil.sys"} {
				if _, err := os.Lstat(p + f); err == nil && v.reason == "" {
					v.reason = reasonPagefile
				}
			}
		}
		v.extents = volumeExtents(g)
		if v.reason != "" && len(v.extents) == 0 {
			bad = true
		}
		if strings.ToLower(g) == winG && len(v.extents) > 0 {
			winFound = true
		}
		if len(v.extents) > 0 {
			vols = append(vols, v)
		}
		if windows.FindNextVolume(fh, &buf[0], uint32(len(buf))) != nil {
			break
		}
	}
	return vols, winFound && !bad
}

// scanDisks lists the physical disks and the volumes on each.
func scanDisks() ([]Disk, map[int][]string) {
	vols, volsOK := listVolumes()
	facts := make([]volFacts, len(vols))
	for i, v := range vols {
		facts[i] = v.volFacts
	}
	var out []Disk
	volsOf := map[int][]string{}
	for n := 0; n < 256; n++ {
		h, err := openDisk(n, 0, 0)
		if err != nil {
			continue
		}
		di := queryDisk(h)
		windows.CloseHandle(h)
		if di.size <= 0 {
			continue // e.g. a card reader with no card
		}
		d := Disk{Number: n, Model: di.model, Serial: di.serial, Size: di.size, Removable: di.removable, Bus: busNames[di.bus]}
		if d.Bus == "" {
			d.Bus = "?"
		}
		if di.layoutOK {
			d.ID = di.layout.id
		}
		d.Reason = classifyDisk(diskFacts{number: n, descOK: di.descOK, layoutOK: di.layoutOK,
			external: externalBus(di.bus), removable: di.removable, layout: di.layout, volsOK: volsOK, vols: facts})
		d.System = d.Reason != ""
		for _, v := range vols {
			for _, e := range v.extents {
				if e.disk != n {
					continue
				}
				volsOf[n] = append(volsOf[n], v.guid)
				for _, p := range v.paths {
					if len(p) == 3 && p[1] == ':' {
						d.Letters = append(d.Letters, p)
					}
				}
				break
			}
		}
		out = append(out, d)
	}
	return out, volsOf
}

// ListDisks lists the physical disks; System (with Reason) is set on every disk that
// must never be wiped.
func ListDisks() ([]Disk, error) {
	d, _ := scanDisks()
	if len(d) == 0 {
		return nil, errors.New("δεν βρέθηκαν δίσκοι")
	}
	return d, nil
}

// systemDisks: the disk numbers of all system volumes, freshly (ok=false: unknown).
func systemDisks() (map[int]bool, bool) {
	vols, ok := listVolumes()
	out := map[int]bool{}
	for _, v := range vols {
		if v.reason != "" {
			for _, e := range v.extents {
				out[e.disk] = true
			}
		}
	}
	return out, ok
}

// lockVolume locks and dismounts a volume; the handle must stay open while the disk
// is written (closing it unlocks the volume). Both must succeed.
func lockVolume(guid string) (windows.Handle, error) {
	h, err := openVolume(guid, windows.GENERIC_READ|windows.GENERIC_WRITE)
	if err != nil {
		return 0, err
	}
	for i := 0; ; i++ {
		_, err = ioctl(h, fsctlLockVolume, nil, nil)
		if err == nil {
			break
		}
		if i == 20 { // still in use after 5 s: a program has files open on it
			windows.CloseHandle(h)
			return 0, err
		}
		time.Sleep(250 * time.Millisecond)
	}
	if _, err := ioctl(h, fsctlDismountVolume, nil, nil); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// WipeDisk overwrites the whole physical disk want.Number with method m. It needs
// administrator rights. It refuses unless the disk is still the one the user confirmed
// (same serial, model, size and partition table) and is not protected; every volume on
// it must lock and dismount, and the identity and the system disks are checked again on
// the open handle right before writing. On cancellation the error satisfies
// errors.Is(err, context.Canceled).
func WipeDisk(ctx context.Context, want Disk, m WipeMethod, prog Progress) error {
	disks, volsOf := scanDisks()
	if _, err := checkWipeTarget(disks, want); err != nil {
		return err
	}
	number := want.Number
	var locked []windows.Handle
	defer func() {
		for _, h := range locked {
			windows.CloseHandle(h)
		}
	}()
	for _, v := range volsOf[number] {
		h, err := lockVolume(v)
		if err != nil {
			return errors.New(msgf("ένας τόμος του δίσκου είναι σε χρήση και δεν κλείνει (%v): δεν σβήστηκε τίποτα", err))
		}
		locked = append(locked, h)
	}
	h, err := openDisk(number, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_FLAG_NO_BUFFERING|windows.FILE_FLAG_WRITE_THROUGH)
	if err != nil {
		return fmt.Errorf("%s: %w", msg("ο δίσκος δεν ανοίγει"), err)
	}
	f := os.NewFile(uintptr(h), diskPath(number))
	defer f.Close()

	// The handle must be the confirmed disk, and no system volume may be on it.
	di := queryDisk(h)
	if !di.descOK || !di.layoutOK || di.serial != want.Serial || di.model != want.Model || di.size != want.Size || di.layout.id != want.ID {
		return errors.New(errDiskChanged)
	}
	if r := layoutReason(di.layout); r != "" {
		return errors.New(msgf("ο δίσκος προστατεύεται και δεν σβήνεται: %s", msg(r)))
	}
	dn := make([]byte, 12) // STORAGE_DEVICE_NUMBER
	if n, err := ioctl(h, ioctlStorageGetDeviceNumber, nil, dn); err != nil || n < 8 || int(binary.LittleEndian.Uint32(dn[4:])) != number {
		return errors.New(errDiskChanged)
	}
	if sys, ok := systemDisks(); !ok || sys[number] {
		return errors.New(msgf("ο δίσκος προστατεύεται και δεν σβήνεται: %s", msg(reasonWindows)))
	}
	length := want.Size
	li := make([]byte, 8)
	if n, err := ioctl(h, ioctlDiskGetLengthInfo, nil, li); err == nil && n == 8 {
		if l := int64(binary.LittleEndian.Uint64(li)); l > 0 {
			length = l // the exact length of the whole disk
		}
	}
	sector := int(di.sector)
	if sector <= 0 {
		sector = 512
	}
	passes := m.Passes()
	total := length * verifyWork(len(passes))
	var done int64
	err = overwrite(ctx, f, f, length, passes, sector, func(n int64) {
		done += n
		if prog != nil {
			prog(done, total)
		}
	})
	ioctl(h, ioctlDiskUpdateProperties, nil, nil) // Windows rereads the (now empty) partition table
	return err
}

// ownedByMe: the folder's owner is this user (or the Administrators group, which owns
// what the built-in Administrator creates); another account cannot have planted it.
func ownedByMe(dir string) bool {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && ownerIsMe(owner)
}

// ownerIsMe: owner is this user, or the Administrators group (see ownedByMe).
func ownerIsMe(owner *windows.SID) bool {
	if owner == nil {
		return false
	}
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	if u, err := t.GetTokenUser(); err == nil && owner.Equals(u.User.Sid) {
		return true
	}
	adm, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	return err == nil && owner.Equals(adm)
}
