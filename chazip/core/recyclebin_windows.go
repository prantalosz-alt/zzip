package core

import (
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// defaultRecycleDirs: X:\$Recycle.Bin\<current user's SID> on every fixed and removable
// drive. Only the current user's SID: other users' folders are never listed or opened
// (Windows also refuses it without administrator rights).
func defaultRecycleDirs() []string {
	sid := userSID()
	if !strings.HasPrefix(sid, "S-1-") {
		return nil
	}
	var out []string
	for _, d := range localDrives() {
		out = append(out, filepath.Join(d, "$Recycle.Bin", sid))
	}
	return out
}

// renameNoReplace moves from to to on the same volume, failing (os.IsExist) if to exists.
func renameNoReplace(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(f, t, 0) // no MOVEFILE_REPLACE_EXISTING, no MOVEFILE_COPY_ALLOWED
}

var (
	procSHChangeNotify         = windows.NewLazySystemDLL("shell32.dll").NewProc("SHChangeNotify")
	procSHUpdateRecycleBinIcon = windows.NewLazySystemDLL("shell32.dll").NewProc("SHUpdateRecycleBinIcon")
)

// RecycleBinChanged tells Explorer that the bin folders changed (SHCNE_UPDATEDIR on
// each, then SHUpdateRecycleBinIcon), so its view and the desktop icon show the new
// state (empty). Only notifications: Explorer is not asked to read any item.
func RecycleBinChanged(dirs []string) {
	const shcneUpdateDir, shcnfPathW, shcnfFlushNoWait = 0x00001000, 0x0005, 0x3000
	if procSHChangeNotify.Find() == nil {
		for _, d := range dirs {
			if p, err := windows.UTF16PtrFromString(d); err == nil {
				procSHChangeNotify.Call(shcneUpdateDir, shcnfPathW|shcnfFlushNoWait, uintptr(unsafe.Pointer(p)), 0)
			}
		}
	}
	if procSHUpdateRecycleBinIcon.Find() == nil {
		procSHUpdateRecycleBinIcon.Call()
	}
}
