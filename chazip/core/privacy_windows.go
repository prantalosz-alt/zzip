package core

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// storageBool asks a STORAGE_PROPERTY_ID whose descriptor has one BOOLEAN at offset 8
// (7: seek penalty, 8: TRIM) through a query-only volume handle.
func storageBool(h windows.Handle, prop uint32) int {
	q := make([]byte, 12)
	binary.LittleEndian.PutUint32(q, prop)
	out := make([]byte, 64)
	if n, err := ioctl(h, ioctlStorageQueryProperty, q, out); err == nil && n >= 9 {
		if out[8] != 0 {
			return 1
		}
		return 0
	}
	return -1
}

func privacyFactsOf(vol string) privacyFacts {
	f := unknownFacts()
	letter := strings.TrimSuffix(strings.TrimSuffix(vol, `\`), ":")
	if len(letter) != 1 {
		return f
	}
	root := letter + `:\`
	if p, err := windows.UTF16PtrFromString(root); err == nil {
		fs := make([]uint16, 32)
		if windows.GetVolumeInformation(p, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) == nil {
			f.fs = windows.UTF16ToString(fs)
		}
	}
	if p, err := windows.UTF16PtrFromString(`\\.\` + letter + ":"); err == nil {
		if h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
			if pen := storageBool(h, 7); pen >= 0 {
				f.ssd = 1 - pen
			}
			f.trim = storageBool(h, 8)
			windows.CloseHandle(h)
		}
	}
	// System Restore: the volumes it protects (readable without administrator rights)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\SPP\Clients`, registry.QUERY_VALUE); err == nil {
		vals, _, err := k.GetStringsValue("{09F7EDC5-294E-4180-AF6A-FB0E6A0E9513}")
		k.Close()
		f.restore = 0
		g := strings.ToLower(volumeGUID(root))
		for _, v := range vals {
			lv := strings.ToLower(v)
			if (g != "" && strings.Contains(lv, strings.TrimSuffix(g, `\`))) || strings.Contains(lv, "("+strings.ToLower(letter)+"%3a)") {
				f.restore = 1
			}
		}
		if err != nil {
			f.restore = 0
		}
	}
	if sd := os.Getenv("SystemDrive"); strings.EqualFold(sd, letter+":") {
		if _, err := os.Lstat(root + "hiberfil.sys"); err == nil {
			f.hiber = 1
		} else {
			f.hiber = 0
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management`, registry.QUERY_VALUE); err == nil {
		v, _, err := k.GetIntegerValue("ClearPageFileAtShutdown")
		k.Close()
		f.clearPF = 0
		if err == nil && v == 1 {
			f.clearPF = 1
		}
	}
	if docs, err := windows.KnownFolderPath(windows.FOLDERID_Documents, 0); err == nil {
		if p, err := windows.UTF16PtrFromString(docs); err == nil {
			if a, err := windows.GetFileAttributes(p); err == nil {
				f.index = 1
				if a&windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED != 0 {
					f.index = 0
				}
			}
		}
		f.oneDrive = 0
		for _, od := range []string{envDir("OneDrive"), envDir("OneDriveConsumer"), envDir("OneDriveCommercial")} {
			if od != "" && (samePath(filepath.Clean(docs), od) || under(od, docs)) {
				f.oneDrive = 1
			}
		}
	}
	return f
}
