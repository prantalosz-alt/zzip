//go:build windows

package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetDiskFreeSpace = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetDiskFreeSpaceW")

// openExclusive opens a file for overwriting with no sharing at all: while Zzip holds it,
// nobody else can read, write, rename or delete it. Links/junctions are not followed.
// Writes go through to the disk (each overwrite pass reaches it even without a flush).
func openExclusive(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// fileKind: hard links, and files whose overwrite would go to NEW clusters
// (compressed, sparse, cloud/reparse) and so would not destroy the old data.
func fileKind(f *os.File) (links uint32, special bool) {
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi) != nil {
		return 1, true
	}
	const mask = windows.FILE_ATTRIBUTE_COMPRESSED | windows.FILE_ATTRIBUTE_SPARSE_FILE | windows.FILE_ATTRIBUTE_REPARSE_POINT
	return fi.NumberOfLinks, fi.FileAttributes&mask != 0
}

// renameDeleteHandle renames the open file to newPath and marks it for deletion, both
// through the handle, so the operation cannot be redirected to another file.
func renameDeleteHandle(f *os.File, newPath string) error {
	h := windows.Handle(f.Fd())
	name, err := windows.UTF16FromString(newPath)
	if err == nil {
		type renameInfo struct {
			Flags          uint32
			RootDirectory  windows.Handle
			FileNameLength uint32
			FileName       [1]uint16
		}
		n := (len(name) - 1) * 2
		buf := make([]byte, int(unsafe.Offsetof(renameInfo{}.FileName))+n+2)
		ri := (*renameInfo)(unsafe.Pointer(&buf[0]))
		ri.FileNameLength = uint32(n)
		copy(unsafe.Slice(&ri.FileName[0], len(name)), name)
		windows.SetFileInformationByHandle(h, windows.FileRenameInfo, &buf[0], uint32(len(buf))) // best effort
	}
	del := byte(1)
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &del, 1); err != nil {
		return err
	}
	return f.Close()
}

// clusterSize of the volume holding path (4096 if unknown).
func clusterSize(path string) int64 {
	vol := make([]uint16, windows.MAX_PATH+1)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil || windows.GetVolumePathName(p, &vol[0], uint32(len(vol))) != nil {
		return 4096
	}
	var spc, bps, free, total uint32
	r, _, _ := procGetDiskFreeSpace.Call(uintptr(unsafe.Pointer(&vol[0])), uintptr(unsafe.Pointer(&spc)),
		uintptr(unsafe.Pointer(&bps)), uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)))
	if r == 0 || spc*bps == 0 || spc*bps > 1<<21 {
		return 4096
	}
	return int64(spc) * int64(bps)
}

var (
	procFindFirstStreamW   = windows.NewLazySystemDLL("kernel32.dll").NewProc("FindFirstStreamW")
	procFindNextStreamW    = windows.NewLazySystemDLL("kernel32.dll").NewProc("FindNextStreamW")
	procFindFirstFileNameW = windows.NewLazySystemDLL("kernel32.dll").NewProc("FindFirstFileNameW")
	procFindNextFileNameW  = windows.NewLazySystemDLL("kernel32.dll").NewProc("FindNextFileNameW")
)

// syncDir: folder entries are flushed with the volume; nothing to do per folder.
func syncDir(string) {}

// makePlain decompresses a compressed file and un-sparses a sparse one, so the
// overwrite lands in place (true if it was compressed or sparse; the old compressed
// clusters are then free space). A sparse file much larger than what it holds is left
// sparse when the disk has no room for it (unsparseFits): it is then deleted only.
func makePlain(f *os.File, path string, st os.FileInfo) bool {
	var fi windows.ByHandleFileInformation
	h := windows.Handle(f.Fd())
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return false
	}
	var n uint32
	was := false
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_COMPRESSED != 0 {
		none := uint16(0) // COMPRESSION_FORMAT_NONE
		windows.DeviceIoControl(h, windows.FSCTL_SET_COMPRESSION, (*byte)(unsafe.Pointer(&none)), 2, nil, 0, &n, nil)
		was = true
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_SPARSE_FILE != 0 {
		free, err := diskFree(filepath.Dir(path))
		if err != nil || !unsparseFits(st.Size(), allocSize(f, st), free) {
			return was
		}
		off := byte(0) // FILE_SET_SPARSE_BUFFER{SetSparse: FALSE}
		windows.DeviceIoControl(h, windows.FSCTL_SET_SPARSE, &off, 1, nil, 0, &n, nil)
		was = true
	}
	return was
}

// otherLinks: the other names (hard links) of the file, as full paths.
func otherLinks(f *os.File, path string) []string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	root := make([]uint16, windows.MAX_PATH+1)
	if windows.GetVolumePathName(p, &root[0], uint32(len(root))) != nil {
		return nil
	}
	vol := strings.TrimSuffix(windows.UTF16ToString(root), `\`)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	h, _, _ := procFindFirstFileNameW.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
	if windows.Handle(h) == windows.InvalidHandle {
		return nil
	}
	defer windows.FindClose(windows.Handle(h))
	var out []string
	for i := 0; i < 1024; i++ {
		name := vol + windows.UTF16ToString(buf[:n])
		if !strings.EqualFold(filepath.Clean(name), filepath.Clean(path)) {
			out = append(out, name)
		}
		n = uint32(len(buf))
		if r, _, _ := procFindNextFileNameW.Call(h, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0]))); r == 0 {
			break
		}
	}
	return out
}

// allocSize: FILE_STANDARD_INFO.AllocationSize, all the space the file holds.
func allocSize(f *os.File, _ os.FileInfo) int64 {
	var si struct {
		AllocationSize, EndOfFile int64
		NumberOfLinks             uint32
		DeletePending, Directory  byte
		_                         [2]byte
	}
	if windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileStandardInfo, (*byte)(unsafe.Pointer(&si)), uint32(unsafe.Sizeof(si))) != nil {
		return 0
	}
	if si.AllocationSize > 1<<50 {
		return 0
	}
	return si.AllocationSize
}

// neutralTimes sets all four times ($STANDARD_INFORMATION; the $FILE_NAME copy is taken
// from it on rename) to 2000-01-01, so nothing tells when the file was made or used.
func neutralTimes(f *os.File) {
	const y2000 = 125911584000000000 // 2000-01-01 as FILETIME
	bi := struct {
		Creation, LastAccess, LastWrite, Change int64
		Attributes                              uint32
		_                                       uint32
	}{y2000, y2000, y2000, y2000, 0, 0}
	windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
}

// openUncached opens a file for the full read-back straight from the disk.
func openUncached(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_NO_BUFFERING|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// shredStreams overwrites every named stream (path:name:$DATA) with the passes of
// Method, empties it and deletes it, before the main stream is overwritten. Sharing is
// per stream, so the main stream being open exclusively does not stop this.
// Each stream is opened by path, so it is checked to belong to f (the file already
// open and checked) before anything is written: a folder swapped meanwhile changes
// nothing elsewhere.
func shredStreams(f *os.File, path string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	var data struct {
		StreamSize int64
		Name       [windows.MAX_PATH + 36]uint16
	}
	h, _, _ := procFindFirstStreamW.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&data)), 0)
	if windows.Handle(h) == windows.InvalidHandle {
		return
	}
	var names []string
	for i := 0; i < 4096; i++ {
		if n := windows.UTF16ToString(data.Name[:]); n != "::$DATA" && strings.HasSuffix(n, ":$DATA") {
			names = append(names, n)
		}
		if r, _, _ := procFindNextStreamW.Call(h, uintptr(unsafe.Pointer(&data))); r == 0 {
			break
		}
	}
	windows.FindClose(windows.Handle(h))
	cs := clusterSize(path)
	for _, n := range names {
		sp := path + n
		u, err := windows.UTF16PtrFromString(sp)
		if err != nil {
			continue
		}
		sh, err := windows.CreateFile(u, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_WRITE_THROUGH|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			continue
		}
		if f != nil && !sameFileHandle(windows.Handle(f.Fd()), sh) {
			windows.CloseHandle(sh)
			continue
		}
		sf := os.NewFile(uintptr(sh), sp)
		if st, err := sf.Stat(); err == nil {
			size := st.Size()
			t := wipeTarget{w: sf, r: sf, sync: sf.Sync, size: (size + cs - 1) / cs * cs, split: size}
			runPasses(context.Background(), t, Method.Passes(), nil)
			sf.Truncate(0)
		}
		sf.Close()
		windows.DeleteFile(u)
	}
}
