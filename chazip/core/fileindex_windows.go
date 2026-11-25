package core

import (
	"os"
	"syscall"
)

func fileAttrs(fi os.FileInfo) uint32 {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes
	}
	return 0
}

// isReparsePoint: junction, mount point, symlink or other reparse point.
func isReparsePoint(fi os.FileInfo) bool {
	return fileAttrs(fi)&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// isSystemDir: folders Windows marks hidden AND system (e.g. "Documents and Settings").
func isSystemDir(fi os.FileInfo) bool {
	const hs = syscall.FILE_ATTRIBUTE_HIDDEN | syscall.FILE_ATTRIBUTE_SYSTEM
	return fileAttrs(fi)&hs == hs
}
