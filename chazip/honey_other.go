//go:build !windows

package main

// The OS part of «Παγίδες» outside Windows: only so the logic is tested on Linux.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func honeyIsReparse(fi os.FileInfo) bool { return false }

// honeyOpen opens for reading without following a final symlink.
func honeyOpen(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// honeyHandleID: dev:inode of the open file.
func honeyHandleID(f *os.File) string {
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%x:%x", uint64(st.Dev), uint64(st.Ino))
	}
	return ""
}

func honeySystemDir(dir string) bool {
	d := filepath.Clean(dir)
	for _, s := range []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/opt", "/proc", "/sbin", "/sys", "/usr", "/var/lib", "/run"} {
		if d == s || strings.HasPrefix(d, s+"/") {
			return true
		}
	}
	return false
}
