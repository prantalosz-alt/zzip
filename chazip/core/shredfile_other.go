//go:build !windows

package core

import (
	"os"
	"syscall"
	"time"
)

func openExclusive(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
}

func fileKind(f *os.File) (links uint32, special bool) {
	st, err := f.Stat()
	if err != nil {
		return 1, true
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint32(s.Nlink), false
	}
	return 1, false
}

func clusterSize(string) int64 { return 4096 }

// syncDir flushes a folder's entries to the disk.
func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		f.Sync()
		f.Close()
	}
}

// makePlain: nothing to do outside Windows (no transparent compression we can undo).
func makePlain(*os.File, string, os.FileInfo) bool { return false }

// otherLinks: the other names of a hard-linked file are not cheaply found here.
func otherLinks(*os.File, string) []string { return nil }

// allocSize: the space allocated to the file (blocks).
func allocSize(_ *os.File, st os.FileInfo) int64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Blocks * 512
	}
	return 0
}

// neutralTimes sets the file's times to 2000-01-01 before it is renamed and deleted.
func neutralTimes(f *os.File) {
	t := syscall.NsecToTimeval(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	syscall.Futimes(int(f.Fd()), []syscall.Timeval{t, t})
}

// openUncached opens a file for the full read-back (no unbuffered reads here).
func openUncached(path string) (*os.File, error) { return os.Open(path) }
