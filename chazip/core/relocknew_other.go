//go:build !windows

package core

import (
	"os"
	"syscall"
	"time"
)

// newestTime: the later of the modification and status-change times (a copied file
// keeps its old modification time but gets a new change time).
func newestTime(fi os.FileInfo) time.Time {
	t := fi.ModTime()
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		if c := time.Unix(int64(s.Ctim.Sec), int64(s.Ctim.Nsec)); c.After(t) {
			t = c
		}
	}
	return t
}
