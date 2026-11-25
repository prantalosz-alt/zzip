package core

import (
	"os"
	"syscall"
	"time"
)

// newestTime: the later of the modification and creation times (a file copied into the
// folder keeps its old modification time but gets a new creation time).
func newestTime(fi os.FileInfo) time.Time {
	t := fi.ModTime()
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		if c := time.Unix(0, d.CreationTime.Nanoseconds()); c.After(t) {
			t = c
		}
	}
	return t
}
