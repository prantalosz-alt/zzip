//go:build !windows

package core

import (
	"context"
	"errors"
	"os"
	"syscall"
)

var errWindowsOnly = errors.New("μόνο στα Windows")

// ListDisks lists physical disks (Windows only).
func ListDisks() ([]Disk, error) { return nil, errWindowsOnly }

// WipeDisk overwrites a whole physical disk (Windows only).
func WipeDisk(ctx context.Context, want Disk, m WipeMethod, prog Progress) error {
	return errWindowsOnly
}

// ownedByMe: the folder belongs to the current user.
func ownedByMe(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

func runSystemTool(context.Context, string, ...string) error { return errWindowsOnly }

func setClearPageFile() error { return errWindowsOnly }
