//go:build !windows

package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// fileIdentity: device + inode, and the path the kernel resolves the descriptor to.
// Unreadable identity: errNoIdentity.
func fileIdentity(f *os.File) (id, final string, err error) {
	st, err := f.Stat()
	if err != nil {
		return "", "", fmt.Errorf("%w (%v)", errNoIdentity, err)
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return "", "", errNoIdentity
	}
	id = fmt.Sprintf("%x:%x", uint64(s.Dev), uint64(s.Ino))
	final, err = os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return "", "", fmt.Errorf("%w (%v)", errNoIdentity, err)
	}
	return id, final, nil
}

// realDir is the real path of a folder, every link on the way (itself included)
// resolved. There is no NT form here.
func realDir(dir string) (realRoot, error) {
	r, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return realRoot{}, err
	}
	return realRoot{dos: r}, nil
}

// isNTPath: there are no NT paths here.
func isNTPath(string) bool { return false }

func isSharingViolation(error) bool { return false }
