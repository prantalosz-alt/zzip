//go:build unix

package core

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// runDir is the helper's open run folder.
type runDir struct {
	fd      int
	lastLen int
}

func hardenHelper() {}

// openRunDirHandle opens the folder itself (O_NOFOLLOW) and checks, by the open
// descriptor, that it is a folder owned by this user.
func openRunDirHandle(dir string) (*runDir, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Getuid() {
		unix.Close(fd)
		return nil, errRunFileUnsafe
	}
	return &runDir{fd: fd}, nil
}

func relNameOK(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `\/`)
}

// writeFile writes b over the start of name (created if missing) and cuts it there;
// it refuses a link, a folder and a file with other names.
func (r *runDir) writeFile(name string, b []byte) error {
	if !relNameOK(name) {
		return errRunFileUnsafe
	}
	fd, err := unix.Openat(r.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0o600)
	if err != nil {
		if err == unix.ELOOP {
			return errRunFileUnsafe
		}
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Nlink) != 1 {
		return errRunFileUnsafe
	}
	for off := 0; off < len(b); {
		n, err := unix.Pwrite(fd, b[off:], int64(off))
		if err != nil {
			return err
		}
		off += n
	}
	return unix.Ftruncate(fd, int64(len(b)))
}

// exists: name is in the run folder (a link counts too; it is never followed).
func (r *runDir) exists(name string) bool {
	if !relNameOK(name) {
		return false
	}
	var st unix.Stat_t
	return unix.Fstatat(r.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil
}

func (r *runDir) Close() {
	if r.fd >= 0 {
		unix.Close(r.fd)
		r.fd = -1
	}
}
