package core

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// shredStreams overwrites and removes the file's user extended attributes (on NTFS
// mounted with ntfs-3g these are the named streams) with the passes of Method.
func shredStreams(f *os.File, _ string) {
	fd := int(f.Fd())
	buf := make([]byte, 64<<10)
	n, err := unix.Flistxattr(fd, buf)
	if err != nil || n <= 0 {
		return
	}
	for _, name := range strings.Split(string(buf[:n]), "\x00") {
		if !strings.HasPrefix(name, "user.") {
			continue
		}
		size, err := unix.Fgetxattr(fd, name, nil)
		if err == nil && size > 0 && size <= 1<<20 {
			v := make([]byte, size)
			for _, p := range Method.Passes() {
				newPassGen(p).fill(v, 0)
				if unix.Fsetxattr(fd, name, v, unix.XATTR_REPLACE) != nil {
					break
				}
				f.Sync()
			}
		}
		unix.Fremovexattr(fd, name)
	}
}
