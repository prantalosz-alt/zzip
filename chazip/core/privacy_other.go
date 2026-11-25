//go:build !windows

package core

import "syscall"

// privacyFactsOf: outside Windows only the file system is known.
func privacyFactsOf(vol string) privacyFacts {
	f := unknownFacts()
	var st syscall.Statfs_t
	if syscall.Statfs(vol, &st) == nil {
		switch uint32(st.Type) {
		case 0xEF53:
			f.fs = "ext4"
		case 0x4d44:
			f.fs = "vfat"
		case 0x2011BAB0:
			f.fs = "exFAT"
		case 0x65735546:
			f.fs = "fuse"
		}
	}
	return f
}
