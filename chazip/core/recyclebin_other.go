//go:build !windows

package core

import "os"

// defaultRecycleDirs: the Recycle Bin exists only on Windows (tests set recycleDirsFn).
func defaultRecycleDirs() []string { return nil }

// RecycleBinChanged: Windows only.
func RecycleBinChanged([]string) {}

// renameCheckFirst is a rename that refuses an existing target (checked just before:
// only for systems without an atomic no-replace rename; never used on Windows).
func renameCheckFirst(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: os.ErrExist}
	}
	return os.Rename(from, to)
}
