package main

// The plaintext folders of the locked browser (live profile and work/) get the same
// protection as the folders of unlocked copies (prepareOpenRoot): an access list only
// for this Windows user, never indexed by Windows Search, EFS where Windows has it.

import (
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"chazip/core"

	"golang.org/x/sys/windows"
)

func init() { chromeProtectDir = chromeProtectDirWin }

func chromeProtectDirWin(dir string) {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || linkOrJunction(st.Mode()) {
		return // never put an access list on (or through) a link
	}
	core.MakePrivate(dir) // protected DACL, inherited by everything inside
	// EFS on the folder: everything written in it from now on is encrypted
	if p, err := windows.UTF16PtrFromString(dir); err == nil {
		procEncryptFileW.Call(uintptr(unsafe.Pointer(p)))
	}
	// not-indexed on the folder and on what is already inside (NTFS does not pass this
	// attribute to new files, so it is applied again on every unlock)
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if linkOrJunction(d.Type()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		setFileAttrs(p, windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
		return nil
	})
}
