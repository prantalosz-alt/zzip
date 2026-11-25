// Package dllsafe restricts DLL loading to System32 before any other package loads
// a DLL, so a planted DLL next to a portable Zzip.exe (e.g. in Downloads) is ignored.
// It must be imported first by package main.
package dllsafe

import "golang.org/x/sys/windows"

func init() {
	const loadLibrarySearchSystem32 = 0x00000800
	windows.SetDefaultDllDirectories(loadLibrarySearchSystem32)
}
