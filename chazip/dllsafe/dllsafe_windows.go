// Package dllsafe restricts DLL loading to System32 before any other package loads
// a DLL, so a planted DLL next to a portable Zzip.exe (e.g. in Downloads) is ignored.
//
// Init order (Go >= 1.21, spec "Package initialization"): packages are initialized one
// at a time, each time the first package IN IMPORT-PATH ORDER whose imports are all
// initialized. A package can therefore run its init only after all its imports, and
// a ready package waits only for ready packages that sort before it. This package
// imports nothing but syscall, so it becomes ready the moment syscall is initialized,
// and "chazip/dllsafe" sorts before every package that could load a DLL after that
// point (github.com/..., golang.org/x/..., internal/..., os, ...): it runs right after
// syscall, before golang.org/x/sys/windows, github.com/lxn/win and chazip/core
// (chazip/core sorts first but is not ready: it imports os, net, x/sys/windows...).
// Do NOT add imports here (dllsafe_test.go checks it): every import delays this init.
package dllsafe

import "syscall"

func init() {
	const loadLibrarySearchSystem32 = 0x00000800
	// kernel32.dll is registered by package syscall as a system DLL (sysdll.Add),
	// so LazyDLL loads it from System32 only; it is a KnownDLL and already mapped.
	p := syscall.NewLazyDLL("kernel32.dll").NewProc("SetDefaultDllDirectories")
	if p.Find() != nil {
		return // Windows 7 without KB2533623: nothing to call
	}
	p.Call(loadLibrarySearchSystem32)
}
