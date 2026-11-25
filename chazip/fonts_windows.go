package main

// Zzip ships its own typeface, Inter (SIL Open Font License, with Greek), so the
// app looks the same on every PC. The fonts are loaded privately for this process.

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fontRegular  = "Inter"
	fontSemibold = "Inter SemiBold"
)

var procAddFontMem = windows.NewLazySystemDLL("gdi32.dll").NewProc("AddFontMemResourceEx")

func init() {
	for _, f := range [][]byte{interRegular, interSemiBold} {
		var n uint32
		procAddFontMem.Call(uintptr(unsafe.Pointer(&f[0])), uintptr(len(f)), 0, uintptr(unsafe.Pointer(&n)))
	}
}
