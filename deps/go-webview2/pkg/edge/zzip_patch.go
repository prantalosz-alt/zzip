//go:build windows
// +build windows

package edge

// ZZIP-PATCH: additions for Zzip (InPrivate controller, WM_QUIT re-post).
// Method numbers checked against the WebView2 SDK interface order
// (ICoreWebView2Environment10: CreateCoreWebView2ControllerOptions = 20,
// CreateCoreWebView2ControllerWithOptions = 21; ICoreWebView2ControllerOptions:
// put_IsInPrivateModeEnabled = 6).

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procPostQuitMessage = windows.NewLazySystemDLL("user32.dll").NewProc("PostQuitMessage")

var iidEnvironment10 = NewGUID("{ee0eb9df-6f12-46ce-b53f-3f47b9c928e0}")

type rawCom struct{ vtbl *[64]uintptr }

//go:uintptrescapes
func rawCall(o *rawCom, method int, args ...uintptr) uintptr {
	all := append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)
	r, _, _ := syscall.SyscallN(o.vtbl[method], all...)
	return r
}

func (e *Chromium) createInPrivateController(env *ICoreWebView2Environment) bool {
	var env10 *rawCom
	if hr := rawCall((*rawCom)(unsafe.Pointer(env)), 0, uintptr(unsafe.Pointer(iidEnvironment10)), uintptr(unsafe.Pointer(&env10))); hr != 0 || env10 == nil {
		return false
	}
	defer rawCall(env10, 2)
	var opts *rawCom
	if hr := rawCall(env10, 20, uintptr(unsafe.Pointer(&opts))); hr != 0 || opts == nil {
		return false
	}
	defer rawCall(opts, 2)
	if hr := rawCall(opts, 6, 1); hr != 0 { // put_IsInPrivateModeEnabled(TRUE)
		return false
	}
	hr := rawCall(env10, 21, e.hwnd, uintptr(unsafe.Pointer(opts)), uintptr(unsafe.Pointer(e.controllerCompleted)))
	return hr == 0
}
