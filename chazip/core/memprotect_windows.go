package core

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modCrypt32               = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectMemory   = modCrypt32.NewProc("CryptProtectMemory")
	procCryptUnprotectMemory = modCrypt32.NewProc("CryptUnprotectMemory")
)

const cryptProtectMemorySameProcess = 0x00

// secureAlloc reserves n bytes outside the Go heap and locks them in RAM, so they are
// never written to the page file (locked is false if Windows refused the lock).
func secureAlloc(n int) (mem []byte, locked bool, free func(), err error) {
	addr, err := windows.VirtualAlloc(0, uintptr(n), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, false, nil, err
	}
	locked = windows.VirtualLock(addr, uintptr(n)) == nil
	// memory from VirtualAlloc is never moved or collected by Go: reading the address
	// as a pointer is safe (written this way so vet sees no uintptr arithmetic)
	mem = unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&addr))), n)
	free = func() {
		clear(mem)
		if locked {
			windows.VirtualUnlock(addr, uintptr(n))
		}
		windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
	}
	return mem, locked, free, nil
}

// memSeal encrypts b in place with a key only this process can use (CryptProtectMemory,
// same process). len(b) must be a multiple of 16. The tweak is not needed on Windows.
func memSeal(b []byte, _ uint64) error { return cryptMem(procCryptProtectMemory, b) }

func memUnseal(b []byte, _ uint64) error { return cryptMem(procCryptUnprotectMemory, b) }

func cryptMem(p *windows.LazyProc, b []byte) error {
	if len(b) == 0 || len(b)%16 != 0 {
		return errors.New("memory seal: size must be a multiple of 16")
	}
	if r, _, e := p.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), cryptProtectMemorySameProcess); r == 0 {
		return e
	}
	return nil
}
