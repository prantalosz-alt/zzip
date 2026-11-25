//go:build windows

package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// makePrivate gives a folder an access list of its own: only the current user (and the
// system) can open it and everything created inside it, whatever the parent allows
// (e.g. C:\ lets every user of the PC read new folders). Best effort: FAT/exFAT sticks
// and network shares have no access lists.
func makePrivate(dir string) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + tu.User.Sid.String() + ")(A;OICI;FA;;;SY)")
	if err != nil {
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return
	}
	windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// MakePrivate is makePrivate for the app (e.g. the folder of the password vault).
func MakePrivate(dir string) { makePrivate(dir) }

func privateSD() (*windows.SECURITY_DESCRIPTOR, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + tu.User.Sid.String() + ")(A;OICI;FA;;;SY)")
}

// mkdirTempPrivate creates a new folder that is private FROM THE START (the access list
// is part of the create call), so nobody can slip in between creating and protecting it.
func mkdirTempPrivate(dir, prefix string) (string, error) {
	sd, err := privateSD()
	if err != nil {
		return os.MkdirTemp(dir, prefix)
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	for i := 0; i < 20; i++ {
		b := make([]byte, 8)
		rand.Read(b)
		path := filepath.Join(dir, prefix+hex.EncodeToString(b))
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return "", err
		}
		err = windows.CreateDirectory(p, sa)
		if err == nil {
			return path, nil
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return "", err
		}
	}
	return "", errors.New("δεν δημιουργήθηκε προσωρινός φάκελος")
}
