package main

import (
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Before Zzip hands a decrypted browser profile to a program, it checks that the
// program is really that browser: a valid Windows code signature (Authenticode) whose
// SIGNER is the browser's publisher. A fake brave.exe dropped in a per-user folder, or
// a registry setting pointing elsewhere, is refused.

var (
	crypt32            = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetPar = crypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose  = crypt32.NewProc("CryptMsgClose")
)

var browserPublishers = map[string][]string{
	"chrome": {"Google LLC"},
	"edge":   {"Microsoft Corporation"},
	"brave":  {"Brave Software, Inc."},
}

var errNotGenuine = errors.New("το πρόγραμμα δεν έχει έγκυρη ψηφιακή υπογραφή του κατασκευαστή του browser")

// verifyPublisher returns nil only if path carries a valid Authenticode signature made
// by one of the expected publishers.
func verifyPublisher(path string, publishers []string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// 1) the signature and its certificate chain are valid
	fi := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := &windows.WinTrustData{
		Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		StateAction: windows.WTD_STATEACTION_VERIFY, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(fi),
		ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if verr != nil {
		return errNotGenuine
	}
	// 2) the certificate that actually SIGNED it belongs to the publisher
	var enc, ctype, ftype uint32
	var store, msg windows.Handle
	if err := windows.CryptQueryObject(windows.CERT_QUERY_OBJECT_FILE, unsafe.Pointer(p),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, windows.CERT_QUERY_FORMAT_FLAG_BINARY, 0,
		&enc, &ctype, &ftype, &store, &msg, nil); err != nil {
		return errNotGenuine
	}
	defer windows.CertCloseStore(store, 0)
	defer procCryptMsgClose.Call(uintptr(msg))
	const cmsgSignerInfoParam = 6
	var size uint32
	if r, _, _ := procCryptMsgGetPar.Call(uintptr(msg), cmsgSignerInfoParam, 0, 0, uintptr(unsafe.Pointer(&size))); r == 0 || size == 0 {
		return errNotGenuine
	}
	buf := make([]byte, size)
	if r, _, _ := procCryptMsgGetPar.Call(uintptr(msg), cmsgSignerInfoParam, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return errNotGenuine
	}
	// CMSG_SIGNER_INFO starts with: DWORD version; CERT_NAME_BLOB Issuer; CRYPT_INTEGER_BLOB SerialNumber
	type signerInfoHead struct {
		Version uint32
		Issuer  windows.CertNameBlob
		Serial  windows.CryptIntegerBlob
	}
	si := (*signerInfoHead)(unsafe.Pointer(&buf[0]))
	var ci windows.CertInfo
	ci.Issuer = si.Issuer
	ci.SerialNumber = si.Serial
	cert, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, 0,
		windows.CERT_FIND_SUBJECT_CERT, unsafe.Pointer(&ci), nil)
	if err != nil || cert == nil {
		return errNotGenuine
	}
	defer windows.CertFreeCertificateContext(cert)
	name := make([]uint16, 256)
	n := windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &name[0], uint32(len(name)))
	if n <= 1 {
		return errNotGenuine
	}
	signer := windows.UTF16ToString(name[:n])
	for _, want := range publishers {
		if strings.EqualFold(strings.TrimSpace(signer), want) {
			return nil
		}
	}
	return errors.New("το πρόγραμμα είναι υπογεγραμμένο από «" + signer + "», όχι από τον κατασκευαστή του browser")
}
