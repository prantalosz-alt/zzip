package main

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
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

// browserPublishers and browserIdentities are in trust.go.

// msgNotGenuine is the text of errNotGenuine. A package-level error cannot call T (the
// catalogue is not registered yet, and the language is chosen later), so the Greek stays
// the error's text and errText translates it where it is shown.
const msgNotGenuine = "το πρόγραμμα δεν έχει έγκυρη ψηφιακή υπογραφή του κατασκευαστή του browser"

var errNotGenuine = errors.New(msgNotGenuine)

// verifyPublisher returns nil only if path carries a valid Authenticode signature made
// by one of the expected publishers.
func verifyPublisher(path string, publishers []string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// 1) the signature and its certificate chain are valid. Revocation is checked too, but
	// only from the local cache (WTD_CACHE_ONLY_URL_RETRIEVAL: never the network, so no
	// wait on an offline PC). A revoked certificate is refused; «could not check» (offline,
	// nothing cached) falls back to the check without revocation (revocationVerdict).
	switch revocationVerdict(winTrust(p, true)) {
	case revocationOK:
	case revocationUnknown:
		if winTrust(p, false) != 0 {
			return errNotGenuine
		}
	default:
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
			// 3) for a browser: it is the browser itself, not another program of the same
			// publisher (an updater, a tool) under the browser's name. VERSIONINFO is
			// inside the signed image, so it cannot be changed without breaking step 1.
			if id := browserForPublishers(publishers); id != "" {
				orig, prod := versionStrings(path)
				if !browserVersionOK(id, orig, prod) {
					return errNotGenuine
				}
			}
			return nil
		}
	}
	return errors.New(Tf("το πρόγραμμα είναι υπογεγραμμένο από «%s», όχι από τον κατασκευαστή του browser", signer))
}

// winTrust runs WinVerifyTrust on path and returns its HRESULT (0 = trusted). With
// revoke, the whole chain's revocation is checked from the local cache only.
func winTrust(p *uint16, revoke bool) uint32 {
	fi := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := &windows.WinTrustData{
		Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		StateAction: windows.WTD_STATEACTION_VERIFY, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(fi),
		ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	if revoke {
		data.RevocationChecks = windows.WTD_REVOKE_WHOLECHAIN
		data.ProvFlags |= windows.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if verr == nil {
		return 0
	}
	var en syscall.Errno
	if errors.As(verr, &en) && en != 0 {
		return uint32(en)
	}
	return 0x80004005 // E_FAIL
}

// versionStrings reads OriginalFilename and ProductName from path's VERSIONINFO, in the
// first language that has them ("" if missing).
func versionStrings(path string) (original, product string) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return "", ""
	}
	buf := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])) != nil {
		return "", ""
	}
	var langs []string
	var tr *uint16
	var n uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &n) == nil && tr != nil {
		pairs := unsafe.Slice(tr, n/2)
		for i := 0; i+1 < len(pairs); i += 2 {
			langs = append(langs, fmt.Sprintf("%04x%04x", pairs[i], pairs[i+1]))
		}
	}
	langs = append(langs, "040904b0", "040904e4", "000004b0")
	get := func(lang, key string) string {
		var s *uint16
		var l uint32
		if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\StringFileInfo\`+lang+`\`+key, unsafe.Pointer(&s), &l) != nil || s == nil || l == 0 {
			return ""
		}
		return windows.UTF16PtrToString(s)
	}
	for _, l := range langs {
		if o, p := get(l, "OriginalFilename"), get(l, "ProductName"); o != "" || p != "" {
			return o, p
		}
	}
	return "", ""
}
