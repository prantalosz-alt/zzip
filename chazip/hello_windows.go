package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"unsafe"

	"chazip/core"

	"golang.org/x/sys/windows"
)

// Windows Hello through CNG: an RSA-2048 key in the «Microsoft Passport Key Storage
// Provider». The private key never leaves the TPM / Hello container; decrypting with it
// shows the Hello prompt and counts wrong PINs in hardware.

var (
	modNcrypt                     = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProvider = modNcrypt.NewProc("NCryptOpenStorageProvider")
	procNCryptCreatePersistedKey  = modNcrypt.NewProc("NCryptCreatePersistedKey")
	procNCryptOpenKey             = modNcrypt.NewProc("NCryptOpenKey")
	procNCryptSetProperty         = modNcrypt.NewProc("NCryptSetProperty")
	procNCryptFinalizeKey         = modNcrypt.NewProc("NCryptFinalizeKey")
	procNCryptExportKey           = modNcrypt.NewProc("NCryptExportKey")
	procNCryptDecrypt             = modNcrypt.NewProc("NCryptDecrypt")
	procNCryptDeleteKey           = modNcrypt.NewProc("NCryptDeleteKey")
	procNCryptFreeObject          = modNcrypt.NewProc("NCryptFreeObject")
)

const (
	helloProvider         = "Microsoft Passport Key Storage Provider"
	ncryptOverwriteKey    = 0x00000080
	ncryptAllowDecrypt    = 0x00000001
	ncryptPadOAEP         = 0x00000004
	nteUserCancelled      = 0x80090036
	nteBadKeyset          = 0x80090016
	nteNotFound           = 0x80090011
	helloSettingOn        = "HelloUnlock"
	helloSettingBlob      = "HelloBlob"
	helloSettingPublicKey = "HelloPub"
)

// The sentinels' texts are catalogue keys; errText translates them when shown.
const (
	helloUnavailableMsg = "Το Windows Hello δεν είναι διαθέσιμο σε αυτόν τον υπολογιστή ή δεν έχει ρυθμιστεί (Ρυθμίσεις των Windows → Λογαριασμοί → Επιλογές σύνδεσης)"
	helloCancelledMsg   = "Το Windows Hello ακυρώθηκε"
	helloKeyGoneMsg     = "Το κλειδί του Windows Hello δεν υπάρχει πια (π.χ. άλλαξε το PIN ή ο υπολογιστής). Γράψε τον κωδικό σου· μετά ενεργοποίησε ξανά το Windows Hello στις Ρυθμίσεις."
)

var (
	errHelloUnavailable = errors.New(helloUnavailableMsg)
	errHelloCancelled   = errors.New(helloCancelledMsg)
	errHelloKeyGone     = errors.New(helloKeyGoneMsg)
)

type ncryptStatus uint32

func (s ncryptStatus) err(op string) error {
	switch uint32(s) {
	case 0:
		return nil
	case nteUserCancelled:
		return errHelloCancelled
	case nteBadKeyset, nteNotFound:
		return errHelloKeyGone
	}
	return fmt.Errorf("%s: 0x%08X", op, uint32(s))
}

func ncryptCall(p *windows.LazyProc, args ...uintptr) ncryptStatus {
	r, _, _ := p.Call(args...)
	return ncryptStatus(uint32(r))
}

func wstr(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

// helloKeyName: «<user SID>//<domain>/<subdomain>/<name>», the form the Passport
// provider requires; one key per Windows account.
func helloKeyName() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String() + "//Zzip/Zzip/SessionUnlock", nil
}

func helloOpenProvider() (uintptr, error) {
	if modNcrypt.Load() != nil || procNCryptOpenStorageProvider.Find() != nil {
		return 0, errHelloUnavailable
	}
	var prov uintptr
	if s := ncryptCall(procNCryptOpenStorageProvider, uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(wstr(helloProvider))), 0); s != 0 {
		return 0, errHelloUnavailable
	}
	return prov, nil
}

func ncryptFree(h uintptr) {
	if h != 0 {
		procNCryptFreeObject.Call(h)
	}
}

func ncryptSetBytes(h uintptr, name string, b []byte) ncryptStatus {
	return ncryptCall(procNCryptSetProperty, h, uintptr(unsafe.Pointer(wstr(name))),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
}

func ncryptSetDword(h uintptr, name string, v uint32) ncryptStatus {
	return ncryptCall(procNCryptSetProperty, h, uintptr(unsafe.Pointer(wstr(name))),
		uintptr(unsafe.Pointer(&v)), 4, 0)
}

// helloPrompt sets the window the Hello prompt belongs to and the text it shows.
func helloPrompt(key uintptr, hwnd windows.HWND, why string) {
	h := uintptr(hwnd)
	ncryptSetBytes(key, "HWND Handle", unsafe.Slice((*byte)(unsafe.Pointer(&h)), unsafe.Sizeof(h)))
	u, _ := windows.UTF16FromString(why)
	ncryptSetBytes(key, "Use Context", unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2))
}

// helloCreateKey makes (or replaces) the account's key; Windows asks for Hello once.
// Returns the RSAPUBLICBLOB of the new key.
func helloCreateKey(hwnd windows.HWND) ([]byte, error) {
	name, err := helloKeyName()
	if err != nil {
		return nil, err
	}
	prov, err := helloOpenProvider()
	if err != nil {
		return nil, err
	}
	defer ncryptFree(prov)
	var key uintptr
	if s := ncryptCall(procNCryptCreatePersistedKey, prov, uintptr(unsafe.Pointer(&key)),
		uintptr(unsafe.Pointer(wstr("RSA"))), uintptr(unsafe.Pointer(wstr(name))), 0, ncryptOverwriteKey); s != 0 {
		if err := s.err("create"); errors.Is(err, errHelloCancelled) {
			return nil, err
		}
		return nil, errHelloUnavailable
	}
	defer ncryptFree(key)
	if s := ncryptSetDword(key, "Length", 2048); s != 0 {
		return nil, s.err("length")
	}
	if s := ncryptSetDword(key, "Key Usage", ncryptAllowDecrypt); s != 0 {
		return nil, s.err("usage")
	}
	helloPrompt(key, hwnd, T("Zzip: ενεργοποίηση ξεκλειδώματος με Windows Hello"))
	if s := ncryptCall(procNCryptFinalizeKey, key, 0); s != 0 {
		return nil, s.err("finalize")
	}
	return helloExportPublic(key)
}

func helloExportPublic(key uintptr) ([]byte, error) {
	var n uint32
	if s := ncryptCall(procNCryptExportKey, key, 0, uintptr(unsafe.Pointer(wstr("RSAPUBLICBLOB"))), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0); s != 0 || n == 0 || n > 4096 {
		return nil, fmt.Errorf("export: 0x%08X", uint32(s))
	}
	b := make([]byte, n)
	if s := ncryptCall(procNCryptExportKey, key, 0, uintptr(unsafe.Pointer(wstr("RSAPUBLICBLOB"))), 0,
		uintptr(unsafe.Pointer(&b[0])), uintptr(n), uintptr(unsafe.Pointer(&n)), 0); s != 0 {
		return nil, s.err("export")
	}
	return b[:n], nil
}

// bcryptOAEPPaddingInfo is BCRYPT_OAEP_PADDING_INFO.
type bcryptOAEPPaddingInfo struct {
	alg     *uint16
	label   *byte
	cbLabel uint32
}

// helloUnwrap decrypts c with the account's key: this is the step that shows Hello.
func helloUnwrap(hwnd windows.HWND, c []byte) ([]byte, error) {
	name, err := helloKeyName()
	if err != nil {
		return nil, err
	}
	prov, err := helloOpenProvider()
	if err != nil {
		return nil, err
	}
	defer ncryptFree(prov)
	var key uintptr
	if s := ncryptCall(procNCryptOpenKey, prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(wstr(name))), 0, 0); s != 0 {
		return nil, errHelloKeyGone
	}
	defer ncryptFree(key)
	helloPrompt(key, hwnd, T("Zzip: ξεκλείδωμα της συνεδρίας"))
	pad := bcryptOAEPPaddingInfo{alg: wstr("SHA256")}
	out := make([]byte, 512)
	var n uint32
	if s := ncryptCall(procNCryptDecrypt, key, uintptr(unsafe.Pointer(&c[0])), uintptr(len(c)),
		uintptr(unsafe.Pointer(&pad)), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)),
		uintptr(unsafe.Pointer(&n)), ncryptPadOAEP); s != 0 {
		clear(out)
		return nil, s.err("decrypt")
	}
	k := append([]byte(nil), out[:n]...)
	clear(out)
	return k, nil
}

// helloDeleteKey removes the account's key (switching the option off).
func helloDeleteKey() {
	name, err := helloKeyName()
	if err != nil {
		return
	}
	prov, err := helloOpenProvider()
	if err != nil {
		return
	}
	defer ncryptFree(prov)
	var key uintptr
	if ncryptCall(procNCryptOpenKey, prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(wstr(name))), 0, 0) == 0 {
		ncryptCall(procNCryptDeleteKey, key, 0) // frees the handle too
	}
}

// ---------- the option ----------

func helloEnabled() bool {
	return settingOn(helloSettingOn, false) && getSetting(helloSettingBlob) != "" && getSetting(helloSettingPublicKey) != ""
}

// helloSessionPasswords copies the session's passwords (for sealing).
func (a *app) helloSessionPasswords() ([]string, error) {
	n := a.sessionLen()
	if n == 0 {
		return nil, errors.New(T("Ξεκίνα πρώτα μια συνεδρία με τον κωδικό σου· μετά ενεργοποίησε το Windows Hello."))
	}
	pws := make([]string, 0, n)
	for i := 0; i < n; i++ {
		p, err := a.sess.kr.Copy(i)
		if err != nil {
			return nil, err
		}
		pws = append(pws, p)
	}
	return pws, nil
}

// helloRestoring is true while helloStartSession adds the sealed passwords back (UI
// thread only): the blob already holds them all, so nothing is resealed half-way.
var helloRestoring bool

// helloCurrentPublic reads the public key from the key in the TPM itself (no prompt).
// The copy in the settings is never trusted for sealing: a program running as the user
// could swap it for its own key and receive the passwords at the next reseal.
func helloCurrentPublic() ([]byte, error) {
	name, err := helloKeyName()
	if err != nil {
		return nil, err
	}
	prov, err := helloOpenProvider()
	if err != nil {
		return nil, err
	}
	defer ncryptFree(prov)
	var key uintptr
	if s := ncryptCall(procNCryptOpenKey, prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(wstr(name))), 0, 0); s != 0 {
		return nil, errHelloKeyGone
	}
	defer ncryptFree(key)
	return helloExportPublic(key)
}

// helloReseal seals the current session passwords to the TPM key. No prompt.
func (a *app) helloReseal() error {
	if helloRestoring {
		return nil
	}
	pubBlob, err := helloCurrentPublic()
	if err != nil {
		return err
	}
	pub, err := parseRSAPublicBlob(pubBlob)
	if err != nil {
		return err
	}
	pws, err := a.helloSessionPasswords()
	if err != nil {
		return err
	}
	blob, err := helloSeal(pub, pws)
	if err != nil {
		return err
	}
	setSetting(helloSettingBlob, base64.StdEncoding.EncodeToString(blob))
	return nil
}

// helloEnable creates the key (Hello asks once) and seals the session's passwords.
// The option is on only when everything succeeded; any failure leaves it off.
func (a *app) helloEnable() {
	if _, err := a.helloSessionPasswords(); err != nil {
		a.warn(errText(err))
		return
	}
	hwnd := windows.HWND(a.mw.Handle())
	a.runThen(T("Ενεργοποίηση Windows Hello…"), func(ctx context.Context, _ core.Progress) (string, error) {
		pub, err := helloCreateKey(hwnd)
		if err != nil {
			return "", err
		}
		if _, err := parseRSAPublicBlob(pub); err != nil {
			helloDeleteKey()
			return "", err
		}
		setSetting(helloSettingPublicKey, base64.StdEncoding.EncodeToString(pub))
		return T("Το Windows Hello είναι έτοιμο: την επόμενη φορά ξεκίνα τη συνεδρία με PIN ή δαχτυλικό."), nil
	}, func() {
		if err := a.helloReseal(); err != nil {
			a.helloDisable()
			a.warn(errText(err))
			return
		}
		boolSetting(helloSettingOn, true)
	})
}

// helloDisable removes the key and the sealed passwords.
func (a *app) helloDisable() {
	helloDeleteKey()
	setSetting(helloSettingBlob, "")
	setSetting(helloSettingPublicKey, "")
	boolSetting(helloSettingOn, false)
}

// helloStartSession opens the sealed passwords (Hello asks) and starts the session.
func (a *app) helloStartSession() {
	blob, err := base64.StdEncoding.DecodeString(getSetting(helloSettingBlob))
	if err != nil {
		a.warn(errText(errHelloBlob))
		return
	}
	hwnd := windows.HWND(a.mw.Handle())
	var pws []string
	a.runThen(T("Windows Hello…"), func(ctx context.Context, _ core.Progress) (string, error) {
		pws, err = helloOpen(blob, func(c []byte) ([]byte, error) { return helloUnwrap(hwnd, c) })
		if err != nil {
			return "", err
		}
		return quietPrefix, nil // the status line says it after the passwords are added
	}, func() {
		helloRestoring = true
		defer func() { helloRestoring = false }()
		for i := range pws {
			if _, err := a.sessionAdd(pws[i]); err != nil {
				a.warn(errText(err))
				break
			}
		}
		clear(pws)
		if a.sessionActive() {
			a.setStatus(Tf("🔓 Συνεδρία ενεργή με Windows Hello (%s).", Tn(a.sessionLen(), "%d κωδικός", "%d κωδικοί")))
		}
	})
}
