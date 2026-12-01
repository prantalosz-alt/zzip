package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Per-user file association (HKCU\Software\Classes): no administrator rights needed.
// What is written: assocPlan (assocplan.go).

func exePath() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p
}

func getValue(path, name string) (string, bool) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\`+path, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	return v, err == nil
}

func getDefault(path string) string {
	v, _ := getValue(path, "")
	return v
}

func setValue(path, name, value string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}

func setDefault(path, value string) error { return setValue(path, "", value) }

// associationOK reports whether .zzip already opens with this exe, with the current
// type name, icon and tip (an older version's registration is renewed).
func associationOK() bool {
	exe := exePath()
	if exe == "" {
		return false
	}
	for _, v := range assocPlan(exe) {
		if got, ok := getValue(v.Key, v.Name); !ok || !strings.EqualFold(got, v.Value) {
			return false
		}
	}
	return true
}

// registerAssociation makes double-clicking .zzip open this exe and gives .zzip files
// their own padlock icon, type name «Κλειδωμένο αρχείο Zzip» and tip.
// It returns changed=true when something was written.
func registerAssociation() (changed bool, err error) {
	if associationOK() {
		return false, nil
	}
	exe := exePath()
	if exe == "" {
		return false, errors.New(T("δεν βρέθηκε η διαδρομή του Zzip.exe"))
	}
	for _, v := range assocPlan(exe) {
		if err := setValue(v.Key, v.Name, v.Value); err != nil {
			return false, err
		}
	}
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+ext+`\OpenWithProgids`, registry.SET_VALUE); err == nil {
		k.SetBinaryValue(progID, nil)
		k.Close()
	}
	notifyShell() // Explorer reloads the icon and the type name at once
	return true, nil
}

// unregisterAssociation removes what registerAssociation wrote (run: Zzip.exe --unregister).
func unregisterAssociation() {
	for _, p := range assocKeys {
		registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+p)
	}
	// remove only our own entry from OpenWithProgids, never other apps'
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\`+ext+`\OpenWithProgids`, registry.SET_VALUE|registry.QUERY_VALUE); err == nil {
		k.DeleteValue(progID)
		names, _ := k.ReadValueNames(0)
		k.Close()
		if len(names) == 0 {
			registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+ext+`\OpenWithProgids`)
		}
	}
	if getDefault(ext) == progID {
		if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\`+ext, registry.SET_VALUE); err == nil {
			k.DeleteValue("")
			k.Close()
		}
		registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+ext) // only succeeds if now empty
	}
	setSetting("Assoc", "no")
	notifyShell()
}

// reregisterAfterUpdate renews, without a window, what the user turned on before: the
// .zzip association (new icon, type name and tip) and the right-click entries. Run by
// the installer (--register-quiet) and by every start (the exe may have moved or an
// older version wrote older values). Nothing is turned on that the user turned off.
func reregisterAfterUpdate() {
	if !mayRegister(nil, "") { // only the installed Zzip (or a portable copy the user confirmed)
		return
	}
	if getSetting("Assoc") == "yes" {
		registerAssociation()
	}
	if getSetting("FirstRun") != "" && settingOn("ContextMenu", true) && !contextMenuOK() {
		registerContextMenu()
	}
}

// notifyShell tells Explorer to reload file associations and icons.
func notifyShell() {
	const shcneAssocChanged = 0x08000000
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("SHChangeNotify")
	proc.Call(shcneAssocChanged, 0, 0, 0)
}

// Settings kept in HKCU\Software\Zzip.
func getSetting(name string) string {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Zzip`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue(name)
	return v
}

func setSetting(name, value string) {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Zzip`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	k.SetStringValue(name, value)
}

// ---------- right-click «Κλείδωμα με Zzip» on files and folders ----------

var ctxMenuKeys = []string{`*\shell\Zzip`, `Directory\shell\Zzip`}

func contextMenuOK() bool {
	exe := exePath()
	return strings.EqualFold(getDefault(`*\shell\Zzip\command`), `"`+exe+`" --add "%1"`) &&
		strings.EqualFold(getDefault(shredMenuKeys[0]+`\command`), `"`+exe+`" --shred "%1"`) &&
		strings.EqualFold(getDefault(shredMenuKeys[2]+`\command`), `"`+exe+`" --shred "%1"`)
}

// shredMenuKeys: «Οριστική διαγραφή (Zzip)», registered and removed with «Κλείδωμα με Zzip».
// The "*" verb of a shortcut gets the shortcut's TARGET; the lnkfile verb (same verb
// name, so Explorer shows one entry and the more specific class wins) gets the .lnk
// itself, which is then destroyed as a file and never followed.
var shredMenuKeys = []string{`*\shell\ZzipShred`, `Directory\shell\ZzipShred`, `lnkfile\shell\ZzipShred`}

func registerContextMenu() error {
	exe := exePath()
	for _, base := range ctxMenuKeys {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+base, registry.SET_VALUE)
		if err != nil {
			return err
		}
		k.SetStringValue("", T("Κλείδωμα με Zzip"))
		k.SetStringValue("Icon", `"`+exe+`",0`)
		k.SetStringValue("MultiSelectModel", "Player") // allow selecting many files at once
		k.Close()
		if err := setDefault(base+`\command`, `"`+exe+`" --add "%1"`); err != nil {
			return err
		}
	}
	for _, base := range shredMenuKeys {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+base, registry.SET_VALUE)
		if err != nil {
			return err
		}
		k.SetStringValue("", T("Οριστική διαγραφή (Zzip)"))
		k.SetStringValue("Icon", `"`+exe+`",0`)
		k.SetStringValue("MultiSelectModel", "Player")
		k.Close()
		if err := setDefault(base+`\command`, `"`+exe+`" --shred "%1"`); err != nil {
			return err
		}
	}
	notifyShell()
	return nil
}

func unregisterContextMenu() {
	for _, base := range append(append([]string{}, ctxMenuKeys...), shredMenuKeys...) {
		registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+base+`\command`)
		registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+base)
	}
	notifyShell()
}
