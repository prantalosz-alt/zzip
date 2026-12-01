package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows/registry"
)

// Everything Zzip registers in Windows (the Run key, the .zzip association, the
// right-click verbs, the Recycle Bin verb, the http/https handler, the browsers' native
// host) runs the exe it names, later and without asking. So it names only the
// installed Zzip.exe (installedExe, the rule of schedInstalledExe): a portable copy in
// Downloads, on a USB stick or in a shared folder is registered only after the user
// confirms it (mayRegister), and registrations whose exe is gone are removed at start
// (cleanStaleRegistrations).

// The two error texts of installedExe. They stay Greek here, like core's: the error
// travels, and errText translates it where it is shown.
const (
	notInstalledMsg = "Ο προγραμματισμός με τον Χρονοπρογραμματιστή των Windows χρειάζεται το εγκατεστημένο Zzip (με το πρόγραμμα εγκατάστασης)."
	otherCopyMsg    = "Τρέχει άλλο αντίγραφο του Zzip από το εγκατεστημένο. Άνοιξε το εγκατεστημένο Zzip (μενού Έναρξη) και ξαναδοκίμασε."
)

// installedExe is the installed Zzip.exe (InstallDir, written by the installer), and
// only when this process is it.
func installedExe() (string, error) {
	dir := getSetting("InstallDir")
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errors.New(notInstalledMsg)
	}
	want := filepath.Join(filepath.Clean(dir), "Zzip.exe")
	if r, err := filepath.EvalSymlinks(want); err == nil {
		want = r
	}
	fi, err := os.Lstat(want)
	if err != nil || !fi.Mode().IsRegular() {
		return "", errors.New(notInstalledMsg)
	}
	if exe := exePath(); !strings.EqualFold(filepath.Clean(exe), filepath.Clean(want)) {
		return "", errors.New(otherCopyMsg)
	}
	return want, nil
}

// portableRegSetting keeps the path of the portable copy the user agreed to register.
const portableRegSetting = "PortableRegistered"

// portableRegWarn is what mayRegister asks before it registers a portable copy. One
// literal, so it is one catalogue key: %s is the exe, %[2]s the registration asked for.
const portableRegWarn = `Αυτό δεν είναι το εγκατεστημένο Zzip: τρέχει από
%s

Το «%s» θα έδειχνε σε αυτό ακριβώς το αρχείο και τα Windows θα το ξεκινούσαν αργότερα χωρίς να ρωτήσουν. Αν ο φάκελός του δεν είναι μόνο δικός σου (Λήψεις, USB, κοινόχρηστος φάκελος), όποιος αντικαταστήσει το αρχείο εκεί θα τρέχει ό,τι θέλει στο όνομά σου.

Καλύτερα: εγκατάστησε το Zzip και κάνε τη ρύθμιση από το εγκατεστημένο.

Να καταχωριστεί παρ' όλα αυτά αυτό το αντίγραφο;`

// mayRegister: this exe may be written into Windows' registrations. The installed
// Zzip always may; a portable copy only once the user said Yes for exactly this path
// (asked here when owner is not nil, «Όχι» by default; silent callers pass nil).
func mayRegister(owner walk.Form, what string) bool {
	if _, err := installedExe(); err == nil {
		return true
	}
	exe := exePath()
	if exe == "" {
		return false
	}
	if strings.EqualFold(getSetting(portableRegSetting), exe) {
		return true
	}
	if owner == nil {
		return false
	}
	msg := Tf(portableRegWarn, exe, what)
	if walk.MsgBox(owner, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return false
	}
	setSetting(portableRegSetting, exe)
	return true
}

// exeGone: a registered program path that no longer exists (an empty one counts as
// gone: Zzip never writes one).
func exeGone(p string) bool {
	if p == "" {
		return true
	}
	_, err := os.Stat(p)
	return errors.Is(err, os.ErrNotExist)
}

// cleanStaleRegistrations removes, at start, every registration of Zzip whose exe is
// gone (moved, deleted, a portable copy removed). The settings stay as they are, so
// the registration is written again for this exe if the user had it on and this exe
// may be registered (mayRegister).
func cleanStaleRegistrations() {
	if k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
		if v, _, err := k.GetStringValue("Zzip"); err == nil && exeGone(commandExe(v)) {
			k.DeleteValue("Zzip")
		}
		k.Close()
	}
	if v, ok := getValue(progID+`\shell\open\command`, ""); ok && exeGone(commandExe(v)) {
		keep := getSetting("Assoc")
		unregisterAssociation()
		setSetting("Assoc", keep)
	}
	for _, key := range append(append([]string{}, ctxMenuKeys...), shredMenuKeys...) {
		if v, ok := getValue(key+`\command`, ""); ok && exeGone(commandExe(v)) {
			unregisterContextMenu()
			break
		}
	}
	if v, ok := getValue(binVerbKey+`\command`, ""); ok && exeGone(commandExe(v)) {
		binMenuRemove()
	}
	for _, b := range browsers {
		progID, _, _ := chromeHandlerNames(b.id, b.name)
		if v, ok := getValue(progID+`\shell\open\command`, ""); ok && exeGone(commandExe(v)) {
			undoURLHandler(b)
		}
	}
	if b, err := os.ReadFile(nativeHostJSON()); err == nil {
		var m struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(b, &m) != nil || exeGone(m.Path) {
			unregisterNativeHost()
		}
	}
}

// chromeURLHandlerUpgrade rewrites, at start, an http/https handler that an earlier
// version registered for this exe in the old form ("%1" right after the browser id,
// where a crafted link could add switches) to the --single-argument form.
func chromeURLHandlerUpgrade() {
	exe := exePath()
	if exe == "" {
		return
	}
	for _, b := range browsers {
		progID, _, _ := chromeHandlerNames(b.id, b.name)
		key := progID + `\shell\open\command`
		if v, ok := getValue(key, ""); ok && strings.EqualFold(strings.TrimSpace(v), chromeURLCommandOld(exe, b.id)) {
			if setDefault(key, chromeURLCommand(exe, b.id)) == nil {
				shellAssocChanged()
			}
		}
	}
}
