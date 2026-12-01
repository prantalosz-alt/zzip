package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows/registry"
)

// Where new versions are published (public folder, Supabase Storage). Only latest.json
// and Zzip-<version>.exe are read from here; nothing is ever sent.
const updateBase = "https://jvdjxywtpztyvzovbssj.supabase.co/storage/v1/object/public/zzip-updates/"

const (
	updateFirstCheck = 45 * time.Second // after starting
	updateEvery      = 6 * time.Hour
)

// Settings of the update freshness (rollback protection and the "stale updates" status).
const (
	updSeenSetting  = "UpdateNewestDate" // newest manifest date accepted (YYYY-MM-DD)
	updFreshSetting = "UpdateLastFresh"  // when a manifest was last accepted (RFC 3339)
	updErrSetting   = "UpdateLastError"  // "stale" / "rollback" / "bad" / "" (last check)
)

// recordUpdateCheck remembers the result of a manifest check (any goroutine: only the
// registry is touched).
func recordUpdateCheck(m core.UpdateManifest, err error) {
	switch {
	case err == nil:
		setSetting(updSeenSetting, core.NewestManifestDate(getSetting(updSeenSetting), m, time.Now()))
		setSetting(updFreshSetting, time.Now().UTC().Format(time.RFC3339))
		setSetting(updErrSetting, "")
	case errors.Is(err, core.ErrStaleUpdate):
		setSetting(updErrSetting, "stale")
	case errors.Is(err, core.ErrUpdateRollback):
		setSetting(updErrSetting, "rollback")
	case errors.Is(err, core.ErrBadUpdate):
		setSetting(updErrSetting, "bad")
	} // network errors: only the age of the last fresh manifest counts
}

// updateStaleStatus is the "stale updates" status for the tray and the dashboard:
// stale is true when updates may be blocked; msg says why (Greek, "" when fine).
func updateStaleStatus() (stale bool, msg string) {
	if !settingOn("AutoUpdate", true) {
		return false, ""
	}
	fresh, _ := time.Parse(time.RFC3339, getSetting(updFreshSetting))
	var last error
	switch getSetting(updErrSetting) {
	case "stale":
		last = core.ErrStaleUpdate
	case "rollback":
		last = core.ErrUpdateRollback
	case "bad":
		last = core.ErrBadUpdate
	}
	h, msg := core.UpdateStatus(fresh, last, time.Now())
	return h == core.UpdateHealthStale, msg
}

// staleNotified: the tray already said this run that updates are stale.
var staleNotified bool

// notifyStaleUpdates shows the "stale updates" warning in the tray once per run (UI
// thread).
func notifyStaleUpdates(a *app) {
	stale, msg := updateStaleStatus()
	if !stale {
		staleNotified = false
		return
	}
	if !staleNotified && a.tray != nil {
		staleNotified = true
		a.tray.ShowInfo(appName, msg)
	}
}

// updateURL: the folder above. ZZIP_UPDATE_BASE may point to a test server on this PC
// only (http://127.0.0.1/…); it changes nothing about security either way, since only
// files signed with the developer's key are installed.
func updateURL() string {
	if b := os.Getenv("ZZIP_UPDATE_BASE"); (strings.HasPrefix(b, "http://127.0.0.1:") || strings.HasPrefix(b, "http://localhost:")) && strings.HasSuffix(b, "/") {
		return b
	}
	return updateBase
}

func updateDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "update")
}

// afterUpdateStartup: remove the previous exe left behind by an update and, if we were
// just updated, say so once.
func (a *app) afterUpdateStartup(justUpdated bool) {
	if exe := exePath(); exe != "" {
		os.Remove(exe + ".old")
		os.Remove(exe + ".new")
	}
	if justUpdated && a.tray != nil {
		a.tray.ShowInfo(appName, Tf("Το Zzip ενημερώθηκε στην έκδοση %s.", appVersion))
	}
	if v := getSetting("UpdatedTo"); v != "" && v == appVersion {
		setSetting("UpdatedTo", "")
		a.setStatus(Tf("Το Zzip ενημερώθηκε αυτόματα στην έκδοση %s. Δες τι άλλαξε στο «Σχετικά».", appVersion))
	}
}

// updateTick runs from the UI timer.
func (a *app) updateTick(t float64) {
	if a.updating || !settingOn("AutoUpdate", true) {
		return
	}
	if a.nextUpdateCheck == 0 {
		a.nextUpdateCheck = t + updateFirstCheck.Seconds()
		return
	}
	if t < a.nextUpdateCheck {
		return
	}
	a.nextUpdateCheck = t + updateEvery.Seconds()
	a.updating = true
	safeGoRecover("update", func() { a.mw.Synchronize(func() { a.updating = false }) }, func() { // a network/TLS library bug must never take Zzip down
		msg, installed, err := a.runUpdate(context.Background())
		a.mw.Synchronize(func() {
			a.updating = false
			dashUpdateResult(err)
			notifyStaleUpdates(a)
			if err != nil || !installed {
				return // quietly try again later (offline, server down…)
			}
			a.finishUpdate(msg)
		})
	})
}

// checkUpdateNow: the button in «Σχετικά».
func (a *app) checkUpdateNow() {
	if a.updating {
		a.setStatus(T("Ο έλεγχος για ενημέρωση τρέχει ήδη…"))
		return
	}
	a.updating = true
	a.setStatus(T("Έλεγχος για νέα έκδοση…"))
	safeGoRecover("update-now", func() {
		a.mw.Synchronize(func() {
			a.updating = false
			a.setStatus(T("Ο έλεγχος για ενημέρωση απέτυχε."))
		})
	}, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		msg, installed, err := a.runUpdate(ctx)
		a.mw.Synchronize(func() {
			a.updating = false
			dashUpdateResult(err)
			switch {
			case err != nil:
				a.setStatus("")
				walk.MsgBox(a.mw, appName, Tf("Δεν έγινε έλεγχος για ενημέρωση: %s", errText(err)), walk.MsgBoxIconWarning)
			case !installed:
				a.setStatus(Tf("Έχεις την πιο πρόσφατη έκδοση (%s).", appVersion))
			default:
				a.finishUpdate(msg)
			}
		})
	})
}

// runUpdate checks, downloads, verifies and puts the new exe in place. It never touches
// the running program: Windows lets a running exe be renamed, so the old one becomes
// Zzip.exe.old and the new one Zzip.exe, used from the next start.
func (a *app) runUpdate(ctx context.Context) (msg string, installed bool, err error) {
	m, newer, err := core.CheckUpdateWith(ctx, updateURL(), appVersion, core.UpdateCheck{LastSeen: getSetting(updSeenSetting)}, core.UpdateKeys()...)
	recordUpdateCheck(m, err)
	if err != nil || !newer {
		return "", false, err
	}
	if getSetting("UpdatedTo") == m.Version {
		return "", false, nil // already in place, starts next time Zzip opens
	}
	if err := os.MkdirAll(updateDir(), 0o700); err != nil {
		return "", false, err
	}
	dl := filepath.Join(updateDir(), "Zzip-"+m.Version+".exe")
	if sum, err := core.FileSHA256(dl); err != nil || !strings.EqualFold(sum, m.SHA256) {
		if err := core.DownloadUpdate(ctx, updateURL(), m, dl); err != nil {
			return "", false, err
		}
	}
	if err := installExe(dl, m.SHA256); err != nil {
		return "", false, errors.New(Tf("η νέα έκδοση κατέβηκε αλλά δεν μπήκε στη θέση της (%s). Κατέβασέ την χειροκίνητα", errText(err)))
	}
	os.Remove(dl)
	setSetting("UpdatedTo", m.Version)
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall\Zzip`, registry.SET_VALUE|registry.QUERY_VALUE); err == nil {
		// only for the installed copy, not for a portable one elsewhere
		if loc, _, _ := k.GetStringValue("InstallLocation"); loc != "" && strings.EqualFold(filepath.Clean(loc), filepath.Dir(exePath())) {
			k.SetStringValue("DisplayVersion", m.Version) // «Εφαρμογές» των Windows
		}
		k.Close()
	}
	msg = Tf("Το Zzip ενημερώθηκε στην έκδοση %s.", m.Version)
	if notes := strings.TrimSpace(m.Notes); notes != "" {
		msg = Tf("%s\n\nΤι αλλάζει:\n%s", msg, notes)
	}
	return msg, true, nil
}

// installExe swaps the exe on disk after checking the SHA-256 once more.
func installExe(newExe, wantSHA string) error {
	exe := exePath()
	if exe == "" {
		return errors.New(T("άγνωστη θέση προγράμματος"))
	}
	staged := exe + ".new"
	in, err := os.Open(newExe)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(staged, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		in.Close()
		return err // e.g. a read-only folder: the user updates by hand
	}
	_, err = io.Copy(out, in)
	in.Close()
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if sum, e := core.FileSHA256(staged); e != nil || !strings.EqualFold(sum, wantSHA) {
			err = core.ErrBadUpdate
		}
	}
	if err != nil {
		os.Remove(staged)
		return err
	}
	os.Remove(exe + ".old")
	if err := os.Rename(exe, exe+".old"); err != nil {
		os.Remove(staged)
		return err
	}
	// antivirus or the indexer may hold the new file for a moment: retry, and never end
	// up with no Zzip.exe at all
	var err2 error
	for i := 0; i < 20; i++ {
		if err2 = os.Rename(staged, exe); err2 == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	for i := 0; i < 20; i++ {
		if os.Rename(exe+".old", exe) == nil { // put the old one back
			os.Remove(staged)
			return err2
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err2 // keep both .old and .new: afterUpdateStartup / the installer can recover
}

// finishUpdate: if Zzip is only in the tray and nothing is open, restart into the new
// version right away; otherwise it starts the next time Zzip is opened.
func (a *app) finishUpdate(msg string) {
	idle := !a.mw.Visible() && len(a.sessions) == 0 && a.chrome == nil && !a.busy
	if idle {
		if exe := exePath(); exe != "" && exec.Command(exe, "--updated", "--tray").Start() == nil {
			a.quitting = true
			a.mw.Close()
			return
		}
	}
	first := strings.SplitN(msg, "\n", 2)[0]
	a.setStatus(Tf("%s Η νέα έκδοση ξεκινά την επόμενη φορά που θα ανοίξεις το Zzip.", first))
	if a.tray != nil {
		a.tray.ShowInfo(appName, Tf("%s Ισχύει από το επόμενο άνοιγμα.", first))
	}
}
