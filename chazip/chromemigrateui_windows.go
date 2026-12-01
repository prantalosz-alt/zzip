package main

// «Κλείδωσε το Chrome μου» (and Edge/Brave): the wizard that moves the normal profile
// into the locked one, the wipe of the normal profile, the shortcuts and link handler
// that make the locked browser the everyday one, and «Επαναφορά». docs/chrome-design.md

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// passwordsPage: where the browser exports and imports saved passwords (CSV).
func passwordsPage(id string) string {
	switch id {
	case "edge":
		return "edge://settings/passwords"
	case "brave":
		return "brave://password-manager/settings"
	}
	return "chrome://password-manager/settings"
}

func thousands(n int) string {
	if n < 0 {
		return "?"
	}
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
}

// chromeAskPassword: the work session's password if it has one and it opens this vault,
// otherwise a small dialog.
func (a *app) chromeAskPassword(v chromeVault, title, why string) (string, bool) {
	if chromeSessionPassword != nil {
		if pw, ok := chromeSessionPassword(); ok {
			if _, err := v.key(pw); err == nil {
				return pw, true
			}
		}
	}
	var dlg *walk.Dialog
	var pwBox *walk.LineEdit
	ok := false
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, Title: title, Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 460},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			TextLabel{Text: why, MinSize: Size{Width: 420}, MaxSize: Size{Width: 420}},
			LineEdit{AssignTo: &pwBox, PasswordMode: true, CueBanner: T("Κωδικός του κλειδωμένου browser")},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Συνέχεια"), OnClicked: func() { ok = true; dlg.Accept() }},
				PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		}}).Run(a.mw); err != nil || !ok {
		return "", false
	}
	pw := pwBox.Text()
	pwBox.SetText("")
	return pw, pw != ""
}

// chromeNormalClosed waits for the user to close the NORMAL browser: its user data's
// lockfile is held by exactly the instance that uses that folder. Zzip never ends it.
func (a *app) chromeNormalClosed(b browser, ud string) bool {
	for isLocked(filepath.Join(ud, "lockfile")) {
		var ours *chromeProcs
		if a.chrome != nil {
			ours = a.chrome.procs
		}
		n := otherBrowserProcesses(b.exe, ours)
		msg := Tf("Το κανονικό %s είναι ανοιχτό", b.name)
		if n > 0 {
			msg += " " + Tf("(%s %s)", Tn(n, "%d διεργασία", "%d διεργασίες"), b.exe)
		}
		msg += T(".\n\nΚλείσ' το εντελώς: όλα τα παράθυρα, και από την περιοχή ειδοποιήσεων αν μένει εκεί. Το Zzip δεν το κλείνει μόνο του.\n\nΜετά πάτα «Επανάληψη».")
		if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxRetryCancel|walk.MsgBoxIconWarning) != walk.DlgCmdRetry {
			return false
		}
	}
	return true
}

// ---- 1. migration ----

func (a *app) chromeMigrateWizard() {
	if a.busy {
		return
	}
	b, v := a.br(), a.vault
	if a.chrome != nil {
		a.warn(Tf("Κλείσε πρώτα το κλειδωμένο %s.", browserByID(a.chrome.browser).name))
		return
	}
	switch v.state() {
	case vaultNotSetup:
		a.warn(Tf("Ενεργοποίησε πρώτα το κλειδωμένο %s (κωδικός πιο πάνω).", b.name))
		return
	case vaultOpen:
		a.warn(Tf("Το κλειδωμένο %s έμεινε ξεκλείδωτο: κλείδωσέ το πρώτα με τον κωδικό του.", b.name))
		return
	}
	ud := normalUserData(b)
	profiles := listChromeProfiles(ud)
	if len(profiles) == 0 {
		a.warn(Tf("Δεν βρέθηκε κανονικό προφίλ %s σε αυτόν τον λογαριασμό των Windows.", b.name))
		return
	}
	names := []string{Tf("Όλα τα προφίλ (%d)", len(profiles))}
	for _, p := range profiles {
		names = append(names, p.Name+" ("+p.Dir+")")
	}
	var dlg *walk.Dialog
	var box *walk.ComboBox
	var pwBox *walk.LineEdit
	ok := false
	hasSession := chromeSessionPassword != nil
	why := Tf("Ποιο κανονικό προφίλ του %s να μεταφερθεί ΟΛΟΚΛΗΡΟ (σελιδοδείκτες, ιστορικό, κωδικοί, cookies, αυτόματη συμπλήρωση, επεκτάσεις, ρυθμίσεις) στο κλειδωμένο;\n\nΤο κανονικό προφίλ δεν αλλάζει σε αυτό το βήμα. Σβήνεται μόνο αργότερα, αν το ζητήσεις, και μόνο αφού ελεγχθεί ότι το κλειδωμένο αντίγραφο είναι πλήρες.", b.name)
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, AssignTo: &dlg, Title: Tf("Κλείδωσε το %s μου", b.name), Font: Font{Family: fontRegular, PointSize: 10}, MinSize: Size{Width: 520},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			TextLabel{Text: why, MinSize: Size{Width: 480}, MaxSize: Size{Width: 480}},
			ComboBox{AssignTo: &box, Model: names, CurrentIndex: 0},
			LineEdit{AssignTo: &pwBox, PasswordMode: true, Visible: !hasSession, CueBanner: Tf("Κωδικός του κλειδωμένου %s", b.name)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Συνέχεια"), OnClicked: func() { ok = true; dlg.Accept() }},
				PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		}}).Run(a.mw); err != nil || !ok {
		return
	}
	var chosen []string
	if i := box.CurrentIndex(); i <= 0 {
		for _, p := range profiles {
			chosen = append(chosen, p.Dir)
		}
	} else {
		chosen = []string{profiles[i-1].Dir}
	}
	pw := pwBox.Text()
	pwBox.SetText("")
	if hasSession || pw == "" {
		var got bool
		if pw, got = a.chromeAskPassword(v, T("Κωδικός"), Tf("Ο κωδικός του κλειδωμένου %s:", b.name)); !got {
			return
		}
	}
	if !a.chromeNormalClosed(b, ud) {
		return
	}
	scan := map[string]profileCounts{}
	a.runThen(Tf("Έλεγχος του κανονικού προφίλ %s…", b.name), func(ctx context.Context, prog core.Progress) (string, error) {
		if _, err := v.key(pw); err != nil {
			return "", err
		}
		for _, p := range chosen {
			scan[p] = countProfile(filepath.Join(ud, p))
		}
		return quietPrefix + T("Το κανονικό προφίλ ελέγχθηκε."), nil
	}, func() { a.chromeMigrateConfirm(b, v, ud, chosen, scan, pw) })
}

func (a *app) chromeMigrateConfirm(b browser, v chromeVault, ud string, chosen []string, scan map[string]profileCounts, pw string) {
	var sb strings.Builder
	v20pw, v20ck, unknown := 0, 0, false
	for _, p := range chosen {
		c := scan[p]
		fmt.Fprintf(&sb, T("• %s: %s σελιδοδείκτες, %s διευθύνσεις ιστορικού, %s κωδικοί, %s cookies, %s εγγραφές αυτόματης συμπλήρωσης\n"),
			p, thousands(c.Bookmarks), thousands(c.History), thousands(c.Passwords), thousands(c.Cookies), thousands(c.Autofill))
		v20pw += max(c.PasswordsV20, 0)
		v20ck += max(c.CookiesV20, 0)
		unknown = unknown || c.Bookmarks < 0 || c.History < 0 || c.Passwords < 0 || c.Cookies < 0 || c.Autofill < 0
	}
	msg := Tf("Θα μεταφερθούν στο κλειδωμένο %s:\n\n%s\nΚαι επεκτάσεις, ρυθμίσεις, ανοιχτές καρτέλες. Η cache δεν μεταφέρεται (ξαναφτιάχνεται).\n", b.name, sb.String())
	if unknown {
		msg += T("\n«?» = δεν μετρήθηκε (π.χ. η βάση δεν έκλεισε καθαρά): ο έλεγχος θα γίνει με το αποτύπωμα SHA-256 του αρχείου.\n")
	}
	if v20pw > 0 {
		msg += "\n" + Tf("%s έχουν την προστασία «App-Bound» του %s, που λειτουργεί μόνο στον κανονικό φάκελο. Στο κλειδωμένο δεν θα διαβάζονται: μετά τη μεταφορά θα τους περάσεις με εξαγωγή/εισαγωγή CSV (θα σου δείξω τα βήματα). Μέχρι τότε το κανονικό προφίλ ΔΕΝ σβήνεται.\n",
			Tn(v20pw, "ΠΡΟΣΟΧΗ: %d κωδικός", "ΠΡΟΣΟΧΗ: %d κωδικοί"), b.name)
	}
	if v20ck > 0 {
		msg += "\n" + Tf("Για τον ίδιο λόγο %s δεν θα διαβάζονται: σε κάποιους ιστότοπους θα χρειαστεί να ξανασυνδεθείς (και στον λογαριασμό του %s).\n",
			Tn(v20ck, "%d cookie", "%d cookies"), b.name)
	}
	if _, err := os.Stat(v.archive()); err == nil {
		msg += T("\nΤο τωρινό κλειδωμένο προφίλ δεν σβήνεται: κρατιέται κρυπτογραφημένο ως «profile-before-migration.zzip».\n")
	}
	msg += "\n" + T("Συνέχεια;")
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	var done chromeMigration
	a.runThen(Tf("Μεταφορά του %s στο κλειδωμένο προφίλ…", b.name), func(ctx context.Context, prog core.Progress) (string, error) {
		m, err := chromeMigrate(ctx, b, v, ud, chosen, scan, pw, prog)
		if err != nil {
			return "", err
		}
		done = m
		return quietPrefix + T("Η μεταφορά ελέγχθηκε: ίδιοι αριθμοί και ίδια αρχεία στο κλειδωμένο αντίγραφο."), nil
	}, func() { a.chromeMigrated(b, done) })
}

// chromeMigrate copies, encrypts and then VERIFIES: the archive is decrypted again into a
// temporary folder and recounted. Only then is migrated.json written.
func chromeMigrate(ctx context.Context, b browser, v chromeVault, ud string, chosen []string, scan map[string]profileCounts, pw string, prog core.Progress) (chromeMigration, error) {
	id, err := v.key(pw)
	if err != nil {
		return chromeMigration{}, err
	}
	if isLocked(filepath.Join(ud, "lockfile")) {
		return chromeMigration{}, errors.New(Tf("το κανονικό %s άνοιξε ξανά: κλείσ' το και ξαναπροσπάθησε", b.name))
	}
	if isDir(v.live()) {
		return chromeMigration{}, errors.New(Tf("το κλειδωμένο %s είναι ξεκλείδωτο", b.name))
	}
	backup := ""
	if _, err := os.Stat(v.archive()); err == nil {
		backup = filepath.Join(v.dir, "profile-before-migration.zzip")
		if _, err := os.Stat(backup); err == nil {
			backup = filepath.Join(v.dir, "profile-before-migration-"+time.Now().Format("20060102-150405")+".zzip")
		}
		if err := os.Rename(v.archive(), backup); err != nil {
			return chromeMigration{}, err
		}
	}
	undo := func() {
		if backup != "" {
			os.Remove(v.archive())
			os.Rename(backup, v.archive())
		}
	}
	stage, err := v.workDir("migrate")
	if err != nil {
		undo()
		return chromeMigration{}, err
	}
	if _, _, err := copyUserData(ud, stage, chosen); err != nil {
		wipeTree(stage)
		undo()
		return chromeMigration{}, fmt.Errorf(T("η αντιγραφή απέτυχε, τίποτα δεν άλλαξε: %s"), errText(err))
	}
	if err := os.Rename(stage, v.live()); err != nil {
		wipeTree(stage)
		undo()
		return chromeMigration{}, err
	}
	v.protectLive()
	noBackground(v.live())
	if err := v.lock(ctx, id, prog); err != nil {
		wipeTree(v.live())
		undo()
		return chromeMigration{}, fmt.Errorf(T("η κρυπτογράφηση απέτυχε, τίποτα δεν άλλαξε: %s"), errText(err))
	}
	verify, err := v.workDir("verify")
	if err != nil {
		return chromeMigration{}, err
	}
	defer wipeTree(verify)
	if err := v.extractTo(id, verify); err != nil {
		return chromeMigration{}, fmt.Errorf(T("το κλειδωμένο αντίγραφο δεν ανοίγει (%s): το κανονικό προφίλ ΔΕΝ πρέπει να σβηστεί"), errText(err))
	}
	var bad []string
	counts := map[string]profileCounts{}
	for _, p := range chosen {
		got := countProfile(filepath.Join(verify, "live", p))
		for _, e := range verifyCounts(scan[p], got) {
			bad = append(bad, Tf("%s: %s", p, e))
		}
		counts[p] = scan[p]
	}
	if len(bad) > 0 {
		return chromeMigration{}, errors.New(Tf("ο έλεγχος του κλειδωμένου αντιγράφου βρήκε διαφορές, οπότε το κανονικό προφίλ ΔΕΝ θα σβηστεί:\n%s", strings.Join(bad, "\n")))
	}
	m := chromeMigration{Browser: b.id, Profiles: chosen, When: time.Now(), Counts: counts}
	return m, v.saveMigration(m)
}

func (a *app) chromeMigrated(b browser, m chromeMigration) {
	if n := m.v20Passwords(); n > 0 {
		walk.MsgBox(a.mw, appName, T("Η μεταφορά ολοκληρώθηκε και ελέγχθηκε.")+"\n\n"+
			Tf("%s που το %s κρατά με «App-Bound» κρυπτογράφηση: περνούν με εξαγωγή/εισαγωγή CSV. Θα σε οδηγήσω βήμα βήμα.",
				Tn(n, "Μένει %d κωδικός", "Μένουν %d κωδικοί"), b.name), walk.MsgBoxIconInformation)
		a.chromeCSVFlow(b)
		return
	}
	if walk.MsgBox(a.mw, appName, Tf("Η μεταφορά ολοκληρώθηκε και ελέγχθηκε: ίδιοι αριθμοί και ίδια αρχεία στο κλειδωμένο %s.\n\nΝα σβηστούν ΤΩΡΑ τα δεδομένα από το κανονικό προφίλ; (θα δεις πρώτα ακριβώς τι)", b.name), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
		a.chromeWipeMigrated(m)
		return
	}
	a.chromeTakeOver()
}

// ---- 2. wipe the normal profile ----

func (a *app) chromeWipeMigrated(m chromeMigration) {
	b := browserByID(m.Browser)
	ud := normalUserData(b)
	v := chromeVault{dir: vaultDirFor(b.id)}
	if b.id != m.Browser {
		return
	}
	for _, p := range m.Profiles { // never trust the record: plain names of real folders only
		if !validProfileDir(p) || !insideNoLinks(ud, filepath.Join(ud, p)) {
			a.warn(Tf("Το αρχείο μεταφοράς αναφέρει άκυρο προφίλ («%s»): δεν σβήνω τίποτα.", p))
			return
		}
	}
	if !a.chromeNormalClosed(b, ud) {
		return
	}
	if n := m.v20Passwords(); n > 0 && !m.CSVDone {
		if walk.MsgBox(a.mw, appName, Tf("%s\n\nΤους πέρασες με εξαγωγή/εισαγωγή CSV στο κλειδωμένο %s;\n\nΑν όχι, μόλις σβηστεί το κανονικό προφίλ ΧΑΝΟΝΤΑΙ.",
			Tn(n, "%d κωδικός ΔΕΝ μεταφέρθηκε αυτόματα (App-Bound).", "%d κωδικοί ΔΕΝ μεταφέρθηκαν αυτόματα (App-Bound)."), b.name),
			walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
		m.CSVDone = true
		v.saveMigration(m)
	}
	var files, dirs []string
	var targets []core.ShredTarget // identified as found, Root: the profile folder
	var total int64
	var sb strings.Builder
	for _, p := range m.Profiles {
		items := chromeWipeTargets(filepath.Join(ud, p))
		if len(items) == 0 {
			continue
		}
		var names []string
		for _, it := range items {
			names = append(names, it.Rel)
			files = append(files, it.Files...)
			targets = append(targets, it.Targets...)
			total += it.Bytes
			if it.Dir {
				dirs = append(dirs, filepath.Join(ud, p, filepath.FromSlash(it.Rel)))
			}
		}
		fmt.Fprintf(&sb, "%s:\n%s\n\n", p, strings.Join(names, ", "))
	}
	if len(files) == 0 && len(dirs) == 0 {
		a.setStatus(Tf("Το κανονικό προφίλ %s είναι ήδη άδειο.", b.name))
		return
	}
	msg := Tf("Θα σβηστούν ΟΡΙΣΤΙΚΑ (7 περάσματα) από το ΚΑΝΟΝΙΚΟ %s %s, %s:\n\n%s", b.name, Tn(len(files), "%d αρχείο", "%d αρχεία"), human(total), sb.String()) +
		T("Δηλαδή ιστορικό, σελιδοδείκτες, κωδικοί, cookies και συνδέσεις, αυτόματη συμπλήρωση και κάρτες, καρτέλες, επεκτάσεις και τα δεδομένα τους, ρυθμίσεις, cache.\n\n") +
		Tf("Ο φάκελος του προφίλ μένει άδειος: το κανονικό %s θα ανοίγει σαν καινούριο. Το κλειδωμένο αντίγραφο ελέγχθηκε στις %s.\n", b.name, m.When.Format("02/01/2006 15:04")) +
		T("Αν το κανονικό προφίλ συγχρονίζεται, τα δεδομένα μένουν στον λογαριασμό (Google/Microsoft/Brave) και ξανακατεβαίνουν αν συνδεθείς.\n\nΣβήσιμο;")
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	a.runThen(Tf("Σβήσιμο από το κανονικό %s…", b.name), func(ctx context.Context, prog core.Progress) (string, error) {
		if isLocked(filepath.Join(ud, "lockfile")) {
			return "", errors.New(Tf("το κανονικό %s άνοιξε ξανά: κλείσ' το και ξαναπροσπάθησε", b.name))
		}
		outs, err := core.ShredTargets(ctx, targets, prog)
		for _, d := range dirs {
			removeEmptyTree(d)
		}
		for _, p := range m.Profiles {
			os.MkdirAll(filepath.Join(ud, p), 0o700) // Chrome starts with an empty profile
		}
		if err != nil {
			return "", err
		}
		t := tallyShred(outs, shredBusy)
		msg := t.message(Tf("αρχεία από το κανονικό %s", b.name))
		if t.failed() {
			if len(t.Busy) > 0 {
				msg += "\n\n" + Tf("Κλείσε εντελώς το %s και ξαναπροσπάθησε.", b.name)
			}
			return "", errors.New(msg)
		}
		return msg + " " + T("Ό,τι είχε είναι πλέον μόνο στο κλειδωμένο."), nil
	}, a.chromeTakeOver)
}

// removeEmptyTree removes the (now empty) folders under dir, bottom up, never through a link.
func removeEmptyTree(dir string) {
	var ds []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if linkOrJunction(d.Type()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			ds = append(ds, p)
		}
		return nil
	})
	for i := len(ds) - 1; i >= 0; i-- {
		os.Remove(ds[i]) // fails (and stays) if anything is left inside
	}
}

// ---- 3. shortcuts and links ----

// asideSuffix names the folder the normal profile is moved to. It is a folder name on
// disk, not a label, so it is the same in every language and never translated.
const asideSuffix = " (πριν την επαναφορά %s)"

func shortcutsDir(v chromeVault) string { return filepath.Join(v.dir, "shortcuts") }

// shortcutsKey: the HMAC key of the manifest, random, kept with DPAPI (only this
// Windows user can unwrap it). create=false: never make a new one (restore).
func shortcutsKey(v chromeVault, create bool) ([]byte, error) {
	path := filepath.Join(shortcutsDir(v), "key.dpapi")
	entropy := []byte("Zzip shortcuts manifest v1")
	ent := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
		in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
		var out windows.DataBlob
		if err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, 1, &out); err != nil { // 1 = UI_FORBIDDEN
			return nil, err
		}
		defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
		return append([]byte{}, unsafe.Slice(out.Data, out.Size)...), nil
	} else if !create || !errors.Is(err, fs.ErrNotExist) {
		return nil, errShortcutsMAC
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	in := windows.DataBlob{Size: uint32(len(key)), Data: &key[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &ent, 0, nil, 1, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	if err := os.MkdirAll(shortcutsDir(v), 0o700); err != nil {
		return nil, err
	}
	return key, os.WriteFile(path, unsafe.Slice(out.Data, out.Size), 0o600)
}

func loadShortcutBackups(v chromeVault) ([]shortcutBackup, error) {
	b, err := os.ReadFile(filepath.Join(shortcutsDir(v), "manifest.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := shortcutsKey(v, false)
	if err != nil {
		return nil, errShortcutsMAC
	}
	return openShortcuts(key, b)
}

func saveShortcutBackups(v chromeVault, l []shortcutBackup) error {
	key, err := shortcutsKey(v, true)
	if err != nil {
		return err
	}
	b, err := sealShortcuts(key, l)
	if err != nil {
		return err
	}
	tmp := filepath.Join(shortcutsDir(v), "manifest.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(shortcutsDir(v), "manifest.json"))
}

// userShortcutRoots: the per-user folders Zzip searches, replaces in and restores to.
func userShortcutRoots() []shortcutRoot {
	ad, up := os.Getenv("APPDATA"), os.Getenv("USERPROFILE")
	if ad == "" || up == "" {
		return nil
	}
	roots := []shortcutRoot{
		{filepath.Join(up, "Desktop"), false, false},
		{filepath.Join(ad, `Microsoft\Windows\Start Menu\Programs`), true, false},
		{filepath.Join(ad, `Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar`), false, true},
		{filepath.Join(ad, `Microsoft\Internet Explorer\Quick Launch`), false, false},
	}
	if od := os.Getenv("OneDrive"); od != "" {
		roots = append(roots, shortcutRoot{filepath.Join(od, "Desktop"), false, false})
	}
	return roots
}

// browserShortcuts finds the user's own (per-user) shortcuts to the browser: desktop,
// Start menu and taskbar pins. Shortcuts for all users need an administrator: not touched.
func browserShortcuts(b browser) []shortcutPlan {
	roots := userShortcutRoots()
	var out []shortcutPlan
	seen := map[string]bool{}
	for _, pl := range roots {
		if ok, _ := lstatDir(pl.Dir); !ok {
			continue
		}
		filepath.WalkDir(pl.Dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != pl.Dir && (!pl.Deep || linkOrJunction(d.Type()) || strings.Count(strings.TrimPrefix(p, pl.Dir), `\`) > 3) {
					return fs.SkipDir
				}
				return nil
			}
			key := strings.ToLower(p)
			if seen[key] || !d.Type().IsRegular() || !shortcutPathAllowed(p, roots) {
				return nil
			}
			if fi, err := d.Info(); err != nil || fi.Size() > 1<<20 {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			if li, err := parseLnk(data); err == nil && isBrowserShortcut(li, b.exe) {
				seen[key] = true
				out = append(out, planShortcut(p, pl.Taskbar, b.name))
			}
			return nil
		})
	}
	return out
}

func shellAssocChanged() {
	windows.NewLazySystemDLL("shell32.dll").NewProc("SHChangeNotify").Call(0x08000000, 0, 0, 0) // SHCNE_ASSOCCHANGED
}

func (a *app) chromeTakeOver() {
	b, v := a.br(), a.vault
	if v.state() == vaultNotSetup {
		a.warn(Tf("Ενεργοποίησε πρώτα το κλειδωμένο %s.", b.name))
		return
	}
	plans := browserShortcuts(b)
	if len(plans) > 0 {
		var sb strings.Builder
		for _, p := range plans {
			sb.WriteString("• " + p.Path + "\n")
		}
		msg := Tf("%s:\n\n%s\n", Tf("%s του κανονικού %s", Tn(len(plans), "Βρέθηκε %d συντόμευση", "Βρέθηκαν %d συντομεύσεις"), b.name), sb.String()) +
			Tf("Να ανοίγουν από εδώ και πέρα το «%s» (με κωδικό); Οι αρχικές φυλάγονται και επανέρχονται με «Επαναφορά».\n", lockedName(b.name)) +
			T("Στη γραμμή εργασιών το καρφίτσωμα μένει· η αλλαγή φαίνεται μετά από αποσύνδεση/επανεκκίνηση.")
		if public := filepath.Join(os.Getenv("PUBLIC"), "Desktop", "Google Chrome.lnk"); b.id == "chrome" && chromeFileExists(public) {
			msg += T("\nΗ συντόμευση της κοινής επιφάνειας εργασίας (όλων των χρηστών) δεν αλλάζει: θέλει διαχειριστή. Μπορείς να τη σβήσεις εσύ.")
		}
		if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
			if n, err := replaceShortcuts(v, b, plans); err != nil {
				a.fail(fmt.Errorf(T("%s, μετά: %s"), Tn(n, "Άλλαξε %d συντόμευση", "Άλλαξαν %d συντομεύσεις"), errText(err)))
			} else {
				a.setStatus(Tf("%s: ανοίγουν το κλειδωμένο %s.", Tn(n, "Άλλαξε %d συντόμευση", "Άλλαξαν %d συντομεύσεις"), b.name))
			}
		}
	} else if walk.MsgBox(a.mw, appName, Tf("Δεν βρέθηκαν δικές σου συντομεύσεις του %s. Να μπει μία «%s» στην επιφάνεια εργασίας;", b.name, lockedName(b.name)),
		walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
		a.chromeShortcut()
	}
	_, _, regApp := chromeHandlerNames(b.id, b.name)
	if walk.MsgBox(a.mw, appName, Tf("«Άνοιγμα συνδέσμων στο κλειδωμένο %s»\n\nΟι σύνδεσμοι από άλλα προγράμματα (email, έγγραφα, μηνύματα) ανοίγουν σήμερα στο ΚΑΝΟΝΙΚΟ browser, εκτός Zzip.\n\nΤο Zzip μπορεί να δηλώσει το «%s» στα Windows. Μετά ΕΣΥ το διαλέγεις ως προεπιλεγμένο browser στις Ρυθμίσεις των Windows (τα Windows 10/11 δεν επιτρέπουν σε πρόγραμμα να το κάνει μόνο του). Όταν είναι κλειδωμένο, ο σύνδεσμος περιμένει τον κωδικό σου.\n\nΝα γίνει;", b.name, lockedName(b.name)), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	if !mayRegister(a.mw, Tf("Άνοιγμα συνδέσμων στο κλειδωμένο %s", b.name)) {
		return
	}
	icon := findBrowser(b)
	if icon == "" {
		icon = exePath()
	}
	if err := applyRegPlan(urlHandlerPlan(b.id, b.name, exePath(), icon)); err != nil {
		a.fail(fmt.Errorf(T("Η δήλωση στα Windows απέτυχε: %s"), errText(err)))
		return
	}
	shellAssocChanged()
	walk.MsgBox(a.mw, appName, T("Έτοιμο. Τώρα ανοίγουν οι Ρυθμίσεις των Windows → Προεπιλεγμένες εφαρμογές.")+"\n\n"+
		Tf("Διάλεξε «%s» και πάτα «Ορισμός προεπιλογής» (ή όρισέ το για HTTP, HTTPS, .htm και .html).", lockedName(b.name)), walk.MsgBoxIconInformation)
	if openShell("ms-settings:defaultapps?registeredAppUser="+url.PathEscape(regApp)) != nil {
		openShell("ms-settings:defaultapps")
	}
}

func openShell(target string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	t, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, t, nil, nil, windows.SW_SHOWNORMAL)
}

func chromeFileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// replaceShortcuts backs up each shortcut (bytes) and replaces it by ours.
func replaceShortcuts(v chromeVault, b browser, plans []shortcutPlan) (int, error) {
	if err := os.MkdirAll(shortcutsDir(v), 0o700); err != nil {
		return 0, err
	}
	backs, err := loadShortcutBackups(v)
	if err != nil {
		return 0, err
	}
	roots := userShortcutRoots()
	n := 0
	for _, p := range plans {
		if !shortcutPathAllowed(p.Path, roots) || !shortcutPathAllowed(p.NewPath, roots) {
			continue
		}
		data, err := os.ReadFile(p.Path)
		if err != nil {
			return n, err
		}
		bk := filepath.Join(shortcutsDir(v), fmt.Sprintf("%d-%s", time.Now().UnixNano(), filepath.Base(p.Path)))
		if err := os.WriteFile(bk, data, 0o600); err != nil {
			return n, err
		}
		if err := lockedShortcut(p.NewPath, b); err != nil {
			os.Remove(bk)
			return n, err
		}
		if !p.InPlace && !strings.EqualFold(p.NewPath, p.Path) {
			os.Remove(p.Path)
		}
		backs = append(backs, shortcutBackup{Orig: p.Path, Backup: bk, New: p.NewPath})
		if err := saveShortcutBackups(v, backs); err != nil {
			return n, err
		}
		n++
	}
	shellAssocChanged()
	return n, nil
}

// restoreShortcuts puts the user's original shortcuts back. The manifest must carry our
// HMAC, and even then every path must be a .lnk in the user's own shortcut folders and
// every backup must be inside the vault's shortcuts folder.
func restoreShortcuts(v chromeVault) (int, error) {
	backs, err := loadShortcutBackups(v)
	if err != nil {
		return 0, err
	}
	roots := userShortcutRoots()
	var left []shortcutBackup
	n := 0
	var firstErr error
	zz := winBase(exePath())
	for _, s := range backs {
		err := error(nil)
		if !shortcutPathAllowed(s.Orig, roots) || !shortcutPathAllowed(s.New, roots) ||
			!insideNoLinks(shortcutsDir(v), s.Backup) || filepath.Dir(filepath.Clean(s.Backup)) != filepath.Clean(shortcutsDir(v)) {
			err = fmt.Errorf(T("άκυρη θέση συντόμευσης: %s"), s.Orig)
		}
		var data []byte
		if err == nil {
			data, err = os.ReadFile(s.Backup)
		}
		if err == nil {
			if _, e := parseLnk(data); e != nil {
				err = fmt.Errorf(T("το αντίγραφο %s δεν είναι συντόμευση"), s.Backup)
			}
		}
		if err == nil && !strings.EqualFold(s.New, s.Orig) {
			if cur, e := os.ReadFile(s.New); e == nil { // only our own shortcut is removed
				if li, e := parseLnk(cur); e == nil && strings.EqualFold(winBase(li.Target), zz) {
					os.Remove(s.New)
				}
			}
		}
		if err == nil {
			err = os.WriteFile(s.Orig, data, 0o644)
		}
		if err != nil {
			left = append(left, s)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		os.Remove(s.Backup)
		n++
	}
	if len(backs) > 0 {
		saveShortcutBackups(v, left)
		shellAssocChanged()
	}
	return n, firstErr
}

func applyRegPlan(plan []regValue) error {
	for _, r := range plan {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, r.Key, registry.SET_VALUE)
		if err != nil {
			return err
		}
		err = k.SetStringValue(r.Name, r.Value)
		k.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// deleteRegTree deletes one of OUR keys (and its subkeys) under HKCU.
func deleteRegTree(path string) {
	if !strings.HasPrefix(path, `Software\Classes\Zzip`) && !strings.HasPrefix(path, `Software\Clients\StartMenuInternet\Zzip`) {
		return
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS); err == nil {
		subs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, s := range subs {
			deleteRegTree(path + `\` + s)
		}
	}
	registry.DeleteKey(registry.CURRENT_USER, path)
}

func undoURLHandler(b browser) bool {
	trees, regApp := urlHandlerUndo(b.id, b.name)
	had := false
	for _, t := range trees {
		if k, err := registry.OpenKey(registry.CURRENT_USER, t, registry.QUERY_VALUE); err == nil {
			k.Close()
			had = true
		}
		deleteRegTree(t)
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\RegisteredApplications`, registry.SET_VALUE); err == nil {
		k.DeleteValue(regApp)
		k.Close()
	}
	if had {
		shellAssocChanged()
	}
	return had
}

// ---- links from Windows ----

// chromeHandleRequest: an inbox message from a second Zzip started by Windows for a link.
func (a *app) chromeHandleRequest(msg string) bool {
	id, u, ok := parseChromeURLMessage(msg)
	if ok {
		a.chromeOpenURL(id, u)
	}
	return ok
}

// chromeOpenURL opens a link in the locked browser: passed to the running instance when
// it is open, otherwise kept until the password is given.
func (a *app) chromeOpenURL(id, raw string) {
	u, ok := chromeURLArg(raw, chromeFileExists)
	if !ok {
		a.setStatus(T("Αγνοήθηκε σύνδεσμος που δεν είναι http/https ή τοπική σελίδα .html."))
		return
	}
	b := browserByID(id)
	if r := a.chrome; r != nil && !r.locking.Load() {
		if r.browser != b.id {
			a.warn(Tf("Είναι ανοιχτό το κλειδωμένο %s. Ο σύνδεσμος δεν άνοιξε.", browserByID(r.browser).name))
			return
		}
		if verifyPublisher(r.exe, browserPublishers[b.id]) != nil {
			a.warn(Tf("Το %s άλλαξε από τότε που άνοιξε: ο σύνδεσμος δεν άνοιξε.", b.name))
			return
		}
		var job windows.Handle
		if r.procs != nil {
			job = r.procs.job
		}
		// the same --user-data-dir: Chrome passes the link to the running instance
		if h, _, err := chromeStartInJob(job, r.exe, chromeArgs(r.vault.live(), []string{u})); err == nil {
			windows.CloseHandle(h)
		} else {
			a.fail(err)
		}
		return
	}
	chromePendingURL = chromePending{id: b.id, url: u}
	a.selectBrowser(b.id)
	if a.vault.state() == vaultNotSetup {
		a.warn(Tf("Το κλειδωμένο %s δεν έχει ενεργοποιηθεί.", b.name))
		return
	}
	if a.chrome == nil && a.vault.state() == vaultLocked && chromeSessionPassword != nil {
		if pw, ok := chromeSessionPassword(); ok {
			a.chromeOpenWith(pw)
			return
		}
	}
	a.restoreFromTray()
	a.showPage(pageChrome)
	a.chromePw.SetFocus()
	host := u
	if pu, err := url.Parse(u); err == nil && pu.Host != "" {
		host = pu.Host
	}
	a.setStatus(Tf("Γράψε τον κωδικό του %s: μετά ανοίγει ο σύνδεσμος (%s).", b.name, host))
}

// ---- the CSV of passwords ----

func (a *app) chromeShredCSV() {
	b := a.br()
	if m, ok := a.vault.migration(); ok && m.Browser == b.id && m.v20Passwords() > 0 && !m.CSVDone {
		if len(m.CSVPaths) == 0 {
			a.chromeCSVFlow(b) // the guided route: export, import, then shred
			return
		}
		if walk.MsgBox(a.mw, appName, Tf("Μπήκαν οι κωδικοί από το CSV στο κλειδωμένο %s;\n\n%s\n\nΝαι: σβήνεται οριστικά.", b.name, strings.Join(m.CSVPaths, "\n")),
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) == walk.DlgCmdYes {
			a.chromeShredTrackedCSV(b, true)
		}
		return
	}
	found := newPasswordCSVs(csvFolders(), time.Time{})
	if len(found) == 0 {
		fd := &walk.FileDialog{Title: T("Ποιο αρχείο CSV κωδικών να σβηστεί;"), Filter: "CSV (*.csv)|*.csv"}
		if ok, _ := fd.ShowOpen(a.mw); !ok {
			return
		}
		found = []string{fd.FilePath}
	}
	if walk.MsgBox(a.mw, appName, Tf("Θα σβηστούν ΟΡΙΣΤΙΚΑ (7 περάσματα):\n\n%s\n\nΈχουν μπει πρώτα οι κωδικοί στο κλειδωμένο browser;", strings.Join(found, "\n")), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	targets := core.RecordInFolders(found) // each identified now, Root: its own folder
	a.run(T("Σβήσιμο αρχείου CSV…"), func(ctx context.Context, prog core.Progress) (string, error) {
		outs, err := core.ShredTargets(ctx, targets, prog)
		if err != nil {
			return "", err
		}
		t := tallyShred(outs, shredBusy)
		if t.failed() {
			return "", errors.New(t.message(T("αρχεία CSV με κωδικούς")))
		}
		return quietPrefix + t.message(T("αρχεία CSV με κωδικούς")), nil
	})
}

// ---- Επαναφορά ----

func (a *app) chromeRestore() {
	b, v := a.br(), a.vault
	if walk.MsgBox(a.mw, appName, Tf("«Επαναφορά %s»: οι συντομεύσεις γίνονται όπως ήταν και τα Windows ξεχνούν το «%s» για τους συνδέσμους.\n\nΤο κλειδωμένο προφίλ μένει κλειδωμένο. Συνέχεια;", b.name, lockedName(b.name)), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	n, err := restoreShortcuts(v)
	undoURLHandler(b)
	if err != nil {
		a.fail(fmt.Errorf(T("%s, κάποιες όχι: %s"), Tn(n, "Επανήλθε %d συντόμευση", "Επανήλθαν %d συντομεύσεις"), errText(err)))
	} else {
		a.setStatus(Tf("%s και αφαιρέθηκε η δήλωση συνδέσμων.", Tn(n, "Επανήλθε %d συντόμευση", "Επανήλθαν %d συντομεύσεις")))
	}
	if v.state() != vaultLocked {
		return
	}
	if walk.MsgBox(a.mw, appName, Tf("Να εξαχθεί ΚΑΙ το κλειδωμένο προφίλ πίσω σε κανονικό προφίλ του %s;\n\nΠΡΟΣΟΧΗ: μετά οι κωδικοί, το ιστορικό και τα cookies είναι στον δίσκο ΧΩΡΙΣ την κρυπτογράφηση του Zzip (μόνο με την προστασία του ίδιου του browser). Το κρυπτογραφημένο αντίγραφο μένει στο Zzip. Ο τωρινός φάκελος του κανονικού προφίλ δεν σβήνεται: μετονομάζεται.", b.name), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	a.chromeExportBack(b, v)
}

func (a *app) chromeExportBack(b browser, v chromeVault) {
	if a.chrome != nil {
		a.warn(Tf("Κλείσε πρώτα το κλειδωμένο %s.", b.name))
		return
	}
	ud := normalUserData(b)
	if !a.chromeNormalClosed(b, ud) {
		return
	}
	pw, ok := a.chromeAskPassword(v, T("Κωδικός"), Tf("Ο κωδικός του κλειδωμένου %s:", b.name))
	if !ok {
		return
	}
	a.run(Tf("Εξαγωγή του %s σε κανονικό προφίλ…", b.name), func(ctx context.Context, prog core.Progress) (string, error) {
		id, err := v.key(pw)
		if err != nil {
			return "", err
		}
		tmp, err := v.workDir("export")
		if err != nil {
			return "", err
		}
		defer wipeTree(tmp)
		if err := v.extractTo(id, tmp); err != nil {
			return "", err
		}
		aside := ""
		if _, err := os.Lstat(ud); err == nil {
			aside = ud + fmt.Sprintf(asideSuffix, time.Now().Format("2006-01-02 150405"))
			if err := os.Rename(ud, aside); err != nil {
				return "", err
			}
		}
		if err := os.Rename(filepath.Join(tmp, "live"), ud); err != nil {
			if aside != "" {
				os.Rename(aside, ud)
			}
			return "", err
		}
		os.Remove(v.migrationFile())
		msg := Tf("Το %s έχει ξανά κανονικό προφίλ με όλα τα δεδομένα (ΧΩΡΙΣ την κρυπτογράφηση του Zzip).", b.name)
		if aside != "" {
			msg += "\n\n" + Tf("Ο προηγούμενος φάκελος: %s", aside)
		}
		return msg, nil
	})
}

// ---- the CSV route for App-Bound passwords ----

// chromeCSVWaiting: the browser whose locked profile is open for the CSV import; when
// it closes (and relocks), Zzip asks whether the import worked and shreds the CSV.
var chromeCSVWaiting string

func csvFolders() []string {
	up := os.Getenv("USERPROFILE")
	dirs := []string{filepath.Join(up, "Downloads"), filepath.Join(up, "Desktop"), filepath.Join(up, "Documents")}
	if od := os.Getenv("OneDrive"); od != "" {
		dirs = append(dirs, filepath.Join(od, "Desktop"), filepath.Join(od, "Documents"))
	}
	return dirs
}

func (a *app) cloudRoots() []string {
	var roots []string
	for _, c := range a.clouds {
		roots = append(roots, c.Root)
	}
	for _, e := range []string{"OneDrive", "OneDriveConsumer", "OneDriveCommercial"} {
		roots = append(roots, os.Getenv(e))
	}
	return roots
}

// chromeCSVFlow: 1. export from the normal browser (Zzip notes the time and finds the new
// file, or the user picks it), 2. import in the locked one, opened at its passwords page,
// 3. when it closes: confirm, then the CSV is shredded (7 passes).
func (a *app) chromeCSVFlow(b browser) {
	v := chromeVault{dir: vaultDirFor(b.id)}
	m, ok := v.migration()
	if !ok || m.Browser != b.id {
		return
	}
	page := passwordsPage(b.id)
	since := time.Now().Add(-2 * time.Second)
	if walk.MsgBox(a.mw, appName, Tf("Βήμα 1 από 3: εξαγωγή\n\nΆνοιξε το ΚΑΝΟΝΙΚΟ %s και γράψε στη γραμμή διευθύνσεων: %s\n→ «Εξαγωγή κωδικών πρόσβασης» → αποθήκευσέ το στις Λήψεις (όχι σε OneDrive/Dropbox).\n\nΠάτα OK ΑΦΟΥ αποθηκευτεί το αρχείο.", b.name, page), walk.MsgBoxOKCancel|walk.MsgBoxIconInformation) != walk.DlgCmdOK {
		return
	}
	found := newPasswordCSVs(csvFolders(), since)
	var csv string
	if len(found) == 1 && walk.MsgBox(a.mw, appName, Tf("Βρέθηκε το αρχείο:\n%s\n\nΑυτό είναι;", found[0]), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
		csv = found[0]
	} else {
		fd := &walk.FileDialog{Title: T("Πού αποθήκευσες το CSV των κωδικών;"), Filter: "CSV (*.csv)|*.csv"}
		if len(found) > 1 {
			fd.FilePath = found[len(found)-1]
		}
		if ok, _ := fd.ShowOpen(a.mw); !ok {
			return
		}
		csv = fd.FilePath
	}
	if !chromeFileExists(csv) {
		return
	}
	m.CSVPaths = append(m.CSVPaths, csv)
	v.saveMigration(m)
	if r := cloudRootOf(csv, a.cloudRoots()); r != "" {
		walk.MsgBox(a.mw, appName, Tf("ΠΡΟΣΟΧΗ: το CSV είναι σε φάκελο που συγχρονίζεται (%s). Ίσως έχει ήδη ανέβει αντίγραφο στο cloud με τους κωδικούς ΑΚΡΥΠΤΟΓΡΑΦΗΤΟΥΣ.\n\nΜετά το σβήσιμο εδώ, σβήσ' το και από τον Κάδο ανακύκλωσης και το ιστορικό εκδόσεων του λογαριασμού cloud (στη σελίδα του).", r), walk.MsgBoxIconWarning)
	}
	if a.chrome != nil {
		a.warn(Tf("Κλείσε πρώτα το κλειδωμένο %s και ξεκίνα πάλι από «Σβήσιμο αρχείου CSV κωδικών».", browserByID(a.chrome.browser).name))
		return
	}
	if walk.MsgBox(a.mw, appName, Tf("Βήμα 2 από 3: εισαγωγή\n\nΤώρα ανοίγει το ΚΛΕΙΔΩΜΕΝΟ %s στη σελίδα κωδικών → «Εισαγωγή κωδικών πρόσβασης» → διάλεξε:\n%s\n\nΜετά κλείσε το %s. Μόλις κλειδώσει, θα σε ρωτήσω αν πέτυχε και θα σβήσω το CSV.", b.name, csv, b.name), walk.MsgBoxOKCancel|walk.MsgBoxIconInformation) != walk.DlgCmdOK {
		return
	}
	pw, ok := a.chromeAskPassword(v, T("Κωδικός"), Tf("Ο κωδικός του κλειδωμένου %s:", b.name))
	if !ok {
		return
	}
	a.selectBrowser(b.id)
	chromePendingURL = chromePending{id: b.id, url: page} // our own page, not a link from outside
	chromeCSVWaiting = b.id
	a.chromeOpenWith(pw)
}

// chromeCSVAfterImport (the locked browser closed after the import): step 3.
func (a *app) chromeCSVAfterImport(id string) {
	if chromeCSVWaiting != id {
		return
	}
	chromeCSVWaiting = ""
	b := browserByID(id)
	if walk.MsgBox(a.mw, appName, Tf("Βήμα 3 από 3\n\nΜπήκαν οι κωδικοί στο κλειδωμένο %s; (το είδες στη σελίδα κωδικών)\n\nΝαι: το CSV σβήνεται οριστικά (7 περάσματα).\nΌχι: το CSV μένει· ξαναδοκίμασε από «Σβήσιμο αρχείου CSV κωδικών».", b.name),
		walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	a.chromeShredTrackedCSV(b, true)
}

// chromeShredTrackedCSV shreds the CSV files recorded in migrated.json.
func (a *app) chromeShredTrackedCSV(b browser, imported bool) bool {
	v := chromeVault{dir: vaultDirFor(b.id)}
	m, ok := v.migration()
	if !ok {
		return false
	}
	var paths []string
	for _, p := range m.CSVPaths {
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && isPasswordCSVPath(p) {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 && !imported {
		return false
	}
	targets := core.RecordInFolders(paths) // each identified now, Root: its own folder
	a.runThen(T("Σβήσιμο αρχείου CSV…"), func(ctx context.Context, prog core.Progress) (string, error) {
		outs, err := core.ShredTargets(ctx, targets, prog)
		if err != nil {
			return "", err
		}
		t := tallyShred(outs, shredBusy)
		if t.failed() {
			return "", errors.New(t.message(T("αρχεία CSV με κωδικούς")))
		}
		m.CSVPaths = nil
		if imported {
			m.CSVDone = true
		}
		if err := v.saveMigration(m); err != nil {
			return "", err
		}
		return quietPrefix + t.message(T("αρχεία CSV με κωδικούς")), nil
	}, func() {
		if imported && walk.MsgBox(a.mw, appName, Tf("Να σβηστεί τώρα και το κανονικό προφίλ του %s; (θα δεις πρώτα ακριβώς τι)", b.name),
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
			if m, ok := v.migration(); ok {
				a.chromeWipeMigrated(m)
			}
		}
	})
	return true
}

// isPasswordCSVPath: a .csv (any name the user chose) that is a regular file.
func isPasswordCSVPath(p string) bool { return strings.EqualFold(filepath.Ext(p), ".csv") }
