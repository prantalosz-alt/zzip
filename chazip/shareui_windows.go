package main

// «Κοινή χρήση»: identity (your key), contacts with Signal-style safety numbers,
// invitations by QR code, key backup (USB / folder / paper), shared archives.

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

func defaultIdentityPath() string {
	base := os.Getenv("APPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "identity.zzid")
}

// identityPath: where the key lives (it may be a USB stick).
func identityPath() string {
	if p := getSetting("IdentityPath"); p != "" {
		return p
	}
	return defaultIdentityPath()
}

func (a *app) sharePage(section Font, muted walk.Color) Composite {
	return uiPageBox(&a.pageShare,
		uiCardBox(nil,
			secLabel(T("Η ταυτότητά μου")),
			Label{AssignTo: &a.idLbl, TextColor: muted, MinSize: Size{Width: 300}, EllipsisMode: EllipsisEnd},
			Composite{
				AssignTo: &a.idNew,
				Layout:   Grid{Columns: 2, MarginsZero: true, Spacing: 8},
				Children: []Widget{
					LineEdit{AssignTo: &a.idName, CueBanner: T("Το όνομά σου (το βλέπουν οι επαφές σου)"), ColumnSpan: 2},
					LineEdit{AssignTo: &a.idPw1, PasswordMode: true, CueBanner: T("Κωδικός ταυτότητας (20+ χαρακτήρες)")},
					LineEdit{AssignTo: &a.idPw2, PasswordMode: true, CueBanner: T("Ξανά ο κωδικός")},
					primary(PushButton{Text: T("Δημιουργία ταυτότητας"), OnClicked: a.createIdentity}),
					PushButton{Text: T("Επαναφορά από στικάκι / αρχείο / χαρτί…"), OnClicked: a.restoreIdentity},
				},
			},
			Composite{
				AssignTo: &a.idLocked,
				Layout:   HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					LineEdit{AssignTo: &a.idPw, PasswordMode: true, CueBanner: T("Κωδικός ταυτότητας")},
					primary(PushButton{Text: T("Ξεκλείδωμα"), OnClicked: a.unlockIdentity}),
					PushButton{Text: T("Άλλο αρχείο κλειδιού…"), OnClicked: a.chooseIdentityFile},
					PushButton{Text: T("Ξέχασα τον κωδικό"), OnClicked: func() { a.showRecoverWithKitDialog(a.mw) }},
				},
			},
			Composite{
				AssignTo: &a.idOpen,
				Layout:   Flow{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					PushButton{Text: T("Η πρόσκλησή μου (QR)"), OnClicked: a.showInvite},
					PushButton{Text: T("Αντίγραφο κλειδιού…"), OnClicked: a.backupIdentity},
					PushButton{Text: T("Κλείδωμα ταυτότητας"), OnClicked: func() {
						core.SetActiveIdentity(nil)
						a.identity, a.identityPw = nil, ""
						a.refreshIdentity()
					}},
				},
			},
		),
		uiCardBox(nil,
			secLabel(T("Επαφές")),
			Label{Text: Tf("Διάλεξε μέχρι %d για κάθε αρχείο. Διπλό κλικ: ο αριθμός ασφαλείας.", core.MaxRecipients-1), TextColor: muted},
			ListBox{AssignTo: &a.lbContacts, MultiSelection: true, MinSize: Size{Height: 90}, OnItemActivated: a.showSafetyNumber},
			pillRow(
				PushButton{Text: T("+ Επαφή από πρόσκληση…"), OnClicked: a.addContact},
				PushButton{Text: T("Αριθμός ασφαλείας"), OnClicked: a.showSafetyNumber},
				PushButton{Text: T("Αφαίρεση"), OnClicked: a.removeContact},
			),
		),
		uiCardBox(nil,
			secLabel(T("Μοίρασε αρχεία")),
			Label{AssignTo: &a.shareFilesLbl, TextColor: muted},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				CheckBox{AssignTo: &a.cbShred2, Text: T(shredLabel), Checked: settingOn("Shred", false), OnCheckedChanged: func() { a.syncShred(a.cbShred2) }},
				HSpacer{},
			}},
			pillRow(
				primary(PushButton{Text: T("Δημιουργία κοινόχρηστου .zzip…"), OnClicked: a.createShared}),
				PushButton{Text: T("+ Αρχεία"), OnClicked: a.addFiles},
				PushButton{Text: T("+ Φάκελος"), OnClicked: a.addFolder},
			),
		),
		uiCardBox(nil,
			secLabel(T("Στείλε με link")),
			Label{Text: T("Χωρίς ταυτότητα: ο παραλήπτης ανοίγει από browser."), TextColor: muted},
			pillRow(
				PushButton{Text: T("Στείλε με link…"), OnClicked: a.showSendLink},
				PushButton{Text: T("Άνοιγμα link…"), OnClicked: a.showOpenLink},
			),
		),
	)
}

func (a *app) refreshIdentity() {
	_, statErr := os.Stat(identityPath())
	has := statErr == nil
	a.idNew.SetVisible(!has && a.identity == nil)
	a.idLocked.SetVisible(has && a.identity == nil)
	a.idOpen.SetVisible(a.identity != nil)
	switch {
	case a.identity != nil:
		a.idLbl.SetText(Tf("Είσαι: %s · ξεκλείδωτη (κλειδί: %s)", a.identity.Name, identityPath()))
	case has:
		a.idLbl.SetText(Tf("Κλειδί: %s · γράψε τον κωδικό για να το χρησιμοποιήσεις", identityPath()))
	default:
		a.idLbl.SetText(T("Δεν έχεις ταυτότητα ακόμα. Φτιάξε μία για να μοιράζεσαι αρχεία χωρίς κοινό κωδικό."))
	}
	var items []string
	if a.identity != nil {
		for _, c := range a.identity.Contacts {
			mark := T("⚠ μη επαληθευμένη")
			switch {
			case len(c.SignPub) == 0:
				mark = T("⚠ χρειάζεται νέα πρόσκληση")
			case c.Verified:
				mark = T("✓ επαληθευμένη")
			}
			// the shield only once the safety number (which covers the ML-KEM key) was compared
			pq := T("🛡 κβαντική προστασία")
			switch {
			case !c.KEMSigned(): // no key, or not signed (an older invite)
				pq = T("παλιά πρόσκληση — ζήτα νέα")
			case !c.Verified:
				pq = T("κβαντικό κλειδί — επιβεβαίωσε τον αριθμό ασφαλείας")
			}
			items = append(items, Tf("%s  #%s   ·   %s   ·   %s", c.Name, core.ShortTag(c.Pub), mark, pq))
		}
	}
	a.lbContacts.SetModel(items)
	a.shareFilesLbl.SetText(Tf("Αρχεία προς μοίρασμα: %d (τα ίδια με την καρτέλα «Κλείδωμα»).", len(a.files)))
}

func (a *app) saveIdentity() error {
	if err := a.identity.Save(identityPath(), a.identityPw); err != nil {
		return err
	}
	a.recoveryIdentitySaved()
	return nil
}

// pqNote: some recipients have an old invite, so the file/text is not post-quantum.
const pqNote = "Κάποιες επαφές έχουν παλιά πρόσκληση· το αρχείο κλειδώνεται χωρίς κβαντική προστασία. Ζήτα τους νέα πρόσκληση."

func (a *app) createIdentity() {
	name, p1, p2 := strings.TrimSpace(a.idName.Text()), a.idPw1.Text(), a.idPw2.Text()
	if name == "" {
		a.warn(T("Γράψε το όνομά σου."))
		return
	}
	if !a.strongEnough(p1) {
		return
	}
	if p1 != p2 {
		a.warn(T("Οι δύο κωδικοί δεν ταιριάζουν."))
		return
	}
	a.run(T("Δημιουργία ταυτότητας…"), func(ctx context.Context, prog core.Progress) (string, error) {
		id, err := core.NewIdentity(name)
		if err != nil {
			return "", err
		}
		if err := id.Save(identityPath(), p1); err != nil {
			return "", err
		}
		a.mw.Synchronize(func() {
			a.identity, a.identityPw = id, p1
			core.SetActiveIdentity(id)
			a.idPw1.SetText("")
			a.idPw2.SetText("")
			a.refreshIdentity()
			a.recoveryIdentitySaved()
		})
		return T("Η ταυτότητα δημιουργήθηκε.\n\nΚΑΝΕ ΤΩΡΑ ΑΝΤΙΓΡΑΦΟ: πάτα «Αντίγραφο κλειδιού…» (στικάκι ή χαρτί). Αν χαθεί το κλειδί, τα κοινόχρηστα αρχεία δεν ανοίγουν."), nil
	})
}

func (a *app) unlockIdentity() {
	pw := a.idPw.Text()
	kr := a.sess.kr
	if pw == "" && kr == nil {
		a.warn(T("Γράψε τον κωδικό της ταυτότητας."))
		return
	}
	a.run(T("Ξεκλείδωμα ταυτότητας…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var id *core.Identity
		var err error
		if pw == "" { // empty box: the session's passwords, silently
			if err := core.ArchiveKDFOK(identityPath()); err != nil {
				return "", err
			}
			var i int
			i, err = sessionTry(kr, func(p string) error {
				v, e := core.LoadIdentity(identityPath(), p)
				if e == nil {
					id, pw = v, string([]byte(p))
				}
				return e
			})
			if err == nil && i < 0 {
				err = errors.New(T("Ο κωδικός της συνεδρίας δεν ξεκλειδώνει την ταυτότητα· γράψε τον κωδικό της."))
			}
		} else {
			if err := a.pwGate(ctx, true); err != nil {
				return "", err
			}
			id, err = core.LoadIdentity(identityPath(), pw)
			a.pwResult(true, err)
		}
		if err != nil {
			return "", err
		}
		var upErr error
		a.mw.Synchronize(func() { a.identityOpened(id, pw, &upErr) })
		if upErr != nil {
			return quietPrefix + Tf("Γεια σου, %s. Η ταυτότητα ξεκλειδώθηκε, αλλά η αναβάθμισή της δεν αποθηκεύτηκε: %s", id.Name, errText(upErr)), nil
		}
		return quietPrefix + Tf("Γεια σου, %s. Η ταυτότητα ξεκλειδώθηκε.", id.Name), nil
	})
}

// identityOpened makes id the unlocked identity (UI thread). With upErr != nil an
// upgraded identity (new signing / post-quantum keys) is saved and the error returned
// there; without it the upgrade is saved quietly.
func (a *app) identityOpened(id *core.Identity, pw string, upErr *error) {
	var err error
	upgraded := id.Upgraded
	if upgraded {
		err = id.SaveUpgraded(identityPath(), pw)
	}
	if upErr != nil {
		*upErr = err
	}
	a.identity, a.identityPw = id, pw
	core.SetActiveIdentity(id)
	a.idPw.SetText("")
	a.refreshIdentity()
	if upgraded && err == nil {
		a.recoveryIdentitySaved()
	}
	a.recoveryReseal()
}

func (a *app) chooseIdentityFile() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Πού είναι το κλειδί σου (π.χ. στο στικάκι);"), Filter: T("Κλειδί Zzip (*.zzid)|*.zzid")}
	if ok, _ := dlg.ShowOpen(a.mw); ok {
		setSetting("IdentityPath", dlg.FilePath)
		a.refreshIdentity()
	}
}

// backupIdentity: save a copy on a USB stick / folder, keep the key ONLY on the stick, or print it.
func (a *app) backupIdentity() {
	var dlg *walk.Dialog
	choice := 0
	btn := func(text, help string, n int) []Widget {
		return []Widget{
			PushButton{Text: text, MinSize: Size{Height: 34}, OnClicked: func() { choice = n; dlg.Accept() }},
			TextLabel{Text: help, TextColor: gdiColor(cMuted), MinSize: Size{Width: 470}, MaxSize: Size{Width: 470}},
		}
	}
	children := []Widget{Label{Text: T("Πού να φυλάξω το κλειδί σου;"), Font: Font{Family: fontSemibold, PointSize: 12}}}
	children = append(children, btn(T("Αντίγραφο σε στικάκι ή φάκελο…"), T("Ένα αντίγραφο εκεί· το κλειδί μένει και στον υπολογιστή."), 1)...)
	children = append(children, btn(T("Κλειδί ΜΟΝΟ στο στικάκι…"), T("Μεταφέρεται στο στικάκι και σβήνεται από τον υπολογιστή. Χωρίς το στικάκι δεν ανοίγουν τα κοινόχρηστα."), 2)...)
	children = append(children, btn(T("Εκτύπωση σε χαρτί"), T("Σελίδα με QR και κείμενο. Φύλαξέ τη χωριστά από τον κωδικό."), 3)...)
	children = append(children, TextLabel{MinSize: Size{Width: 470}, MaxSize: Size{Width: 470}, Text: T("Σε όλες τις περιπτώσεις το κλειδί είναι κρυπτογραφημένο με τον κωδικό της ταυτότητάς σου."), TextColor: gdiColor(cMuted)})
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Αντίγραφο κλειδιού"), MinSize: Size{Width: 520},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 6}, Children: children}).Run(a.mw); err != nil || choice == 0 {
		return
	}
	switch choice {
	case 1, 2:
		fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Διάλεξε το στικάκι ή τον φάκελο")}
		if ok, _ := fd.ShowBrowseFolder(a.mw); !ok {
			return
		}
		dest := filepath.Join(fd.FilePath, Tf("Zzip-κλειδί-%s.zzid", safeFileName(a.identity.Name)))
		if err := a.identity.Save(dest, a.identityPw); err != nil {
			a.fail(err)
			return
		}
		if _, err := core.LoadIdentity(dest, a.identityPw); err != nil { // verify the copy
			a.fail(errors.New(Tf("Το αντίγραφο δεν επαληθεύτηκε: %s", errText(err))))
			return
		}
		if choice == 2 {
			old := identityPath()
			setSetting("IdentityPath", dest)
			if !strings.EqualFold(old, dest) {
				core.WipeAndRemove(old)
			}
			walk.MsgBox(a.mw, appName, Tf("Το κλειδί είναι πλέον ΜΟΝΟ στο:\n%s\n\nΒάζε το στικάκι όταν ανοίγεις κοινόχρηστα αρχεία. Κάνε και δεύτερο αντίγραφο (π.χ. σε χαρτί)!", dest), walk.MsgBoxIconInformation)
		} else {
			walk.MsgBox(a.mw, appName, Tf("Το αντίγραφο αποθηκεύτηκε και επαληθεύτηκε:\n%s", dest), walk.MsgBoxIconInformation)
		}
		a.refreshIdentity()
	case 3:
		if err := a.printBackup(); err != nil {
			a.fail(err)
		}
	}
}

func safeFileName(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(`\/:*?"<>|`, r) || r < 32 {
			return '_'
		}
		return r
	}, s)
}

// printKeyDirs: the folders printBackup made. Each one holds the identity key as text
// and as a QR picture, so it is shredded at the first of: the three-minute timer, the
// session end, and (if Zzip is stopped before any of those) the next start, which finds
// it in the sealed list of folders with plaintext (core.NotePlainDir).
var printKeyDirs struct {
	mu   sync.Mutex
	dirs map[string]bool
	once sync.Once
}

// notePrintKeyDir remembers dir and makes sure the session end wipes it.
func (a *app) notePrintKeyDir(dir string) {
	printKeyDirs.mu.Lock()
	if printKeyDirs.dirs == nil {
		printKeyDirs.dirs = map[string]bool{}
	}
	printKeyDirs.dirs[dir] = true
	printKeyDirs.mu.Unlock()
	printKeyDirs.once.Do(func() { a.onSessionEnd(func(bool) { wipePrintKeyDirs() }) })
}

// wipePrintKeyDir shreds one printed-key folder and forgets it; safe to call again.
func wipePrintKeyDir(dir string) {
	printKeyDirs.mu.Lock()
	delete(printKeyDirs.dirs, dir)
	printKeyDirs.mu.Unlock()
	wipeDir(dir)
	core.ForgetPlainDir(dir) // still there (the shredding failed): stays listed
}

// wipePrintKeyDirs shreds every printed-key folder still around (the session end).
func wipePrintKeyDirs() {
	printKeyDirs.mu.Lock()
	dirs := make([]string, 0, len(printKeyDirs.dirs))
	for d := range printKeyDirs.dirs {
		dirs = append(dirs, d)
	}
	printKeyDirs.mu.Unlock()
	for _, d := range dirs {
		wipePrintKeyDir(d)
	}
}

// printBackup builds a printable page (QR + text) and opens it; the browser's print dialog does the rest.
func (a *app) printBackup() error {
	txt, err := a.identity.BackupText(a.identityPw)
	if err != nil {
		return err
	}
	// the folder is recorded BEFORE the key is written into it: a crash, an exit or a
	// Windows shutdown inside the three minutes used to leave the key on the disk for
	// ever (it was in neither the partial-extract list nor the relock journal)
	dir, err := os.MkdirTemp("", core.PlainDirPattern("zzip-print"))
	if err != nil {
		return err
	}
	if err := core.NotePlainDir(dir); err != nil {
		os.RemoveAll(dir) // nothing written into it yet
		return errors.New(Tf("Δεν καταγράφηκε ο προσωρινός φάκελος για το αντίγραφο (%s)· δεν τύπωσα τίποτα", errText(err)))
	}
	a.notePrintKeyDir(dir)
	png := filepath.Join(dir, "qr.png")
	if err := saveQR(txt, png, 520); err != nil {
		wipePrintKeyDir(dir)
		return err
	}
	// a QR that cannot be read back must never be printed: a blank picture on the paper
	// is a recovery copy the user believes in and that does not work
	b, err := os.ReadFile(png)
	if err != nil || len(b) == 0 {
		wipePrintKeyDir(dir)
		if err == nil {
			err = errors.New(T("το αρχείο βγήκε κενό"))
		}
		return errors.New(Tf("Ο κωδικός QR δεν διαβάστηκε (%s)· δεν τύπωσα τίποτα, για να μη φυλάξεις αντίγραφο που δεν δουλεύει", errText(err)))
	}
	var lines []string
	for i := 0; i < len(txt); i += 48 {
		lines = append(lines, txt[i:min(i+48, len(txt))])
	}
	page := `<!DOCTYPE html><html lang="` + langMetas[curLang()].Tag + `"><meta charset="utf-8"><title>` + T("Zzip – αντίγραφο κλειδιού") + `</title>
<style>body{font-family:Inter,Segoe UI,Arial,sans-serif;max-width:720px;margin:40px auto;color:#0f172a}
h1{font-size:22px}.qr{width:300px}.code{font-family:Consolas,monospace;font-size:13px;background:#f3f5fa;padding:12px;border-radius:8px}
.warn{border:2px solid #f59e0b;border-radius:8px;padding:10px 14px}</style>
<h1>` + Tf("Zzip – αντίγραφο κλειδιού του/της %s", html.EscapeString(a.identity.Name)) + `</h1>
<p class="warn">` + T("Φύλαξε αυτό το χαρτί σε ασφαλές μέρος, <b>χωριστά από τον κωδικό</b>. Το κλειδί είναι κρυπτογραφημένο: χωρίς τον κωδικό της ταυτότητας δεν χρησιμοποιείται.") + `</p>
<p><img class="qr" src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(b) + `"></p>
<p>` + T("Επαναφορά: Zzip → Κοινή χρήση → «Επαναφορά από στικάκι / αρχείο / χαρτί» → φωτογραφία του QR ή πληκτρολόγηση του κειμένου:") + `</p>
<p class="code">` + strings.Join(lines, "<br>") + `</p>
<script>window.onload=function(){window.print()}</script></html>`
	page_ := filepath.Join(dir, "zzip-kleidi.html")
	if err := os.WriteFile(page_, []byte(page), 0o600); err != nil {
		wipePrintKeyDir(dir)
		return err
	}
	time.AfterFunc(3*time.Minute, func() { wipePrintKeyDir(dir) }) // the browser has loaded it by then
	if err := shellOpen(page_); err != nil {
		wipePrintKeyDir(dir)
		return err
	}
	return nil
}

func (a *app) restoreIdentity() {
	var dlg *walk.Dialog
	var te *walk.TextEdit
	var pwE *walk.LineEdit
	var restored *core.Identity
	var restoredPw string
	try := func(text string) {
		pw := pwE.Text()
		id, err := core.RestoreBackup(text, pw)
		if err != nil {
			walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
			return
		}
		restored, restoredPw = id, pw
		dlg.Accept()
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Επαναφορά κλειδιού"), MinSize: Size{Width: 560, Height: 380},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("1. Κωδικός της ταυτότητας"), Font: Font{Family: fontSemibold, PointSize: 11}},
			LineEdit{AssignTo: &pwE, PasswordMode: true},
			Label{Text: T("2. Από πού;"), Font: Font{Family: fontSemibold, PointSize: 11}},
			PushButton{Text: T("Αρχείο κλειδιού (.zzid) από στικάκι ή φάκελο…"), OnClicked: func() {
				fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Αρχείο κλειδιού"), Filter: T("Κλειδί Zzip (*.zzid)|*.zzid")}
				if ok, _ := fd.ShowOpen(dlg); !ok {
					return
				}
				id, err := core.LoadIdentity(fd.FilePath, pwE.Text())
				a.pwResult(true, err) // counted; the wait applies to the unlock jobs
				if err != nil {
					walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
					return
				}
				restored, restoredPw = id, pwE.Text()
				dlg.Accept()
			}},
			PushButton{Text: T("Φωτογραφία ή εικόνα του QR από το χαρτί…"), OnClicked: func() {
				fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Εικόνα QR"), Filter: T("Εικόνες (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg")}
				if ok, _ := fd.ShowOpen(dlg); !ok {
					return
				}
				txt, err := readQRFile(fd.FilePath)
				if err != nil {
					walk.MsgBox(dlg, appName, qrReadMsg(err), walk.MsgBoxIconError)
					return
				}
				try(txt)
			}},
			Label{Text: T("…ή πληκτρολόγησε / επικόλλησε το κείμενο του χαρτιού:")},
			TextEdit{AssignTo: &te, VScroll: true},
			PushButton{Text: T("Επαναφορά από το κείμενο"), OnClicked: func() { try(te.Text()) }},
		},
	}.Run(a.mw)
	if err != nil || restored == nil {
		return
	}
	if err := restored.Save(identityPath(), restoredPw); err != nil {
		a.fail(err)
		return
	}
	a.identity, a.identityPw = restored, restoredPw
	core.SetActiveIdentity(restored)
	a.refreshIdentity()
	a.recoveryIdentitySaved()
	walk.MsgBox(a.mw, appName, Tf("Το κλειδί του/της «%s» επανήλθε.", restored.Name), walk.MsgBoxIconInformation)
}

// invitePNGName is the name of the QR picture inside a temporary folder: a file name,
// never shown, so it is not translated.
const invitePNGName = "Zzip-πρόσκληση.png"

// showInvite: QR code + text code with your name and PUBLIC key.
func (a *app) showInvite() {
	code := a.identity.Invite()
	dir, _ := os.MkdirTemp("", "zzip-qr-")
	png := filepath.Join(dir, invitePNGName)
	if err := saveQRLevel(code, png, 540, "L"); err != nil { // v4 invites are ~1,850 characters: low ECC, 3+ px per module
		a.fail(err)
		return
	}
	img, err := walk.NewImageFromFileForDPI(png, 96)
	if err != nil {
		a.fail(err)
		return
	}
	var dlg *walk.Dialog
	_, derr := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Η πρόσκλησή μου"), MinSize: Size{Width: 600},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Δείξε το QR ή στείλε τον κωδικό σε όποιον θέλει να σου μοιράζεται αρχεία."), Font: Font{Family: fontSemibold, PointSize: 11}},
			Label{Text: T("Περιέχει μόνο το όνομα και το ΔΗΜΟΣΙΟ σου κλειδί· δεν είναι μυστικό."), TextColor: gdiColor(cMuted)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{HSpacer{}, ImageView{Image: img, MinSize: Size{Width: 540, Height: 540}, Mode: ImageViewModeCenter}, HSpacer{}}},
			TextEdit{Text: code, ReadOnly: true, MinSize: Size{Height: 50}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("Αντιγραφή κωδικού πρόσκλησης"), OnClicked: func() { walk.Clipboard().SetText(code) }},
				PushButton{Text: T("Αποθήκευση εικόνας QR…"), OnClicked: func() {
					fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Αποθήκευση QR"), Filter: "PNG (*.png)|*.png", FilePath: Tf("Zzip-πρόσκληση-%s.png", safeFileName(a.identity.Name))}
					if ok, _ := fd.ShowSave(dlg); ok {
						out := fd.FilePath
						if !strings.HasSuffix(strings.ToLower(out), ".png") {
							out += ".png"
						}
						saveQRLevel(code, out, 900, "L")
					}
				}},
				HSpacer{},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { dlg.Accept() }},
			}},
			Label{Text: T("Μετά συγκρίνετε τον «αριθμό ασφαλείας» (όπως στο Signal), από κοντά ή στο τηλέφωνο."), TextColor: gdiColor(cMuted)},
		},
	}.Run(a.mw)
	if derr != nil {
		a.fail(derr)
	}
	os.RemoveAll(dir)
}

func (a *app) needIdentity() bool {
	if a.identity == nil {
		a.warn(T("Ξεκλείδωσε ή φτιάξε πρώτα την ταυτότητά σου (καρτέλα «Κοινή χρήση»)."))
		a.showPage(pageShare)
		return false
	}
	return true
}

func (a *app) addContact() {
	if !a.needIdentity() {
		return
	}
	var dlg *walk.Dialog
	var te *walk.TextEdit
	var got core.Contact
	accept := func(text string) {
		c, err := core.ParseInvite(text)
		if err != nil {
			walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
			return
		}
		if d, ok := a.identity.ClassifyInvite(c).(core.Conflict); ok {
			walk.MsgBox(dlg, appName, d.Reason, walk.MsgBoxIconError)
			return
		}
		got = c
		dlg.Accept()
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Νέα επαφή"), MinSize: Size{Width: 540, Height: 300},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Από εικόνα QR (screenshot ή φωτογραφία της πρόσκλησης):"), Font: Font{Family: fontSemibold, PointSize: 11}},
			PushButton{Text: T("Άνοιγμα εικόνας QR…"), OnClicked: func() {
				fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Εικόνα QR"), Filter: T("Εικόνες (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg")}
				if ok, _ := fd.ShowOpen(dlg); !ok {
					return
				}
				txt, err := readQRFile(fd.FilePath)
				if err != nil {
					walk.MsgBox(dlg, appName, qrReadMsg(err), walk.MsgBoxIconError)
					return
				}
				accept(txt)
			}},
			Label{Text: T("…ή επικόλλησε τον κωδικό πρόσκλησης (ZZIP-CONTACT:…):"), Font: Font{Family: fontSemibold, PointSize: 11}},
			TextEdit{AssignTo: &te, VScroll: true},
			PushButton{Text: T("Προσθήκη"), OnClicked: func() { accept(te.Text()) }},
		},
	}.Run(a.mw)
	if err != nil || got.Pub == nil {
		return
	}
	d := a.identity.ClassifyInvite(got)
	switch d := d.(type) {
	case core.Conflict:
		walk.MsgBox(a.mw, appName, d.Reason, walk.MsgBoxIconError)
		return
	case core.KeyRotation:
		msg := Tf("Τα κλειδιά άλλαξαν: η πρόσκληση έχει το όνομα «%[1]s» αλλά ΑΛΛΑ κλειδιά από αυτά που έχεις.\n\nΣυμβαίνει όταν η επαφή έφτιαξε νέα ταυτότητα (νέος υπολογιστής, χαμένο κλειδί)· μπορεί όμως να είναι και άλλος με το ίδιο όνομα.\n\nΝα αντικατασταθούν τα κλειδιά της «%[1]s»; Θα πρέπει να συγκρίνετε ξανά τον αριθμό ασφαλείας.", d.Old.Name)
		if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
	case core.SameKeysRename:
		if d.Unchanged {
			walk.MsgBox(a.mw, appName, Tf("Η επαφή «%s» υπάρχει ήδη με τα ίδια κλειδιά.", d.Old.Name), walk.MsgBoxIconInformation)
			return
		}
	}
	list, i := core.ApplyInvite(a.identity.Contacts, d)
	old := a.identity.Contacts
	a.identity.Contacts = list
	if err := a.saveIdentity(); err != nil {
		a.identity.Contacts = old
		a.fail(err)
		return
	}
	a.refreshIdentity()
	if r, ok := d.(core.SameKeysRename); ok {
		var what []string
		if r.Renamed {
			what = append(what, Tf("μετονομάστηκε από «%s» σε «%s»", r.Old.Name, r.New.Name))
		}
		if r.KEMUpgraded {
			what = append(what, T("αναβαθμίστηκε σε κβαντικά ανθεκτική κρυπτογράφηση"))
		}
		note := Tf("Η επαφή %s.", strings.Join(what, T(" και ")))
		if r.Old.Verified {
			note += " " + T("Δεν είναι πια επαληθευμένη: συγκρίνετε ξανά τον αριθμό ασφαλείας (δεν καλύπτει το όνομα).")
		}
		walk.MsgBox(a.mw, appName, note, walk.MsgBoxIconInformation)
	}
	a.verifyDialog(i)
}

func (a *app) showSafetyNumber() {
	if a.identity == nil {
		return
	}
	if i := a.lbContacts.CurrentIndex(); i >= 0 && i < len(a.identity.Contacts) {
		a.verifyDialog(i)
	}
}

// verifyDialog shows the Signal-style safety number: both people must see the same 60 digits.
func (a *app) verifyDialog(i int) {
	c := a.identity.Contacts[i]
	sn, ver := core.ContactSafetyNumberV(a.identity, c)
	verText := T("Έκδοση 1 (χωρίς κβαντικά ανθεκτικό κλειδί). Αν ο άλλος βλέπει έκδοση 2, να πατήσει εκεί «Ο άλλος βλέπει έκδοση 1;» και να ανταλλάξετε νέες προσκλήσεις")
	if ver == 2 {
		verText = T("Έκδοση 2 — με κβαντικά ανθεκτικό κλειδί")
	}
	var numLbl *walk.Label
	var verLbl *walk.TextLabel
	showV1 := func() {
		groups := strings.Fields(core.ContactSafetyNumberV1(a.identity, c))
		numLbl.SetText(strings.Join(groups[:4], "   ") + "\n" + strings.Join(groups[4:8], "   ") + "\n" + strings.Join(groups[8:], "   "))
		verLbl.SetText(T("Έκδοση 1: αν ο άλλος βλέπει έκδοση 1, συγκρίνετε αυτόν και ανταλλάξτε νέες προσκλήσεις"))
	}
	groups := strings.Fields(sn)
	rows := strings.Join(groups[:4], "   ") + "\n" + strings.Join(groups[4:8], "   ") + "\n" + strings.Join(groups[8:], "   ")
	var dlg *walk.Dialog
	var chk *walk.CheckBox
	var okBtn *walk.PushButton
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: Tf("Αριθμός ασφαλείας με «%s»", c.Name), MinSize: Size{Width: 520}, MaxSize: Size{Width: 560}, DefaultButton: &okBtn,
		Layout: VBox{Margins: Margins{Left: 22, Top: 18, Right: 22, Bottom: 16}, Spacing: 10},
		Children: []Widget{
			Label{Text: T("Συγκρίνετε αυτόν τον αριθμό (όπως στο Signal):"), Font: Font{Family: fontSemibold, PointSize: 11}},
			Label{AssignTo: &numLbl, Text: rows, Font: Font{Family: "Consolas", PointSize: 16}, TextAlignment: AlignCenter},
			TextLabel{AssignTo: &verLbl, Text: Tf("%s. Συγκρίνετε αριθμούς της ίδιας έκδοσης.", verText), TextColor: gdiColor(cMuted), MinSize: Size{Width: 470}, MaxSize: Size{Width: 470}},
			PushButton{Text: T("Ο άλλος βλέπει έκδοση 1;"), Visible: ver == 2, OnClicked: showV1},
			TextLabel{MinSize: Size{Width: 470}, MaxSize: Size{Width: 470}, Text: Tf("Ο/η %s ανοίγει Zzip → Κοινή χρήση → εσένα → «Αριθμός ασφαλείας». Αν οι 60 αριθμοί είναι ίδιοι, κανείς δεν έβαλε ψεύτικο κλειδί ανάμεσά σας. Συγκρίνετε από κοντά ή σε τηλεφώνημα, όχι με το ίδιο μήνυμα που ήρθε η πρόσκληση.", c.Name), TextColor: gdiColor(cMuted)},
			CheckBox{AssignTo: &chk, Text: T("Τον συγκρίναμε και είναι ίδιος → επαληθευμένη επαφή"), Checked: c.Verified},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{HSpacer{},
				PushButton{AssignTo: &okBtn, Text: "OK", OnClicked: func() { c.Verified = chk.Checked(); dlg.Accept() }}}},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK {
		return
	}
	a.identity.Contacts[i].Verified = c.Verified
	a.saveIdentity()
	a.refreshIdentity()
}

func (a *app) removeContact() {
	if a.identity == nil {
		return
	}
	i := a.lbContacts.CurrentIndex()
	if i < 0 || i >= len(a.identity.Contacts) {
		return
	}
	if walk.MsgBox(a.mw, appName, Tf("Αφαίρεση της επαφής «%s»;\n(Τα αρχεία που της έχεις ήδη στείλει συνεχίζουν να ανοίγουν σε αυτήν.)", a.identity.Contacts[i].Name), walk.MsgBoxYesNo) != walk.DlgCmdYes {
		return
	}
	a.identity.Contacts = append(a.identity.Contacts[:i], a.identity.Contacts[i+1:]...)
	a.saveIdentity()
	a.refreshIdentity()
}

func (a *app) createShared() {
	if !a.requirePro() {
		return
	}
	if !a.needIdentity() {
		return
	}
	if len(a.files) == 0 {
		a.warn(T("Πρόσθεσε πρώτα αρχεία (κουμπιά «+ Αρχεία» / «+ Φάκελος»)."))
		return
	}
	sel := a.lbContacts.SelectedIndexes()
	if len(sel) == 0 {
		a.warn(T("Διάλεξε από τη λίστα τις επαφές που θα μπορούν να το ανοίγουν."))
		return
	}
	if len(sel) > core.MaxRecipients-1 {
		a.warn(Tn(core.MaxRecipients-1, "Μέχρι %d επαφή ανά αρχείο.", "Μέχρι %d επαφές ανά αρχείο."))
		return
	}
	keys := [][]byte{a.identity.Public()}
	var names, unverified []string
	var chosen []core.Contact
	for _, i := range sel {
		c := a.identity.Contacts[i]
		if len(c.SignPub) == 0 {
			walk.MsgBox(a.mw, appName, Tf("Η επαφή «%s» είναι από παλιότερη έκδοση. Ζήτα της νέα πρόσκληση (QR) και πρόσθεσέ την ξανά.", c.Name), walk.MsgBoxIconWarning)
			return
		}
		keys = append(keys, c.Pub)
		names = append(names, c.Name)
		chosen = append(chosen, c)
		if !c.Verified {
			unverified = append(unverified, c.Name)
		}
	}
	if len(unverified) > 0 {
		walk.MsgBox(a.mw, appName, Tf("Πρώτα επαλήθευσε τον αριθμό ασφαλείας με: %s.\n\nΑλλιώς κάποιος που άλλαξε την πρόσκληση στη διαδρομή θα μπορούσε να διαβάσει το αρχείο. (Διπλό κλικ στην επαφή → σύγκριση των 60 αριθμών.)", strings.Join(unverified, ", ")), walk.MsgBoxIconWarning)
		return
	}
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Αποθήκευση κοινόχρηστου αρχείου"), Filter: "Zzip (*.zzip)|*.zzip", FilePath: Tf("Κοινόχρηστο%s", ext)}
	if ok, _ := fd.ShowSave(a.mw); !ok {
		return
	}
	out := fd.FilePath
	if !strings.EqualFold(filepath.Ext(out), ext) {
		out += ext
	}
	files := append([]string{}, a.files...)
	if !a.confirmShred(files) {
		return
	}
	shred := a.cbShred2.Checked()
	a.runThen(T("Δημιουργία κοινόχρηστου αρχείου…"), func(ctx context.Context, prog core.Progress) (string, error) {
		if _, err := core.CreateShared(ctx, out, files, keys, a.identity, prog); err != nil {
			return "", err
		}
		actRecord(actLock, areaArchive)
		msg := Tf("Έτοιμο: %s\n\nΑνοίγει μόνο από εσένα και: %s (ο καθένας με τη δική του ταυτότητα). Στείλ' το όπως θέλεις: email, cloud, στικάκι.",
			filepath.Base(out), strings.Join(names, ", "))
		if core.SharedPQ(chosen) {
			msg += "\n\n" + T("Κβαντικά ανθεκτική κρυπτογράφηση.")
		} else {
			msg += "\n\n" + T(pqNote)
		}
		if shred {
			msg += a.shredAfter(ctx, out, "", files, prog)
		}
		return msg, nil
	}, func() {
		if shred {
			a.files = nil
			a.refresh()
		}
		exec.Command(explorerExe(), "/select,", out).Start()
	})
}
