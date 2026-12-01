package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

const pagePasswords = 7

// The long messages of this page, kept here as whole catalogue keys: a translator sees
// one paragraph at a time and no «+» to reorder around.
const (
	// pwExtensionHelp: %[1]s is the extension folder, %[2]s its expected ID.
	pwExtensionHelp = `Εγκατάσταση της επέκτασης (μία φορά σε κάθε browser):

1. Άνοιξε τη διεύθυνση chrome://extensions (Edge: edge://extensions, Brave: brave://extensions).
2. Ενεργοποίησε τη «Λειτουργία προγραμματιστή» (Developer mode).
3. Πάτα «Φόρτωση μη πακεταρισμένης» (Load unpacked).
4. Διάλεξε τον φάκελο που μόλις άνοιξε:
     %[1]s
5. Καρφίτσωσε το εικονίδιο του Zzip στη γραμμή εργαλείων (κουμπί με το κομμάτι παζλ).

Μετά: σε σελίδα σύνδεσης πάτα το εικονίδιο του Zzip ή Ctrl+Shift+L και διάλεξε λογαριασμό.

Η επέκταση πρέπει να δείχνει ID: %[2]s`

	// pwLeakAskMsg asks before anything is sent to the Pwned Passwords service.
	pwLeakAskMsg = `Έλεγχος αν οι κωδικοί σου εμφανίζονται σε γνωστές διαρροές, με την υπηρεσία «Pwned Passwords» του Have I Been Pwned (api.pwnedpasswords.com), όπως κάνουν το Bitwarden και το 1Password.

Τι στέλνεται: για κάθε κωδικό μόνο τα 5 πρώτα ψηφία ενός αποτυπώματος, όχι ο κωδικός. Το αποτύπωμα (SHA-1) δεν αντιστρέφεται, και τα ίδια 5 ψηφία έχουν εκατοντάδες άλλοι κωδικοί: η υπηρεσία στέλνει πίσω όλους αυτούς και η σύγκριση γίνεται εδώ, στον υπολογιστή σου. Η απάντηση συμπληρώνεται με ψεύτικες εγγραφές, ώστε ούτε το μέγεθός της να μη δείχνει κάτι.

Δεν στέλνονται: κωδικοί, ονόματα χρηστών, σελίδες ή οτιδήποτε άλλο. Η υπηρεσία βλέπει τη διεύθυνση IP σου, όπως σε κάθε σύνδεση.

Να γίνει ο έλεγχος;`

	// pwRollbackMsg: %d is the counter of the file, then the highest one seen.
	pwRollbackMsg = `ΠΡΟΣΟΧΗ: αυτό το αρχείο κωδικών είναι ΠΑΛΙΟΤΕΡΟ από αυτό που χρησιμοποίησες τελευταία φορά (αποθήκευση #%d, ενώ είχες φτάσει στην #%d).

Ίσως κάποιος (ή ο συγχρονισμός του cloud, ή ένα παλιό αντίγραφο) το αντικατέστησε: αλλαγμένοι κωδικοί μπορεί να έχουν γυρίσει πίσω και νεότεροι να λείπουν.

Να το ανοίξω παρ' όλα αυτά;`
)

func defaultPwVaultPath() string {
	base := os.Getenv("APPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "passwords.zzip")
}

func pwVaultPath() string {
	if p := getSetting("PwVaultPath"); p != "" {
		return p
	}
	return defaultPwVaultPath()
}

type pwUI struct {
	setup, locked, open               *walk.Composite
	newPw1, newPw2, unlockPw, search  *walk.LineEdit
	list                              *walk.ListBox
	title, url, user, pass, totp      *walk.LineEdit
	notes                             *walk.TextEdit
	show                              *walk.CheckBox
	code, health, pathLbl, lockedPath *walk.Label
	shown                             []int // vault indexes in the list
	cur                               string
	dirty                             bool
	lastTotp                          int64
	codeRaw                           string          // the current 2FA code, digits only
	gen                               int             // bumped by every lock: late unlock results are discarded
	afBox                             *walk.Composite // «Συμπλήρωση στον browser»
	afCheck                           *walk.CheckBox
	afStatus                          *walk.Label
	leak                              *walk.Label         // results of «Έλεγχος διαρροής»
	pwned                             map[string]pwnedHit // entry ID → leak count (memory only)
	noCapture                         bool                // the main window is kept out of screen capture (pwCaptureGuard)
	exact                             *walk.CheckBox      // «Μόνο σε αυτή ακριβώς τη διεύθυνση» (PwEntry.ExactHost)
	approvals                         *walk.Label         // where the browser fills without asking (afapproveui_windows.go)
	forget, forgetAll                 *walk.PushButton
}

// pwCaptureGuard keeps the main window out of screenshots, screen recording and screen
// sharing while the unlocked passwords are on screen, the way the viewers are
// (excludeFromCapture); back to normal once they are locked or another page is shown.
func (a *app) pwCaptureGuard() {
	if a.mw == nil {
		return
	}
	on := a.vaultPw != nil && a.page == pagePasswords
	if on == a.pw.noCapture {
		return
	}
	a.pw.noCapture = on
	if on {
		excludeFromCapture(a.mw)
	} else {
		includeInCapture(a.mw)
	}
}

// pwnedHit is a leak found for an entry; sum is the SHA-256 of the password that was
// checked, so the warning goes away once the password is changed.
type pwnedHit struct {
	count int
	sum   [32]byte
}

func (a *app) passwordsPage(section Font, muted walk.Color) Composite {
	p := &a.pw
	field := func(label string, w Widget) []Widget { return []Widget{Label{Text: label, TextColor: muted}, w} }
	details := []Widget{}
	details = append(details, field(T("Τίτλος"), LineEdit{AssignTo: &p.title, OnTextChanged: a.pwChanged})...)
	details = append(details, field(T("Διεύθυνση"), LineEdit{AssignTo: &p.url, OnTextChanged: a.pwChanged})...)
	details = append(details, Label{}, CheckBox{AssignTo: &p.exact, Text: T(pwExactText), Checked: true, OnClicked: a.pwChanged,
		ToolTipText: T("Ο browser συμπληρώνει μόνο σε αυτή τη διεύθυνση, όχι σε υποτομείς της (π.χ. όχι στο login.τράπεζα.gr για το τράπεζα.gr).")})
	details = append(details, field(T("Χρήστης"), LineEdit{AssignTo: &p.user, OnTextChanged: a.pwChanged})...)
	details = append(details, Label{Text: T("Κωδικός"), TextColor: muted}, Composite{
		Layout: HBox{MarginsZero: true, Spacing: 4},
		Children: []Widget{
			LineEdit{AssignTo: &p.pass, PasswordMode: true, MinSize: Size{Width: 120}, OnTextChanged: a.pwChanged},
			CheckBox{AssignTo: &p.show, Text: T("Εμφάνιση"), OnCheckedChanged: func() { p.pass.SetPasswordMode(!p.show.Checked()) }},
			PushButton{Text: T("Τυχαίος"), OnClicked: func() {
				if s, err := core.GeneratePassword(24); err == nil {
					p.pass.SetText(s)
				}
			}},
		},
	})
	details = append(details, field(T("Μυστικό 2FA"), LineEdit{AssignTo: &p.totp, PasswordMode: true, CueBanner: T("προαιρετικό: κλειδί ή otpauth://"), OnTextChanged: a.pwChanged})...)
	details = append(details, Label{Text: T("Κωδικός 2FA"), TextColor: muted}, Label{AssignTo: &p.code, Font: section})
	details = append(details, Label{Text: T("Σημειώσεις"), TextColor: muted}, TextEdit{AssignTo: &p.notes, VScroll: true, MinSize: Size{Height: 54}, OnTextChanged: a.pwChanged})
	details = append(details, Label{Text: "Browser", TextColor: muted}, Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
		Label{AssignTo: &p.approvals, TextColor: muted, EllipsisMode: EllipsisEnd, MinSize: Size{Width: 120}},
		PushButton{AssignTo: &p.forget, Text: T(pwForgetText), Enabled: false, OnClicked: func() { a.pwForgetApprovals(p.cur) }},
	}})

	hero := newPanel(func(w int, sc, fs float64) *uiScene {
		return uiHeroScene(heroSpec{Icon: iconKey, Tone: toneOK, Label: T("Κωδικοί"), Title: T("Κλειδωμένο αρχείο κωδικών"), Chip: T("Κλειδωμένο")}, w, sc, fs, uiM())
	}, func() string { return T("Το αρχείο κωδικών είναι κλειδωμένο") })
	return Composite{
		AssignTo:   &a.pagePasswordsC,
		Visible:    false,
		Background: bgBrush{Color: gdiColor(cCard)},
		Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
		Children: []Widget{
			// 1) no vault yet
			Composite{
				AssignTo: &p.setup,
				Layout:   VBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					Label{Text: T("Φτιάξε το αρχείο κωδικών σου"), Font: section},
					TextLabel{TextColor: muted, MinSize: Size{Width: 500}, Text: T("Όλοι οι κωδικοί σου σε ένα αρχείο, κρυπτογραφημένο με XChaCha20-Poly1305 και Argon2id (1 GB), όπως κάθε .zzip. Ανοίγει μόνο με τον κύριο κωδικό. Δεν πάει πουθενά στο internet· κράτα αντίγραφο σε στικάκι.")},
					Composite{
						Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 8},
						Children: []Widget{
							LineEdit{AssignTo: &p.newPw1, PasswordMode: true, CueBanner: T("Κύριος κωδικός (20+ χαρακτήρες)")},
							LineEdit{AssignTo: &p.newPw2, PasswordMode: true, CueBanner: T("Ξανά ο κύριος κωδικός")},
						},
					},
					pillRow(
						primary(PushButton{Text: T("Δημιουργία αρχείου κωδικών"), OnClicked: a.pwCreate}),
						PushButton{Text: T("Έχω ήδη αρχείο κωδικών…"), OnClicked: a.pwChooseFile},
					),
				},
			},
			// 2) locked
			Composite{
				AssignTo: &p.locked,
				Layout:   VBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					hero.widget(),
					Label{AssignTo: &p.lockedPath, TextColor: muted, EllipsisMode: EllipsisEnd, MaxSize: Size{Width: 640}},
					Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						LineEdit{AssignTo: &p.unlockPw, PasswordMode: true, CueBanner: T("Κύριος κωδικός"), OnKeyDown: func(k walk.Key) {
							if k == walk.KeyReturn {
								a.pwUnlock()
							}
						}},
						primary(PushButton{Text: T("Ξεκλείδωμα"), OnClicked: a.pwUnlock}),
					}},
					pillRow(
						PushButton{Text: T("Άλλο αρχείο…"), OnClicked: a.pwChooseFile},
						PushButton{Text: T("Ξέχασα τον κωδικό"), OnClicked: func() { a.showRecoverWithKitDialog(a.mw) }},
					),
				},
			},
			// 3) open
			Composite{
				AssignTo: &p.open,
				Layout:   VBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						LineEdit{AssignTo: &p.search, CueBanner: T("Αναζήτηση…"), OnTextChanged: a.pwFill},
						PushButton{Text: T("+ Νέος"), OnClicked: a.pwNew},
						primary(PushButton{Text: T("Κλείδωμα"), OnClicked: a.pwLock}),
					}},
					Composite{Layout: HBox{MarginsZero: true, Spacing: 10}, Children: []Widget{
						ListBox{AssignTo: &p.list, MinSize: Size{Width: 210, Height: 300}, MaxSize: Size{Width: 230}, OnCurrentIndexChanged: a.pwSelect},
						Composite{Layout: VBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
							Composite{Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 8}, Children: details},
							Composite{Layout: Flow{MarginsZero: true, Spacing: 8}, Children: []Widget{
								primary(PushButton{Text: T("Αποθήκευση"), OnClicked: a.pwSave}),
								PushButton{Text: T("Αντιγραφή χρήστη"), OnClicked: func() { a.pwCopy(p.user.Text(), T("Ο χρήστης")) }},
								PushButton{Text: T("Αντιγραφή κωδικού"), OnClicked: func() { a.pwCopy(p.pass.Text(), T("Ο κωδικός")) }},
								PushButton{Text: T("Αντιγραφή 2FA"), OnClicked: func() { a.pwTotpTick(true); a.pwCopy(p.codeRaw, T("Ο κωδικός 2FA")) }},
								PushButton{Text: T("Άνοιγμα σελίδας"), OnClicked: a.pwOpenURL},
								dangerPill(PushButton{Text: T("Διαγραφή"), OnClicked: a.pwDelete}),
							}},
						}},
					}},
					Label{AssignTo: &p.health, TextColor: muted},
					Label{AssignTo: &p.leak, TextColor: walk.RGB(0xB0, 0x30, 0x20), EllipsisMode: EllipsisEnd, MaxSize: Size{Width: 900}},
					Label{AssignTo: &p.pathLbl, TextColor: muted, EllipsisMode: EllipsisEnd, MaxSize: Size{Width: 640}},
					pillRow(
						PushButton{Text: T("Εισαγωγή CSV…"), OnClicked: a.pwImport},
						PushButton{Text: T("Αλλαγή κύριου κωδικού…"), OnClicked: a.pwChangeMaster},
						PushButton{Text: T("Έλεγχος διαρροής"), OnClicked: a.pwCheckLeaks},
					),
				},
			},
			// 4) browser autofill (locked and open states)
			Composite{
				AssignTo: &p.afBox,
				Layout:   VBox{Margins: Margins{Top: 6}, Spacing: 4},
				Children: []Widget{
					secLabel(T("Συμπλήρωση στον browser")),
					Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						CheckBox{AssignTo: &p.afCheck, Text: T("Ενεργή συμπλήρωση σε Chrome, Edge και Brave"), OnClicked: a.pwAutofillToggle},
						HSpacer{},
						PushButton{Text: T("Οδηγίες επέκτασης…"), OnClicked: a.pwAutofillHelp},
					}},
					Label{AssignTo: &p.afStatus, TextColor: muted, EllipsisMode: EllipsisEnd, MaxSize: Size{Width: 900}},
					pillRow(PushButton{AssignTo: &p.forgetAll, Text: T(pwForgetAllText), Visible: false, OnClicked: func() { a.pwForgetApprovals("") }}),
				},
			},
		},
	}
}

func (a *app) refreshPasswords() {
	a.pwCaptureGuard() // called on every unlock and lock
	p := &a.pw
	if p.setup == nil {
		return
	}
	_, err := os.Stat(pwVaultPath())
	exists := err == nil
	p.setup.SetVisible(a.vaultPw == nil && !exists)
	p.locked.SetVisible(a.vaultPw == nil && exists)
	p.open.SetVisible(a.vaultPw != nil)
	p.lockedPath.SetText(pwVaultPath())
	p.afBox.SetVisible(a.vaultPw != nil || exists)
	a.pwAutofillRefresh()
	a.pwApprovalsRefresh()
	if a.vaultPw != nil {
		p.pathLbl.SetText(Tf("Αρχείο: %s · κλειδώνει μόνο του μετά από 10 λεπτά αδράνειας", a.vaultPw.Path))
		a.pwFill()
	}
}

// pwAutofillRefresh shows the state of the browser autofill setting.
func (a *app) pwAutofillRefresh() {
	p := &a.pw
	if p.afCheck == nil {
		return
	}
	on := autofillEnabled()
	p.afCheck.SetChecked(on)
	p.forgetAll.SetVisible(a.vaultPw != nil)
	switch {
	case !on:
		p.afStatus.SetText(T("Κλειστή. Ο browser δεν μπορεί να ζητήσει τίποτα από το Zzip."))
	case a.vaultPw == nil:
		p.afStatus.SetText(T("Ενεργή. Ξεκλείδωσε τους κωδικούς εδώ για να συμπληρώνει η επέκταση."))
	default:
		p.afStatus.SetText(T("Ενεργή. Σε σελίδα σύνδεσης πάτα το εικονίδιο του Zzip ή Ctrl+Shift+L. Την πρώτη φορά σε κάθε site το Zzip ρωτά εδώ."))
	}
}

func (a *app) pwAutofillToggle() {
	if err := a.setAutofill(a.pw.afCheck.Checked()); err != nil {
		a.warn(Tf("Δεν άλλαξε η συμπλήρωση στον browser: %s", errText(err)))
	}
	a.pwAutofillRefresh()
}

// pwAutofillHelp opens the extension folder (next to Zzip.exe) and shows how to load it.
func (a *app) pwAutofillHelp() {
	exe, err := os.Executable()
	if err == nil {
		if r, e := filepath.EvalSymlinks(exe); e == nil {
			exe = r
		}
	}
	dir := filepath.Join(filepath.Dir(exe), "extension")
	if st, e := os.Stat(filepath.Join(dir, "manifest.json")); err != nil || e != nil || st.IsDir() {
		a.warn(Tf("Δεν βρέθηκε ο φάκελος της επέκτασης:\n%s\n\nΕγκατάστησε ξανά το Zzip με το πρόγραμμα εγκατάστασης.", dir))
		return
	}
	exec.Command(explorerExe(), dir).Start()
	msg := Tf(pwExtensionHelp, dir, extensionID)
	if !autofillEnabled() {
		msg += "\n\n" + T("Ενεργοποίησε και την επιλογή «Ενεργή συμπλήρωση σε Chrome, Edge και Brave» εδώ στο Zzip.")
	}
	walk.MsgBox(a.mw, appName, msg, walk.MsgBoxIconInformation)
}

func (a *app) pwCreate() {
	if a.busy {
		return
	}
	p := &a.pw
	p1, p2 := p.newPw1.Text(), p.newPw2.Text()
	if !a.strongEnough(p1) {
		return
	}
	if p1 != p2 {
		a.warn(T("Οι δύο κωδικοί δεν ταιριάζουν."))
		return
	}
	path := pwVaultPath()
	if _, err := os.Stat(path + ".bak"); err == nil {
		a.warn(Tf("Υπάρχει αντίγραφο αρχείου κωδικών (%s.bak) χωρίς το κύριο αρχείο.\n\nΜετονόμασέ το σε passwords.zzip για να το ανακτήσεις, ή μετακίνησέ το αλλού αν θέλεις πραγματικά νέο αρχείο.", path))
		return
	}
	gen := p.gen
	a.run(T("Δημιουργία αρχείου κωδικών…"), func(ctx context.Context, prog core.Progress) (string, error) {
		os.MkdirAll(filepath.Dir(path), 0o700)
		core.MakePrivate(filepath.Dir(path))
		v, err := core.CreatePwVault(path, p1, core.MaxParams)
		if err != nil {
			return "", err
		}
		a.mw.Synchronize(func() {
			if gen != p.gen {
				v.Lock()
				return
			}
			rememberPwCounter(v)
			a.vaultPw = v
			afVault.Store(v)
			p.newPw1.SetText("")
			p.newPw2.SetText("")
			a.refreshPasswords()
			a.recoveryReseal()
		})
		return Tf("Το αρχείο κωδικών δημιουργήθηκε.\n\nΧΩΡΙΣ τον κύριο κωδικό δεν ανοίγει από κανέναν. Κράτα αντίγραφο του αρχείου σε στικάκι:\n%s", path), nil
	})
}

func (a *app) pwChooseFile() {
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Αρχείο κωδικών (.zzip)"), Filter: "Zzip (*.zzip)|*.zzip"}
	if ok, _ := fd.ShowOpen(a.mw); ok {
		setSetting("PwVaultPath", fd.FilePath)
		a.pwLock()
	}
}

func (a *app) pwUnlock() {
	if a.busy || a.vaultPw != nil {
		return
	}
	pw := a.pw.unlockPw.Text()
	path := pwVaultPath()
	gen := a.pw.gen
	kr := a.sess.kr
	a.run(T("Ξεκλείδωμα κωδικών…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var v *core.PwVault
		var err error
		if pw == "" && kr != nil { // empty box + «Ξεκλείδωμα»: the session's passwords
			if err := core.ArchiveKDFOK(path); err != nil {
				return "", err
			}
			var i int
			i, err = sessionTry(kr, func(p string) error {
				var e error
				v, e = core.OpenPwVault(path, p)
				return e
			})
			if err == nil && i < 0 {
				err = errors.New(T("Ο κωδικός της συνεδρίας δεν ξεκλειδώνει τους Κωδικούς· γράψε τον κύριο κωδικό."))
			}
		} else {
			if err = a.pwGate(ctx, true); err != nil { // wait earned by wrong passwords (defense.go)
				return "", err
			}
			v, err = core.OpenPwVault(path, pw)
			a.pwResult(true, err)
		}
		if err != nil {
			return "", err
		}
		a.mw.Synchronize(func() {
			if a.pwOpened(v, gen) {
				a.pw.search.SetFocus()
			} else {
				v.Lock() // locked (panic, close, idle) while it was unlocking
			}
		})
		return quietPrefix + Tn(len(v.Entries), "Ξεκλειδώθηκε: %d κωδικός.", "Ξεκλειδώθηκαν: %d κωδικοί."), nil
	})
}

// pwOpened makes v the unlocked vault (UI thread); false if it must be locked instead.
func (a *app) pwOpened(v *core.PwVault, gen int) bool {
	if gen != a.pw.gen || a.vaultPw != nil || !a.pwRollbackOK(v) {
		return false
	}
	a.vaultPw = v
	afVault.Store(v)
	actRecord(actUnlock, areaPasswords)
	a.pw.unlockPw.SetText("")
	a.refreshPasswords()
	a.recoveryReseal()
	return true
}

// pwLock forgets everything (also called on idle, panic and shutdown).
func (a *app) pwLock() {
	afVault.Store(nil) // the browser gets nothing from now on
	a.autofillDropConns()
	a.pw.gen++
	if a.vaultPw != nil {
		if a.pw.dirty {
			if err := a.pwSaveQuiet(); err != nil {
				walk.MsgBox(a.mw, appName, Tf("Οι τελευταίες αλλαγές στους κωδικούς ΔΕΝ αποθηκεύτηκαν: %s", errText(err)), walk.MsgBoxIconError)
			}
		}
		a.vaultPw.Lock()
		a.vaultPw = nil
		clearOurClipboard(a.mw)
	}
	p := &a.pw
	if p.list != nil {
		p.list.SetModel([]string{})
		for _, e := range []*walk.LineEdit{p.title, p.url, p.user, p.pass, p.totp, p.search} {
			e.SetText("")
		}
		p.notes.SetText("")
		p.code.SetText("")
		p.codeRaw = ""
		p.exact.SetChecked(true)
		p.cur, p.dirty = "", false
		p.leak.SetText("")
		a.pwApprovalsRefresh()
	}
	p.pwned = nil
	a.refreshPasswords()
}

func (a *app) pwFill() {
	p := &a.pw
	v := a.vaultPw
	if v == nil || p.list == nil {
		return
	}
	weak, reused := v.Health()
	p.shown = v.Sorted(p.search.Text())
	items := make([]string, len(p.shown))
	sel := -1
	for k, i := range p.shown {
		e := v.Entries[i]
		s := e.Title
		if e.Username != "" {
			s += " · " + e.Username
		}
		if weak[e.ID] || reused[e.ID] || p.pwnedCount(e) > 0 {
			s += "  ⚠"
		}
		items[k] = s
		if e.ID == p.cur {
			sel = k
		}
	}
	p.list.SetModel(items)
	if sel >= 0 {
		p.list.SetCurrentIndex(sel)
	}
	p.health.SetText(Tf("%s · %s · %s (⚠ στη λίστα: άλλαξέ τους)",
		Tn(len(v.Entries), "%d κωδικός", "%d κωδικοί"),
		Tn(len(weak), "%d αδύναμος", "%d αδύναμοι"),
		Tn(countTrue(reused), "%d ίδιος σε πολλές σελίδες", "%d ίδιοι σε πολλές σελίδες")))
	a.pwLeakText()
}

// pwnedCount is how many times e's current password was found in leaks (0: not found
// or not checked; a changed password is not reported any more).
func (p *pwUI) pwnedCount(e core.PwEntry) int {
	h, ok := p.pwned[e.ID]
	if !ok || h.count == 0 || sha256.Sum256([]byte(e.Password)) != h.sum {
		return 0
	}
	return h.count
}

// pwLeakText shows the leaked passwords (the selected entry first) and the last check.
func (a *app) pwLeakText() {
	p := &a.pw
	v := a.vaultPw
	if v == nil || p.leak == nil {
		return
	}
	var lines []string
	n := 0
	for _, i := range v.Sorted("") {
		e := v.Entries[i]
		c := p.pwnedCount(e)
		if c == 0 {
			continue
		}
		n++
		line := Tf("⚠ «%s»: Βρέθηκε σε διαρροές %s φορές — άλλαξέ τον", e.Title, thousandsGR(c))
		if e.ID == p.cur {
			lines = append([]string{line}, lines...)
		} else {
			lines = append(lines, line)
		}
	}
	last := ""
	if t, err := time.Parse(time.RFC3339, getSetting(pwPwnedKey(v.Path))); err == nil {
		last = Tf("Τελευταίος έλεγχος διαρροής: %s", t.Local().Format("02/01/2006 15:04"))
	}
	switch {
	case n == 0 && last == "":
		p.leak.SetText("")
	case n == 0 && p.pwned != nil:
		p.leak.SetText(Tf("%s · κανένας κωδικός δεν βρέθηκε σε γνωστές διαρροές", last))
	case n == 0:
		p.leak.SetText(last)
	case n == 1:
		p.leak.SetText(lines[0])
	default:
		p.leak.SetText(Tf("%s · %s", Tn(n, "%d κωδικός βρέθηκε σε διαρροές", "%d κωδικοί βρέθηκαν σε διαρροές"), lines[0]))
	}
}

// thousandsGR writes 1234567 as 1.234.567.
func thousandsGR(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
}

// pwPwnedKey is the setting with the date of the last leak check of a vault (only the
// date is kept; the results stay in memory until the vault locks).
func pwPwnedKey(path string) string {
	return strings.Replace(pwCounterKey(path), "PwCounter_", "PwPwnedCheck_", 1)
}

// pwCheckLeaks checks every password against the «Have I Been Pwned» list of leaked
// passwords, sending only the first 5 hex digits of each SHA-1 (k-anonymity).
func (a *app) pwCheckLeaks() {
	if a.vaultPw == nil || !a.idle() {
		return
	}
	if err := a.pwSaveQuiet(); err != nil {
		a.fail(err)
		return
	}
	msg := T(pwLeakAskMsg)
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	v := a.vaultPw
	if v == nil || !a.idle() {
		return
	}
	ids := make([]string, len(v.Entries))
	pws := make([]string, len(v.Entries))
	for i, e := range v.Entries {
		ids[i], pws[i] = e.ID, e.Password
	}
	gen := a.pw.gen
	a.keepPw = true
	a.run(T("Έλεγχος διαρροής κωδικών…"), func(ctx context.Context, prog core.Progress) (string, error) {
		res, err := core.CheckPwned(ctx, nil, pws)
		hits := map[string]pwnedHit{}
		found := 0
		for i, c := range res {
			hits[ids[i]] = pwnedHit{count: c, sum: sha256.Sum256([]byte(pws[i]))}
			if c > 0 {
				found++
			}
		}
		clear(pws)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return quietPrefix + T("Ο έλεγχος διαρροής σταμάτησε με «Ακύρωση»."), nil
			}
			return "", fmt.Errorf(T("ο έλεγχος διαρροής δεν ολοκληρώθηκε: %w"), err)
		}
		a.mw.Synchronize(func() {
			if gen != a.pw.gen || a.vaultPw != v {
				return // locked meanwhile: forget the results
			}
			a.pw.pwned = hits
			setSetting(pwPwnedKey(v.Path), time.Now().UTC().Format(time.RFC3339))
			a.pwFill()
		})
		checked := Tn(len(res), "Ελέγχθηκε %d κωδικός", "Ελέγχθηκαν %d κωδικοί")
		switch found {
		case 0:
			return Tf("%s: κανένας δεν βρέθηκε σε γνωστές διαρροές.", checked), nil
		case 1:
			return Tf("%s: 1 βρέθηκε σε γνωστές διαρροές (⚠ στη λίστα). Άλλαξέ τον το συντομότερο, σε κάθε σελίδα που τον χρησιμοποιείς.", checked), nil
		}
		return Tf("%s: %d βρέθηκαν σε γνωστές διαρροές (⚠ στη λίστα). Άλλαξέ τους το συντομότερο, σε κάθε σελίδα που τους χρησιμοποιείς.", checked, found), nil
	})
}

func countTrue(m map[string]bool) int { return len(m) }

func (a *app) pwSelect() {
	p := &a.pw
	v := a.vaultPw
	i := p.list.CurrentIndex()
	if v == nil || i < 0 || i >= len(p.shown) {
		return
	}
	if p.dirty {
		if err := a.pwSaveQuiet(); err != nil {
			a.fail(fmt.Errorf(T("οι αλλαγές δεν αποθηκεύτηκαν: %w"), err))
			return
		}
	}
	e := v.Entries[p.shown[i]]
	p.cur = e.ID
	p.title.SetText(e.Title)
	p.url.SetText(e.URL)
	p.user.SetText(e.Username)
	p.pass.SetText(e.Password)
	p.totp.SetText(e.TOTP)
	p.notes.SetText(strings.ReplaceAll(e.Notes, "\n", "\r\n"))
	p.exact.SetChecked(e.ExactHost)
	p.show.SetChecked(false)
	p.dirty = false
	a.pwTotpTick(true)
	a.pwLeakText()
	a.pwApprovalsRefresh()
}

func (a *app) pwChanged() {
	if a.vaultPw != nil {
		a.pw.dirty = true
	}
}

func (a *app) pwNew() {
	p := &a.pw
	if a.vaultPw == nil || a.busy {
		return
	}
	if p.dirty {
		if err := a.pwSaveQuiet(); err != nil {
			a.fail(fmt.Errorf(T("οι αλλαγές δεν αποθηκεύτηκαν: %w"), err))
			return
		}
	}
	pw, _ := core.GeneratePassword(24)
	e := core.PwEntry{ID: core.NewPwID(), Title: T("Νέος λογαριασμός"), Password: pw, ExactHost: true}
	a.vaultPw.Upsert(e)
	p.cur = e.ID
	p.search.SetText("")
	a.pwFill()
	a.pwSelect()
	p.title.SetFocus()
	p.dirty = true
}

func (a *app) pwEntryFromForm() core.PwEntry {
	p := &a.pw
	return core.PwEntry{
		ID: p.cur, Title: strings.TrimSpace(p.title.Text()), URL: strings.TrimSpace(p.url.Text()),
		Username: strings.TrimSpace(p.user.Text()), Password: p.pass.Text(), TOTP: strings.TrimSpace(p.totp.Text()),
		Notes:     strings.ReplaceAll(p.notes.Text(), "\r\n", "\n"),
		ExactHost: p.exact.Checked(),
	}
}

func (a *app) pwSaveQuiet() error {
	v := a.vaultPw
	if v == nil || !a.pw.dirty {
		return nil
	}
	if a.busy {
		return errors.New(T("περίμενε να τελειώσει η εργασία που τρέχει"))
	}
	if a.pw.cur == "" { // typed into the empty form: that is a new login
		f := a.pwEntryFromForm()
		if f.Title == "" && f.URL == "" && f.Username == "" && f.Password == "" && f.Notes == "" && f.TOTP == "" {
			a.pw.dirty = false
			return nil
		}
		a.pw.cur = core.NewPwID()
	}
	e := a.pwEntryFromForm()
	if e.Title == "" {
		e.Title = e.Username
	}
	for _, old := range v.Entries {
		if old.ID == e.ID {
			e.Folder = old.Folder
		}
	}
	v.Upsert(e)
	if err := v.Save(); err != nil {
		return err // stays dirty: nothing is silently lost
	}
	rememberPwCounter(v)
	a.pw.dirty = false
	return nil
}

func (a *app) pwSave() {
	if a.vaultPw == nil {
		return
	}
	a.pw.dirty = true
	if err := a.pwSaveQuiet(); err != nil {
		a.fail(err)
		return
	}
	a.pwFill()
	a.setStatus(T("Αποθηκεύτηκε (κρυπτογραφημένο)."))
}

func (a *app) pwDelete() {
	p := &a.pw
	if a.vaultPw == nil || p.cur == "" {
		return
	}
	if walk.MsgBox(a.mw, appName, Tf("Διαγραφή του «%s»;", p.title.Text()), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	if a.vaultPw == nil || p.cur == "" { // locked while the question was open
		return
	}
	if a.busy {
		return
	}
	a.vaultPw.Delete(p.cur)
	p.cur, p.dirty = "", false
	if err := a.vaultPw.Save(); err != nil {
		a.fail(err)
	} else {
		rememberPwCounter(a.vaultPw)
	}
	for _, e := range []*walk.LineEdit{p.title, p.url, p.user, p.pass, p.totp} {
		e.SetText("")
	}
	p.notes.SetText("")
	p.code.SetText("")
	p.exact.SetChecked(true)
	p.dirty = false
	a.pwFill()
	a.pwApprovalsRefresh()
}

func (a *app) pwCopy(text, what string) {
	if text == "" {
		return
	}
	if err := secureCopy(a.mw, text, 30*time.Second); err != nil {
		a.fail(err)
		return
	}
	a.setStatus(Tf("%s αντιγράφηκε (χωρίς ιστορικό Win+V). Το πρόχειρο καθαρίζει σε 30 δευτερόλεπτα.", what))
}

func (a *app) pwOpenURL() {
	u, ok := core.SafeURL(a.pw.url.Text())
	if !ok {
		a.warn(T("Βάλε μια διεύθυνση σελίδας (https://…)."))
		return
	}
	shellOpen(u)
}

// pwTotpTick refreshes the 2FA code once a second while the page is visible.
func (a *app) pwTotpTick(force bool) {
	p := &a.pw
	if a.vaultPw == nil || p.code == nil || (a.page != pagePasswords && !force) {
		return
	}
	now := time.Now()
	if !force && now.Unix() == p.lastTotp {
		return
	}
	p.lastTotp = now.Unix()
	s := strings.TrimSpace(p.totp.Text())
	p.codeRaw = ""
	if s == "" {
		p.code.SetText("—")
		return
	}
	code, rem, err := core.TOTPCode(s, now)
	if err != nil {
		p.code.SetText(errText(err))
		return
	}
	p.codeRaw = code
	if len(code) == 6 {
		code = code[:3] + " " + code[3:]
	}
	p.code.SetText(fmt.Sprintf("%s   (%d″)", code, rem))
}

func (a *app) pwImport() {
	if a.vaultPw == nil || a.busy {
		return
	}
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Εξαγωγή κωδικών (CSV) από Chrome, Edge, Brave, Firefox, Bitwarden…"), Filter: "CSV (*.csv)|*.csv"}
	if ok, _ := fd.ShowOpen(a.mw); !ok || a.vaultPw == nil {
		return
	}
	f, err := os.Open(fd.FilePath)
	if err != nil {
		a.fail(err)
		return
	}
	list, err := core.ImportCSV(f)
	f.Close()
	if err != nil {
		a.fail(err) // nothing imported: the CSV is never offered for deletion
		return
	}
	if a.busy {
		return
	}
	n := a.vaultPw.AddImported(list)
	if err := a.vaultPw.Save(); err != nil {
		a.fail(err)
		return
	}
	rememberPwCounter(a.vaultPw)
	a.pwFill()
	msg := Tf("Το CSV είχε %d εγγραφές: προστέθηκαν %d, οι υπόλοιπες %d υπήρχαν ήδη ίδιες.\n\n", len(list), n, len(list)-n) +
		T("Έλεγξε τη λίστα. Το CSV έχει ΟΛΟΥΣ τους κωδικούς σου ακρυπτογράφητους. Να το σβήσω οριστικά τώρα;")
	if c, ok := insideCloud(fd.FilePath, a.clouds); ok {
		msg += "\n\n" + Tf("(Είναι στο %[1]s: σβήσ' το και από τον κάδο / το ιστορικό του %[1]s.)", c.Name)
	}
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning) == walk.DlgCmdYes {
		if err := core.Shred(fd.FilePath); err != nil {
			a.fail(errors.New(Tf("δεν σβήστηκε (%s): σβήσ' το με το χέρι", errText(err))))
			return
		}
		a.setStatus(T("Το CSV σβήστηκε οριστικά."))
	}
}

// pwChangeMaster asks for a new master password and re-encrypts the vault.
func (a *app) pwChangeMaster() {
	if a.vaultPw == nil || a.busy {
		return
	}
	var dlg *walk.Dialog
	var e0, e1, e2 *walk.LineEdit
	var p0, p1, p2 string
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		AssignTo: &dlg, Title: T("Νέος κύριος κωδικός"), MinSize: Size{Width: 420},
		Font:   Font{Family: fontRegular, PointSize: 10},
		Layout: VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			LineEdit{AssignTo: &e0, PasswordMode: true, CueBanner: T("ΤΩΡΙΝΟΣ κύριος κωδικός")},
			LineEdit{AssignTo: &e1, PasswordMode: true, CueBanner: T("Νέος κύριος κωδικός (20+ χαρακτήρες)")},
			LineEdit{AssignTo: &e2, PasswordMode: true, CueBanner: T("Ξανά ο νέος κωδικός")},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Αλλαγή"), OnClicked: func() { p0, p1, p2 = e0.Text(), e1.Text(), e2.Text(); dlg.Accept() }},
				PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK || a.vaultPw == nil {
		return
	}
	if !a.strongEnough(p1) {
		return
	}
	if p1 != p2 {
		a.warn(T("Οι δύο κωδικοί δεν ταιριάζουν."))
		return
	}
	if err := a.pwSaveQuiet(); err != nil {
		a.fail(err)
		return
	}
	v := a.vaultPw
	a.run(T("Αλλαγή κύριου κωδικού…"), func(ctx context.Context, prog core.Progress) (string, error) {
		// prove it is the owner: the current master password must open the file
		if err := a.pwGate(ctx, true); err != nil {
			return "", err
		}
		chk, err := core.OpenPwVault(v.Path, p0)
		a.pwResult(true, err)
		if err != nil {
			return "", errors.New(T("ο τωρινός κύριος κωδικός δεν είναι σωστός: ο κωδικός ΔΕΝ άλλαξε"))
		}
		chk.Lock()
		if err := v.ChangePassword(p1, core.MaxParams); err != nil {
			return "", err
		}
		a.mw.Synchronize(func() {
			rememberPwCounter(v)
			a.recoveryReseal() // the slot is tied to the master password: seal it again
		})
		return T("Ο κύριος κωδικός άλλαξε και το αντίγραφο .bak σβήστηκε.\n\nΠΡΟΣΟΧΗ: όσα αντίγραφα του αρχείου κωδικών υπάρχουν αλλού (στικάκι, cloud και το ιστορικό του, Επαναφορά Συστήματος, ίχνη στον ελεύθερο χώρο του δίσκου) ανοίγουν ακόμα με τον ΠΑΛΙΟ κωδικό. Αντικατάστησέ τα, σβήσε το ιστορικό του cloud και, αν θες, κάνε «Καθαρισμό ελεύθερου χώρου». Αν ο παλιός κωδικός διέρρευσε, άλλαξε και τους κωδικούς των λογαριασμών σου."), nil
	})
}

// Rollback check: every save increases a counter stored inside the encrypted vault. The
// highest value seen is remembered here; an older copy put back (from a backup, the
// cloud's history, the .bak file) has a lower counter and is reported before use.
func pwCounterKey(path string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(path))))
	return "PwCounter_" + hex.EncodeToString(sum[:6])
}

func rememberPwCounter(v *core.PwVault) {
	setSetting(pwCounterKey(v.Path), strconv.FormatUint(v.Counter, 10))
}

func (a *app) pwRollbackOK(v *core.PwVault) bool {
	seen, _ := strconv.ParseUint(getSetting(pwCounterKey(v.Path)), 10, 64)
	if v.Counter < seen {
		msg := Tf(pwRollbackMsg, v.Counter, seen)
		if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return false
		}
	}
	rememberPwCounter(v)
	return true
}
