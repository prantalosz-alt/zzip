package main

// «Κιτ ανάκτησης» and «Πρόσβαση έκτακτης ανάγκης» (design: docs/recovery-design.md).

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"image"
	"image/color"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// The long texts of this file, each one literal so each is one catalogue key.
const (
	printPDFWarn = `Το PDF θα σταλεί στον εκτυπωτή μέσω του προγράμματος PDF του υπολογιστή. Το Zzip σβήνει οριστικά το προσωρινό αρχείο μόλις τελειώσει, αλλά η ουρά εκτύπωσης των Windows και το πρόγραμμα PDF μπορεί να κρατήσουν αντίγραφο.

Προτίμησε «Αποθήκευση PDF» σε στικάκι, ή εκτύπωση και μετά επανεκκίνηση του υπολογιστή.

Εκτύπωση τώρα;`

	kitExplain = `Ένα χαρτί με κλειδί 56 χαρακτήρων και QR. Ανοίγει τους κωδικούς, την ταυτότητα και τον φάκελο cloud αν ξεχάσεις τον κύριο κωδικό. Ο υπολογιστής κρατά μόνο ένα δημόσιο κλειδί: χωρίς το χαρτί κανείς δεν τα ανοίγει, ούτε εμείς.`

	envelopeExamples = `Παραδείγματα: 1 άνθρωπος + 1 χάρτινο, χρειάζονται 2 (κανείς δεν ανοίγει τίποτα μόνος του). 3 άνθρωποι, χρειάζονται 2. Κάθε φάκελος είναι αρχείο κειμένου κλειδωμένο για αυτόν τον άνθρωπο: δώσ' το σε στικάκι ή με email. Αν φτιάξεις νέο κιτ, οι φάκελοι παύουν να ισχύουν.`
)

// The names of the files written to the disk. File names are not translated: they are
// what the user already has on paper and on their stick, in every language.
const (
	kitFileNamePrefix  = "Zzip-κιτ-ανάκτησης-"
	envFileNamePrefix  = "Zzip-φάκελος-έκτακτης-ανάγκης-"
	shareFileNameFmt   = "Zzip-μερίδιο-%d-από-%d.pdf"
	sharePDFNamePrefix = "Zzip-μερίδιο-"
)

func recoveryConfigPath() string {
	base := os.Getenv("APPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "recovery.json")
}

// recoveryStore is one thing the kit opens.
type recoveryStore struct {
	Name string
	Slot string   // slot file
	Bind *[8]byte // bind tag of the store as it is now (nil = unknown)
	// Seal (re)writes the slot; nil while the store is locked.
	Seal func(pub core.RecoveryPublic) error
	// Recover opens the store with the key and sets the new password (runs in the
	// background); it returns a line for the summary.
	Recover func(rk core.RecoveryKey, newPassword string, pub core.RecoveryPublic) (string, error)
}

// extraRecoveryStores lets other stores (the cloud vault) join the kit: each returns
// nil when its store does not exist on this computer.
var extraRecoveryStores []func(a *app) *recoveryStore

func rkExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func (a *app) recoveryStores() []*recoveryStore {
	var out []*recoveryStore
	if p := pwVaultPath(); rkExists(p) {
		s := &recoveryStore{Name: T("Κωδικοί"), Slot: core.RecoverySlotPath(p)}
		s.Bind, _ = core.PwVaultBind(p)
		if v := a.vaultPw; v != nil && strings.EqualFold(filepath.Clean(v.Path), filepath.Clean(p)) {
			s.Seal = func(pub core.RecoveryPublic) error { return core.SealPwVaultRecovery(v, pub) }
		}
		unlocked := a.vaultPw != nil
		s.Recover = func(rk core.RecoveryKey, pw string, pub core.RecoveryPublic) (string, error) {
			if unlocked {
				return "", errors.New(T("είναι ήδη ξεκλείδωτοι: άλλαξε τον κωδικό από τη σελίδα «Κωδικοί»"))
			}
			v, err := core.RecoverPwVault(p, rk)
			if err != nil {
				return "", err
			}
			defer v.Lock()
			if err := v.ChangePassword(pw, core.MaxParams); err != nil {
				return "", err
			}
			if err := core.SealPwVaultRecovery(v, pub); err != nil {
				return Tf("νέος κύριος κωδικός ορίστηκε (η θέση ανάκτησης δεν ανανεώθηκε: %s)", errText(err)), nil
			}
			return T("νέος κύριος κωδικός ορίστηκε· ξεκλείδωσέ τους με αυτόν"), nil
		}
		out = append(out, s)
	}
	if p := identityPath(); rkExists(p) || rkExists(core.RecoverySlotPath(p)) {
		slot := core.RecoverySlotPath(p)
		s := &recoveryStore{Name: T("Ταυτότητα"), Slot: slot}
		if id := a.identity; id != nil {
			s.Bind = core.IdentityBind(id)
			s.Seal = func(pub core.RecoveryPublic) error {
				if err := core.SealIdentityRecovery(id, slot, pub); err != nil {
					return err
				}
				return recordKitIdentity(id) // the identity this kit restores
			}
		}
		s.Recover = func(rk core.RecoveryKey, pw string, pub core.RecoveryPublic) (string, error) {
			cfg, err := core.LoadRecoveryConfig(recoveryConfigPath())
			if err != nil {
				return "", err
			}
			id, err := core.RecoverIdentity(slot, rk, cfg)
			if errors.Is(err, core.ErrRecoveryNoBind) {
				return "", errors.New(T("Σε αυτόν τον υπολογιστή δεν υπάρχει ενεργό κιτ για την ταυτότητα· χρησιμοποίησε το αντίγραφο ταυτότητας (στικάκι/χαρτί)"))
			}
			if err != nil {
				return "", err
			}
			backup, err := id.SaveRecovered(p, pw) // the old file is kept aside
			if err != nil {
				return "", err
			}
			kept := ""
			if backup != "" {
				kept = " " + Tf("(το παλιό αρχείο ταυτότητας φυλάχτηκε ως %s)", backup)
			}
			core.SealIdentityRecovery(id, slot, pub)
			a.mw.Synchronize(func() {
				a.identity, a.identityPw = id, pw
				core.SetActiveIdentity(id)
				a.refreshIdentity()
			})
			return Tf("η ταυτότητα του/της %s ξεκλειδώθηκε με νέο κωδικό%s", id.Name, kept), nil
		}
		out = append(out, s)
	}
	for _, f := range extraRecoveryStores {
		if s := f(a); s != nil {
			out = append(out, s)
		}
	}
	return out
}

// recoveryReseal refreshes the slots of the unlocked stores that are missing or stale.
// Call it after creating or unlocking a store, after a password change and after every
// identity save. Quiet: problems only go to the status line.
func (a *app) recoveryReseal() {
	cfg, err := core.LoadRecoveryConfig(recoveryConfigPath())
	if err != nil || cfg == nil {
		return
	}
	for _, s := range a.recoveryStores() {
		if s.Seal == nil || core.RecoverySlotState(s.Slot, cfg, s.Bind) == core.SlotCurrent {
			continue
		}
		if err := s.Seal(cfg.Public()); err != nil {
			a.setStatus(Tf("Κιτ ανάκτησης: δεν ενημερώθηκε για «%s»: %s", s.Name, errText(err)))
		}
	}
}

// recoveryIdentitySaved reseals the identity's slot after every identity save: its
// contacts change without its bind tag changing, so recoveryReseal would skip it.
func (a *app) recoveryIdentitySaved() {
	cfg, err := core.LoadRecoveryConfig(recoveryConfigPath())
	if err != nil || cfg == nil || a.identity == nil {
		return
	}
	err = core.SealIdentityRecovery(a.identity, core.RecoverySlotPath(identityPath()), cfg.Public())
	if err == nil {
		err = recordKitIdentity(a.identity)
	}
	if err != nil {
		a.setStatus(Tf("Κιτ ανάκτησης: δεν ενημερώθηκε για την ταυτότητα: %s", errText(err)))
	}
}

func kitBitmap(bits [][]bool, px int) (*walk.Bitmap, error) {
	n := len(bits) + 8
	scale := max(1, px/n)
	img := image.NewGray(image.Rect(0, 0, n*scale, n*scale))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for y, row := range bits {
		for x, on := range row {
			if !on {
				continue
			}
			for dy := 0; dy < scale; dy++ {
				for dx := 0; dx < scale; dx++ {
					img.SetGray((x+4)*scale+dx, (y+4)*scale+dy, color.Gray{Y: 0})
				}
			}
		}
	}
	return walk.NewBitmapFromImageForDPI(img, 96)
}

func groupsText(groups []string, perRow int) string {
	var lines []string
	for i := 0; i < len(groups); i += perRow {
		lines = append(lines, strings.Join(groups[i:min(i+perRow, len(groups))], "  "))
	}
	return strings.Join(lines, "\r\n")
}

func looksLikeCloud(p string) bool {
	l := strings.ToLower(p)
	for _, c := range []string{"onedrive", "dropbox", "google drive", "googledrive", "icloud", "mega", "pcloud", "box sync"} {
		if strings.Contains(l, c) {
			return true
		}
	}
	return false
}

// savePDF asks where to save a PDF with the key or a share in it.
func savePDF(owner walk.Form, name string, pdf []byte) {
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Αποθήκευση PDF"), Filter: "PDF (*.pdf)|*.pdf", FilePath: name}
	if ok, _ := fd.ShowSave(owner); !ok {
		return
	}
	out := fd.FilePath
	if !strings.HasSuffix(strings.ToLower(out), ".pdf") {
		out += ".pdf"
	}
	if looksLikeCloud(out) && walk.MsgBox(owner, appName, T("Αυτός ο φάκελος μοιάζει να συγχρονίζεται στο cloud. Το PDF περιέχει το κλειδί σου ΑΚΡΥΠΤΟΓΡΑΦΗΤΟ.\n\nΝα αποθηκευτεί εκεί παρ' όλα αυτά;"), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != win.IDYES {
		return
	}
	if err := os.WriteFile(out, pdf, 0o600); err != nil {
		walk.MsgBox(owner, appName, err.Error(), walk.MsgBoxIconError)
		return
	}
	walk.MsgBox(owner, appName, Tf("Αποθηκεύτηκε:\n%s\n\nΤύπωσέ το και μετά σβήσ' το (π.χ. «Ασφαλής διαγραφή» του Zzip).", out), walk.MsgBoxIconInformation)
}

// printPDF sends the PDF straight to the printer (the shell's «print» verb) from a
// private Zzip folder, never %TEMP%. The copy is wiped as soon as the PDF program lets
// go of it: retried every 10 s for up to 30 minutes, and at the next Zzip start (the
// folder is on a pending-wipe list until it is really gone).
func printPDF(owner walk.Form, pdf []byte, name string) error {
	if walk.MsgBox(owner, appName, T(printPDFWarn), walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
		return nil
	}
	dir := filepath.Join(wv2Root(), "print-"+randomName())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	core.MakePrivate(dir)
	setFileAttrs(dir, windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
	addPendingWipe(dir)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pdf, 0o600); err != nil {
		wipePending(dir)
		return err
	}
	verb, _ := windows.UTF16PtrFromString("print")
	file, _ := windows.UTF16PtrFromString(p)
	if err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWMINNOACTIVE); err != nil {
		wipePending(dir)
		return errors.New(Tf("Δεν βρέθηκε πρόγραμμα που να τυπώνει PDF (%v). Χρησιμοποίησε «Αποθήκευση PDF».", err))
	}
	safeGoRecover("recovery-print-wipe", nil, func() {
		for i := 0; i < 180; i++ { // every 10 s, up to 30 minutes
			time.Sleep(10 * time.Second)
			if wipePending(dir) {
				return
			}
		}
	})
	return nil
}

// ---- pending wipes: private print copies that must be destroyed even after a crash ----

var pendingMu sync.Mutex

func pendingList() []string {
	var out []string
	for _, l := range strings.Split(getSetting("PendingWipe"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func addPendingWipe(dir string) {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	setSetting("PendingWipe", strings.Join(append(pendingList(), dir), "\n"))
}

// wipePending wipes dir and, once it is verified gone, drops it from the list.
func wipePending(dir string) bool {
	wipeDir(dir)
	if _, err := os.Stat(dir); err == nil || !os.IsNotExist(err) {
		return false
	}
	dropPending(dir)
	return true
}

// dropPending removes dir from the pending-wipe list.
func dropPending(dir string) {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	var keep []string
	for _, d := range pendingList() {
		if !strings.EqualFold(d, dir) {
			keep = append(keep, d)
		}
	}
	setSetting("PendingWipe", strings.Join(keep, "\n"))
}

// wipePendingAll (at Zzip start) retries every wipe left over from an earlier run.
// Only folders under Zzip's own data folder are touched.
func wipePendingAll() {
	root := strings.ToLower(filepath.Clean(wv2Root())) + `\`
	for _, d := range pendingList() {
		if strings.HasPrefix(strings.ToLower(filepath.Clean(d)), root) {
			wipePending(d)
		} else {
			dropPending(d) // never touch anything else: just forget it
		}
	}
}

func computerName() string {
	h, _ := os.Hostname()
	return h
}

// ---------- «Κιτ ανάκτησης» ----------

func (a *app) showRecoveryKitDialog(owner walk.Form) {
	var dlg *walk.Dialog
	var state, stores *walk.TextLabel
	var removeBtn *walk.PushButton
	refresh := func() {
		cfg, err := core.LoadRecoveryConfig(recoveryConfigPath())
		switch {
		case err != nil:
			state.SetText("⚠ " + errText(err))
		case cfg == nil:
			state.SetText(T("Δεν έχεις κιτ ανάκτησης. Αν ξεχάσεις τον κύριο κωδικό, τα κρυπτογραφημένα σου ΔΕΝ ανοίγουν από κανέναν."))
		default:
			conf := T("✓ επιβεβαιωμένο")
			if !cfg.Confirmed {
				conf = T("⚠ δεν επιβεβαιώθηκε")
			}
			state.SetText(Tf("Τρέχον κιτ: %s · φτιάχτηκε %s · %s", core.FormatFingerprint(cfg.FP), cfg.Created.Local().Format("02/01/2006"), conf))
		}
		removeBtn.SetEnabled(cfg != nil)
		var lines []string
		for _, s := range a.recoveryStores() {
			mark := T("— δεν ανοίγει με το κιτ")
			switch st := core.RecoverySlotState(s.Slot, cfg, s.Bind); {
			case cfg == nil:
				mark = T("— (δεν υπάρχει κιτ)")
			case st == core.SlotCurrent:
				mark = T("✓ ανοίγει με το κιτ")
			case s.Seal != nil:
				mark = T("⚠ θα ενημερωθεί τώρα")
			case st == core.SlotStale:
				mark = T("⚠ παλιό: ξεκλείδωσέ το μία φορά για να ενημερωθεί")
			default:
				mark = T("⚠ ξεκλείδωσέ το μία φορά για να μπει στο κιτ")
			}
			lines = append(lines, s.Name+":  "+mark)
		}
		if len(lines) == 0 {
			lines = append(lines, T("Δεν υπάρχουν ακόμα κωδικοί, ταυτότητα ή φάκελος cloud σε αυτόν τον υπολογιστή."))
		}
		stores.SetText(strings.Join(lines, "\r\n"))
	}
	err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Κιτ ανάκτησης"), MinSize: Size{Width: 580},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Κιτ ανάκτησης"), Font: Font{Family: fontSemibold, PointSize: 13}},
			TextLabel{Text: T(kitExplain), MinSize: Size{Width: 540}, MaxSize: Size{Width: 540}, TextColor: gdiColor(cMuted)},
			TextLabel{AssignTo: &state, MinSize: Size{Width: 540}, MaxSize: Size{Width: 540}, Font: Font{Family: fontSemibold, PointSize: 10}},
			TextLabel{AssignTo: &stores, MinSize: Size{Width: 540}, MaxSize: Size{Width: 540}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("Νέο κιτ…"), MinSize: Size{Height: 32}, OnClicked: func() {
					a.newKitDialog(dlg)
					refresh()
				}},
				PushButton{Text: T("Πρόσβαση έκτακτης ανάγκης…"), OnClicked: func() { a.showEmergencyAccessDialog(dlg) }},
				PushButton{AssignTo: &removeBtn, Text: T("Κατάργηση κιτ…"), OnClicked: func() {
					a.removeKit(dlg)
					refresh()
				}},
				HSpacer{},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { dlg.Accept() }},
			}},
		},
	}.Create(owner)
	if err != nil {
		a.fail(err)
		return
	}
	a.recoveryReseal()
	refresh()
	dlg.Run()
}

func (a *app) removeKit(owner walk.Form) {
	if walk.MsgBox(owner, appName, T("Να καταργηθεί το κιτ ανάκτησης;\n\nΤο χαρτί σου (και τα μερίδια/φάκελοι έκτακτης ανάγκης) θα πάψουν να ανοίγουν οτιδήποτε. Αν ξεχάσεις τον κύριο κωδικό, τα αρχεία σου θα χαθούν."),
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != win.IDYES {
		return
	}
	for _, s := range a.recoveryStores() {
		core.RemoveRecoverySlot(s.Slot)
	}
	if err := core.RemoveRecoverySlot(recoveryConfigPath()); err != nil {
		a.fail(err)
	}
}

// newKitDialog makes a new key, shows it and activates it once the user has retyped
// four groups from the paper. Until then nothing changes and the old kit still works.
func (a *app) newKitDialog(owner walk.Form) {
	old, _ := core.LoadRecoveryConfig(recoveryConfigPath())
	if old != nil && walk.MsgBox(owner, appName, Tf("Θα φτιαχτεί νέο κιτ. Μόλις το ενεργοποιήσεις, το τωρινό (%s) και όσα μερίδια ή φάκελοι έκτακτης ανάγκης φτιάχτηκαν από αυτό θα πάψουν να ισχύουν.\n\nΣυνέχεια;", core.FormatFingerprint(old.FP)),
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != win.IDYES {
		return
	}
	rk, err := core.NewRecoveryKey()
	if err != nil {
		a.fail(err)
		return
	}
	defer rk.Wipe()
	stores := a.recoveryStores()
	var names []string
	for _, s := range stores {
		names = append(names, s.Name)
	}
	kit, err := core.NewKitInfo(rk, computerName(), names, time.Now())
	if err != nil {
		a.fail(err)
		return
	}
	bmp, err := kitBitmap(kit.QR, 200)
	if err != nil {
		a.fail(err)
		return
	}
	defer bmp.Dispose()
	pick := cryptoPerm(len(kit.Groups))[:4] // which groups to type back: not guessable
	sort.Ints(pick)
	var checks [4]*walk.LineEdit
	checkRow := []Widget{}
	for i, g := range pick {
		checkRow = append(checkRow, Label{Text: fmt.Sprintf("%d:", g+1)}, LineEdit{AssignTo: &checks[i], MaxLength: 6, MinSize: Size{Width: 60}, MaxSize: Size{Width: 70}, Font: Font{Family: "Consolas", PointSize: 11}})
	}
	checkRow = append(checkRow, HSpacer{})
	pdf := func() []byte {
		b, err := core.RecoveryKitPDF(kit)
		if err != nil {
			a.fail(err)
			return nil
		}
		return b
	}
	fileName := kitFileNamePrefix + core.FormatFingerprint(kit.FP) + ".pdf"
	var dlg *walk.Dialog
	warnOld := T("Μέχρι να πατήσεις «Ενεργοποίηση» δεν αλλάζει τίποτα.")
	if old != nil {
		warnOld += " " + Tf("Μετά, το παλιό κιτ (%s) δεν ισχύει: καταστρέψέ το.", core.FormatFingerprint(old.FP))
	}
	_, err = Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Νέο κιτ ανάκτησης"), MinSize: Size{Width: 700},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("1. Τύπωσε ή γράψε το κλειδί σε χαρτί"), Font: Font{Family: fontSemibold, PointSize: 12}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 14}, Children: []Widget{
				ImageView{Image: bmp, MinSize: Size{Width: 170, Height: 170}, MaxSize: Size{Width: 170, Height: 170}, Mode: ImageViewModeZoom},
				Composite{Layout: VBox{MarginsZero: true, Spacing: 6}, Children: []Widget{
					Label{Text: Tf("Αποτύπωμα κιτ: %s", core.FormatFingerprint(kit.FP)), TextColor: gdiColor(cMuted)},
					Label{Text: groupsText(kit.Groups, 7), Font: Font{Family: "Consolas", PointSize: 15}},
					Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
						PushButton{Text: T("Εκτύπωση…"), MinSize: Size{Height: 32}, OnClicked: func() {
							if b := pdf(); b != nil {
								if err := printPDF(dlg, b, fileName); err != nil {
									a.fail(err)
								}
							}
						}},
						PushButton{Text: T("Αποθήκευση PDF…"), OnClicked: func() {
							if b := pdf(); b != nil {
								savePDF(dlg, fileName, b)
							}
						}},
						HSpacer{},
					}},
					TextLabel{Text: T("Φύλαξε το χαρτί σε σφραγισμένο φάκελο. ΜΗΝ το φωτογραφίζεις και μην το κρατάς στο cloud ή στο κινητό."), MinSize: Size{Width: 470}, MaxSize: Size{Width: 470}, TextColor: gdiColor(cMuted)},
				}},
			}},
			Label{Text: T("2. Επιβεβαίωση: γράψε από το χαρτί αυτές τις ομάδες"), Font: Font{Family: fontSemibold, PointSize: 12}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 6}, Children: checkRow},
			TextLabel{Text: warnOld, MinSize: Size{Width: 660}, MaxSize: Size{Width: 660}, TextColor: gdiColor(cMuted)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Ενεργοποίηση"), MinSize: Size{Height: 32}, OnClicked: func() {
					for i, g := range pick {
						if normGroup(checks[i].Text()) != kit.Groups[g] {
							walk.MsgBox(dlg, appName, Tf("Η ομάδα %d δεν ταιριάζει. Έλεγξε τι έγραψες στο χαρτί.", g+1), walk.MsgBoxIconWarning)
							checks[i].SetFocus()
							return
						}
					}
					msg, err := a.activateKit(rk, stores)
					if err != nil {
						a.fail(err)
						return
					}
					dlg.Accept()
					if walk.MsgBox(owner, appName, msg+"\n\n"+T("Θες να φτιάξεις τώρα και φακέλους έκτακτης ανάγκης για ανθρώπους που εμπιστεύεσαι;"), walk.MsgBoxYesNo|walk.MsgBoxIconInformation) == win.IDYES {
						a.emergencyCreate(owner, &rk)
					}
				}},
				PushButton{Text: T("Ακύρωση"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(owner)
	if err != nil {
		a.fail(err)
	}
}

func normGroup(s string) string {
	s = strings.ToUpper(strings.Join(strings.Fields(s), ""))
	return strings.NewReplacer("O", "0", "I", "1", "L", "1", "-", "").Replace(s)
}

// activateKit makes rk the current kit: the record is replaced, the unlocked stores
// get a slot, and the slots of the old kit are destroyed (the old paper stops working).
func (a *app) activateKit(rk core.RecoveryKey, stores []*recoveryStore) (string, error) {
	cfg := core.NewRecoveryConfig(rk, time.Now())
	cfg.Confirmed = true
	if a.identity != nil { // the identity the kit may restore (never taken from a slot)
		cfg.SetIdentity(a.identity)
	}
	if err := core.SaveRecoveryConfig(recoveryConfigPath(), cfg); err != nil {
		return "", err
	}
	var ok, later, failed []string
	for _, s := range stores {
		if s.Seal != nil {
			if err := s.Seal(cfg.Public()); err != nil {
				failed = append(failed, s.Name+" ("+errText(err)+")")
				core.RemoveRecoverySlot(s.Slot)
				continue
			}
			ok = append(ok, s.Name)
			continue
		}
		core.RemoveRecoverySlot(s.Slot) // made with the old kit
		later = append(later, s.Name)
	}
	msg := Tf("Το νέο κιτ %s ενεργοποιήθηκε.", core.FormatFingerprint(cfg.FP))
	if len(ok) > 0 {
		msg += "\n\n" + Tf("Ανοίγει: %s.", strings.Join(ok, ", "))
	}
	if len(later) > 0 {
		msg += "\n\n" + Tf("Ξεκλείδωσε μία φορά: %s, για να μπουν κι αυτά στο κιτ (μέχρι τότε δεν ανοίγουν με κανένα κιτ).", strings.Join(later, ", "))
	}
	if len(failed) > 0 {
		msg += "\n\n" + Tf("Δεν μπήκαν: %s.", strings.Join(failed, ", "))
	}
	return msg, nil
}

// ---------- «Ξέχασα τον κωδικό» ----------

// showRecoverWithKitDialog: the key (or shares) is typed, or read from a photo of the
// QR, then a new password is set for every store the kit opens.
func (a *app) showRecoverWithKitDialog(owner walk.Form) {
	var dlg *walk.Dialog
	var in *walk.TextEdit
	var info, found *walk.TextLabel
	var pw1, pw2 *walk.LineEdit
	var pwBox *walk.Composite
	var shares []core.RecoveryShare
	var rk *core.RecoveryKey
	var targets []*recoveryStore
	defer func() {
		if rk != nil {
			rk.Wipe()
		}
	}()
	setKey := func(k core.RecoveryKey) {
		rk = &k
		targets = nil
		var ok, no []string
		for _, s := range a.recoveryStores() {
			b, err := core.ReadRecoverySlot(s.Slot)
			fp, _, ierr := core.SlotInfo(b)
			switch {
			case err != nil || ierr != nil:
				no = append(no, s.Name+" "+T("(δεν έχει θέση ανάκτησης)"))
			case fp != k.Fingerprint():
				no = append(no, s.Name+" "+Tf("(φτιάχτηκε με το κιτ %s)", core.FormatFingerprint(fp)))
			default:
				ok = append(ok, s.Name)
				targets = append(targets, s)
			}
		}
		txt := Tf("Κιτ %s: σωστό κλειδί.", core.FormatFingerprint(k.Fingerprint()))
		if len(ok) > 0 {
			txt += "\r\n" + Tf("Θα πάρουν νέο κωδικό: %s.", strings.Join(ok, ", "))
		} else {
			txt += "\r\n" + T("Δεν ανοίγει τίποτα σε αυτόν τον υπολογιστή.")
		}
		if len(no) > 0 {
			txt += "\r\n" + Tf("Δεν ανοίγουν με αυτό: %s.", strings.Join(no, ", "))
		}
		found.SetText(txt)
		pwBox.SetEnabled(len(targets) > 0)
		in.SetText("")
		if len(targets) > 0 {
			pw1.SetFocus()
		}
	}
	add := func(text string) {
		k, sh, err := core.ParseRecoveryInput(text)
		if err != nil {
			info.SetText("⚠ " + errText(err))
			return
		}
		if k != nil {
			setKey(*k)
			k.Wipe()
			return
		}
		for _, s := range shares {
			if s.X == sh.X && s.Set == sh.Set {
				info.SetText(T("⚠ Αυτό το μερίδιο δόθηκε ήδη."))
				return
			}
		}
		shares = append(shares, *sh)
		in.SetText("")
		if len(shares) < int(sh.K) {
			info.SetText(Tf("Μερίδια: %d από τα %d που χρειάζονται. Γράψε το επόμενο.", len(shares), sh.K))
			return
		}
		k2, err := core.CombineRecoveryShares(shares)
		if err != nil {
			info.SetText("⚠ " + errText(err))
			shares = nil
			return
		}
		info.SetText(Tf("Τα %d μερίδια έδωσαν το κλειδί.", len(shares)))
		setKey(k2)
		k2.Wipe()
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Ξέχασα τον κωδικό"), MinSize: Size{Width: 620},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("1. Κλειδί από το κιτ ανάκτησης"), Font: Font{Family: fontSemibold, PointSize: 12}},
			TextLabel{Text: T("Πληκτρολόγησε το κλειδί από το χαρτί (ή ένα-ένα τα μερίδια). Κεφαλαία ή πεζά· οι παύλες και τα κενά δεν μετράνε."), MinSize: Size{Width: 580}, MaxSize: Size{Width: 580}, TextColor: gdiColor(cMuted)},
			TextEdit{AssignTo: &in, MinSize: Size{Height: 56}, Font: Font{Family: "Consolas", PointSize: 12}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("Έλεγχος"), MinSize: Size{Height: 30}, OnClicked: func() { add(in.Text()) }},
				PushButton{Text: T("Από εικόνα του QR…"), OnClicked: func() {
					fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Εικόνα QR"), Filter: T("Εικόνες (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg")}
					if ok, _ := fd.ShowOpen(dlg); !ok {
						return
					}
					txt, err := readQRFile(fd.FilePath)
					if err != nil {
						info.SetText("⚠ " + qrReadMsg(err))
						return
					}
					add(txt)
				}},
				HSpacer{},
			}},
			TextLabel{AssignTo: &info, MinSize: Size{Width: 580}, MaxSize: Size{Width: 580}},
			TextLabel{AssignTo: &found, MinSize: Size{Width: 580}, MaxSize: Size{Width: 580}, Font: Font{Family: fontSemibold, PointSize: 10}},
			Composite{AssignTo: &pwBox, Enabled: false, Layout: Grid{Columns: 2, MarginsZero: true}, Children: []Widget{
				Label{Text: T("2. Νέος κύριος κωδικός"), Font: Font{Family: fontSemibold, PointSize: 12}, ColumnSpan: 2},
				Label{Text: T("Νέος κωδικός:")}, LineEdit{AssignTo: &pw1, PasswordMode: true},
				Label{Text: T("Ξανά:")}, LineEdit{AssignTo: &pw2, PasswordMode: true},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Ανάκτηση"), MinSize: Size{Height: 32}, OnClicked: func() {
					if rk == nil || len(targets) == 0 {
						return
					}
					p1, p2 := pw1.Text(), pw2.Text()
					if !a.strongEnough(p1) {
						return
					}
					if p1 != p2 {
						walk.MsgBox(dlg, appName, T("Οι δύο κωδικοί δεν ταιριάζουν."), walk.MsgBoxIconWarning)
						return
					}
					a.recoverStores(*rk, targets, p1)
					dlg.Accept()
				}},
				PushButton{Text: T("Ακύρωση"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(owner)
	if err != nil {
		a.fail(err)
	}
}

func (a *app) recoverStores(rk core.RecoveryKey, targets []*recoveryStore, newPw string) {
	a.run(T("Ανάκτηση με το κιτ…"), func(ctx context.Context, prog core.Progress) (string, error) {
		defer rk.Wipe()
		cfg, _ := core.LoadRecoveryConfig(recoveryConfigPath())
		if cfg == nil || cfg.FP != rk.Fingerprint() {
			// another computer, or the record was lost: this kit is the current one here
			cfg = core.NewRecoveryConfig(rk, time.Now())
			cfg.Confirmed = true
			core.SaveRecoveryConfig(recoveryConfigPath(), cfg)
		}
		var lines []string
		failed := 0
		for _, s := range targets {
			msg, err := s.Recover(rk, newPw, cfg.Public())
			if err != nil {
				failed++
				msg = Tf("ΔΕΝ έγινε: %s", errText(err))
			}
			lines = append(lines, s.Name+": "+msg)
		}
		out := strings.Join(lines, "\n")
		if failed == len(targets) {
			return "", errors.New(out)
		}
		return out + "\n\n" + T("Το κλειδί του κιτ γράφτηκε σε αυτόν τον υπολογιστή: φτιάξε τώρα νέο κιτ (Ρυθμίσεις → «Κιτ ανάκτησης») και κατάστρεψε το παλιό."), nil
	})
}

// ---------- «Πρόσβαση έκτακτης ανάγκης» ----------

func (a *app) showEmergencyAccessDialog(owner walk.Form) {
	var dlg *walk.Dialog
	choice := 0
	btn := func(text, help string, n int) []Widget {
		return []Widget{
			PushButton{Text: text, MinSize: Size{Height: 34}, OnClicked: func() { choice = n; dlg.Accept() }},
			TextLabel{Text: help, TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}, MaxSize: Size{Width: 500}},
		}
	}
	children := []Widget{Label{Text: T("Πρόσβαση έκτακτης ανάγκης"), Font: Font{Family: fontSemibold, PointSize: 13}}}
	children = append(children, btn(T("Φάκελοι για ανθρώπους που εμπιστεύεσαι…"), T("Το κλειδί του κιτ σου (ή μερίδιά του, π.χ. 2 από 3) κλειδώνεται για επαφές σου. Το ανοίγουν μόνο με τη δική τους ταυτότητα Zzip, αν σου συμβεί κάτι ή αν ξεχάσεις τον κωδικό."), 1)...)
	children = append(children, btn(T("Άνοιγμα φακέλου που μου έδωσαν…"), T("Κάποιος σε όρισε άνθρωπο εμπιστοσύνης: άνοιξε τον φάκελό του με την ταυτότητά σου."), 2)...)
	if _, err := (Dialog{Background: bgBrush{Color: gdiColor(uiPage)}, Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Πρόσβαση έκτακτης ανάγκης"), MinSize: Size{Width: 540},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 6}, Children: children}).Run(owner); err != nil || choice == 0 {
		return
	}
	if choice == 1 {
		a.emergencyCreate(owner, nil)
	} else {
		a.emergencyOpen(owner)
	}
}

// askKitKey asks for the key of the current kit (it is never stored).
func (a *app) askKitKey(owner walk.Form, cfg *core.RecoveryConfig) (core.RecoveryKey, bool) {
	var dlg *walk.Dialog
	var te *walk.TextEdit
	var rk core.RecoveryKey
	ok := false
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Κλειδί του κιτ"), MinSize: Size{Width: 560},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			TextLabel{Text: Tf("Το Zzip δεν κρατά το κλειδί. Πληκτρολόγησέ το από το χαρτί του κιτ %s:", core.FormatFingerprint(cfg.FP)), MinSize: Size{Width: 520}, MaxSize: Size{Width: 520}},
			TextEdit{AssignTo: &te, MinSize: Size{Height: 50}, Font: Font{Family: "Consolas", PointSize: 12}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Συνέχεια"), OnClicked: func() {
					k, err := core.ParseRecoveryKey(te.Text())
					if err != nil {
						walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconWarning)
						return
					}
					if k.Fingerprint() != cfg.FP {
						walk.MsgBox(dlg, appName, Tf("Αυτό είναι το κλειδί του κιτ %s, όχι του τωρινού (%s).", core.FormatFingerprint(k.Fingerprint()), core.FormatFingerprint(cfg.FP)), walk.MsgBoxIconWarning)
						k.Wipe()
						return
					}
					rk, ok = k, true
					dlg.Accept()
				}},
				PushButton{Text: T("Ακύρωση"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(owner)
	if err != nil {
		a.fail(err)
	}
	return rk, ok
}

// emergencyCreate makes the envelopes (and paper shares). rkp is the key when called
// right after a new kit; otherwise it is asked for.
func (a *app) emergencyCreate(owner walk.Form, rkp *core.RecoveryKey) {
	if a.identity == nil {
		walk.MsgBox(owner, appName, T("Ξεκλείδωσε ή φτιάξε πρώτα την ταυτότητά σου (καρτέλα «Κοινή χρήση»): οι φάκελοι κλειδώνονται για τις επαφές σου."), walk.MsgBoxIconWarning)
		return
	}
	cfg, err := core.LoadRecoveryConfig(recoveryConfigPath())
	if err != nil || cfg == nil {
		walk.MsgBox(owner, appName, T("Φτιάξε πρώτα κιτ ανάκτησης (Ρυθμίσεις → «Κιτ ανάκτησης»)."), walk.MsgBoxIconWarning)
		return
	}
	var rk core.RecoveryKey
	if rkp != nil {
		rk = *rkp
	} else {
		var ok bool
		if rk, ok = a.askKitKey(owner, cfg); !ok {
			return
		}
	}
	defer rk.Wipe()
	contacts := a.identity.Contacts
	if len(contacts) == 0 {
		walk.MsgBox(owner, appName, T("Δεν έχεις επαφές. Πρόσθεσε πρώτα τον άνθρωπο που εμπιστεύεσαι (καρτέλα «Κοινή χρήση» → πρόσκληση)."), walk.MsgBoxIconWarning)
		return
	}
	var items []string
	for _, c := range contacts {
		mark := T("⚠ μη επαληθευμένη")
		if c.Verified {
			mark = T("✓ επαληθευμένη")
		}
		items = append(items, c.Name+"  #"+core.ShortTag(c.Pub)+"   ·   "+mark)
	}
	var dlg *walk.Dialog
	var lb *walk.ListBox
	var paperNE, kNE *walk.NumberEdit
	var summary *walk.TextLabel
	update := func() {
		if lb == nil || paperNE == nil || kNE == nil || summary == nil {
			return
		}
		people, paper, k := len(lb.SelectedIndexes()), int(paperNE.Value()), int(kNE.Value())
		n := people + paper
		switch {
		case n == 0:
			summary.SetText(T("Διάλεξε έναν ή περισσότερους ανθρώπους."))
		case k > n:
			summary.SetText(Tf("Θα φτιαχτούν %d μερίδια: δεν μπορούν να χρειάζονται %d.", n, k))
		case k <= 1:
			summary.SetText(T("Κάθε άνθρωπος θα πάρει ΟΛΟ το κλειδί: ο καθένας μόνος του ανοίγει τα πάντα."))
		default:
			summary.SetText(Tf("%d μερίδια (%d άνθρωποι, %d χάρτινα)· χρειάζονται %d μαζί. Λιγότερα από %d δεν δίνουν τίποτα.", n, people, paper, k, k))
		}
	}
	_, err = Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Φάκελοι έκτακτης ανάγκης"), MinSize: Size{Width: 600},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Σε ποιους εμπιστεύεσαι το κλειδί σου;"), Font: Font{Family: fontSemibold, PointSize: 12}},
			ListBox{AssignTo: &lb, Model: items, MultiSelection: true, MinSize: Size{Height: 110}, OnSelectedIndexesChanged: update},
			Composite{Layout: Grid{Columns: 2, MarginsZero: true}, Children: []Widget{
				Label{Text: T("Χάρτινα μερίδια (π.χ. σε σφραγισμένο φάκελο):")},
				NumberEdit{AssignTo: &paperNE, MinValue: 0, MaxValue: 3, Value: 0.0, Decimals: 0, SpinButtonsVisible: true, OnValueChanged: update, MaxSize: Size{Width: 70}},
				Label{Text: T("Πόσα μερίδια χρειάζονται μαζί:")},
				NumberEdit{AssignTo: &kNE, MinValue: 1, MaxValue: float64(core.MaxShares), Value: 2.0, Decimals: 0, SpinButtonsVisible: true, OnValueChanged: update, MaxSize: Size{Width: 70}},
			}},
			TextLabel{AssignTo: &summary, MinSize: Size{Width: 560}, MaxSize: Size{Width: 560}, Font: Font{Family: fontSemibold, PointSize: 10}},
			TextLabel{Text: T(envelopeExamples),
				MinSize: Size{Width: 560}, MaxSize: Size{Width: 560}, TextColor: gdiColor(cMuted)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Δημιουργία…"), MinSize: Size{Height: 32}, OnClicked: func() {
					var chosen []core.Contact
					for _, i := range lb.SelectedIndexes() {
						chosen = append(chosen, contacts[i])
					}
					if a.writeEnvelopes(dlg, rk, cfg, chosen, int(paperNE.Value()), int(kNE.Value())) {
						dlg.Accept()
					}
				}},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(owner)
	if err != nil {
		a.fail(err)
	}
}

func (a *app) writeEnvelopes(owner walk.Form, rk core.RecoveryKey, cfg *core.RecoveryConfig, people []core.Contact, paper, k int) bool {
	n := len(people) + paper
	switch {
	case n == 0:
		walk.MsgBox(owner, appName, T("Διάλεξε έναν ή περισσότερους ανθρώπους."), walk.MsgBoxIconWarning)
		return false
	case n > core.MaxShares:
		walk.MsgBox(owner, appName, Tf("Μέχρι %d μερίδια.", core.MaxShares), walk.MsgBoxIconWarning)
		return false
	case k > n:
		walk.MsgBox(owner, appName, T("Δεν μπορούν να χρειάζονται περισσότερα μερίδια από όσα φτιάχνονται."), walk.MsgBoxIconWarning)
		return false
	case k <= 1 && paper > 0:
		walk.MsgBox(owner, appName, T("Χάρτινο αντίγραφο ολόκληρου του κλειδιού είναι το ίδιο το κιτ: βάλε 0 χάρτινα ή χρειάζονται 2+."), walk.MsgBoxIconWarning)
		return false
	case k <= 1 && walk.MsgBox(owner, appName, T("Κάθε άνθρωπος θα πάρει ΟΛΟ το κλειδί: όποιος από αυτούς θέλει (ή όποιος κλέψει τον υπολογιστή του και την ταυτότητά του) ανοίγει τα πάντα.\n\nΣυνέχεια;"), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != win.IDYES:
		return false
	}
	var unverified []string
	for _, c := range people {
		if !c.Verified {
			unverified = append(unverified, c.Name)
		}
	}
	if len(unverified) > 0 && walk.MsgBox(owner, appName, Tf("Δεν έχετε επαληθεύσει τον αριθμό ασφαλείας με: %s.\n\nΑν η πρόσκληση δεν ήταν πραγματικά δική τους, ο φάκελος πάει σε άλλον. Συνέχεια;", strings.Join(unverified, ", ")), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != win.IDYES {
		return false
	}
	fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Πού να αποθηκευτούν οι φάκελοι (π.χ. στικάκι);")}
	if ok, _ := fd.ShowBrowseFolder(owner); !ok {
		return false
	}
	dir := fd.FilePath
	now := time.Now()
	var secrets []string
	var shares []core.RecoveryShare
	if k <= 1 {
		for range people {
			secrets = append(secrets, rk.Text())
		}
		k, n = 1, 1
	} else {
		var err error
		if shares, err = core.SplitRecoveryKey(rk, k, len(people)+paper); err != nil {
			a.fail(err)
			return false
		}
		for _, s := range shares {
			secrets = append(secrets, s.Text())
		}
	}
	var made []string
	for i, c := range people {
		env := core.EmergencyEnvelope{FP: cfg.FP, Created: now, K: k, N: n, Secret: secrets[i]}
		txt, err := core.SealEmergencyEnvelope(env, c, a.identity)
		if errors.Is(err, core.ErrEnvelopeNotPQ) {
			if walk.MsgBox(owner, appName, Tf("Η επαφή «%s» δεν έχει κβαντικά ανθεκτικό κλειδί. Να φτιαχτεί φάκελος χωρίς κβαντική προστασία;", c.Name),
				walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
				return false
			}
			txt, err = core.SealEmergencyEnvelopeOpt(env, c, a.identity, true)
		}
		if err != nil {
			a.fail(fmt.Errorf("%s: %w", c.Name, err))
			return false
		}
		p := filepath.Join(dir, envFileNamePrefix+safeFileName(c.Name)+".txt")
		if err := os.WriteFile(p, []byte(txt), 0o600); err != nil {
			a.fail(err)
			return false
		}
		made = append(made, "• "+c.Name+": "+filepath.Base(p))
	}
	for j := len(people); j < len(shares); j++ {
		kit, err := core.NewShareKitInfo(shares[j], n, computerName(), now)
		if err == nil {
			var pdf []byte
			if pdf, err = core.RecoveryKitPDF(kit); err == nil {
				p := filepath.Join(dir, fmt.Sprintf(shareFileNameFmt, shares[j].X, n))
				if err = os.WriteFile(p, pdf, 0o600); err == nil {
					made = append(made, "• "+Tf("χάρτινο μερίδιο %d: %s (τύπωσέ το και σβήσε το PDF)", shares[j].X, filepath.Base(p)))
				}
			}
		}
		if err != nil {
			a.fail(err)
			return false
		}
	}
	walk.MsgBox(owner, appName, Tf("Φτιάχτηκαν στο %s:\n\n%s", dir, strings.Join(made, "\n"))+
		"\n\n"+T("Δώσε στον καθένα ΜΟΝΟ το δικό του αρχείο. Είναι κλειδωμένο για εκείνον: ακόμα κι αν χαθεί, κανείς άλλος δεν το ανοίγει."), walk.MsgBoxIconInformation)
	if paper > 0 {
		shellOpen(dir)
	}
	return true
}

// emergencyOpen: the trusted person opens an envelope with their own identity.
func (a *app) emergencyOpen(owner walk.Form) {
	if a.identity == nil {
		walk.MsgBox(owner, appName, T("Ξεκλείδωσε πρώτα την ταυτότητά σου (καρτέλα «Κοινή χρήση»): ο φάκελος ανοίγει μόνο με αυτήν."), walk.MsgBoxIconWarning)
		return
	}
	var dlg *walk.Dialog
	var te *walk.TextEdit
	var env core.EmergencyEnvelope
	var signer []byte
	try := func(text string) {
		e, s, err := core.OpenEmergencyEnvelope(text)
		if err != nil {
			walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
			return
		}
		env, signer = e, s
		dlg.Accept()
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Άνοιγμα φακέλου έκτακτης ανάγκης"), MinSize: Size{Width: 560, Height: 320},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			PushButton{Text: T("Αρχείο φακέλου (.txt)…"), MinSize: Size{Height: 32}, OnClicked: func() {
				fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Φάκελος έκτακτης ανάγκης"), Filter: T("Κείμενο (*.txt)|*.txt|Όλα (*.*)|*.*")}
				if ok, _ := fd.ShowOpen(dlg); !ok {
					return
				}
				b, err := os.ReadFile(fd.FilePath)
				if err != nil {
					walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
					return
				}
				try(string(b))
			}},
			Label{Text: T("…ή επικόλλησε το κείμενό του:")},
			TextEdit{AssignTo: &te, VScroll: true},
			PushButton{Text: T("Άνοιγμα"), OnClicked: func() { try(te.Text()) }},
		},
	}.Run(owner)
	if err != nil || env.Secret == "" {
		return
	}
	from := Tf("⚠ Άγνωστος αποστολέας: δεν είναι στις επαφές σου (λέει ότι είναι «%s»)", env.Owner)
	if c := a.identity.ContactFor(signer); c != nil {
		from = Tf("Από: %s", c.Name)
		if c.Verified {
			from += " " + T("✓ επαληθευμένη επαφή")
		} else {
			from += " " + T("(⚠ μη επαληθευμένη επαφή)")
		}
	}
	what := T("Ολόκληρο το κλειδί ανάκτησης")
	var groups []string
	var kit core.KitInfo
	var kerr error
	if env.K <= 1 {
		rk, err := core.ParseRecoveryKey(env.Secret)
		if err != nil {
			a.fail(err)
			return
		}
		groups = rk.Groups()
		kit, kerr = core.NewKitInfo(rk, Tf("φάκελος του/της %s", env.Owner), nil, env.Created)
		rk.Wipe()
	} else {
		s, err := core.ParseRecoveryShare(env.Secret)
		if err != nil {
			a.fail(err)
			return
		}
		what = s.Label(env.N)
		groups = s.Groups()
		kit, kerr = core.NewShareKitInfo(s, env.N, Tf("φάκελος του/της %s", env.Owner), env.Created)
	}
	how := Tf("Όταν χρειαστεί: στον υπολογιστή του/της %s, Zzip → οθόνη ξεκλειδώματος → «Ξέχασα τον κωδικό» → πληκτρολόγησε αυτό εδώ", env.Owner)
	if env.K > 1 {
		how += " " + Tf("μαζί με %d ακόμα μερίδιο/α από τους άλλους", env.K-1)
	}
	how += ". " + T("Μην το χρησιμοποιήσεις χωρίς λόγο και μην το κρατάς αντιγραμμένο.")
	var rdlg *walk.Dialog
	_, err = Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &rdlg, Title: T("Φάκελος έκτακτης ανάγκης"), MinSize: Size{Width: 640},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: what, Font: Font{Family: fontSemibold, PointSize: 12}},
			Label{Text: from},
			Label{Text: Tf("Κιτ %s · φτιάχτηκε %s", core.FormatFingerprint(env.FP), env.Created.Local().Format("02/01/2006")), TextColor: gdiColor(cMuted)},
			Label{Text: groupsText(groups, 7), Font: Font{Family: "Consolas", PointSize: 15}},
			TextLabel{Text: how, MinSize: Size{Width: 600}, MaxSize: Size{Width: 600}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: T("Αντιγραφή (60″)"), OnClicked: func() {
					if err := secureCopy(rdlg, strings.Join(groups, "-"), 60*time.Second); err != nil {
						walk.MsgBox(rdlg, appName, errText(err), walk.MsgBoxIconError)
					}
				}},
				PushButton{Text: T("Εκτύπωση…"), OnClicked: func() {
					if kerr != nil {
						a.fail(kerr)
						return
					}
					pdf, err := core.RecoveryKitPDF(kit)
					if err == nil {
						err = printPDF(rdlg, pdf, sharePDFNamePrefix+core.FormatFingerprint(env.FP)+".pdf")
					}
					if err != nil {
						a.fail(err)
					}
				}},
				HSpacer{},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { rdlg.Accept() }},
			}},
		},
	}.Run(owner)
	if err != nil {
		a.fail(err)
	}
}

// recordKitIdentity records in recovery.json the identity whose slot was just sealed
// (it was unlocked or saved with its password), so RecoverIdentity accepts only a slot
// with that identity: never one trusted from what a slot itself contains.
func recordKitIdentity(id *core.Identity) error {
	cfg, err := core.LoadRecoveryConfig(recoveryConfigPath())
	if err != nil || cfg == nil {
		return err
	}
	if b := core.IdentityBind(id); string(cfg.IdentityBind) == string(b[:]) {
		return nil
	}
	cfg.SetIdentity(id)
	return core.SaveRecoveryConfig(recoveryConfigPath(), cfg)
}

// cryptoPerm is a random permutation of 0..n-1 drawn from crypto/rand (Fisher-Yates).
func cryptoPerm(n int) []int {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, err := crand.Int(crand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			panic(err) // crypto/rand never fails on Windows 10+
		}
		k := int(j.Int64())
		p[i], p[k] = p[k], p[i]
	}
	return p
}
