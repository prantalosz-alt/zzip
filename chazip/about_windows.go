package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

const pageAbout = 6

const securityText = `Κρυπτογράφηση
• XChaCha20-Poly1305 με κλειδί 256 bit: κάθε κομμάτι του αρχείου (1 MiB) κρυπτογραφείται και ελέγχεται για γνησιότητα· οποιαδήποτε αλλοίωση, αποκοπή ή αναδιάταξη εντοπίζεται.
• Argon2id (1 GB μνήμης, 4 περάσματα) για το κλειδί από τον κωδικό: κάθε δοκιμή κοστίζει δευτερόλεπτα, ώστε η μαντεψιά κωδικών να είναι πρακτικά αδύνατη.
• Κοινή χρήση με X25519 και αριθμούς ασφαλείας τύπου Signal: κάθε παραλήπτης ανοίγει με τη δική του ταυτότητα, χωρίς κοινό κωδικό.

Σχεδιασμός
• Μηδενική γνώση: ο κωδικός και τα κλειδιά δεν φεύγουν ποτέ από τον υπολογιστή σας. Δεν υπάρχει «πίσω πόρτα» ούτε επαναφορά κωδικού από εμάς.
• Αυτόματες ενημερώσεις: το Zzip μόνο κατεβάζει τη νέα έκδοση, δεν στέλνει τίποτα. Εγκαθιστά μόνο ό,τι έχει την ψηφιακή υπογραφή (Ed25519) του δημιουργού, ποτέ παλιότερη έκδοση. Απενεργοποιούνται στις Ρυθμίσεις.
• Τα ονόματα των αρχείων κρυπτογραφούνται μαζί με το περιεχόμενο.
• Προστασία από κακόβουλα αρχεία (βόμβες αποσυμπίεσης, μη ασφαλή ονόματα, υπερβολικές απαιτήσεις μνήμης) και ατομικές εγγραφές: μια αποτυχία δεν καταστρέφει ποτέ το προηγούμενο αρχείο.
• Έλεγχοι ασφαλείας πριν από κάθε έκδοση: αναθεώρηση κώδικα, δοκιμές επιθέσεων και ανεξάρτητη επαλήθευση της κρυπτογράφησης με τη βιβλιοθήκη libsodium.

Κουμπί πανικού
• Ctrl + Alt + Z από οποιοδήποτε πρόγραμμα: κλείνει ό,τι έχει ανοιχτό αρχείο του Zzip (Word, Excel, PDF, κλειδωμένο Chrome), τα ξανακλειδώνει, σβήνει τα προσωρινά αντίγραφα, ξεχνά τους κωδικούς, καθαρίζει το πρόχειρο και κλειδώνει τα Windows. Μη αποθηκευμένες αλλαγές στα ανοιχτά προγράμματα χάνονται.

Όρια που πρέπει να γνωρίζετε
• Αν χαθεί ο κωδικός ή η ταυτότητα χωρίς αντίγραφο, τα δεδομένα δεν ανακτώνται.
• Κανένα λογισμικό δεν προστατεύει από ιό ή keylogger στον ίδιο υπολογιστή. Συνιστάται κρυπτογράφηση δίσκου (BitLocker).`

func (a *app) aboutPage(section Font, muted walk.Color) Composite {
	return Composite{
		AssignTo:   &a.pageAboutC,
		Visible:    false,
		Background: bgBrush{Color: gdiColor(cCard)},
		Layout:     VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 14}, Spacing: 8},
		Children: []Widget{
			Label{Text: "Zzip " + appVersion + " · " + versionDate, Font: Font{Family: fontSemibold, PointSize: 16}},
			Label{Text: Tf("Δημιουργός: %s", appAuthor), TextColor: muted},
			Label{AssignTo: &a.licLbl, Font: section, MinSize: Size{Width: 500}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					PushButton{AssignTo: &a.buyBtn, Text: Tf("Αγορά Zzip Pro · %s", priceText), MinSize: Size{Height: 34}, OnClicked: func() { shellOpen(buyURL) }},
					PushButton{AssignTo: &a.licKeyBtn, Text: T("Εισαγωγή κλειδιού άδειας…"), OnClicked: a.enterLicense},
					PushButton{Text: T("Έλεγχος για ενημέρωση"), OnClicked: a.checkUpdateNow},
					HSpacer{},
				},
			},
			VSpacer{Size: 6},
			secLabel(T("Ασφάλεια")),
			TextEdit{Text: strings.ReplaceAll(T(securityText), "\n", "\r\n"), ReadOnly: true, VScroll: true, MinSize: Size{Height: 260}},
			Label{Text: Tf("© 2026 %s. Όλα τα δικαιώματα διατηρούνται.", appAuthor), TextColor: muted},
		},
	}
}

// trialStart: the earliest first-run date we know (registry and a file), recorded once.
func trialStart() time.Time {
	file := filepath.Join(os.Getenv("APPDATA"), "Zzip", ".ts")
	var t int64
	if v, err := strconv.ParseInt(getSetting("TS"), 10, 64); err == nil {
		t = v
	}
	if b, err := os.ReadFile(file); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && (t == 0 || v < t) {
			t = v
		}
	}
	if t == 0 || t > time.Now().Unix() {
		t = time.Now().Unix()
	}
	s := strconv.FormatInt(t, 10)
	setSetting("TS", s)
	os.MkdirAll(filepath.Dir(file), 0o700)
	os.WriteFile(file, []byte(s), 0o600)
	return time.Unix(t, 0)
}

// licSeenSetting holds the latest time (unix seconds) the app has seen; see effectiveNow.
const licSeenSetting = "LicSeen"

// licenseNow is max(clock, latest time seen), and moves «latest time seen» forward.
// Recorded in the free edition too, so a later paid version starts with a history.
// TODO before a paid edition (freeEdition = false): bound the jump forward. A clock
// once set far ahead by mistake (e.g. 2099) is remembered here for good and keeps every
// licence and trial expired; e.g. ignore a lastSeen far beyond the licence server's
// time, or let a fresh signed licence reset it.
func licenseNow() time.Time {
	var seen time.Time
	if v, err := strconv.ParseInt(getSetting(licSeenSetting), 10, 64); err == nil && v > 0 {
		seen = time.Unix(v, 0)
	}
	now := effectiveNow(time.Now(), seen)
	if now.Unix() > seen.Unix() {
		setSetting(licSeenSetting, strconv.FormatInt(now.Unix(), 10))
	}
	return now
}

func (a *app) refreshLicense() {
	now := licenseNow()
	if freeEdition {
		a.lic = licStatus{}
		if a.licLbl != nil {
			a.licLbl.SetText(Tf("Δωρεάν έκδοση %s · για πάντα, χωρίς λήξη και χωρίς πληρωμή", appVersion))
			a.buyBtn.SetVisible(false)
			a.licKeyBtn.SetVisible(false)
		}
		return
	}
	a.lic = licenseStatus(now, a.trial, getSetting("License"))
	if a.licLbl != nil {
		a.licLbl.SetText(a.lic.text(now))
		a.buyBtn.SetVisible(!a.lic.Licensed)
	}
}

// requirePro is called before creating new locks. Opening/unlocking is never blocked.
func (a *app) requirePro() bool {
	if freeEdition {
		return true
	}
	a.refreshLicense()
	if !a.lic.Expired {
		return true
	}
	msg := Tf("%s\n\nΑγορά Zzip Pro (%s) τώρα;", a.lic.text(licenseNow()), priceText)
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconInformation) == walk.DlgCmdYes {
		shellOpen(buyURL)
		a.showPage(pageAbout)
	}
	return false
}

func (a *app) enterLicense() {
	var dlg *walk.Dialog
	var te *walk.TextEdit
	var key string
	Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg, Title: T("Κλειδί άδειας Zzip Pro"), MinSize: Size{Width: 520, Height: 240},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Επικόλλησε το κλειδί που ήρθε με email μετά την πληρωμή (ZZIP-LIC-1…):")},
			TextEdit{AssignTo: &te, VScroll: true},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{HSpacer{},
				PushButton{Text: T("Ενεργοποίηση"), OnClicked: func() {
					if _, err := parseLicense(te.Text()); err != nil {
						walk.MsgBox(dlg, appName, errText(err), walk.MsgBoxIconError)
						return
					}
					key = strings.Join(strings.Fields(te.Text()), "")
					dlg.Accept()
				}}}},
		},
	}.Run(a.mw)
	if key == "" {
		return
	}
	setSetting("License", key)
	a.refreshLicense()
	walk.MsgBox(a.mw, appName, a.lic.text(licenseNow()), walk.MsgBoxIconInformation)
}
