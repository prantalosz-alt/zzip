package main

import (
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func settingOn(name string, def bool) bool {
	switch getSetting(name) {
	case "1", "yes":
		return true
	case "0", "no":
		return false
	}
	return def
}

func boolSetting(name string, v bool) {
	if v {
		setSetting(name, "1")
	} else {
		setSetting(name, "0")
	}
}

func setRunAtLogin(on bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !on {
		k.DeleteValue("Zzip")
		return nil
	}
	return k.SetStringValue("Zzip", `"`+exePath()+`" --tray`)
}

// showSettings is the start-up options dialog (shown on first run and from «Ρυθμίσεις»).
func (a *app) showSettings() {
	var dlg *walk.Dialog
	var ok, cancel *walk.PushButton
	var cAssoc, cScan, cLogin, cMenu, cPanic, cPanicOn, cUpd, cDen *walk.CheckBox
	var cSessAsk, cSessLock, cSessRelock, cSessPw, cAct, cTray, cHello *walk.CheckBox
	var cSessDur *walk.CheckBox
	var cbIdle, cbLang *walk.ComboBox
	sessAsk := settingOn("SessionAsk", true)
	sessLock := settingOn("SessionEndOnLock", true)
	sessRelock := settingOn("SessionRelockExtracted", true)
	sessPw := settingOn("SessionUnlocksPasswords", false)
	hello := helloEnabled()
	idleIdx := sessionTimeoutIndex(getSetting("SessionIdleMin"))
	sessDur := settingOn(sessionAskDurSetting, true)
	idleLabels := make([]string, len(sessionTimeouts))
	for i, t := range sessionTimeouts {
		idleLabels[i] = t.label
	}
	langIdx, langLabels := 0, make([]string, len(langOrder))
	for i, l := range langOrder {
		langLabels[i] = langMetas[l].Native
		if l == curLang() {
			langIdx = i
		}
	}
	panicOn := settingOn("PanicKey", false)
	menu := settingOn("ContextMenu", true)
	panicWin := settingOn("PanicLockWindows", true)
	assoc := getSetting("Assoc") != "no"
	scan := settingOn("ScanStart", true)
	login := settingOn("RunAtLogin", false)
	toTray := settingOn("CloseToTray", false)
	upd := settingOn("AutoUpdate", true)
	den := settingOn("DeniableAll", false)
	actOn := actLogOn()
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         T("Zzip — επιλογές έναρξης"),
		DefaultButton: &ok,
		CancelButton:  &cancel,
		MinSize:       Size{Width: 540, Height: 420},
		Size:          Size{Width: 620, Height: 660},
		Layout:        VBox{Margins: Margins{Left: 16, Top: 16, Right: 16, Bottom: 14}, Spacing: 12},
		Children: []Widget{
			ScrollView{
				HorizontalFixed: true,
				Background:      bgBrush{Color: gdiColor(uiPage)},
				Layout:          VBox{Margins: Margins{Right: 2, Bottom: 2}, Spacing: 16},
				Children: []Widget{
					uiCardBox(nil,
						secLabel(T("Όταν ξεκινάει το Zzip")),
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cScan, Checked: scan, Text: T("Έλεγχος στην αρχή για έγγραφα χωρίς κρυπτογράφηση (μετά, μόνο με το κουμπί «Σάρωση τώρα»)")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cLogin, Checked: login, Text: T("Εκκίνηση μαζί με τα Windows (στην περιοχή ειδοποιήσεων)")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cTray, Checked: toTray, Text: T("Ελαχιστοποίηση στην περιοχή ειδοποιήσεων: το ✕ κρύβει το Zzip αντί να το κλείνει")},
						TextLabel{Text: T("    Χωρίς αυτό (προεπιλογή), το κλείσιμο του παραθύρου κλειδώνει τα πάντα χωρίς ερωτήσεις και κλείνει το Zzip. Με αυτό, τα ανοιχτά αρχεία μένουν ξεκλείδωτα μέχρι «Έξοδος» ή «Κλείδωμα όλων»."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}},
					),
					uiCardBox(nil,
						secLabel(T("Αρχεία και δεξί κλικ")),
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cAssoc, Checked: assoc, Text: T("Τα αρχεία .zzip ανοίγουν με διπλό κλικ στο Zzip")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cMenu, Checked: menu, Text: T("Δεξί κλικ σε αρχεία και φακέλους → «Κλείδωμα με Zzip» και «Οριστική διαγραφή (Zzip)»")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cDen, Checked: den, Text: T("Όλα τα νέα αρχεία με κωδικό σε μορφή κρυφής θυρίδας")},
						TextLabel{Text: T("    Περίπου διπλάσιο μέγεθος (τουλάχιστον +256 KB)· έτσι κανείς δεν ξέρει ποια αρχεία έχουν κρυφό μέρος. Τα κρυφά μέρη φτιάχνονται από «Κρυφή θυρίδα (δύο κωδικοί)…»."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}},
					),
					uiCardBox(nil,
						secLabel(T("Ασφάλεια και ενημερώσεις")),
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cPanicOn, Checked: panicOn, Text: Tf("Κουμπί πανικού %s: κλείνει και κλειδώνει όλα τα ανοιχτά αρχεία", panicHotkeyText)},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cPanic, Checked: panicWin, Text: T("    …και κλειδώνει και τα Windows")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cUpd, Checked: upd, Text: T("Αυτόματες ενημερώσεις (μόνο υπογεγραμμένες από τον δημιουργό· δεν στέλνεται κανένα δεδομένο)")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cAct, Checked: actOn, Text: T("Καταγραφή δραστηριότητας (μόνο αριθμοί) για το γράφημα της «Επισκόπησης»")},
						TextLabel{Text: T("    Μόνο πόσα κλειδώματα, ξεκλειδώματα και διαγραφές έγιναν ανά ώρα, χωρίς ονόματα αρχείων, κρυπτογραφημένα για τον λογαριασμό σου, για 30 ημέρες. Με την απενεργοποίηση σβήνονται."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}},
					),
					uiCardBox(nil,
						secLabel(T("Γλώσσα")),
						Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
							Label{Text: T("Γλώσσα του Zzip:")},
							ComboBox{AssignTo: &cbLang, Model: langLabels, CurrentIndex: langIdx},
							HSpacer{},
						}},
						TextLabel{Text: T("    Μερικές ετικέτες αλλάζουν μετά την επανεκκίνηση του Zzip."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}},
					),
					uiCardBox(nil,
						secLabel(T("Συνεδρία εργασίας · ένας κωδικός για όλα")),
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cSessAsk, Checked: sessAsk, Text: T("Συνεδρία: ζήτα τον κωδικό όταν ανοίγει το Zzip")},
						Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
							Label{Text: T("Διάρκεια συνεδρίας (προεπιλογή):")},
							ComboBox{AssignTo: &cbIdle, Model: idleLabels, CurrentIndex: idleIdx},
							HSpacer{},
						}},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cSessDur, Checked: sessDur, Text: T("Ρώτα πόσο να κρατήσει η συνεδρία όταν ξεκινά (και λίγο πριν λήξει)")},
						TextLabel{Text: T("    Η ώρα που διαλέγεις μετράει από τη στιγμή που απαντάς. Η συνεδρία κλειδώνει και μετά από τόση αδράνεια, όπως και πριν: ό,τι έρθει πρώτο."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cSessLock, Checked: sessLock, Text: T("Κλείδωμα συνεδρίας με Win+L / αναστολή")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cSessRelock, Checked: sessRelock, Text: T("Κλείδωσε ξανά τα αρχεία που ξεκλείδωσα όταν τελειώνει η συνεδρία")},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cSessPw, Checked: sessPw, Text: T("Ξεκλείδωσε και τους Κωδικούς με τη συνεδρία (αν έχουν τον ίδιο κωδικό)")},
						TextLabel{Text: "    " + sessionNote, TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}},
						CheckBox{Alignment: AlignHNearVCenter, AssignTo: &cHello, Checked: hello, Text: T("Ξεκλείδωμα συνεδρίας με Windows Hello (PIN ή δαχτυλικό)")},
						TextLabel{Text: "    " + T(helloNote), TextColor: gdiColor(cMuted), MinSize: Size{Width: 500}},
					),
					uiCardBox(nil,
						secLabel(T("Ανάκτηση")),
						pillRow(
							PushButton{Text: T("Κιτ ανάκτησης…"), OnClicked: func() { a.showRecoveryKitDialog(dlg) }},
							PushButton{Text: T("Πρόσβαση έκτακτης ανάγκης…"), OnClicked: func() { a.showEmergencyAccessDialog(dlg) }},
							PushButton{Text: T("Παγίδες…"), OnClicked: func() { a.showHoneyDialog(dlg) }},
						),
					),
					Label{Text: T("Αλλάζουν μόνο για τον δικό σου λογαριασμό. Τα βρίσκεις ξανά στο κουμπί «Ρυθμίσεις»."), TextColor: gdiColor(cMuted)},
				},
			},
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &ok, Text: T("Αποθήκευση"), OnClicked: func() {
						// read the boxes before the dialog is destroyed
						assoc, scan, login, menu, panicWin, panicOn = cAssoc.Checked(), cScan.Checked(), cLogin.Checked(), cMenu.Checked(), cPanic.Checked(), cPanicOn.Checked()
						toTray = cTray.Checked()
						upd = cUpd.Checked()
						den = cDen.Checked()
						actOn = cAct.Checked()
						sessAsk, sessLock, sessRelock, sessPw = cSessAsk.Checked(), cSessLock.Checked(), cSessRelock.Checked(), cSessPw.Checked()
						hello = cHello.Checked()
						sessDur = cSessDur.Checked()
						if i := cbIdle.CurrentIndex(); i >= 0 {
							idleIdx = i
						}
						if i := cbLang.CurrentIndex(); i >= 0 && i < len(langOrder) {
							langIdx = i
						}
						dlg.Accept()
					}},
					PushButton{AssignTo: &cancel, Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK {
		if getSetting("FirstRun") == "" {
			setSetting("FirstRun", "done") // keep defaults, don't ask again
		}
		return
	}
	setSetting("FirstRun", "done")
	boolSetting("ScanStart", scan)
	boolSetting("AutoUpdate", upd)
	boolSetting("DeniableAll", den)
	if !actOn && actLogOn() {
		actClear()
	}
	boolSetting(actOnSetting, actOn)
	a.dashRefresh(true)
	boolSetting("SessionAsk", sessAsk)
	boolSetting("SessionEndOnLock", sessLock)
	boolSetting("SessionRelockExtracted", sessRelock)
	boolSetting("SessionUnlocksPasswords", sessPw)
	setSetting("SessionIdleMin", sessionTimeoutSetting(idleIdx))
	if l := langOrder[langIdx]; l != curLang() {
		// Everything drawn from now on follows the new language; the labels built once
		// when the window was created keep the old one until Zzip starts again.
		setLang(l)
		setSetting("Lang", langMetas[l].Tag)
		a.redrawForLang()
		walk.MsgBox(a.mw, appName, T("Η γλώσσα άλλαξε. Μερικές ετικέτες αλλάζουν μετά την επανεκκίνηση του Zzip."), walk.MsgBoxIconInformation)
	}
	boolSetting(sessionAskDurSetting, sessDur)
	switch {
	case hello && !helloEnabled():
		a.helloEnable() // Hello asks once; the option turns on only if it all works
	case !hello && (helloEnabled() || settingOn(helloSettingOn, false)):
		a.helloDisable()
	}
	a.refreshSessionUI()
	boolSetting("CloseToTray", toTray)
	if toTray && a.tray == nil {
		a.setupTray()
	}
	// what would name this exe in Windows: a portable copy is asked once, «Όχι» by default
	var adds []string
	if login && !settingOn("RunAtLogin", false) {
		adds = append(adds, T("Εκκίνηση με τα Windows"))
	}
	if menu && !contextMenuOK() {
		adds = append(adds, T("δεξί κλικ «Κλείδωμα με Zzip» / «Οριστική διαγραφή (Zzip)»"))
	}
	if assoc && !associationOK() {
		adds = append(adds, T("διπλό κλικ στα .zzip"))
	}
	allowed := mayRegister(nil, "")
	if !allowed && len(adds) > 0 {
		allowed = mayRegister(a.mw, strings.Join(adds, ", "))
	}
	if !allowed { // not confirmed: nothing new names this copy; what was on stays on
		login = login && settingOn("RunAtLogin", false)
		menu = menu && settingOn("ContextMenu", true)
		assoc = assoc && getSetting("Assoc") == "yes"
	}
	boolSetting("RunAtLogin", login)
	if !login {
		setRunAtLogin(false)
	} else if allowed {
		setRunAtLogin(true)
	}
	boolSetting("ContextMenu", menu)
	boolSetting("PanicLockWindows", panicWin)
	if panicOn && !settingOn("PanicKey", false) {
		a.startPanicKey()
	}
	boolSetting("PanicKey", panicOn)
	a.panicOn = panicOn
	a.sideFoot.cw.Invalidate()
	if panicOn && a.tray == nil {
		a.setupTray() // the panic key works while Zzip runs in the notification area
	}
	if menu {
		if allowed {
			registerContextMenu()
		}
	} else {
		unregisterContextMenu()
	}
	if assoc {
		setSetting("Assoc", "yes")
		if allowed {
			registerAssociation()
		}
	} else if getSetting("Assoc") == "yes" {
		unregisterAssociation() // also stores "no"
	} else {
		setSetting("Assoc", "no")
	}
}

// setupTray adds the notification-area icon: the background check, and the icon the
// hidden window lives in (the minimize button, traymin_windows.go). It exists at every
// start, whatever «Ελαχιστοποίηση στην περιοχή ειδοποιήσεων» is set to.
func (a *app) setupTray() {
	ni, err := walk.NewNotifyIcon(a.mw)
	if err != nil {
		return
	}
	if icon, err := walk.NewIconFromResourceId(2); err == nil {
		ni.SetIcon(icon)
	}
	ni.SetToolTip(trayToolTip(appVersion))
	show := a.restoreFromTray
	ni.MouseDown().Attach(func(x, y int, button walk.MouseButton) {
		if button == walk.LeftButton {
			show()
		}
	})
	ni.MessageClicked().Attach(func() { show(); a.showPage(3) })
	open := walk.NewAction() // the first item, and the default one (bold, on a double click)
	open.SetText(trayOpenText)
	open.Triggered().Attach(show)
	open.SetDefault(true)
	check := walk.NewAction()
	check.SetText(T("Έλεγχος τώρα"))
	check.Triggered().Attach(func() { show(); a.startScan(true) })
	lockAll := walk.NewAction()
	lockAll.SetText(T("Κλείδωμα όλων"))
	lockAll.Triggered().Attach(func() { a.lockAllButton() })
	quit := walk.NewAction()
	quit.SetText(T("Έξοδος (κλειδώνει τα πάντα)"))
	quit.Triggered().Attach(func() { a.quitting = true; a.mw.Close() })
	ni.ContextMenu().Actions().Add(open)
	ni.ContextMenu().Actions().Add(check)
	ni.ContextMenu().Actions().Add(lockAll)
	secMsg := walk.NewAction() // «Ασφαλές μήνυμα» (securemsgui_windows.go)
	secMsg.SetText(T("Ασφαλές μήνυμα…"))
	secMsg.Triggered().Attach(func() { a.openSecureMsg("", "") })
	ni.ContextMenu().Actions().Add(secMsg)
	ni.ContextMenu().Actions().Add(quit)
	ni.SetVisible(true)
	a.tray = ni
}
