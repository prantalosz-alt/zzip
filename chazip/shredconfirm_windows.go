package main

import (
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"
)

// shredAsking counts the open «Οριστική διαγραφή» questions and pickers (UI thread
// only). While one is open, paths forwarded from Explorer wait in shredQueue and are
// asked about in a new question after it closes: never a second dialog on top.
var shredAsking int

// beginShredQuestion / endShredQuestion bracket every shred question; the last one to
// close asks about whatever arrived meanwhile.
func (a *app) beginShredQuestion() { shredAsking++ }

func (a *app) endShredQuestion() {
	if shredAsking--; shredAsking <= 0 {
		shredAsking = 0
		if len(shredQueue) > 0 {
			a.queueShred(nil)
		}
	}
}

// localPathRefusal checks a path before ANY file-system call: its text first
// (rawPathRefusal), then the drive type of "X:\" (only fixed disks and removable
// sticks). "" = allowed.
func localPathRefusal(p string) string {
	if why := rawPathRefusal(p); why != "" {
		return why
	}
	root, err := windows.UTF16PtrFromString(p[:2] + `\`)
	if err != nil {
		return msgNotLocal
	}
	if t := windows.GetDriveType(root); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
		return msgNotLocal
	}
	return ""
}

// askShred is the shred confirmation: the FULL path of every item in a scrollable,
// read-only box (control and bidi characters written out), the details below it, and
// «Άκυρο» as the default button. true only if the user pressed «Οριστική διαγραφή».
func (a *app) askShred(title string, items []string, details string) bool {
	a.beginShredQuestion()
	defer a.endShredQuestion()
	return a.askList(listAsk{
		hero:     heroSpec{Icon: iconTrash, Tone: toneDanger, Label: T("Οριστική διαγραφή"), Title: title, Chip: T("Δεν αναιρείται")},
		heroName: Tf("%s. Δεν αναιρείται.", title),
		title:    T("Zzip — οριστική διαγραφή"),
		what:     T("Τι σβήνεται"),
		yes:      T("Οριστική διαγραφή"),
		danger:   true,
	}, items, details)
}

// listAsk: the look of a list confirmation (askShred, askLockFiles).
type listAsk struct {
	hero            heroSpec
	heroName, title string
	what, yes       string // «Τι σβήνεται», the yes button
	danger          bool   // yes as a dangerPill (else primary)
}

// askList: a hero, every item on its own line in a scrollable read-only box, the
// details below and «Άκυρο» as the default and cancel button. items are shown as given:
// callers pass paths through displayPath (control and bidi characters written out).
func (a *app) askList(q listAsk, items []string, details string) bool {
	lines := make([]string, len(items))
	for i, s := range items {
		lines[i] = "• " + s
	}
	var dlg *walk.Dialog
	var yes, cancel *walk.PushButton
	hs := q.hero
	hero := newPanel(func(w int, sc, fs float64) *uiScene { return uiHeroScene(hs, w, sc, fs, uiM()) },
		func() string { return q.heroName })
	yesBtn := PushButton{AssignTo: &yes, Text: q.yes, OnClicked: func() { dlg.Accept() }}
	if q.danger {
		yesBtn = dangerPill(yesBtn)
	} else {
		yesBtn = primary(yesBtn)
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         q.title,
		DefaultButton: &cancel,
		CancelButton:  &cancel,
		MinSize:       Size{Width: 720, Height: 520},
		Layout:        VBox{Margins: Margins{Left: 20, Top: 20, Right: 20, Bottom: 16}, Spacing: 12},
		Children: []Widget{
			uiCardBox(nil,
				hero.widget(),
				secLabel(q.what),
				TextEdit{ReadOnly: true, VScroll: true, Text: strings.Join(lines, "\r\n"), MinSize: Size{Height: 160}},
				secLabel(T("Τι πρέπει να ξέρεις")),
				TextEdit{ReadOnly: true, VScroll: true, Text: strings.ReplaceAll(details, "\n", "\r\n"), MinSize: Size{Height: 120}},
			),
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					HSpacer{},
					yesBtn,
					PushButton{AssignTo: &cancel, Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	return err == nil && dlg.Result() == walk.DlgCmdOK
}

// askLockFiles: the lock confirmation with the full path of every file to lock.
func (a *app) askLockFiles(paths []string, inCloud int, del bool) bool {
	n := len(paths)
	title := lockAskTitle(n)
	return a.askList(listAsk{
		hero:     heroSpec{Icon: iconLock, Tone: toneWarn, Label: T("Κλείδωμα αρχείων"), Title: title, Chip: lockAskChip(del)},
		heroName: title + ".",
		title:    T("Zzip — κλείδωμα αρχείων"),
		what:     T("Τι κλειδώνεται"),
		yes:      T("Κλείδωμα"),
		danger:   del, // the originals are shredded afterwards
	}, lockAskItems(paths), lockAskDetails(inCloud, del))
}
