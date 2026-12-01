package main

// «Παγίδες»: the dialog and the watcher (logic in honey.go). The watcher polls every
// honeyPoll while Zzip runs: up to 10 small files, one stat and one hash each, so it
// is lighter than a directory-change handle per folder and survives a folder that is
// renamed or deleted.

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

const honeyPoll = 3 * time.Second

var honeyW struct {
	sync.Mutex
	recs    []honeyRecord
	alerted map[string]bool // decoys already reported in this run
	gen     int             // bumped before Zzip itself touches the decoys
	started bool
}

func honeyLoad() []honeyRecord { return honeyDecodeRecords(getSetting(honeyFilesSetting)) }

// honeySave stores the records and gives them to the watcher.
func honeySave(recs []honeyRecord) {
	setSetting(honeyFilesSetting, honeyEncodeRecords(recs))
	honeyW.Lock()
	honeyW.recs = append([]honeyRecord(nil), recs...)
	honeyW.gen++
	honeyW.Unlock()
}

// startHoneyWatch starts the watcher (once). Called at startup, after the window and
// the tray exist.
func (a *app) startHoneyWatch() {
	honeyW.Lock()
	if honeyW.started {
		honeyW.Unlock()
		return
	}
	honeyW.started = true
	honeyW.recs = honeyLoad()
	honeyW.alerted = map[string]bool{}
	honeyW.Unlock()
	safeGoRecover("honey-watch", func() {
		honeyW.Lock()
		honeyW.started = false
		honeyW.Unlock()
	}, func() {
		for {
			time.Sleep(honeyPoll)
			honeyW.Lock()
			recs, gen := append([]honeyRecord(nil), honeyW.recs...), honeyW.gen
			honeyW.Unlock()
			if len(recs) == 0 {
				continue
			}
			evs := honeyScan(recs)
			if len(evs) == 0 {
				continue
			}
			honeyW.Lock()
			if gen != honeyW.gen { // Zzip itself planted or removed meanwhile
				honeyW.Unlock()
				continue
			}
			var fresh []honeyEvent
			for _, e := range evs {
				if !honeyW.alerted[strings.ToLower(e.Rec.Path)] {
					honeyW.alerted[strings.ToLower(e.Rec.Path)] = true
					fresh = append(fresh, e)
				}
			}
			honeyW.Unlock()
			if len(fresh) > 0 && a.mw != nil {
				a.mw.Synchronize(func() { a.honeyAlarm(fresh) })
			}
		}
	})
}

// honeyAlarm: a decoy was touched. Status line, tray balloon and, if so set, the Panic.
func (a *app) honeyAlarm(evs []honeyEvent) {
	e := evs[0]
	msg := Tf("Παγίδα «%s» %s, στον φάκελο %s. Κάποιο πρόγραμμα ή άτομο πειράζει τα αρχεία σου (π.χ. ransomware).",
		filepath.Base(e.Rec.Path), honeyKindText(e.Kind), filepath.Dir(e.Rec.Path))
	if len(evs) > 1 {
		msg += " " + Tn(len(evs)-1, "Και %d ακόμη παγίδα.", "Και %d ακόμη παγίδες.")
	}
	setSetting(honeyLastSetting, time.Now().Format("2006-01-02 15:04")+" · "+msg)
	if a.status != nil {
		a.setStatus(msg)
	}
	a.flash.set(1)
	if a.tray != nil {
		a.tray.ShowWarning(appName, msg)
	}
	if settingOn(honeyPanicSetting, true) {
		a.panicLock()
	}
}

// showHoneyDialog: «Παγίδες…» (from Settings). Changes apply at once.
func (a *app) showHoneyDialog(owner walk.Form) {
	var dlg *walk.Dialog
	var lb *walk.ListBox
	var cPanic *walk.CheckBox
	var info *walk.TextLabel
	if owner == nil {
		owner = a.mw
	}
	folders := honeyDecodeFolders(getSetting(honeyFoldersSetting))
	refresh := func() {
		lb.SetModel(append([]string{}, folders...))
		n := len(honeyLoad())
		s := Tn(n, "%d παγίδα σε φύλαξη.", "%d παγίδες σε φύλαξη.")
		if last := getSetting(honeyLastSetting); last != "" {
			s += "\n" + Tf("Τελευταίο συμβάν: %s", last)
		}
		info.SetText(s)
	}
	saveFolders := func() { setSetting(honeyFoldersSetting, honeyEncodeFolders(folders)) }

	add := func() {
		if len(folders) >= honeyMaxFolders {
			walk.MsgBox(dlg, appName, Tf("Έως %d φάκελοι.", honeyMaxFolders), walk.MsgBoxIconInformation)
			return
		}
		fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Σε ποιον φάκελο να μπουν παγίδες;")}
		if ok, _ := fd.ShowBrowseFolder(dlg); !ok {
			return
		}
		dir := filepath.Clean(fd.FilePath)
		for _, f := range folders {
			if strings.EqualFold(f, dir) {
				return
			}
		}
		recs, err := honeyPlant(dir, honeyPerFolder, honeyBaitNames(), nil)
		if err != nil {
			walk.MsgBox(dlg, appName, err.Error(), walk.MsgBoxIconWarning)
			return
		}
		honeySave(append(honeyLoad(), recs...))
		folders = honeyDecodeFolders(honeyEncodeFolders(append(folders, dir)))
		saveFolders()
		refresh()
	}
	removeDirs := func(dirs []string) {
		honeyW.Lock()
		honeyW.gen++ // a scan running now must not report our own deletions
		honeyW.Unlock()
		recs := honeyLoad()
		var left []string
		for _, d := range dirs {
			in, out := honeyInDir(recs, d)
			_, kept := honeyRemove(in)
			left = append(left, kept...)
			recs = out
		}
		honeySave(recs)
		var rest []string
		for _, f := range folders {
			drop := false
			for _, d := range dirs {
				if strings.EqualFold(f, d) {
					drop = true
				}
			}
			if !drop {
				rest = append(rest, f)
			}
		}
		folders = rest
		saveFolders()
		setSetting(honeyLastSetting, "")
		honeyW.Lock()
		honeyW.alerted = map[string]bool{}
		honeyW.Unlock()
		refresh()
		if len(left) > 0 {
			walk.MsgBox(dlg, appName, T("Αυτά δεν σβήστηκαν, γιατί δεν είναι πια ίδια με ό,τι έγραψε το Zzip (μπορεί να είναι πλέον αρχείο κάποιου άλλου). Έλεγξέ τα και σβήσ' τα εσύ:")+"\n\n"+strings.Join(left, "\n"), walk.MsgBoxIconWarning)
		}
	}

	err := Dialog{
		AssignTo: &dlg,
		Title:    T("Παγίδες"),
		MinSize:  Size{Width: 560, Height: 480},
		Layout:   VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 14}, Spacing: 8},
		Children: []Widget{
			TextLabel{MinSize: Size{Width: 520}, Text: Tf("Σε κάθε φάκελο που διαλέγεις (έως %d) το Zzip βάζει %d ψεύτικα αρχεία με ελκυστικά ονόματα, π.χ. «Κωδικοί τράπεζας.xlsx». Περιέχουν τυχαία bytes: τίποτα χρήσιμο, κανένα πρόγραμμα, καμία μακροεντολή.", honeyMaxFolders, honeyPerFolder)},
			TextLabel{MinSize: Size{Width: 520}, Text: T("Όσο τρέχει το Zzip, αν μια παγίδα αλλάξει, μετονομαστεί, διαγραφεί ή αντικατασταθεί, σε ειδοποιεί αμέσως: συνήθως σημαίνει ransomware ή κάποιον που ψάχνει στα αρχεία σου.")},
			TextLabel{MinSize: Size{Width: 520}, TextColor: gdiColor(cMuted), Text: T("Τι ΔΕΝ πιάνει: το απλό άνοιγμα ή διάβασμα μιας παγίδας. Τα Windows δεν το καταγράφουν αξιόπιστα, γι' αυτό το Zzip δεν το υπόσχεται. Πιάνει μόνο αλλαγή, μετονομασία, διαγραφή ή αντικατάσταση, και μόνο όσο τρέχει. Μην πειράζεις εσύ τις παγίδες· σε φακέλους που συγχρονίζονται (OneDrive, Dropbox) ανεβαίνουν κι αυτές στο cloud.")},
			ListBox{AssignTo: &lb, MinSize: Size{Height: 96}},
			pillRow(
				PushButton{Text: T("Προσθήκη φακέλου…"), OnClicked: func() { safely(add) }},
				PushButton{Text: T("Αφαίρεση φακέλου"), OnClicked: func() {
					safely(func() {
						if i := lb.CurrentIndex(); i >= 0 && i < len(folders) {
							removeDirs([]string{folders[i]})
						}
					})
				}},
				PushButton{Text: T("Αφαίρεση όλων των παγίδων"), OnClicked: func() {
					safely(func() {
						all := append([]string{}, folders...)
						for _, r := range honeyLoad() { // also decoys of folders no longer listed
							d := filepath.Dir(r.Path)
							found := false
							for _, x := range all {
								if strings.EqualFold(x, d) {
									found = true
								}
							}
							if !found {
								all = append(all, d)
							}
						}
						removeDirs(all)
					})
				}},
			),
			CheckBox{AssignTo: &cPanic, Checked: settingOn(honeyPanicSetting, true), Text: T("Σε συμβάν, και Πανικός: κλείνουν και κλειδώνουν όλα τα ανοιχτά αρχεία"),
				OnClicked: func() { boolSetting(honeyPanicSetting, cPanic.Checked()) }},
			TextLabel{AssignTo: &info, MinSize: Size{Width: 520}, TextColor: gdiColor(cMuted)},
			VSpacer{},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { dlg.Accept() }},
			}},
		},
	}.Create(owner)
	if err != nil {
		return
	}
	refresh()
	a.startHoneyWatch()
	dlg.Run()
}
