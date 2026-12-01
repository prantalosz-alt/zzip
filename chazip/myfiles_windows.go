package main

// «Τα αρχεία μου»: every .zzip under the user's folders (profile, cloud folders, and
// folders/drives the user adds), with a search box. Double-click opens the archive on
// «Ξεκλείδωμα» (with a session: without a password). Only paths are kept, in memory;
// nothing about the list is written to the disk.

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

const pageMyFiles = 9

// myFilesNote is the footnote under the list: one literal, so it is one catalogue key.
const myFilesNote = `🔓 = ανοίγει αμέσως με τη συνεδρία (έχει ήδη ανοίξει σε αυτήν). Τα υπόλοιπα δοκιμάζονται με τον κωδικό της συνεδρίας όταν τα ανοίξεις. Η λίστα κρατιέται μόνο στη μνήμη (μόνο διαδρομές) και δεν γράφεται πουθενά. Δεν μπαίνει σε συντομεύσεις, junctions, φακέλους των Windows και προγραμμάτων ή στο AppData.`

// zzipCount is «%d αρχεία .zzip» with the form that fits n, for the status lines that
// put something else after the count.
func zzipCount(n int) string {
	return Tn(n, "%d αρχείο .zzip", "%d αρχεία .zzip")
}

type myFilesModel struct {
	walk.TableModelBase
	rows []core.ArchiveFile
	open map[string]bool // pathKey -> the session opens it at once
}

func (m *myFilesModel) RowCount() int { return len(m.rows) }

func (m *myFilesModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	r := m.rows[row]
	switch col {
	case 0:
		if m.open[pathKey(r.Path)] {
			return "🔓  " + filepath.Base(r.Path)
		}
		return "      " + filepath.Base(r.Path)
	case 1:
		return filepath.Dir(r.Path)
	case 2:
		return human(r.Size)
	case 3:
		return r.Mod.Local().Format("02/01/2006 15:04")
	}
	return ""
}

var mf struct {
	tv              *walk.TableView
	search          *walk.LineEdit
	count, roots    *walk.Label
	empty           *walk.Composite
	scanBtn         *walk.PushButton
	model           *myFilesModel
	all             []core.ArchiveFile
	cancel          context.CancelFunc
	scannedOnce     bool
	scanning        bool
	scanStarted     time.Time
	lastFoundUpdate time.Time
}

// myFilesRoots: the profile, the cloud folders, and the folders the user added.
func (a *app) myFilesRoots() []string {
	var roots []string
	if p := os.Getenv("USERPROFILE"); p != "" {
		roots = append(roots, p)
	}
	for _, c := range a.clouds {
		roots = append(roots, c.Dir())
	}
	for _, r := range strings.Split(getSetting("MyFilesRoots"), "|") {
		if r != "" {
			roots = append(roots, r)
		}
	}
	return roots
}

func (a *app) myFilesPage(section Font, muted walk.Color) Composite {
	mf.model = &myFilesModel{open: map[string]bool{}}
	return Composite{
		AssignTo:   &a.pageMyFilesC,
		Visible:    false,
		Background: bgBrush{Color: gdiColor(cCard)},
		Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
		Children: []Widget{
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				LineEdit{AssignTo: &mf.search, CueBanner: T("Αναζήτηση (όνομα ή φάκελος)"), OnTextChanged: a.myFilesFilter},
				PushButton{AssignTo: &mf.scanBtn, Text: T("Σάρωση"), OnClicked: a.myFilesScanToggle},
			}},
			pillRow(
				PushButton{Text: T("Πρόσθεσε φάκελο / δίσκο…"), OnClicked: a.myFilesAddRoot},
				PushButton{Text: T("Προεπιλογή"), OnClicked: func() { setSetting("MyFilesRoots", ""); a.myFilesScan() }},
			),
			Label{AssignTo: &mf.roots, TextColor: muted, EllipsisMode: EllipsisEnd},
			uiEmpty(&mf.empty, iconSearch, T("Δεν βρέθηκαν αρχεία .zzip"),
				T("Κανένα κλειδωμένο αρχείο στους φακέλους που κοιτάζει η σάρωση. Πρόσθεσε κι άλλον φάκελο ή δίσκο."),
				PushButton{Text: T("Πρόσθεσε φάκελο / δίσκο…"), OnClicked: a.myFilesAddRoot}),
			TableView{
				AssignTo: &mf.tv, Model: mf.model, AlternatingRowBG: true, LastColumnStretched: true,
				MinSize: Size{Height: 300},
				Columns: []TableViewColumn{
					{Title: T("Όνομα"), Width: 230},
					{Title: T("Φάκελος"), Width: 260},
					{Title: T("Μέγεθος"), Width: 80, Alignment: AlignFar},
					{Title: T("Τροποποίηση"), Width: 120},
				},
				OnItemActivated: func() { safely(a.myFilesOpen) },
			},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{AssignTo: &mf.count, TextColor: muted},
				HSpacer{},
				primary(PushButton{Text: T("Άνοιγμα"), OnClicked: func() { safely(a.myFilesOpen) }}),
			}},
			TextLabel{Text: T(myFilesNote), TextColor: muted},
		},
	}
}

// myFilesShown: the first visit starts the scan.
func (a *app) myFilesShown() {
	a.refreshMyFiles()
	if !mf.scannedOnce && !mf.scanning {
		a.myFilesScan()
	}
	mf.search.SetFocus()
}

func (a *app) myFilesScanToggle() {
	if mf.scanning {
		if mf.cancel != nil {
			mf.cancel()
		}
		return
	}
	a.myFilesScan()
}

func (a *app) myFilesAddRoot() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Φάκελος ή δίσκος για «Τα αρχεία μου»")}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	cur := getSetting("MyFilesRoots")
	for _, r := range strings.Split(cur, "|") {
		if strings.EqualFold(r, dlg.FilePath) {
			a.myFilesScan()
			return
		}
	}
	if cur != "" {
		cur += "|"
	}
	setSetting("MyFilesRoots", cur+dlg.FilePath)
	a.myFilesScan()
}

// myFilesScan (re)builds the list in the background; it can be stopped.
func (a *app) myFilesScan() {
	if mf.cancel != nil {
		mf.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	mf.cancel, mf.scanning, mf.scannedOnce = cancel, true, true
	mf.all = nil
	mf.scanBtn.SetText(T("Διακοπή"))
	if mf.empty != nil {
		mf.empty.SetVisible(false)
		mf.tv.SetVisible(true)
	}
	roots := a.myFilesRoots()
	where := Tf("Ψάχνω σε: %s", strings.Join(roots, " · "))
	if d := fixedDrives(); len(d) > 0 {
		where = Tf("Ψάχνω σε: %s   (άλλοι δίσκοι: %s: πρόσθεσέ τους αν θέλεις)", strings.Join(roots, " · "), strings.Join(d, " "))
	}
	mf.roots.SetText(where)
	mf.scanStarted = time.Now()
	a.myFilesFilter()
	safeGoRecover("myfiles", nil, func() {
		var batch []core.ArchiveFile
		last := time.Now()
		flush := func() {
			b := batch
			batch = nil
			a.mw.Synchronize(func() {
				if ctx.Err() == nil {
					mf.all = append(mf.all, b...)
					a.myFilesFilter()
				}
			})
		}
		err := core.FindArchives(ctx, roots, func(f core.ArchiveFile) {
			batch = append(batch, f)
			if time.Since(last) > 400*time.Millisecond {
				last = time.Now()
				flush()
			}
		})
		flush()
		a.mw.Synchronize(func() {
			if mf.cancel == nil || ctx.Err() != nil && err == nil {
				return // a newer scan replaced this one
			}
			mf.scanning = false
			mf.scanBtn.SetText(T("Σάρωση"))
			took := time.Since(mf.scanStarted).Round(100 * time.Millisecond)
			if err != nil {
				mf.count.SetText(Tn(len(mf.all), "%d αρχείο .zzip (η σάρωση σταμάτησε)", "%d αρχεία .zzip (η σάρωση σταμάτησε)"))
			} else {
				mf.count.SetText(Tf("%s · σάρωση σε %v", zzipCount(len(mf.all)), took))
			}
			empty := len(mf.all) == 0 // nothing found: the empty state instead of an empty table
			mf.empty.SetVisible(empty)
			mf.tv.SetVisible(!empty)
		})
	})
}

// myFilesFilter shows the files that match the search box.
func (a *app) myFilesFilter() {
	q := strings.ToLower(strings.TrimSpace(mf.search.Text()))
	var rows []core.ArchiveFile
	for _, f := range mf.all {
		if q == "" || strings.Contains(strings.ToLower(f.Path), q) {
			rows = append(rows, f)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Mod.After(rows[j].Mod) })
	mf.model.rows = rows
	mf.model.PublishRowsReset()
	if mf.scanning {
		mf.count.SetText(Tf("%d από %s · ψάχνω…", len(rows), zzipCount(len(mf.all))))
		return
	}
	mf.count.SetText(Tf("%d από %s", len(rows), zzipCount(len(mf.all))))
}

// refreshMyFiles updates the 🔓 marks (the session knows these archives' keys).
func (a *app) refreshMyFiles() {
	if mf.model == nil || mf.tv == nil {
		return
	}
	open := map[string]bool{}
	if a.sessionActive() {
		for k := range a.sess.known {
			open[k] = true
		}
	}
	mf.model.open = open
	mf.model.PublishRowsReset()
}

func (a *app) myFilesOpen() {
	i := mf.tv.CurrentIndex()
	if i < 0 || i >= len(mf.model.rows) || a.busy {
		return
	}
	a.openArchiveWithSession(mf.model.rows[i].Path)
}

// fixedDrives lists the local fixed drives other than the system drive (for the
// «Πρόσθεσε φάκελο / δίσκο…» hint).
func fixedDrives() []string {
	var out []string
	sys := strings.ToUpper(filepath.VolumeName(os.Getenv("SystemRoot")))
	for _, d := range driveLetters() {
		p, _ := windows.UTF16PtrFromString(d)
		if windows.GetDriveType(p) == windows.DRIVE_FIXED && !strings.EqualFold(d[:2], sys) {
			out = append(out, d)
		}
	}
	return out
}
