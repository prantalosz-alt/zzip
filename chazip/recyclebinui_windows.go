package main

// «Κάδος (ασφαλής)»: the current user's Recycle Bin read by Zzip itself, straight from
// X:\$Recycle.Bin\<SID> (core.ScanRecycleBin), never through Explorer: no thumbnails,
// no Recent entries, no temporary copies. Text, PDF and images are previewed in the
// in-memory viewers; everything else shows its details and «Επαναφορά». «Οριστικό
// άδειασμα (Gutmann 35)» destroys every item with the shred engine and leaves a wipe
// certificate. The Recycle Bin's own right-click can start it («--empty-bin»), always
// with a question first. See docs/recyclebin-design.md.

import (
	"context"
	"errors"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows/registry"
)

// pageRecycleBin is the page index (11 is «Επισκόπηση»; main_windows.go adds
// rbPageName/rbPageSub to pageNames/pageSubs).
const pageRecycleBin = 12

// binEmptyRequest in the inbox / the arguments: «Οριστικό άδειασμα με Zzip» from the
// Recycle Bin's right-click («--empty-bin»).
const binEmptyRequest = "::empty-bin:"

// rbHonest is shown on the page and in every question. One string (not a sum of
// lines) so that the whole paragraph is a single catalogue key, as securityText is.
const rbHonest = `Τι να ξέρεις:
• Διαβάζεται μόνο ο δικός σου Κάδος (ο φάκελος με το SID σου σε κάθε δίσκο). Οι κάδοι άλλων χρηστών αυτού του υπολογιστή δεν ανοίγονται ποτέ.
• Η προεπισκόπηση (κείμενο, PDF, εικόνες) γίνεται μόνο στη μνήμη του Zzip: δεν φτιάχνονται μικρογραφίες, δεν γράφεται αντίγραφο, δεν μπαίνει στα «Πρόσφατα».
• Σε SSD (TRIM) και χωρίς BitLocker η τέλεια διαγραφή δεν είναι εγγυημένη: ο ελεγκτής του δίσκου κρατά εφεδρικά κελιά που κανένα πρόγραμμα δεν φτάνει.
• Αντίγραφα μπορεί να υπάρχουν και στον κάδο του OneDrive (στο web), στις «Προηγούμενες εκδόσεις» και στα σημεία επαναφοράς.`

// rbMethods are the choices of the bin's method box, in order (default Gutmann).
var rbMethods = []core.WipeMethod{core.WipeGutmann35, core.WipeDoD7}

// rbMethodNames and rbAutoNames are functions, not tables: the combo boxes are built
// when the page is, which is after the language is decided.
func rbMethodNames() []string {
	return []string{T("35 περάσματα — πιο αργό (Gutmann)"), T("7 περάσματα (DoD 5220.22-M ECE)")}
}

// rbAutoDays are the choices of «Άδειασμα κάδου αυτόματα με Zzip» (0 = off, default).
var rbAutoDays = []int{0, 7, 30}

func rbAutoNames() []string {
	return []string{T("Όχι (προεπιλογή)"), T("Στο τέλος της συνεδρίας: ό,τι είναι πάνω από 7 ημέρες"), T("Στο τέλος της συνεδρίας: ό,τι είναι πάνω από 30 ημέρες")}
}

type rbModel struct {
	walk.TableModelBase
	walk.SorterBase
	rows []core.RecycleItem
}

func (m *rbModel) RowCount() int { return len(m.rows) }

func (m *rbModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	it := m.rows[row]
	switch col {
	case 0:
		return displayPath(it.Name())
	case 1:
		return displayPath(it.OrigDir())
	case 2:
		s := sizeGR(it.Size())
		if it.Partial {
			s = "> " + s
		}
		return s
	case 3:
		if it.Info.Deleted.IsZero() {
			return "—"
		}
		return it.Info.Deleted.Local().Format("02/01/2006 15:04")
	case 4:
		return rbType(it)
	}
	return ""
}

// Sort is the column-header sort (name, folder, size, date, type).
func (m *rbModel) Sort(col int, order walk.SortOrder) error {
	less := func(a, b core.RecycleItem) bool {
		switch col {
		case 0:
			return strings.ToLower(a.Name()) < strings.ToLower(b.Name())
		case 1:
			return strings.ToLower(a.OrigDir()) < strings.ToLower(b.OrigDir())
		case 2:
			return a.Size() < b.Size()
		case 4:
			return rbType(a) < rbType(b)
		}
		return a.Info.Deleted.Before(b.Info.Deleted)
	}
	sort.SliceStable(m.rows, func(i, j int) bool {
		if order == walk.SortDescending {
			return less(m.rows[j], m.rows[i])
		}
		return less(m.rows[i], m.rows[j])
	})
	m.PublishRowsReset()
	return m.SorterBase.Sort(col, order)
}

var rb struct {
	page     *walk.Composite
	tv       *walk.TableView
	empty    *walk.Composite
	model    *rbModel
	search   *walk.LineEdit
	count    *walk.Label
	details  *walk.TextLabel
	methodCB *walk.ComboBox
	autoCB   *walk.ComboBox
	menuCB   *walk.CheckBox

	all          []core.RecycleItem
	scanning     bool
	rescan       bool // another scan was asked for while one ran
	pendingEmpty bool // «--empty-bin»: ask about emptying once the list is read
	autoRunning  bool // the session-end job runs
	shown        bool
}

// rbType is the «Τύπος» column.
func rbType(it core.RecycleItem) string {
	switch {
	case it.RPath == "":
		return T("Μόνο στοιχεία ($I): το περιεχόμενο λείπει")
	case it.IPath == "":
		return T("Χωρίς στοιχεία ($R μόνο)")
	case it.InfoErr:
		return T("Κατεστραμμένα στοιχεία ($I)")
	case it.IsDir:
		return Tf("Φάκελος · %s", Tn(it.Files, "%d αρχείο", "%d αρχεία"))
	}
	name := it.Name()
	switch {
	case memKind(name) == "text":
		return T("Κείμενο")
	case memKind(name) == "pdf":
		return "PDF"
	case core.IsViewableImage(name):
		return T("Εικόνα")
	}
	if e := strings.TrimPrefix(filepath.Ext(name), "."); e != "" && len(e) <= 8 {
		return Tf("Αρχείο %s", strings.ToUpper(e))
	}
	return T("Αρχείο")
}

// rbMethod is the bin's method (setting "BinWipeMethod", default Gutmann 35).
func rbMethod() core.WipeMethod {
	if getSetting("BinWipeMethod") == core.WipeDoD7.Key() {
		return core.WipeDoD7
	}
	return core.WipeGutmann35
}

// rbAutoSetting is «Άδειασμα κάδου αυτόματα με Zzip»: days, 0 = off (the default).
func rbAutoSetting() int {
	n, _ := strconv.Atoi(getSetting("BinAutoDays"))
	for _, d := range rbAutoDays {
		if n == d {
			return d
		}
	}
	return 0
}

func indexOf[T comparable](l []T, v T) int {
	for i, x := range l {
		if x == v {
			return i
		}
	}
	return 0
}

func (a *app) recycleBinPage(section Font, muted walk.Color) Composite {
	rb.model = &rbModel{}
	rb.model.SorterBase.Sort(3, walk.SortDescending) // newest first
	a.onSessionEnd(a.rbSessionEnd)
	btn := func(text string, f func()) PushButton {
		return PushButton{Text: text, OnClicked: func() { safely(f) }}
	}
	return Composite{
		AssignTo:   &rb.page,
		Visible:    false,
		Background: bgBrush{Color: gdiColor(cCard)},
		Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
		Children: []Widget{
			uiEmpty(&rb.empty, iconTrash, T("Ο Κάδος είναι άδειος"),
				T("Ό,τι σβήνεις με το Delete έρχεται εδώ. Από εδώ το σβήνεις οριστικά ή το επαναφέρεις."),
				btn(T("Ανανέωση"), a.rbScan)),
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				LineEdit{AssignTo: &rb.search, CueBanner: T("Αναζήτηση (όνομα ή αρχικός φάκελος)"), OnTextChanged: func() { safely(a.rbFilter) }},
				btn(T("Ανανέωση"), a.rbScan),
			}},
			Label{AssignTo: &rb.count, TextColor: muted, EllipsisMode: EllipsisEnd},
			TableView{
				AssignTo: &rb.tv, Model: rb.model, AlternatingRowBG: true, LastColumnStretched: true, MultiSelection: true,
				MinSize: Size{Height: 240},
				Columns: []TableViewColumn{
					{Title: T("Όνομα"), Width: 210},
					{Title: T("Αρχικός φάκελος"), Width: 230},
					{Title: T("Μέγεθος"), Width: 80, Alignment: AlignFar},
					{Title: T("Διαγράφηκε"), Width: 115},
					{Title: T("Τύπος"), Width: 150},
				},
				OnSelectedIndexesChanged: func() { safely(a.rbShowDetails) },
				OnItemActivated:          func() { safely(a.rbPreview) },
			},
			TextLabel{AssignTo: &rb.details, TextColor: muted, MinSize: Size{Width: 500, Height: 48}},
			pillRow(
				btn(T("Προεπισκόπηση"), a.rbPreview),
				btn(T("Επαναφορά"), func() { a.rbRestore(false) }),
				btn(T("Επαναφορά σε…"), func() { a.rbRestore(true) }),
				dangerPill(btn(T("Οριστική διαγραφή…"), a.rbShredSelected)),
			),
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				dangerPill(PushButton{Text: T("Οριστικό άδειασμα (Gutmann 35)…"), OnClicked: func() { safely(a.rbEmptyAll) }}),
			}},
			secLabel(T("Ρυθμίσεις του Κάδου")),
			Composite{Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: T("Μέθοδος για τον Κάδο"), TextColor: muted},
				ComboBox{AssignTo: &rb.methodCB, Model: rbMethodNames(), CurrentIndex: indexOf(rbMethods, rbMethod()), OnCurrentIndexChanged: func() {
					if rb.methodCB == nil {
						return
					}
					if i := rb.methodCB.CurrentIndex(); i >= 0 && i < len(rbMethods) {
						setSetting("BinWipeMethod", rbMethods[i].Key())
					}
				}},
				Label{Text: T("Άδειασμα κάδου αυτόματα με Zzip"), TextColor: muted},
				ComboBox{AssignTo: &rb.autoCB, Model: rbAutoNames(), CurrentIndex: indexOf(rbAutoDays, rbAutoSetting()), OnCurrentIndexChanged: func() { safely(a.rbAutoChanged) }},
			}},
			CheckBox{AssignTo: &rb.menuCB, Text: T("«Οριστικό άδειασμα με Zzip (Gutmann 35)» στο δεξί κλικ του Κάδου ανακύκλωσης"), Checked: binMenuOK(),
				OnCheckedChanged: func() { safely(a.rbMenuChanged) }},
			TextLabel{Text: T(rbHonest), TextColor: muted, MinSize: Size{Width: 500}},
		},
	}
}

// showRecycleBinPage is called by showPage; the list is read again every time.
func (a *app) showRecycleBinPage(visible bool) {
	if rb.page == nil {
		return
	}
	rb.page.SetVisible(visible)
	if visible {
		rb.shown = true
		a.rbScan()
	}
}

// rbScan reads the bin in the background (the $I files, and $R folders are counted).
func (a *app) rbScan() {
	if rb.scanning {
		rb.rescan = true
		return
	}
	rb.scanning = true
	rb.count.SetText(T("Ανάγνωση του Κάδου…"))
	safeGoRecover("recycle bin scan", func() { a.mw.Synchronize(func() { rb.scanning = false }) }, func() {
		items, _ := core.ScanRecycleBin(context.Background())
		a.mw.Synchronize(func() {
			safely(func() {
				rb.scanning = false
				if rb.rescan {
					rb.rescan = false
					a.rbScan()
					return
				}
				rb.all = items
				rb.empty.SetVisible(len(items) == 0) // an empty bin: the empty state, not an empty table
				rb.tv.SetVisible(len(items) > 0)
				a.rbFilter()
				if rb.pendingEmpty {
					rb.pendingEmpty = false
					a.rbEmptyAll()
				}
			})
		})
	})
}

// rbFilter shows the items matching the search, keeping the column sort.
func (a *app) rbFilter() {
	q := strings.ToLower(strings.TrimSpace(rb.search.Text()))
	var rows []core.RecycleItem
	var total int64
	for _, it := range rb.all {
		total += it.Size()
		if q == "" || strings.Contains(strings.ToLower(it.Name()), q) || strings.Contains(strings.ToLower(it.OrigDir()), q) {
			rows = append(rows, it)
		}
	}
	rb.model.rows = rows
	rb.model.Sort(rb.model.SortedColumn(), rb.model.SortOrder())
	txt := T("Ο Κάδος σου είναι άδειος.")
	if len(rb.all) > 0 {
		txt = Tf("%s · %s · μόνο ο Κάδος του τρέχοντος χρήστη, σε %s", Tn(len(rb.all), "%d στοιχείο", "%d στοιχεία"), sizeGR(total),
			Tn(len(core.RecycleBinDirs()), "%d δίσκο", "%d δίσκους"))
		if len(rows) != len(rb.all) {
			txt = Tf("%d από %s", len(rows), txt)
		}
	}
	rb.count.SetText(txt)
	a.rbShowDetails()
}

// rbSelection: the selected items, in list order.
func rbSelection() []core.RecycleItem {
	var out []core.RecycleItem
	for _, i := range rb.tv.SelectedIndexes() {
		if i >= 0 && i < len(rb.model.rows) {
			out = append(out, rb.model.rows[i])
		}
	}
	return out
}

func (a *app) rbShowDetails() {
	sel := rbSelection()
	switch len(sel) {
	case 0:
		rb.details.SetText(T("Διάλεξε ένα στοιχείο για λεπτομέρειες. Διπλό κλικ: προεπισκόπηση μέσα στο Zzip (κείμενο, PDF, εικόνες)."))
		return
	case 1:
	default:
		var n int64
		for _, it := range sel {
			n += it.Size()
		}
		rb.details.SetText(Tf("Επιλέχθηκαν %s (%s).", Tn(len(sel), "%d στοιχείο", "%d στοιχεία"), sizeGR(n)))
		return
	}
	it := sel[0]
	var l []string
	if it.Info.Path != "" {
		l = append(l, Tf("Αρχική θέση: %s", displayPath(it.Info.Path)))
	}
	l = append(l, Tf("Τύπος: %s · Μέγεθος: %s", rbType(it), sizeGR(it.Size())))
	if !it.Info.Deleted.IsZero() {
		l = append(l, Tf("Διαγράφηκε: %s", it.Info.Deleted.Local().Format("02/01/2006 15:04:05")))
	}
	if it.RPath != "" {
		l = append(l, Tf("Στον δίσκο: %s", displayPath(it.RPath)))
	}
	switch {
	case it.Orphan():
		l = append(l, T("Η Εξερεύνηση δεν δείχνει αυτό το στοιχείο (λείπει το ένα από τα δύο αρχεία του), αλλά υπάρχει στον δίσκο."))
	case it.Info.Path != "" && !core.ValidRestorePath(it.Info.Path):
		l = append(l, T("Η αρχική θέση δεν είναι έγκυρη: επαναφορά μόνο με «Επαναφορά σε…»."))
	}
	rb.details.SetText(strings.Join(l, "\n"))
}

// ---------- Προεπισκόπηση ----------

// rbPreview opens the selected item in Zzip's own viewers, read straight from its $R
// file into memory: text (read-only), PDF (WebView2, never a temp file) and images.
func (a *app) rbPreview() {
	sel := rbSelection()
	if len(sel) != 1 {
		return
	}
	it := sel[0]
	name := it.Name()
	if it.RPath == "" || it.IsDir {
		walk.MsgBox(a.mw, appName, Tf("Αυτό το στοιχείο δεν έχει προεπισκόπηση.\n\n%s", rb.details.Text()), walk.MsgBoxIconInformation)
		return
	}
	if core.IsViewableImage(name) {
		var list []core.CVEntry
		byFile := map[string]core.RecycleItem{}
		idx := 0
		for _, r := range rb.model.rows {
			if r.RPath == "" || r.IsDir || !core.IsViewableImage(r.Name()) {
				continue
			}
			if r.RPath == it.RPath {
				idx = len(list)
			}
			list = append(list, core.CVEntry{Path: r.Name(), Size: r.Size(), File: r.RPath})
			byFile[r.RPath] = r
		}
		if err := a.openImageViewer(list, idx, func(ctx context.Context, e core.CVEntry) ([]byte, error) {
			return core.ReadRecycleFile(byFile[e.File], core.MaxImageFile)
		}); err != nil {
			a.fail(err)
		}
		return
	}
	kind := memKind(name)
	if kind == "" {
		walk.MsgBox(a.mw, appName, Tf("Αυτός ο τύπος αρχείου δεν ανοίγει μέσα στο Zzip, και από τον Κάδο δεν ανοίγει με άλλο πρόγραμμα (θα έγραφε αντίγραφο ή ίχνη).\n\nΓια να το δεις: «Επαναφορά».\n\n%s", rb.details.Text()), walk.MsgBoxIconInformation)
		return
	}
	if kind == "pdf" && !webView2Available() {
		a.warn(T("Για να ανοίγουν τα PDF μέσα στο Zzip χρειάζεται το Microsoft Edge WebView2, που δεν βρέθηκε. Από τον Κάδο δεν γράφεται ποτέ προσωρινό αντίγραφο: για να το δεις, «Επαναφορά»."))
		return
	}
	if !a.idle() {
		return
	}
	limit := int64(core.MaxMemText)
	if kind == "pdf" {
		limit = core.MaxMemPDF
	}
	gen := a.lockGen
	var data []byte
	a.runThen(T("Ανάγνωση στη μνήμη…"), func(ctx context.Context, prog core.Progress) (string, error) {
		var err error
		data, err = core.ReadRecycleFile(it, limit)
		if errors.Is(err, core.ErrRecycleTooBig) {
			return "", errors.New(Tf("Το «%s» είναι πολύ μεγάλο για προεπισκόπηση μέσα στο Zzip (όριο %d MB).", displayPath(name), limit>>20))
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + Tf("Το «%s» άνοιξε μέσα στο Zzip, από τη μνήμη.", displayPath(name)), nil
	}, func() {
		defer func() {
			if r := recover(); r != nil { // a viewer bug never takes Zzip down
				core.Zero(data)
				a.fail(errors.New(T("Το παράθυρο προβολής δεν άνοιξε λόγω εσωτερικού σφάλματος.")))
			}
		}()
		if gen != a.lockGen { // panic / screen lock meanwhile: never show it
			core.Zero(data)
			return
		}
		var err error
		if kind == "text" {
			err = a.openTextViewer("", "", name, data, nil) // no archive: read-only
		} else {
			err = a.openPDFViewer(name, data)
		}
		if err != nil {
			core.Zero(data)
			a.fail(err)
		}
	})
}

// ---------- Επαναφορά ----------

// rbRestore moves the selected items back (core.RestoreRecycleItem): to where they
// were, or (choose, or an item whose original place is unknown) into a chosen folder
// on the same drive. Taken names get «(2)», «(3)»…; nothing is ever replaced.
func (a *app) rbRestore(choose bool) {
	sel := rbSelection()
	if len(sel) == 0 || !a.idle() {
		return
	}
	need := choose
	for _, it := range sel {
		if !it.Restorable() {
			need = true
		}
	}
	folder := ""
	if need {
		if !choose {
			walk.MsgBox(a.mw, appName, T("Για κάποια στοιχεία η αρχική θέση δεν είναι γνωστή ή δεν είναι έγκυρη. Διάλεξε φάκελο για αυτά (στον ίδιο δίσκο με τον Κάδο τους)."), walk.MsgBoxIconInformation)
		}
		fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Πού να επαναφερθούν; (στον ίδιο δίσκο)")}
		if ok, _ := fd.ShowBrowseFolder(a.mw); !ok {
			return
		}
		folder = strings.TrimRight(fd.FilePath, `\`)
	}
	var done, failed []string
	for _, it := range sel {
		target := ""
		if choose || !it.Restorable() {
			target = folder + `\` + it.Name()
		}
		p, err := core.RestoreRecycleItem(it, target)
		if err != nil {
			failed = append(failed, displayPath(it.Name())+": "+errText(err))
			continue
		}
		done = append(done, displayPath(p))
	}
	core.RecycleBinChanged(core.RecycleBinDirs())
	a.rbScan()
	msg := Tf("Επαναφέρθηκαν %d από %d.", len(done), len(sel))
	if len(done) > 0 {
		msg += "\n\n" + strings.Join(done[:min(len(done), 10)], "\n")
		if len(done) > 10 {
			msg += Tf("\n… και άλλα %d", len(done)-10)
		}
	}
	if len(failed) > 0 {
		msg += Tf("\n\nΔεν επαναφέρθηκαν:\n%s", strings.Join(failed[:min(len(failed), 10)], "\n"))
	}
	walk.MsgBox(a.mw, appName, msg, walk.MsgBoxIconInformation)
}

// ---------- Οριστική διαγραφή / άδειασμα ----------

func (a *app) rbShredSelected() {
	sel := rbSelection()
	if len(sel) == 0 {
		return
	}
	a.rbShred(sel, Tf("Θα σβηστούν ΟΡΙΣΤΙΚΑ από τον Κάδο, χωρίς επαναφορά (%d):", len(sel)))
}

// rbEmptyAll is «Οριστικό άδειασμα (Gutmann 35)…»: every item of the list (orphans
// too: their data or their name is on the disk), after one question (default No).
func (a *app) rbEmptyAll() {
	if rb.scanning {
		rb.pendingEmpty = true
		return
	}
	if len(rb.all) == 0 {
		walk.MsgBox(a.mw, appName, T("Ο Κάδος σου είναι ήδη άδειος."), walk.MsgBoxIconInformation)
		return
	}
	var n int64
	for _, it := range rb.all {
		n += it.Size()
	}
	a.rbShred(rb.all, Tf("Να αδειάσει ΟΡΙΣΤΙΚΑ ο Κάδος; %s, %s, χωρίς επαναφορά:", Tn(len(rb.all), "%d στοιχείο", "%d στοιχεία"), sizeGR(n)))
}

// rbShred asks once (default «Άκυρο»), listing every item, then destroys them in a job
// with progress, «Ακύρωση» and a wipe certificate.
func (a *app) rbShred(items []core.RecycleItem, title string) {
	if !a.idle() {
		return
	}
	if rb.autoRunning {
		a.warn(T("Τρέχει το αυτόματο άδειασμα του Κάδου. Δοκίμασε ξανά σε λίγο."))
		return
	}
	chosen := rbMethod()
	method := core.RecycleMethod(chosen)
	list := make([]string, 0, len(items))
	for _, it := range items {
		s := displayPath(it.Name())
		if it.OrigDir() != "" {
			s += Tf("   (από %s)", displayPath(it.OrigDir()))
		}
		if it.IsDir {
			s += Tf("   [φάκελος, %s]", Tn(it.Files, "%d αρχείο", "%d αρχεία"))
		}
		list = append(list, s+"   "+sizeGR(it.Size()))
	}
	details := Tf("Μέθοδος: «%s», %s. Κάθε αρχείο γράφεται από πάνω και σβήνεται μαζί με τα στοιχεία του ($I, με το αρχικό όνομα).", method.Name(), verifyLine())
	if method == core.WipeGutmann35 {
		details += T(" 35 περάσματα: πιο αργό από τα 7.")
	}
	if chosen != method {
		details += T(" (Η μέθοδος της εφαρμογής είναι Gutmann, οπότε και ο Κάδος σβήνεται με Gutmann: ποτέ λιγότερα περάσματα.)")
	}
	details += "\n\n" + T(rbHonest)
	if !a.askShred(title, list, details) || !a.idle() {
		return
	}
	a.keepPw = true
	a.runThen(T("Οριστικό άδειασμα του Κάδου…"), func(ctx context.Context, prog core.Progress) (string, error) {
		cert := newCert(core.CertRecycleBin, method)
		cert.Description = T("Κάδος ανακύκλωσης του τρέχοντος χρήστη")
		res, err := core.ShredRecycleItems(ctx, items, chosen, prog, cert)
		core.RecycleBinChanged(core.RecycleBinDirs())
		cancelled := errors.Is(err, context.Canceled)
		if err != nil && !cancelled {
			cert.Errors = append(cert.Errors, errText(err))
		}
		return rbResult(res, cancelled) + a.keepCert(cert, cancelled), nil
	}, func() {
		if !rb.autoRunning {
			applyWipeMethod() // the app's own method, from its setting
		}
		a.rbScan()
	})
}

// rbResult is the job's report.
func rbResult(res core.RecycleShredResult, cancelled bool) string {
	var msg string
	if cancelled {
		msg = Tf("Σταμάτησε με «Ακύρωση». Σβήστηκαν %s· τα υπόλοιπα έμειναν στον Κάδο.", Tn(res.Files, "%d αρχείο", "%d αρχεία"))
	} else {
		msg = Tf("Άδειασαν οριστικά %s από τον Κάδο (%s, %s, μέθοδος «%s», %s).", Tn(res.Items, "%d στοιχείο", "%d στοιχεία"),
			Tn(res.Files, "%d αρχείο", "%d αρχεία"), sizeGR(res.Bytes), res.Method.Name(), verifiedLine())
	}
	if res.DeletedOnly > 0 {
		msg += Tf("\n\nΔιαγράφηκαν χωρίς αντικατάσταση (συμπιεσμένα, αραιά, αρχεία cloud ή hard links): %d", res.DeletedOnly)
	}
	if len(res.Failed) > 0 {
		n := min(len(res.Failed), 8)
		safe := make([]string, n)
		for i := range safe {
			safe[i] = displayPath(res.Failed[i])
		}
		msg += Tf("\n\nΔεν σβήστηκαν (%d), έμειναν στον Κάδο:\n%s", len(res.Failed), strings.Join(safe, "\n"))
	}
	if len(res.OtherLinks) > 0 {
		msg += Tf("\n\n⚠ %s με κι άλλα ονόματα (hard links): τα δεδομένα διαβάζονται ακόμα από εκεί.", Tn(len(res.OtherLinks), "%d αρχείο", "%d αρχεία"))
	}
	return msg + "\n\n" + T(rbHonest)
}

// ---------- «--empty-bin» ----------

// emptyBinArgs turns «--empty-bin» into the inbox request, so a running Zzip gets it
// through the usual forwarding (sendToRunning) and a new one through handlePaths.
func emptyBinArgs(args []string) ([]string, bool) {
	if len(args) == 1 && args[0] == "--empty-bin" {
		return []string{binEmptyRequest}, true
	}
	return args, false
}

// takeBinRequest takes «--empty-bin» requests out of the paths: Zzip comes to the
// front on the «Κάδος» page and asks (default «Άκυρο»). Never empties without asking.
func (a *app) takeBinRequest(paths []string) []string {
	var rest []string
	asked := false
	for _, p := range paths {
		if p == binEmptyRequest {
			asked = true
			continue
		}
		rest = append(rest, p)
	}
	if !asked {
		return paths
	}
	a.restoreFromTray()
	a.showPage(pageRecycleBin) // reads the list
	if a.busy || shredAsking > 0 {
		a.warn(T("Περίμενε να τελειώσει η τρέχουσα εργασία και ξαναδοκίμασε το «Οριστικό άδειασμα»."))
		return rest
	}
	rb.pendingEmpty = true
	if !rb.scanning {
		a.rbScan()
	}
	return rest
}

// ---------- automatic emptying ----------

func (a *app) rbAutoChanged() {
	i := rb.autoCB.CurrentIndex()
	if i < 0 || i >= len(rbAutoDays) || rbAutoDays[i] == rbAutoSetting() {
		return
	}
	d := rbAutoDays[i]
	if d > 0 && walk.MsgBox(a.mw, appName, Tf("Στο τέλος κάθε συνεδρίας (Win+L, αναστολή, αδράνεια, Πανικός, κλείσιμο) το Zzip θα σβήνει ΟΡΙΣΤΙΚΑ, χωρίς άλλη ερώτηση, ό,τι είναι στον Κάδο σου πάνω από %d ημέρες (μέθοδος «%s»). Θα φαίνεται στο πιστοποιητικό τελευταίας διαγραφής.\n\nΝα ενεργοποιηθεί;", d, core.RecycleMethod(rbMethod()).Name()),
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		rb.autoCB.SetCurrentIndex(indexOf(rbAutoDays, rbAutoSetting()))
		return
	}
	setSetting("BinAutoDays", strconv.Itoa(d))
}

// rbSessionEnd (a session-end hook): with «Άδειασμα κάδου αυτόματα» on, the items
// older than its days are destroyed in the background, with a certificate.
func (a *app) rbSessionEnd(force bool) {
	days := rbAutoSetting()
	if days == 0 || rb.autoRunning {
		return
	}
	rb.autoRunning = true
	method := rbMethod()
	// counted in bgJobs: the exit waits for the shredding; a bug never leaves
	// autoRunning set (the next session end would never empty the bin again)
	resetRunning := func() { a.mw.Synchronize(func() { rb.autoRunning = false }) }
	safeGoRecoverJob(&bgJobs, "recycle bin auto empty", resetRunning, func() {
		items, _ := core.ScanRecycleBin(context.Background())
		old := core.RecycleOlderThan(items, time.Duration(days)*24*time.Hour, time.Now())
		var cert *core.WipeCertificate
		var res core.RecycleShredResult
		if len(old) > 0 {
			cert = newCert(core.CertRecycleBin, core.RecycleMethod(method))
			cert.Description = Tf("Αυτόματο άδειασμα: ό,τι ήταν στον Κάδο πάνω από %d ημέρες", days)
			res, _ = core.ShredRecycleItems(context.Background(), old, method, nil, cert)
			core.RecycleBinChanged(core.RecycleBinDirs())
		}
		a.mw.Synchronize(func() {
			rb.autoRunning = false
			if !a.busy {
				applyWipeMethod()
			}
			if cert != nil {
				keepCertUI(cert, false)
				a.setStatus(Tf("Αυτόματο άδειασμα του Κάδου: σβήστηκαν οριστικά %s.", Tn(res.Items, "%d στοιχείο", "%d στοιχεία")))
			}
			if rb.shown && rb.page.Visible() {
				a.rbScan()
			}
		})
	})
}

// ---------- right-click on the Recycle Bin ----------

// binVerbKey is the per-user verb on the Recycle Bin («{645FF040-5081-101B-9F08-
// 00AA002F954E}», CLSID_RecycleBin), under HKCU\Software\Classes: no administrator
// rights, removed with binMenuRemove. Windows 11 shows it under «Εμφάνιση
// περισσότερων επιλογών» (the compact menu shows only packaged IExplorerCommand verbs).
const binVerbKey = `CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell\ZzipEmpty`

// binVerbText is a catalogue key: what is written into the registry (and shown in the
// question before it) is the translation, so the verb is in the user's language.
const binVerbText = "Οριστικό άδειασμα με Zzip (Gutmann 35)"

func binMenuCommand() string { return `"` + exePath() + `" --empty-bin` }

// binMenuOK: the verb is registered for this Zzip.exe.
func binMenuOK() bool {
	return strings.EqualFold(getDefault(binVerbKey+`\command`), binMenuCommand())
}

func binMenuAdd() error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+binVerbKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	k.SetStringValue("", T(binVerbText))
	k.SetStringValue("Icon", `"`+exePath()+`",0`)
	k.Close()
	if err := setDefault(binVerbKey+`\command`, binMenuCommand()); err != nil {
		return err
	}
	notifyShell()
	return nil
}

// binMenuRemove deletes the verb, then its parents only if Zzip left them empty (no
// values, no subkeys), so nothing else under the Recycle Bin's key is touched.
func binMenuRemove() {
	registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+binVerbKey+`\command`)
	registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+binVerbKey)
	for _, p := range []string{filepath.Dir(binVerbKey), filepath.Dir(filepath.Dir(binVerbKey))} {
		k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\`+p, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		st, err := k.Stat()
		k.Close()
		if err == nil && st.SubKeyCount == 0 && st.ValueCount == 0 {
			registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+p)
		}
	}
	notifyShell()
}

// reregisterBinMenu renews the verb after an update or a move of Zzip.exe (only if the
// user turned it on). For reregisterAfterUpdate.
func reregisterBinMenu() {
	if getSetting("BinMenu") == "yes" && !binMenuOK() && mayRegister(nil, "") {
		binMenuAdd()
	}
}

func (a *app) rbMenuChanged() {
	on := rb.menuCB.Checked()
	if on == binMenuOK() {
		return
	}
	if on {
		if !mayRegister(a.mw, T(binVerbText)) {
			rb.menuCB.SetChecked(false)
			return
		}
		if err := binMenuAdd(); err != nil {
			rb.menuCB.SetChecked(false)
			a.fail(err)
			return
		}
		setSetting("BinMenu", "yes")
		walk.MsgBox(a.mw, appName, T("Προστέθηκε στο δεξί κλικ του Κάδου ανακύκλωσης. Στα Windows 11 είναι στο «Εμφάνιση περισσότερων επιλογών» (ή Shift+δεξί κλικ). Πάντα ρωτά πριν σβήσει."), walk.MsgBoxIconInformation)
		return
	}
	binMenuRemove()
	setSetting("BinMenu", "no")
}
