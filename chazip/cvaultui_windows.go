package main

// «Φάκελος cloud»: a folder inside OneDrive / Google Drive / Dropbox where every file is
// encrypted on its own and names and folders are hidden (core/cvault.go,
// docs/cvault-design.md). Files open from memory in Zzip's own viewers.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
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

const pageCloud = 8

const cvHonest = "Το cloud βλέπει μόνο κρυπτογραφημένα αρχεία με τυχαία ονόματα: όχι ονόματα, φακέλους ή περιεχόμενο. " +
	"Βλέπει όμως πόσα αρχεία έχεις, το κατά προσέγγιση μέγεθός τους (στρογγυλεμένο στα 4 KB) και πότε αλλάζουν. " +
	"Κρατά επίσης παλιές εκδόσεις και κάδο ανακύκλωσης (συνήθως 30 ημέρες ή περισσότερο), κρυπτογραφημένα."

const cvDeleteNote = "Το OneDrive, το Google Drive και το Dropbox κρατούν τα σβησμένα αρχεία στον κάδο τους και παλιές εκδόσεις για 30 ημέρες ή περισσότερο. " +
	"Είναι κρυπτογραφημένα, αλλά όποιος ξέρει τον κωδικό του φακέλου μπορεί να τα επαναφέρει από εκεί. Για να χαθούν οριστικά, άδειασε και τον κάδο στο web."

type cvUI struct {
	page                        *walk.Composite
	setup, locked, open         *walk.Composite
	where                       *walk.ComboBox
	name, newPw1, newPw2        *walk.LineEdit
	unlockPw                    *walk.LineEdit
	strength, lockedPath, crumb *walk.Label
	info                        *walk.TextLabel
	probBtn                     *walk.PushButton
	warnBtn                     *walk.PushButton // signs that the cloud served an old state
	shred                       *walk.CheckBox
	tv                          *walk.TableView
	model                       *cvModel
	v                           *core.CVault // nil = locked
	cur                         string       // folder shown, inside the vault
	gen                         int          // bumped by every lock: late results are discarded
	dropHooked                  bool
	viewers                     []memViewer // opened from the vault (closed on lock)
}

var cvs cvUI

func cvVaultDir() string { return getSetting("CVaultPath") }

// ---- the list ----

type cvRow struct {
	name   string
	up     bool // «..»
	folder bool
	path   string // full path inside the vault
	e      core.CVEntry
	size   int64
	mod    time.Time
	count  int
}

type cvModel struct {
	walk.TableModelBase
	rows []cvRow
}

func (m *cvModel) RowCount() int { return len(m.rows) }

func (m *cvModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	r := m.rows[row]
	switch col {
	case 0:
		switch {
		case r.up:
			return "⬑  .."
		case r.folder:
			return "📁  " + r.name
		case r.e.Conflict && r.e.SameName != "" && r.e.SameName != r.e.Path:
			return "      " + r.name + "  (ίδιο όνομα με το «" + path.Base(r.e.SameName) + "»: τα Windows δεν ξεχωρίζουν κεφαλαία/πεζά)"
		case r.e.Conflict && r.e.SameName != "":
			return "      " + r.name + "  (δεύτερο αρχείο με το ίδιο όνομα)"
		case r.e.Conflict:
			return "      " + r.name + "  (διένεξη)"
		}
		return "      " + r.name
	case 1:
		if r.up {
			return ""
		}
		if r.folder {
			if r.count == 1 {
				return "1 αρχείο"
			}
			return fmt.Sprintf("%d αρχεία", r.count)
		}
		return human(r.size)
	case 2:
		if r.up || r.mod.IsZero() {
			return ""
		}
		return r.mod.Local().Format("02/01/2006 15:04")
	}
	return ""
}

// cvRows builds the rows of folder cur: «..», sub-folders (explicit or implied), files.
func cvRows(list []core.CVEntry, cur string) []cvRow {
	var rows []cvRow
	if cur != "" {
		rows = append(rows, cvRow{up: true})
	}
	folders := map[string]*cvRow{}
	var files []cvRow
	for _, e := range list {
		rest := e.Path
		if cur != "" {
			if len(rest) <= len(cur) || rest[len(cur)] != '/' || !strings.EqualFold(rest[:len(cur)], cur) {
				continue
			}
			rest = rest[len(cur)+1:]
		}
		first, more, sub := strings.Cut(rest, "/")
		if sub || e.IsDir {
			k := strings.ToLower(first)
			f := folders[k]
			if f == nil {
				f = &cvRow{name: first, folder: true, path: cvJoinUI(cur, first)}
				folders[k] = f
			}
			if sub && more != "" && !e.IsDir {
				f.count++
				if e.ModTime.After(f.mod) {
					f.mod = e.ModTime
				}
			}
			continue
		}
		files = append(files, cvRow{name: first, path: e.Path, e: e, size: e.Size, mod: e.ModTime})
	}
	var fl []cvRow
	for _, f := range folders {
		fl = append(fl, *f)
	}
	sort.Slice(fl, func(i, j int) bool { return strings.ToLower(fl[i].name) < strings.ToLower(fl[j].name) })
	sort.SliceStable(files, func(i, j int) bool { return strings.ToLower(files[i].name) < strings.ToLower(files[j].name) })
	return append(append(rows, fl...), files...)
}

func cvJoinUI(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// ---- the page ----

func (a *app) cloudVaultPage(section Font, muted walk.Color) Composite {
	cvs.model = &cvModel{}
	if core.CVState == nil { // this PC's high-water marks (rollback detection), per vault
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			base = os.TempDir()
		}
		core.CVState = core.CVFileStateStore(filepath.Join(base, "Zzip", "cvault"))
	}
	tb := func(text string, f func()) PushButton {
		return PushButton{Text: text, OnClicked: func() { safely(f) }}
	}
	hero := newPanel(func(w int, sc, fs float64) *uiScene {
		return uiHeroScene(heroSpec{Icon: iconCloud, Tone: toneOK, Label: "Φάκελος cloud", Title: "Κλειδωμένος", Chip: "Κλειδωμένο"}, w, sc, fs, uiM())
	}, func() string { return "Ο φάκελος cloud είναι κλειδωμένος" })
	return Composite{
		AssignTo:   &cvs.page,
		Visible:    false,
		Background: bgBrush{Color: gdiColor(cCard)},
		Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
		Children: []Widget{
			// 1) no vault chosen: create one
			Composite{
				AssignTo: &cvs.setup,
				Layout:   VBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					secLabel("Νέος κρυπτογραφημένος φάκελος στο cloud"),
					TextLabel{TextColor: muted, MinSize: Size{Width: 500}, Text: "Ένας φάκελος μέσα στο OneDrive, στο Google Drive ή στο Dropbox. Κάθε αρχείο κρυπτογραφείται χωριστά (XChaCha20-Poly1305, κλειδί από Argon2id 1 GB) και τα ονόματα και οι υποφάκελοι κρύβονται. Χωρίς εικονικό δίσκο: τα αρχεία ανοίγουν από εδώ, στη μνήμη."},
					TextLabel{TextColor: muted, MinSize: Size{Width: 500}, Text: cvHonest},
					Label{Text: "Θέση", TextColor: muted},
					ComboBox{AssignTo: &cvs.where},
					Label{Text: "Όνομα φακέλου", TextColor: muted},
					LineEdit{AssignTo: &cvs.name, Text: "Κρυπτογραφημένα"},
					Composite{
						Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 8},
						Children: []Widget{
							LineEdit{AssignTo: &cvs.newPw1, PasswordMode: true, CueBanner: fmt.Sprintf("Κωδικός (%d+ χαρακτήρες)", core.MinPasswordLen), OnTextChanged: cvStrength},
							LineEdit{AssignTo: &cvs.newPw2, PasswordMode: true, CueBanner: "Ξανά ο κωδικός", OnTextChanged: cvStrength},
						},
					},
					Label{AssignTo: &cvs.strength, TextColor: muted},
					pillRow(
						primary(tb("Δημιουργία", a.cvCreate)),
						tb("Άνοιγμα υπάρχοντος…", a.cvChoose),
					),
				},
			},
			// 2) locked
			Composite{
				AssignTo: &cvs.locked,
				Layout:   VBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					hero.widget(),
					Label{AssignTo: &cvs.lockedPath, TextColor: muted, EllipsisMode: EllipsisEnd, MaxSize: Size{Width: 640}},
					Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						LineEdit{AssignTo: &cvs.unlockPw, PasswordMode: true, CueBanner: "Κωδικός του φακέλου", OnKeyDown: func(k walk.Key) {
							if k == walk.KeyReturn {
								safely(a.cvUnlock)
							}
						}},
						primary(tb("Ξεκλείδωμα", a.cvUnlock)),
						tb("Ξέχασα τον κωδικό", func() { a.showRecoverWithKitDialog(a.mw) }),
					}},
					pillRow(
						tb("Άλλος φάκελος…", a.cvChoose),
						tb("Νέος φάκελος cloud…", func() { setSetting("CVaultPath", ""); a.cvShow() }),
					),
					TextLabel{TextColor: muted, MinSize: Size{Width: 500}, Text: "Κλειδώνει μόνο του με τον Πανικό, το κλείδωμα της οθόνης και μετά από 10 λεπτά αδράνειας."},
				},
			},
			// 3) open
			Composite{
				AssignTo: &cvs.open,
				Layout:   VBox{MarginsZero: true, Spacing: 6},
				Children: []Widget{
					pillRow(
						primary(tb("Κλείδωμα", func() { a.cvLock("Ο φάκελος cloud κλειδώθηκε.") })),
						tb("Προσθήκη αρχείων", a.cvAddFiles),
						tb("Προσθήκη φακέλου", a.cvAddFolder),
						tb("Νέος φάκελος", a.cvMkDir),
					),
					pillRow(
						tb("Άνοιγμα", a.cvOpenSelected),
						tb("Εξαγωγή…", a.cvExport),
						tb("Μετονομασία…", a.cvRename),
						dangerPill(tb("Διαγραφή", a.cvDelete)),
						tb("Ανανέωση", a.cvRefresh),
						tb("Αλλαγή κωδικού…", a.cvChangePassword),
					),
					Label{AssignTo: &cvs.crumb, Font: section, EllipsisMode: EllipsisEnd, MaxSize: Size{Width: 640}},
					TableView{
						AssignTo: &cvs.tv, Model: cvs.model, MultiSelection: true, AlternatingRowBG: true, LastColumnStretched: true,
						MinSize: Size{Height: 220},
						Columns: []TableViewColumn{
							{Title: "Όνομα", Width: 330},
							{Title: "Μέγεθος", Width: 90, Alignment: AlignFar},
							{Title: "Τροποποίηση", Width: 130},
						},
						OnItemActivated: func() { safely(a.cvOpenSelected) },
						OnKeyDown: func(k walk.Key) {
							safely(func() {
								switch k {
								case walk.KeyDelete:
									a.cvDelete()
								case walk.KeyBack:
									a.cvGo(path.Dir("/" + cvs.cur)[1:])
								case walk.KeyF2:
									a.cvRename()
								}
							})
						},
					},
					Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
						CheckBox{AssignTo: &cvs.shred, Text: "Οριστική διαγραφή των αρχικών μετά την προσθήκη (αφού ελεγχθεί ότι αποκρυπτογραφούνται σωστά)",
							Checked: settingOn("CVShred", false), OnCheckedChanged: func() { boolSetting("CVShred", cvs.shred.Checked()) }},
						HSpacer{},
					}},
					Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
						TextLabel{AssignTo: &cvs.info, TextColor: muted, MinSize: Size{Width: 480}},
						PushButton{AssignTo: &cvs.warnBtn, Text: "Προειδοποιήσεις…", Visible: false, OnClicked: func() { safely(a.cvShowWarnings) }},
						PushButton{AssignTo: &cvs.probBtn, Text: "Προβλήματα…", Visible: false, OnClicked: func() { safely(a.cvShowProblems) }},
					}},
				},
			},
		},
	}
}

// showCloudPage is called by showPage for every page change.
func (a *app) showCloudPage(visible bool) {
	if cvs.page == nil {
		return
	}
	cvs.page.SetVisible(visible)
	if !visible {
		return
	}
	if !cvs.dropHooked {
		cvs.dropHooked = true
		cvs.page.DropFiles().Attach(func(paths []string) {
			safely(func() {
				if cvs.v == nil {
					a.warn("Ξεκλείδωσε πρώτα τον φάκελο cloud και μετά σύρε τα αρχεία εδώ.")
					return
				}
				a.cvAdd(paths)
			})
		})
	}
	a.cvShow()
}

func cvStrength() {
	p1, p2 := cvs.newPw1.Text(), cvs.newPw2.Text()
	n := core.PasswordLen(p1)
	switch {
	case n == 0:
		cvs.strength.SetText("")
	case n < core.MinPasswordLen:
		cvs.strength.SetText(fmt.Sprintf("Πολύ μικρός: %d/%d χαρακτήρες", n, core.MinPasswordLen))
	case p2 != "" && p1 != p2:
		cvs.strength.SetText("Οι δύο κωδικοί δεν ταιριάζουν")
	case core.StrengthBits(p1) < core.MinStrengthBits:
		cvs.strength.SetText(fmt.Sprintf("~%.0f bit · αδύναμος (θα απορριφθεί)", core.StrengthBits(p1)))
	default:
		cvs.strength.SetText(fmt.Sprintf("~%.0f bit · αποδεκτός", core.StrengthBits(p1)))
	}
}

// cvShow shows the panel for the current state and fills it.
func (a *app) cvShow() {
	dir := cvVaultDir()
	exists := dir != "" && core.IsCVault(dir)
	cvs.setup.SetVisible(cvs.v == nil && !exists)
	cvs.locked.SetVisible(cvs.v == nil && exists)
	cvs.open.SetVisible(cvs.v != nil)
	switch {
	case cvs.v != nil:
		a.cvShowList()
	case exists:
		cvs.lockedPath.SetText("Φάκελος: " + dir)
	default:
		items := []string{}
		for _, c := range a.clouds {
			items = append(items, c.Name+"   ("+c.Root+")")
		}
		items = append(items, "Άλλος φάκελος (θα διαλέξεις)…")
		cvs.where.SetModel(items)
		cvs.where.SetCurrentIndex(0)
	}
}

func (a *app) cvShowList() {
	v := cvs.v
	if v == nil {
		return
	}
	list := v.Entries()
	if cvs.cur != "" && !v.Exists(cvs.cur) {
		cvs.cur = "" // the folder is gone (deleted or moved, maybe from another PC)
	}
	cvs.model.rows = cvRows(list, cvs.cur)
	cvs.model.PublishRowsReset()
	crumb := filepath.Base(v.Dir)
	if cvs.cur != "" {
		crumb += "  ›  " + strings.ReplaceAll(cvs.cur, "/", "  ›  ")
	}
	cvs.crumb.SetText(crumb)
	var files, conflicts int
	var size int64
	for _, e := range list {
		if !e.IsDir {
			files++
			size += e.Size
		}
		if e.Conflict {
			conflicts++
		}
	}
	info := fmt.Sprintf("%d αρχεία · %s · κλειδώνει μόνο του μετά από 10 λεπτά αδράνειας. ", files, human(size)) + cvHonest
	if conflicts > 0 {
		info = fmt.Sprintf("⚠ %d αντίγραφα διένεξης από το cloud (το ίδιο αρχείο άλλαξε σε δύο υπολογιστές): άνοιξέ τα, κράτα το σωστό και σβήσε το άλλο. ", conflicts) + info
	}
	warns := v.Warnings()
	if len(warns) > 0 {
		info = fmt.Sprintf("⚠ %d προειδοποιήσεις: το cloud ίσως επέστρεψε παλιά έκδοση αρχείων ή λείπουν αρχεία. ", len(warns)) + info
	}
	cvs.warnBtn.SetVisible(len(warns) > 0)
	if len(warns) > 0 {
		cvs.warnBtn.SetText(fmt.Sprintf("⚠ %d προειδοποιήσεις…", len(warns)))
	}
	cvs.info.SetText(info)
	probs := v.Problems()
	cvs.probBtn.SetVisible(len(probs) > 0)
	if len(probs) > 0 {
		cvs.probBtn.SetText(fmt.Sprintf("⚠ %d αρχεία αγνοήθηκαν…", len(probs)))
	}
}

// cvShowWarnings lists the rollback / missing-file warnings and offers to accept the
// current state as the correct one.
func (a *app) cvShowWarnings() {
	v := cvs.v
	if v == nil {
		return
	}
	warns := v.Warnings()
	if len(warns) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString("Ο φάκελος cloud δεν είναι όπως τον άφησε τελευταία φορά το Zzip:\n\n")
	for i, w := range warns {
		if i == 15 {
			fmt.Fprintf(&b, "… και άλλες %d\n", len(warns)-15)
			break
		}
		b.WriteString("• " + w.Text + "\n")
	}
	b.WriteString("\nΑυτό συμβαίνει όταν το cloud επαναφέρει παλιές εκδόσεις, όταν κάποιος σβήνει αρχεία από το web, ή για λίγο όσο συγχρονίζεται ακόμα άλλος υπολογιστής (πάτα «Ανανέωση» σε ένα λεπτό).\n\n" +
		"Ναι: δέχομαι την τωρινή κατάσταση ως σωστή (οι προειδοποιήσεις σβήνουν).\n" +
		"Όχι: θα το ελέγξω πρώτα, π.χ. με επαναφορά από το ιστορικό εκδόσεων ή τον κάδο του cloud.")
	if walk.MsgBox(a.mw, appName, b.String(), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes || a.busy {
		return
	}
	gen := cvs.gen
	a.runThen("Αποδοχή της τωρινής κατάστασης…", func(ctx context.Context, prog core.Progress) (string, error) {
		if err := v.AcceptWarnings(ctx); err != nil {
			return "", err
		}
		return quietPrefix + "Η τωρινή κατάσταση του φακέλου cloud έγινε δεκτή ως σωστή.", nil
	}, func() {
		if gen == cvs.gen {
			a.cvShowList()
		}
	})
}

func (a *app) cvShowProblems() {
	if cvs.v == nil {
		return
	}
	probs := cvs.v.Problems()
	var b strings.Builder
	b.WriteString("Αυτά τα αρχεία του φακέλου cloud δεν είναι (πια) έγκυρα αρχεία του Zzip και αγνοήθηκαν. Δεν άλλαξε τίποτα σε αυτά.\n\n")
	for i, p := range probs {
		if i == 20 {
			fmt.Fprintf(&b, "… και άλλα %d\n", len(probs)-20)
			break
		}
		fmt.Fprintf(&b, "%s: %s\n", p.File, p.Reason)
	}
	b.WriteString("\nΑν κάποιο συγχρονίζεται ακόμα, πάτα «Ανανέωση» σε λίγο. Ένα αλλοιωμένο αρχείο ίσως επανέρχεται από τις παλιές εκδόσεις του cloud.")
	walk.MsgBox(a.mw, appName, b.String(), walk.MsgBoxIconWarning)
}

func (a *app) cvGo(dir string) {
	cvs.cur = dir
	a.cvShowList()
}

// cvSelected: the selected rows (without «..»).
func cvSelected() []cvRow {
	var out []cvRow
	for _, i := range cvs.tv.SelectedIndexes() {
		if i >= 0 && i < len(cvs.model.rows) && !cvs.model.rows[i].up {
			out = append(out, cvs.model.rows[i])
		}
	}
	return out
}

// ---- create, choose, unlock, lock ----

func (a *app) cvCreate() {
	if a.busy {
		return
	}
	name := strings.TrimSpace(cvs.name.Text())
	if p, err := core.CVCleanPath(name); err != nil || p == "" || strings.Contains(p, "/") {
		a.warn("Δώσε ένα απλό όνομα για τον φάκελο (χωρίς / \\ : * ? \" < > |).")
		return
	}
	p1, p2 := cvs.newPw1.Text(), cvs.newPw2.Text()
	if p1 != p2 {
		a.warn("Οι δύο κωδικοί δεν ταιριάζουν.")
		return
	}
	if !a.strongEnough(p1) {
		return
	}
	var root string
	if i := cvs.where.CurrentIndex(); i >= 0 && i < len(a.clouds) {
		root = a.clouds[i].Root
	} else {
		dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Πού να φτιαχτεί ο κρυπτογραφημένος φάκελος;"}
		if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
			return
		}
		root = dlg.FilePath
	}
	dir := filepath.Join(root, name+core.CVaultExt)
	if _, err := os.Stat(dir); err == nil {
		a.warn("Υπάρχει ήδη φάκελος με αυτό το όνομα:\n" + dir + "\n\nΔιάλεξε άλλο όνομα ή «Άνοιγμα υπάρχοντος…».")
		return
	}
	if _, ok := insideCloud(dir, a.clouds); !ok && walk.MsgBox(a.mw, appName,
		"Ο φάκελος δεν είναι μέσα σε OneDrive, Google Drive ή Dropbox που βρέθηκε σε αυτόν τον υπολογιστή, οπότε δεν θα συγχρονίζεται (εκτός αν το cloud σου είναι εκεί).\n\nΣυνέχεια;",
		walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	gen := cvs.gen
	var made *core.CVault
	a.runThen("Δημιουργία κρυπτογραφημένου φακέλου…", func(ctx context.Context, prog core.Progress) (string, error) {
		v, err := core.CreateCVault(dir, p1, core.MaxParams)
		if errors.Is(err, core.ErrCVWeak) {
			err = errors.New("Ο κωδικός είναι μακρύς αλλά εύκολος να μαντευτεί. Πρόσθεσε τυχαίους χαρακτήρες.")
		}
		if err != nil {
			return "", err
		}
		made = v
		return "Ο κρυπτογραφημένος φάκελος δημιουργήθηκε:\n" + dir +
			"\n\nΧΩΡΙΣ τον κωδικό δεν ανοίγει από κανέναν, ούτε από εμάς. Αν τον ξεχάσεις, τα αρχεία χάνονται.\n\n" +
			"Σύρε αρχεία στη λίστα ή πάτα «Προσθήκη αρχείων».\n\n" + cvHonest, nil
	}, func() {
		cvs.newPw1.SetText("")
		cvs.newPw2.SetText("")
		if gen != cvs.gen { // locked meanwhile (panic, screen lock)
			made.Lock()
			return
		}
		setSetting("CVaultPath", dir)
		cvs.v, cvs.cur = made, ""
		a.cvShow()
		a.recoveryReseal()
	})
}

func (a *app) cvChoose() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Διάλεξε τον φάκελο " + core.CVaultExt}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	if !core.IsCVault(dlg.FilePath) {
		a.warn("Αυτός δεν είναι κρυπτογραφημένος φάκελος cloud του Zzip (δεν έχει vault.json).\n\nΔιάλεξε τον φάκελο που τελειώνει σε " + core.CVaultExt + ".")
		return
	}
	a.cvLock("")
	setSetting("CVaultPath", dlg.FilePath)
	a.cvShow()
	cvs.unlockPw.SetFocus()
}

func (a *app) cvUnlock() {
	if a.busy || cvs.v != nil {
		return
	}
	pw := cvs.unlockPw.Text()
	kr := a.sess.kr
	if pw == "" && kr == nil {
		return
	}
	dir := cvVaultDir()
	gen := cvs.gen
	var opened *core.CVault
	a.runThen("Ξεκλείδωμα του φακέλου cloud…", func(ctx context.Context, prog core.Progress) (string, error) {
		var v *core.CVault
		var err error
		if pw == "" { // empty box: the session's passwords, silently
			if err := core.CVaultKDFOK(dir); err != nil {
				return "", err
			}
			var i int
			i, err = sessionTry(kr, func(p string) error {
				var e error
				if v, e = core.OpenCVault(ctx, dir, p); errors.Is(e, core.ErrCVWrongPassword) {
					return core.ErrWrongPassword
				}
				return e
			})
			if err == nil && i < 0 {
				err = errors.New("Ο κωδικός της συνεδρίας δεν ξεκλειδώνει τον φάκελο cloud· γράψε τον κωδικό του.")
			}
		} else {
			v, err = core.OpenCVault(ctx, dir, pw)
		}
		if err != nil {
			return "", err
		}
		opened = v
		n := 0
		for _, e := range v.Entries() {
			if !e.IsDir {
				n++
			}
		}
		return quietPrefix + fmt.Sprintf("Ο φάκελος cloud ξεκλειδώθηκε: %d αρχεία.", n), nil
	}, func() {
		cvs.unlockPw.SetText("")
		if gen != cvs.gen || cvs.v != nil {
			opened.Lock()
			return
		}
		a.cvOpened(opened)
		cvs.tv.SetFocus()
	})
	cvs.unlockPw.SetText("")
}

// cvOpened shows the vault just unlocked (UI thread; gen is still cvs.gen).
func (a *app) cvOpened(v *core.CVault) {
	cvs.v, cvs.cur = v, ""
	actRecord(actUnlock, areaCloud)
	a.cvShow()
	a.recoveryReseal()
	a.cvShowWarnings()
}

// cvLock forgets the vault's keys and closes the files opened from it. Called by the
// «Κλείδωμα» button, the panic key, screen lock / sleep and the idle lock. msg goes to
// the status line ("" = none).
func (a *app) cvLock(msg string) {
	cvs.gen++
	for _, v := range append([]memViewer{}, cvs.viewers...) {
		v.discard()
	}
	cvs.viewers = nil
	for _, e := range []*walk.LineEdit{cvs.unlockPw, cvs.newPw1, cvs.newPw2} {
		if e != nil && e.Text() != "" {
			e.SetText("")
		}
	}
	if cvs.v == nil {
		return
	}
	cvs.v.Lock()
	cvs.v, cvs.cur = nil, ""
	if cvs.model != nil {
		cvs.model.rows = nil
		cvs.model.PublishRowsReset()
	}
	if cvs.page != nil {
		a.cvShow()
	}
	if msg != "" {
		a.setStatus(msg)
	}
}

// ---- adding ----

func (a *app) cvAddFiles() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Αρχεία για τον φάκελο cloud", Filter: "Όλα τα αρχεία (*.*)|*.*"}
	if ok, _ := dlg.ShowOpenMultiple(a.mw); ok {
		a.cvAdd(dlg.FilePaths)
	}
}

func (a *app) cvAddFolder() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Φάκελος για τον φάκελο cloud"}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); ok {
		a.cvAdd([]string{dlg.FilePath})
	}
}

func (a *app) cvAdd(paths []string) {
	v := cvs.v
	if v == nil || len(paths) == 0 {
		return
	}
	if a.busy {
		a.warn("Περίμενε να τελειώσει η εργασία που τρέχει.")
		return
	}
	vdir, _ := filepath.Abs(v.Dir)
	for _, p := range paths {
		ap, _ := filepath.Abs(p)
		l, lv := strings.ToLower(ap), strings.ToLower(vdir)
		if l == lv || strings.HasPrefix(l, lv+string(filepath.Separator)) || strings.HasPrefix(lv, l+string(filepath.Separator)) {
			a.warn("Ο κρυπτογραφημένος φάκελος δεν μπαίνει μέσα στον εαυτό του.")
			return
		}
	}
	shred := cvs.shred.Checked()
	if shred && !a.cvConfirmShred(paths) {
		return
	}
	dest := cvs.cur
	gen := cvs.gen
	a.runThen("Κρυπτογράφηση στον φάκελο cloud…", func(ctx context.Context, prog core.Progress) (string, error) {
		added, skipped, err := v.AddPaths(ctx, paths, dest, prog)
		a.mw.Synchronize(func() {
			if gen == cvs.gen {
				a.cvShowList()
			}
		})
		if err != nil {
			if errors.Is(err, core.ErrCVLocked) {
				err = errors.New("Ο φάκελος cloud κλείδωσε· η προσθήκη σταμάτησε.")
			}
			if len(added) > 0 {
				return "", fmt.Errorf("%v\n\nΠροστέθηκαν %d αρχεία πριν σταματήσει· τα αρχικά δεν σβήστηκαν.", err, len(added))
			}
			return "", err
		}
		actRecord(actLock, areaCloud)
		msg := fmt.Sprintf("Προστέθηκαν %d αρχεία, κρυπτογραφημένα, στον φάκελο cloud. Το cloud θα τα ανεβάσει μόνο του.", len(added))
		if len(skipped) > 0 {
			msg += fmt.Sprintf("\n\nΠαραλείφθηκαν %d (συντομεύσεις, συσκευές ή χωρίς άδεια ανάγνωσης).", len(skipped))
		}
		if shred && len(added) > 0 {
			msg += a.cvShredAfter(ctx, v, paths, added, prog)
		}
		return msg, nil
	}, nil)
}

func (a *app) cvConfirmShred(paths []string) bool {
	list := []string{}
	for i, f := range paths {
		if i == 5 {
			list = append(list, fmt.Sprintf("… και άλλα %d", len(paths)-5))
			break
		}
		list = append(list, filepath.Base(f))
	}
	msg := "Μετά την προσθήκη, τα αρχικά θα διαγραφούν ΟΡΙΣΤΙΚΑ:\n\n" + strings.Join(list, "\n") +
		"\n\nΠρώτα το Zzip αποκρυπτογραφεί ξανά κάθε αρχείο του φακέλου cloud και το συγκρίνει byte προς byte με το αρχικό. " +
		"Μόνο αν ταιριάζουν όλα, τα αρχικά γράφονται από πάνω (μέθοδος «" + core.Method.Name() + "») και σβήνονται (χωρίς Κάδο ανακύκλωσης).\n\n" +
		"Αν ξεχάσεις τον κωδικό του φακέλου cloud, τα αρχεία χάνονται για πάντα."
	for _, f := range paths {
		if c, ok := insideCloud(f, a.clouds); ok {
			msg += "\n\nΠροσοχή: κάποια αρχικά είναι ήδη στο " + c.Name + ", ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ. Το " + c.Name + " κρατά παλιές εκδόσεις και κάδο στο web: σβήσ' τα κι από εκεί."
			break
		}
	}
	msg += "\n\nΣυνέχεια;"
	return walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) == walk.DlgCmdYes
}

// cvShredAfter runs on the worker goroutine; it returns text for the final message.
func (a *app) cvShredAfter(ctx context.Context, v *core.CVault, paths []string, added []core.CVAdded, prog core.Progress) string {
	a.mw.Synchronize(func() {
		a.setStatus("Έλεγχος των κρυπτογραφημένων και οριστική διαγραφή των αρχικών…")
	})
	res, err := v.ShredOriginals(ctx, paths, added, prog)
	if err != nil {
		if errors.Is(err, core.ErrNotVerified) {
			return "\n\n⚠ " + err.Error() + "."
		}
		return fmt.Sprintf("\n\n⚠ Η διαγραφή σταμάτησε (%v). Σβήστηκαν οριστικά %d αρχεία· τα υπόλοιπα έμειναν όπως ήταν.", err, len(res.Shredded)+len(res.DeletedOnly))
	}
	msg := fmt.Sprintf("\n\nΤα αρχικά διαγράφηκαν οριστικά (%d αρχεία).", len(res.Shredded))
	list := func(title string, l []string) {
		if len(l) == 0 {
			return
		}
		n := min(len(l), 8)
		names := make([]string, n)
		for i := range names {
			names[i] = filepath.Base(l[i])
		}
		more := ""
		if len(l) > n {
			more = fmt.Sprintf("\n… και άλλα %d", len(l)-n)
		}
		msg += fmt.Sprintf("\n\n%s (%d):\n%s%s", title, len(l), strings.Join(names, "\n"), more)
	}
	list("⚠ ΔΕΝ σβήστηκαν, είναι ανοιχτά σε άλλο πρόγραμμα", res.Failed)
	list("⚠ ΔΕΝ σβήστηκαν, άλλαξαν μετά την προσθήκη", res.Changed)
	list("Σβήστηκαν, αλλά χωρίς αντικατάσταση (συμπιεσμένα, cloud ή με δεύτερο όνομα στον δίσκο)", res.DeletedOnly)
	return msg
}

// ---- open ----

func (a *app) cvOpenSelected() {
	sel := cvSelected()
	if i := cvs.tv.CurrentIndex(); len(sel) == 0 && i == 0 && len(cvs.model.rows) > 0 && cvs.model.rows[0].up {
		a.cvGo(path.Dir("/" + cvs.cur)[1:])
		return
	}
	if len(sel) != 1 {
		if len(sel) > 1 {
			a.warn("Διάλεξε ένα αρχείο για άνοιγμα.")
		}
		return
	}
	r := sel[0]
	if r.folder {
		a.cvGo(r.path)
		return
	}
	a.cvOpen(r.e)
}

func (a *app) cvOpen(e core.CVEntry) {
	v := cvs.v
	if v == nil || a.busy {
		return
	}
	name := path.Base(e.Path)
	kind := memKind(name)
	office := kind == "" && isLibreOfficeDoc(name)
	if office {
		if _, ok := findLibreOffice(); !ok {
			office = false
		}
		for _, s := range loSessions {
			if s.arc == v.Dir+"|"+e.File && !s.isGone() {
				s.bringToFront()
				a.setStatus("Το «" + name + "» είναι ήδη ανοιχτό στο Προστατευμένο LibreOffice.")
				return
			}
		}
	}
	if kind == "pdf" && !webView2Available() {
		kind = ""
	}
	if kind == "" && !office {
		if walk.MsgBox(a.mw, appName, "Το «"+name+"» δεν ανοίγει με ασφάλεια μέσα στο Zzip (ανοίγουν κείμενα, PDF και, με το LibreOffice, έγγραφα Office).\n\n"+
			"Θέλεις «Εξαγωγή σε φάκελο…»; Το αντίγραφο θα είναι ΑΚΡΥΠΤΟΓΡΑΦΗΤΟ: μην το βάλεις μέσα στο cloud και σβήσ' το όταν τελειώσεις.",
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
			a.cvExportFiles([]string{e.File}, path.Dir("/" + e.Path)[1:])
		}
		return
	}
	limit := int64(core.MaxMemText)
	switch {
	case kind == "pdf":
		limit = core.MaxMemPDF
	case office:
		limit = maxLODoc
	}
	gen := cvs.gen
	var data []byte
	var got core.CVEntry
	a.runThen("Αποκρυπτογράφηση στη μνήμη…", func(ctx context.Context, prog core.Progress) (string, error) {
		var err error
		data, got, err = v.ReadAll(ctx, e.File, limit)
		if errors.Is(err, core.ErrEntryTooBig) {
			return "", fmt.Errorf("Το «%s» είναι πολύ μεγάλο για να ανοίξει μέσα στο Zzip (όριο %d MB). Χρησιμοποίησε «Εξαγωγή…».", name, limit>>20)
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + "Το «" + name + "» άνοιξε από τη μνήμη. Δεν γράφτηκε ακρυπτογράφητο στον δίσκο.", nil
	}, func() {
		defer func() {
			if r := recover(); r != nil {
				core.Zero(data)
				a.fail(errors.New("Το παράθυρο προβολής δεν άνοιξε λόγω εσωτερικού σφάλματος. Χρησιμοποίησε «Εξαγωγή…»."))
			}
		}()
		if gen != cvs.gen || cvs.v != v {
			core.Zero(data)
			return
		}
		before := len(openViewers)
		var err error
		switch {
		case kind == "text":
			err = a.cvOpenText(v, got, data)
		case kind == "pdf":
			err = a.openPDFViewer(name, data)
		default:
			err = a.cvOpenLO(v, got, data)
		}
		if err != nil {
			core.Zero(data)
			a.fail(err)
			return
		}
		cvs.viewers = append(cvs.viewers, openViewers[min(before, len(openViewers)):]...)
		keep := cvs.viewers[:0] // forget the ones already closed
		for _, x := range cvs.viewers {
			for _, o := range openViewers {
				if o == x {
					keep = append(keep, x)
					break
				}
			}
		}
		cvs.viewers = keep
	})
}

// cvOpenLO opens an office document of the vault in the protected LibreOffice
// (lo_windows.go). It is openInLibreOffice with the vault as the place every save goes.
func (a *app) cvOpenLO(v *core.CVault, e core.CVEntry, data []byte) (err error) {
	exe, ok := findLibreOffice()
	if !ok {
		return errNoLibreOffice
	}
	progDir := filepath.Dir(exe)
	go wipeLibreOfficeLeftovers()

	key := v.Dir + "|" + e.File // one session per vault file
	s := &loSession{a: a, arc: key, name: e.Path, progDir: progDir}
	s.shown = path.Base(e.Path)
	if !loNameOK(s.shown) {
		s.shown = "Έγγραφο" + strings.ToLower(path.Ext(e.Path))
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.shared = loArcGet(key, []byte(e.Ver)) // shared.id: the version token of the vault file
	var cleanup []func()
	defer func() {
		if err != nil {
			for i := len(cleanup) - 1; i >= 0; i-- {
				cleanup[i]()
			}
		}
	}()
	cleanup = append(cleanup, s.cancel, func() { loArcPut(key, s.shared) })
	s.profile, err = makeLOProfile(progDir)
	if err != nil {
		return fmt.Errorf("Δεν φτιάχτηκε ο ιδιωτικός φάκελος του LibreOffice: %w", err)
	}
	cleanup = append(cleanup, func() { go wipeLOProfile(s.profile) })
	s.job, err = newKillJob()
	if err != nil {
		return fmt.Errorf("Δεν ξεκίνησε το LibreOffice: %w", err)
	}
	cleanup = append(cleanup, func() { windows.CloseHandle(s.job) })

	file := e.File
	save := func(newData []byte) error {
		s.mu.Lock()
		if s.gone {
			s.mu.Unlock()
			return errors.New("closed")
		}
		viewerSaves.Add(1)
		s.mu.Unlock()
		defer viewerSaves.Done()
		s.shared.mu.Lock()
		ne, err := v.Replace(s.ctx, file, string(s.shared.id), newData)
		if err == nil {
			s.shared.id, file = []byte(ne.Ver), ne.File
		}
		s.shared.mu.Unlock()
		name := path.Base(e.Path)
		a.mw.Synchronize(func() {
			s.mu.Lock()
			discarded := s.discarded
			s.mu.Unlock()
			if discarded {
				return
			}
			if cvs.v == v {
				a.cvShowList()
			}
			if err != nil {
				msg := "Οι αλλαγές στο «" + name + "» ΔΕΝ αποθηκεύτηκαν στον φάκελο cloud: " + err.Error()
				a.setStatus("Σφάλμα: " + msg)
				if a.tray != nil {
					a.tray.ShowError(appName, msg)
				} else {
					a.warn(msg)
				}
				return
			}
			a.setStatus("«" + name + "»: αποθηκεύτηκε κρυπτογραφημένο στον φάκελο cloud " + time.Now().Format("15:04") + ".")
		})
		return err
	}
	url, stop, err := core.ServeDocWith(s.ctx, s.shown, data, save, core.DocServerOptions{AllowConn: loPeerCheck(progDir, s.job, &s.served)})
	if err != nil {
		return fmt.Errorf("Δεν ξεκίνησε η τοπική σύνδεση με το LibreOffice: %w", err)
	}
	s.stop = stop
	cleanup = append(cleanup, stop)
	args := []string{
		"-env:UserInstallation=" + fileURL(s.profile),
		"--nologo", "--norestore", "--nodefault", "--nolockcheck",
		"vnd.sun.star.webdav://" + strings.TrimPrefix(url, "http://"),
	}
	s.proc, err = startInJob(exe, args, loEnv(filepath.Join(s.profile, "tmp")), progDir, s.job)
	if err != nil {
		return fmt.Errorf("Δεν ξεκίνησε το LibreOffice: %w", err)
	}
	loSessions = append(loSessions, s)
	addViewer(s) // panic key, screen lock, sleep, idle and exit close it
	go s.watch()
	return nil
}

// ---- the text editor (in memory, saves straight into the vault) ----

type cvTextViewer struct {
	a        *app
	v        *core.CVault
	mw       *walk.MainWindow
	te       *walk.TextEdit
	status   *walk.Label
	saveBtn  *walk.PushButton
	shadow   *textViewer // only for the protected clipboard (guardClipboard)
	ctx      context.Context
	cancel   context.CancelFunc
	file     string // the .zzc
	ver      string // its version: a save fails if it changed meanwhile
	name     string
	enc      int
	crlf     bool
	mixed    bool
	dirty    bool
	loading  bool
	readOnly bool
	saving   bool
	closeAft bool
	gone     bool
	onSaved  func(err error) // closing Zzip waits for this save (exitSave)
}

func (a *app) cvOpenText(v *core.CVault, e core.CVEntry, data []byte) error {
	d, err := decodeText(data)
	core.Zero(data)
	if err != nil {
		return err
	}
	t := &cvTextViewer{a: a, v: v, file: e.File, ver: e.Ver, name: path.Base(e.Path), enc: d.enc, crlf: d.crlf, mixed: d.mixed}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	note := "Το κείμενο υπάρχει μόνο στη μνήμη. Ctrl+S: αποθήκευση κρυπτογραφημένη στον φάκελο cloud."
	if d.readOnly != "" {
		t.readOnly, note = true, d.readOnly
	}
	err = MainWindow{
		AssignTo: &t.mw,
		Title:    unlockedTitle(t.name) + " · φάκελος cloud",
		Size:     Size{Width: 900, Height: 680},
		MinSize:  Size{Width: 500, Height: 360},
		Font:     Font{Family: fontRegular, PointSize: 10},
		Layout:   VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
		Children: []Widget{
			TextEdit{AssignTo: &t.te, VScroll: true, ReadOnly: t.readOnly, Font: Font{Family: "Consolas", PointSize: 10},
				OnTextChanged: func() {
					if !t.loading && !t.dirty && !t.gone {
						t.dirty = true
						t.show("Υπάρχουν αλλαγές που δεν αποθηκεύτηκαν.")
					}
				},
				OnKeyDown: func(key walk.Key) {
					safely(func() {
						switch {
						case key == walk.KeyS && walk.ControlDown():
							t.save(false)
						case key == walk.KeyA && walk.ControlDown():
							t.te.SetTextSelection(0, -1)
						}
					})
				}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				Label{AssignTo: &t.status, TextColor: gdiColor(cMuted), EllipsisMode: EllipsisEnd, MinSize: Size{Width: 200}},
				HSpacer{},
				PushButton{AssignTo: &t.saveBtn, Text: "Αποθήκευση", Enabled: !t.readOnly, OnClicked: func() { safely(func() { t.save(false) }) }},
				PushButton{Text: "Κλείσιμο", OnClicked: func() { t.mw.Close() }},
			}},
		},
	}.Create()
	if err != nil {
		t.cancel()
		return err
	}
	if icon, err := walk.NewIconFromResourceId(2); err == nil {
		t.mw.SetIcon(icon)
	}
	excludeFromCapture(t.mw)
	t.te.SetMaxLength(0x7FFFFFFE)
	t.loading = true
	t.te.SetText(d.text)
	t.loading = false
	t.show(note)
	t.shadow = &textViewer{a: a, mw: t.mw, te: t.te, status: t.status, readOnly: t.readOnly}
	t.shadow.guardClipboard()
	t.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if t.gone {
			return
		}
		if !t.ask() {
			*canceled = true
			return
		}
		t.cleanup()
	})
	addViewer(t)
	t.mw.Show()
	t.te.SetFocus()
	return nil
}

func (t *cvTextViewer) show(s string) {
	if !t.gone && t.status != nil {
		t.status.SetText(s)
	}
}

func (t *cvTextViewer) save(closeAfter bool) { t.saveWith(closeAfter, false) }

// saveWith: auto (closing Zzip) asks nothing (autoSaveChoices). true = a save started.
func (t *cvTextViewer) saveWith(closeAfter, auto bool) bool {
	if t.gone || t.readOnly || !t.dirty {
		return false
	}
	if t.saving {
		t.show("Αποθηκεύεται ήδη…")
		return false
	}
	if auto {
		data, fits := encodeText(t.te.Text(), t.enc, t.crlf)
		toCRLF, toUTF8 := autoSaveChoices(t.mixed, fits)
		if toCRLF {
			t.mixed = false
		}
		if toUTF8 {
			core.Zero(data)
			t.enc = encUTF8
			data, _ = encodeText(t.te.Text(), t.enc, t.crlf)
		}
		return t.startSave(data, closeAfter)
	}
	if t.mixed {
		if walk.MsgBox(t.mw, appName, "Το αρχείο έχει ανάμεικτες αλλαγές γραμμής (Windows και Unix). Με την αποθήκευση γίνονται όλες τύπου Windows (CRLF).\n\nΑποθήκευση;",
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return false
		}
		t.mixed = false
	}
	data, ok := encodeText(t.te.Text(), t.enc, t.crlf)
	if !ok {
		core.Zero(data)
		if walk.MsgBox(t.mw, appName, "Το κείμενο έχει πλέον χαρακτήρες που δεν χωρούν στην παλιά ελληνική κωδικοποίηση (Windows-1253) του αρχείου.\n\nΝα αποθηκευτεί ως UTF-8;",
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return false
		}
		t.enc = encUTF8
		data, _ = encodeText(t.te.Text(), t.enc, t.crlf)
	}
	return t.startSave(data, closeAfter)
}

func (t *cvTextViewer) startSave(data []byte, closeAfter bool) bool {
	t.saving, t.closeAft, t.dirty = true, closeAfter, false
	t.saveBtn.SetEnabled(false)
	t.show("Αποθηκεύεται κρυπτογραφημένο…")
	ctx, v, file, ver := t.ctx, t.v, t.file, t.ver
	viewerSaves.Add(1)
	safeGo("cvault-save", func() {
		defer viewerSaves.Done() // also after a panic: the session end waits for it
		defer core.Zero(data)
		ne, err := v.Replace(ctx, file, ver, data)
		core.Zero(data)
		t.a.mw.Synchronize(func() { safely(func() { t.saved(ne, err) }) })
	})
	return true
}

func (t *cvTextViewer) saved(ne core.CVEntry, err error) {
	t.saving = false
	cb := t.onSaved
	t.onSaved = nil
	if t.gone {
		return
	}
	t.saveBtn.SetEnabled(true)
	if cvs.v == t.v {
		t.a.cvShowList()
	}
	if err != nil {
		t.dirty, t.closeAft = true, false
		t.show("Οι αλλαγές ΔΕΝ αποθηκεύτηκαν.")
		msg := "Οι αλλαγές ΔΕΝ αποθηκεύτηκαν: " + err.Error()
		if errors.Is(err, core.ErrCVChanged) {
			msg += "\n\nΑντίγραψε το κείμενο αλλού αν το χρειάζεσαι πριν κλείσεις το παράθυρο."
		}
		if cb != nil { // closing Zzip: it reports (and keeps this window open)
			cb(err)
			return
		}
		walk.MsgBox(t.mw, appName, msg, walk.MsgBoxIconError)
		return
	}
	if cb != nil {
		defer cb(nil)
	}
	t.file, t.ver = ne.File, ne.Ver
	t.show("Αποθηκεύτηκε κρυπτογραφημένο " + time.Now().Format("15:04") + ".")
	if t.closeAft && !t.dirty {
		t.finish()
	}
}

func (t *cvTextViewer) ask() bool {
	if t.saving {
		walk.MsgBox(t.mw, appName, "Περίμενε να τελειώσει η αποθήκευση.", walk.MsgBoxIconInformation)
		return false
	}
	if t.dirty && !t.readOnly {
		switch walk.MsgBox(t.mw, appName, "Αποθήκευση των αλλαγών στο «"+t.name+"» στον φάκελο cloud;", walk.MsgBoxYesNoCancel|walk.MsgBoxIconQuestion) {
		case walk.DlgCmdYes:
			t.save(true)
			return false
		case walk.DlgCmdNo:
		default:
			return false
		}
	}
	return true
}

// exitSave (memViewer): as textViewer.exitSave, into the cloud folder.
func (t *cvTextViewer) exitSave(done func(err error)) bool {
	switch planViewerExit(t.gone, t.readOnly, t.dirty, t.saving) {
	case viewerWaitSave:
		t.onSaved = func(err error) {
			if err == nil && t.dirty && t.exitSave(done) {
				return
			}
			done(err)
		}
		return true
	case viewerSaveNow:
		if !t.saveWith(false, true) {
			return false
		}
		t.onSaved = done
		return true
	}
	return false
}

func (t *cvTextViewer) discard() { t.finish() }

func (t *cvTextViewer) finish() {
	if t.gone {
		return
	}
	t.cleanup()
	t.mw.Close()
}

func (t *cvTextViewer) cleanup() {
	if t.gone {
		return
	}
	t.gone = true
	t.cancel()
	removeViewer(t)
	if sh := t.shadow; sh != nil {
		sh.gone = true
		if sh.editProc != 0 {
			h := t.te.Handle()
			win.SetWindowLongPtr(h, win.GWLP_WNDPROC, sh.editProc)
			delete(editViewers, h)
		}
	}
	t.loading = true
	t.te.SetText("")
	t.file, t.ver = "", ""
}

// ---- export, rename, delete, new folder, refresh, password ----

// cvFilesOf: the vault files of the selected rows (folders: everything inside).
func cvFilesOf(rows []cvRow) []string {
	var out []string
	var dirs []string
	for _, r := range rows {
		if r.folder {
			dirs = append(dirs, r.path)
		} else {
			out = append(out, r.e.File)
		}
	}
	if len(dirs) > 0 && cvs.v != nil {
		for _, e := range cvs.v.Entries() {
			for _, d := range dirs {
				if len(e.Path) > len(d) && e.Path[len(d)] == '/' && strings.EqualFold(e.Path[:len(d)], d) {
					out = append(out, e.File)
					break
				}
			}
		}
	}
	return out
}

func (a *app) cvExport() {
	sel := cvSelected()
	if len(sel) == 0 {
		a.warn("Διάλεξε αρχεία ή φακέλους για εξαγωγή.")
		return
	}
	files := cvFilesOf(sel)
	if len(files) == 0 {
		a.warn("Οι φάκελοι που διάλεξες είναι άδειοι.")
		return
	}
	a.cvExportFiles(files, cvs.cur)
}

func (a *app) cvExportFiles(files []string, base string) {
	v := cvs.v
	if v == nil || a.busy {
		return
	}
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Εξαγωγή σε φάκελο (ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ)"}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	dest := dlg.FilePath
	if c, ok := insideCloud(dest, a.clouds); ok {
		if walk.MsgBox(a.mw, appName, "Ο φάκελος είναι μέσα στο "+c.Name+": τα αρχεία θα ανέβουν στο cloud ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ (και θα μείνουν στις παλιές του εκδόσεις).\n\nΣυνέχεια;",
			walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
	}
	gen := cvs.gen
	var tr *core.Tracker
	if a.trackingOn() { // relocked when the session ends
		tr = a.sess.tracker
	}
	vaultDir := cvVaultDir()
	a.runThen("Εξαγωγή από τον φάκελο cloud…", func(ctx context.Context, prog core.Progress) (string, error) {
		out, err := v.Export(ctx, files, base, dest, prog)
		track := ""
		if tr != nil && len(out) > 0 {
			track = trackCloudExport(tr, out, files, vaultDir, dest)
		}
		if err != nil {
			return "", fmt.Errorf("%v\n\nΕξήχθησαν %d αρχεία πριν το σφάλμα.%s", err, len(out), track)
		}
		if tr != nil {
			return fmt.Sprintf("Εξήχθησαν %d αρχεία στο:\n%s\n\nΕίναι ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ.%s", len(out), dest, track), nil
		}
		return fmt.Sprintf("Εξήχθησαν %d αρχεία στο:\n%s\n\nΕίναι ΑΚΡΥΠΤΟΓΡΑΦΗΤΑ. Όταν τελειώσεις, σβήσ' τα οριστικά («Έλεγχος & διαγραφή»).", len(out), dest), nil
	}, func() {
		if gen == cvs.gen {
			exec.Command(explorerExe(), dest).Start()
		}
	})
}

// cvAsk asks for one line of text.
func (a *app) cvAsk(title, label, initial string) (string, bool) {
	var dlg *walk.Dialog
	var le *walk.LineEdit
	var okBtn, cancel *walk.PushButton
	text := initial
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		AssignTo: &dlg, Title: title, DefaultButton: &okBtn, CancelButton: &cancel,
		Font:    Font{Family: fontRegular, PointSize: 10},
		MinSize: Size{Width: 460, Height: 160},
		Layout:  VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			Label{Text: label},
			LineEdit{AssignTo: &le, Text: initial},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &okBtn, Text: "OK", OnClicked: func() { text = le.Text(); dlg.Accept() }},
				PushButton{AssignTo: &cancel, Text: "Άκυρο", OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK {
		return "", false
	}
	return strings.TrimSpace(text), true
}

// cvTarget: a typed name relative to the current folder, or from the top if it starts with "/".
func cvTarget(s string) (string, error) {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") {
		return core.CVCleanPath(s)
	}
	return core.CVCleanPath(cvJoinUI(cvs.cur, s))
}

func (a *app) cvRename() {
	v := cvs.v
	sel := cvSelected()
	if v == nil || a.busy || len(sel) != 1 {
		if len(sel) > 1 {
			a.warn("Διάλεξε ένα αρχείο ή φάκελο για μετονομασία.")
		}
		return
	}
	r := sel[0]
	to, ok := a.cvAsk("Μετονομασία / μετακίνηση", "Νέο όνομα. Για μετακίνηση γράψε διαδρομή από την αρχή, π.χ. /Έγγραφα/2026/"+r.name, r.name)
	if !ok || to == "" || to == r.name {
		return
	}
	np, err := cvTarget(to)
	if err != nil || np == "" {
		a.warn("Μη έγκυρο όνομα (όχι / \\ : * ? \" < > | ούτε ονόματα όπως CON, NUL).")
		return
	}
	oldPath, file := r.path, ""
	if !r.folder && r.e.Conflict {
		oldPath, file = "", r.e.File
	}
	a.runThen("Μετονομασία…", func(ctx context.Context, prog core.Progress) (string, error) {
		n, err := v.Move(ctx, oldPath, file, np)
		if errors.Is(err, core.ErrCVExists) {
			err = errors.New("Υπάρχει ήδη αρχείο ή φάκελος «" + np + "».")
		}
		if err != nil && n > 0 {
			err = fmt.Errorf("%v\n\nΜετακινήθηκαν %d από τα αρχεία πριν το σφάλμα.", err, n)
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + "Έγινε: «" + np + "».", nil
	}, func() { a.cvShowList() })
}

func (a *app) cvDelete() {
	v := cvs.v
	sel := cvSelected()
	if v == nil || a.busy || len(sel) == 0 {
		return
	}
	var names []string
	files := 0
	for i, r := range sel {
		if r.folder {
			files += r.count
		} else {
			files++
		}
		if i < 6 {
			n := r.name
			if r.folder {
				n += "  (φάκελος)"
			}
			names = append(names, n)
		}
	}
	if len(sel) > 6 {
		names = append(names, fmt.Sprintf("… και άλλα %d", len(sel)-6))
	}
	if walk.MsgBox(a.mw, appName, fmt.Sprintf("Διαγραφή από τον φάκελο cloud (%d αρχεία);\n\n%s\n\n%s", files, strings.Join(names, "\n"), cvDeleteNote),
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	var n int
	var err error
	for _, r := range sel {
		var k int
		if r.folder {
			k, err = v.Delete(r.path, "")
		} else {
			k, err = v.Delete("", r.e.File)
		}
		n += k
		if err != nil {
			break
		}
	}
	a.cvShowList()
	if err != nil {
		a.fail(fmt.Errorf("Σβήστηκαν %d αρχεία· σφάλμα: %v", n, err))
		return
	}
	a.setStatus(fmt.Sprintf("Σβήστηκαν %d αρχεία από τον φάκελο cloud (το cloud τα κρατά στον κάδο του).", n))
}

func (a *app) cvMkDir() {
	v := cvs.v
	if v == nil || a.busy {
		return
	}
	name, ok := a.cvAsk("Νέος φάκελος", "Όνομα του νέου φακέλου:", "Νέος φάκελος")
	if !ok || name == "" {
		return
	}
	p, err := cvTarget(name)
	if err != nil || p == "" {
		a.warn("Μη έγκυρο όνομα (όχι \\ : * ? \" < > | ούτε ονόματα όπως CON, NUL).")
		return
	}
	if err := v.MkDir(p); err != nil {
		a.fail(err)
		return
	}
	a.cvShowList()
}

func (a *app) cvRefresh() {
	v := cvs.v
	if v == nil || a.busy {
		return
	}
	gen := cvs.gen
	a.runThen("Ανανέωση του φακέλου cloud…", func(ctx context.Context, prog core.Progress) (string, error) {
		if err := v.Refresh(ctx); err != nil {
			return "", err
		}
		return quietPrefix + "Η λίστα ανανεώθηκε.", nil
	}, func() {
		if gen == cvs.gen {
			a.cvShowList()
			a.cvShowWarnings()
		}
	})
}

func (a *app) cvChangePassword() {
	v := cvs.v
	if v == nil || a.busy {
		return
	}
	var dlg *walk.Dialog
	var oldE, new1, new2 *walk.LineEdit
	var okBtn, cancel *walk.PushButton
	var oldPw, newPw string
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		AssignTo: &dlg, Title: "Αλλαγή κωδικού του φακέλου cloud", DefaultButton: &okBtn, CancelButton: &cancel,
		Font:    Font{Family: fontRegular, PointSize: 10},
		MinSize: Size{Width: 520, Height: 300},
		Layout:  VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			LineEdit{AssignTo: &oldE, PasswordMode: true, CueBanner: "Τωρινός κωδικός"},
			LineEdit{AssignTo: &new1, PasswordMode: true, CueBanner: fmt.Sprintf("Νέος κωδικός (%d+ χαρακτήρες)", core.MinPasswordLen)},
			LineEdit{AssignTo: &new2, PasswordMode: true, CueBanner: "Ξανά ο νέος κωδικός"},
			TextLabel{TextColor: gdiColor(cMuted), MinSize: Size{Width: 480}, Text: "Αλλάζει μόνο το «τύλιγμα» του κλειδιού: γρήγορο, τα αρχεία δεν ξαναγράφονται. " +
				"Προσοχή: το cloud κρατά παλιές εκδόσεις του vault.json, που ανοίγουν ακόμα με τον ΠΑΛΙΟ κωδικό. Αν κάποιος τον έμαθε, φτιάξε νέο φάκελο cloud και μετάφερε εκεί τα αρχεία (Εξαγωγή → Προσθήκη)."},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &okBtn, Text: "Αλλαγή", OnClicked: func() {
					if new1.Text() != new2.Text() {
						walk.MsgBox(dlg, appName, "Οι δύο νέοι κωδικοί δεν ταιριάζουν.", walk.MsgBoxIconWarning)
						return
					}
					oldPw, newPw = oldE.Text(), new1.Text()
					dlg.Accept()
				}},
				PushButton{AssignTo: &cancel, Text: "Άκυρο", OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK || !a.strongEnough(newPw) {
		return
	}
	a.run("Αλλαγή κωδικού…", func(ctx context.Context, prog core.Progress) (string, error) {
		if err := v.ChangePassword(oldPw, newPw, core.MaxParams); err != nil {
			if errors.Is(err, core.ErrCVWrongPassword) {
				err = errors.New("Ο τωρινός κωδικός δεν είναι σωστός. Ο κωδικός ΔΕΝ άλλαξε.")
			}
			return "", err
		}
		return "Ο κωδικός του φακέλου cloud άλλαξε.\n\nΣτους άλλους υπολογιστές ισχύει μόλις συγχρονιστεί το vault.json.", nil
	})
}

// The cloud vault joins the recovery kit (docs/recovery-design.md): its slot is
// recovery.zzrk inside the vault folder, sealed with the vault's master key.
func init() {
	extraRecoveryStores = append(extraRecoveryStores, func(a *app) *recoveryStore {
		dir := cvVaultDir()
		if dir == "" || !core.IsCVault(dir) {
			return nil
		}
		vid, err := core.CVaultID(dir)
		if err != nil {
			return nil
		}
		slot := filepath.Join(dir, core.CVaultRecoveryName)
		s := &recoveryStore{Name: "Φάκελος cloud", Slot: slot, Bind: core.StoreBind(core.PurposeCloudVault, vid)}
		if v := cvs.v; v != nil && strings.EqualFold(filepath.Clean(v.Dir), filepath.Clean(dir)) {
			s.Seal = func(pub core.RecoveryPublic) error {
				mk, id, err := v.RecoverySecret()
				if err != nil {
					return err
				}
				defer clear(mk)
				return core.SealStoreRecovery(slot, pub, core.PurposeCloudVault, mk, id)
			}
		}
		unlocked := cvs.v != nil
		s.Recover = func(rk core.RecoveryKey, pw string, pub core.RecoveryPublic) (string, error) {
			if unlocked {
				return "", errors.New("είναι ήδη ξεκλείδωτος: κλείδωσέ τον πρώτα")
			}
			mk, err := core.OpenStoreRecovery(slot, rk, core.PurposeCloudVault, vid)
			if err != nil {
				return "", err
			}
			defer clear(mk)
			v, err := core.ResetCVaultPassword(context.Background(), dir, mk, pw, core.MaxParams)
			if err != nil {
				return "", err
			}
			v.Lock()
			return "νέος κωδικός για τον φάκελο cloud ορίστηκε· ξεκλείδωσέ τον με αυτόν", nil
		}
		return s
	})
}
