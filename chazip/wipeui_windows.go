package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// The overwrite methods in the «Μέθοδος» box, in order.
var wipeMethods = []core.WipeMethod{core.WipeDoD7, core.WipeGutmann35}

// applyWipeMethod sets the overwrite method and the verification from the saved
// settings (default: 7 passes, checked with samples).
func applyWipeMethod() {
	core.Method = core.ParseWipeMethod(getSetting("WipeMethod"))
	core.VerifyFull = getSetting("WipeVerify") == "full"
}

// verifyLine names the verification for the confirmations.
func verifyLine() string {
	if core.VerifyFull {
		return "με πλήρη επαλήθευση"
	}
	return "με επαλήθευση δειγμάτων"
}

// verifiedLine is verifyLine for the results.
func verifiedLine() string {
	if core.VerifyFull {
		return "επαληθεύτηκε πλήρως"
	}
	return "επαληθεύτηκε με δείγματα"
}

// methodLine names the current method for the confirmations (the name has the passes).
func methodLine() string { return "«" + core.Method.Name() + "»" }

// wipeCard is the «Οριστική διαγραφή» card of the «Έλεγχος & διαγραφή» page.
func (a *app) wipeCard(section Font, muted walk.Color) Composite {
	applyWipeMethod()
	names := make([]string, len(wipeMethods))
	cur := 0
	for i, m := range wipeMethods {
		names[i] = m.Name()
		if m == core.Method {
			cur = i
		}
	}
	var cb *walk.ComboBox
	var verify *walk.CheckBox
	return Composite{
		Background: bgBrush{Color: gdiColor(cCard)},
		Layout:     VBox{Margins: Margins{Left: 20, Top: 18, Right: 20, Bottom: 18}, Spacing: 8},
		Children: []Widget{
			secLabel("Οριστική διαγραφή"),
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					Label{Text: "Μέθοδος", TextColor: muted},
					ComboBox{AssignTo: &cb, Model: names, CurrentIndex: cur, MinSize: Size{Width: 200}, OnCurrentIndexChanged: func() {
						if cb == nil {
							return
						}
						i := cb.CurrentIndex()
						if i < 0 || i >= len(wipeMethods) || wipeMethods[i] == core.Method {
							return
						}
						if a.busy { // a running job keeps the method it started with
							for j, m := range wipeMethods {
								if m == core.Method {
									cb.SetCurrentIndex(j)
								}
							}
							a.warn("Η μέθοδος αλλάζει όταν τελειώσει η τρέχουσα εργασία.")
							return
						}
						core.Method = wipeMethods[i]
						setSetting("WipeMethod", wipeMethods[i].Key()) // "dod7" / "gutmann"
					}},
				},
			},
			CheckBox{AssignTo: &verify, Alignment: AlignHNearVCenter, Text: "Πλήρης επαλήθευση (διπλάσιος χρόνος)", Checked: core.VerifyFull, OnCheckedChanged: func() {
				if verify == nil || verify.Checked() == core.VerifyFull {
					return
				}
				if a.busy { // a running job keeps what it started with
					verify.SetChecked(core.VerifyFull)
					a.warn("Η επαλήθευση αλλάζει όταν τελειώσει η τρέχουσα εργασία.")
					return
				}
				core.VerifyFull = verify.Checked()
				if core.VerifyFull {
					setSetting("WipeVerify", "full")
				} else {
					setSetting("WipeVerify", "sample")
				}
			}},
			TextLabel{Text: honestNoteShort, TextColor: muted, MinSize: Size{Width: 500}},
			newFlowGrid(3, func(sc, fs float64) float64 { // the actions as cards: 3, 2 or 1 columns
				var titles, ctas []string
				for _, w := range wipeActions {
					titles, ctas = append(titles, w.title), append(ctas, w.cta)
				}
				return actionNeed(titles, ctas, sc, fs, uiM())
			}).widget(wipeActionCards(a)),
		},
	}
}

func wipeActionCards(a *app) []Widget {
	do := []func(){a.shredPicked, a.wipeFreeSpace, a.cleanTraces, a.cleanLeftovers, a.wipeDisk, a.deepClean,
		func() { showScheduleDialog(a.mw) }, a.showLastCert, func() { a.showPage(pageRecycleBin) }, func() { a.showPage(pageBackup) }}
	var out []Widget
	for i, w := range wipeActions {
		out = append(out, actionCard(w.icon, w.tone, w.sub, w.cta, PushButton{Text: w.title, OnClicked: do[i]}))
	}
	return out
}

// honestNote says what overwriting reaches, and what it does not.
const honestNote = "Το περιεχόμενο γράφτηκε από πάνω σε αυτόν τον δίσκο. Αντίγραφα αλλού (Προηγούμενες εκδόσεις, OneDrive, αντίγραφα ασφαλείας, εφεδρική μνήμη SSD/στικακιών) δεν τα φτάνει το Zzip· ο «Βαθύς καθαρισμός» τα περιορίζει."

// honestNoteShort is honestNote for the card.
const honestNoteShort = "Γράφεται από πάνω σε αυτόν τον δίσκο. Αντίγραφα αλλού (Προηγούμενες εκδόσεις, OneDrive, αντίγραφα ασφαλείας, εφεδρική μνήμη SSD) δεν τα φτάνει· ο «Βαθύς καθαρισμός» τα περιορίζει."

// idle is false (with a message) while another job runs: one job at a time.
func (a *app) idle() bool {
	if a.busy {
		a.warn("Περίμενε να τελειώσει η τρέχουσα εργασία ή πάτα «Ακύρωση».")
		return false
	}
	return true
}

// ---------- Σβήσε αρχεία ----------

func isReparseDir(info fs.FileInfo) bool {
	if info == nil {
		return false
	}
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		const both = windows.FILE_ATTRIBUTE_REPARSE_POINT | windows.FILE_ATTRIBUTE_DIRECTORY
		return d.FileAttributes&both == both
	}
	return false
}

// resolvePath is where p really is: opened (following links, junctions, subst and
// mapped drives) and named by the handle, in lower case ("c:\users\…", "\\server\…").
func resolvePath(p string) (string, error) {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(u, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			s := windows.UTF16ToString(buf[:n])
			switch {
			case strings.HasPrefix(s, `\\?\UNC\`):
				s = `\\` + s[8:]
			case strings.HasPrefix(s, `\\?\`):
				s = s[4:]
			}
			return strings.ToLower(filepath.Clean(s)), nil
		}
		buf = make([]uint16, n+1)
	}
}

// underPath: x is root or inside it (both resolved, lower case).
func underPath(x, root string) bool {
	if root == "" || x == "" {
		return false
	}
	if x == root {
		return true
	}
	return strings.HasPrefix(x, strings.TrimSuffix(root, `\`)+`\`)
}

// wipeGuard decides what «Σβήσε αρχεία…» may destroy. Every path, and every protected
// folder, is compared by where it really is (resolvePath), never by its text.
type wipeGuard struct {
	system []string // Windows, programs, Zzip's data: nothing inside, nor above
	user   []string // the account's main folders: not the folder itself, nor above
	exe    string   // Zzip.exe
}

func newWipeGuard(clouds []cloudTarget) *wipeGuard {
	g := &wipeGuard{}
	add := func(list *[]string, p string) {
		if p == "" {
			return
		}
		if r, err := resolvePath(p); err == nil {
			*list = append(*list, r)
		} else if filepath.IsAbs(p) { // missing: compare the text at least
			*list = append(*list, strings.ToLower(filepath.Clean(p)))
		}
	}
	known := func(id *windows.KNOWNFOLDERID) string {
		p, _ := windows.KnownFolderPath(id, 0)
		return p
	}
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Windows, windows.FOLDERID_ProgramFiles,
		windows.FOLDERID_ProgramFilesX86, windows.FOLDERID_ProgramData} {
		add(&g.system, known(id))
	}
	for _, env := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"} {
		add(&g.system, os.Getenv(env))
	}
	local, roaming := known(windows.FOLDERID_LocalAppData), known(windows.FOLDERID_RoamingAppData)
	for _, base := range []string{local, roaming, os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")} {
		if base != "" {
			add(&g.system, filepath.Join(base, "Zzip"))
		}
	}
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Profile, windows.FOLDERID_Desktop,
		windows.FOLDERID_Documents, windows.FOLDERID_Downloads, windows.FOLDERID_Pictures,
		windows.FOLDERID_Music, windows.FOLDERID_Videos} {
		add(&g.user, known(id))
	}
	add(&g.user, local)
	add(&g.user, roaming)
	for _, c := range clouds {
		add(&g.user, c.Root)
	}
	if exe := exePath(); exe != "" {
		if r, err := resolvePath(exe); err == nil {
			g.exe = r
		}
		dir := filepath.Dir(exe)
		if r, err := resolvePath(dir); err == nil {
			isUser := false
			for _, u := range g.user {
				if r == u {
					isUser = true // e.g. a portable Zzip.exe in Λήψεις: protect only the exe
				}
			}
			if !isUser {
				g.system = append(g.system, r)
			}
		}
	}
	return g
}

// check explains why p must not be destroyed ("" = allowed).
func (g *wipeGuard) check(p string) string {
	if why := localPathRefusal(p); why != "" { // by its text, before any file-system call
		return why
	}
	c, err := resolvePath(p)
	if err != nil {
		return shredErr(err)
	}
	vol := filepath.VolumeName(c)
	if strings.HasPrefix(c, `\\`) || len(vol) != 2 || vol[1] != ':' {
		return "Σβήνονται μόνο αρχεία σε τοπικό δίσκο ή στικάκι (όχι σε δίκτυο)."
	}
	root, _ := windows.UTF16PtrFromString(vol + `\`)
	if t := windows.GetDriveType(root); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
		return "Σβήνονται μόνο αρχεία σε τοπικό δίσκο ή στικάκι (όχι σε δίκτυο)."
	}
	if c == vol+`\` {
		return "Είναι ολόκληρος δίσκος. Για αυτό υπάρχουν το «Σβήσιμο ολόκληρου δίσκου» και ο «Καθαρισμός ελεύθερου χώρου»."
	}
	if c == g.exe {
		return "Είναι το ίδιο το Zzip."
	}
	for _, r := range g.system {
		if underPath(c, r) || underPath(r, c) {
			return "Είναι φάκελος των Windows, των προγραμμάτων ή του Zzip (κωδικοί, ταυτότητες) και δεν σβήνεται από εδώ."
		}
	}
	if g.exe != "" && underPath(g.exe, c) {
		return "Περιέχει το ίδιο το Zzip."
	}
	for _, r := range g.user {
		if underPath(r, c) {
			return "Είναι βασικός φάκελος του λογαριασμού σου. Διάλεξε τα αρχεία ή τους φακέλους μέσα του."
		}
	}
	return ""
}

// shredPicked: pick files and folders, confirm, then destroy them with the chosen method.
func (a *app) shredPicked() {
	if !a.idle() {
		return
	}
	a.beginShredQuestion() // forwarded «Οριστική διαγραφή» requests wait until this closes
	defer a.endShredQuestion()
	guard := newWipeGuard(a.clouds)
	var dlg *walk.Dialog
	var lb *walk.ListBox
	var goBtn, cancel *walk.PushButton
	var picked []string
	isDir := map[string]bool{}
	refresh := func() {
		items := make([]string, len(picked))
		for i, p := range picked {
			if isDir[p] {
				items[i] = "[φάκελος]  " + p
			} else {
				items[i] = p
			}
		}
		lb.SetModel(items)
		goBtn.SetEnabled(len(picked) > 0)
	}
	add := func(paths ...string) {
		var refused []string
	next:
		for _, p := range paths {
			for _, q := range picked {
				if strings.EqualFold(q, p) {
					continue next
				}
			}
			if why := localPathRefusal(p); why != "" { // before Lstat: no network access
				refused = append(refused, displayPath(p)+"\n   "+why)
				continue
			}
			st, err := os.Lstat(p)
			if err != nil {
				refused = append(refused, filepath.Base(p)+": δεν βρέθηκε")
				continue
			}
			if isReparseDir(st) {
				refused = append(refused, filepath.Base(p)+": είναι σύνδεσμος προς άλλον φάκελο (junction) και δεν ακολουθείται")
				continue
			}
			if why := guard.check(p); why != "" {
				refused = append(refused, p+"\n   "+why)
				continue
			}
			isDir[p] = st.IsDir()
			picked = append(picked, p)
		}
		refresh()
		if len(refused) > 0 {
			walk.MsgBox(dlg, appName, "Δεν προστέθηκαν:\n\n"+strings.Join(refused, "\n"), walk.MsgBoxIconWarning)
		}
	}
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:        "Zzip — οριστική διαγραφή αρχείων",
		CancelButton: &cancel,
		MinSize:      Size{Width: 600, Height: 380},
		Layout:       VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: "Τι να σβηστεί οριστικά;", Font: Font{Family: fontSemibold, PointSize: 12}},
			Label{Text: "Πρόσθεσε αρχεία ή φακέλους. Ένας φάκελος σβήνεται με όλα τα περιεχόμενά του.", TextColor: gdiColor(cMuted)},
			ListBox{AssignTo: &lb, MultiSelection: true, MinSize: Size{Height: 150}},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					PushButton{Text: "+ Αρχεία…", OnClicked: func() {
						fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Ποια αρχεία να σβηστούν οριστικά;"}
						if ok, _ := fd.ShowOpenMultiple(dlg); ok {
							add(fd.FilePaths...)
						}
					}},
					PushButton{Text: "+ Φάκελος…", OnClicked: func() {
						fd := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Ποιος φάκελος να σβηστεί οριστικά (με όλα τα περιεχόμενα);"}
						if ok, _ := fd.ShowBrowseFolder(dlg); ok {
							add(fd.FilePath)
						}
					}},
					PushButton{Text: "Αφαίρεση", OnClicked: func() {
						drop := map[int]bool{}
						for _, i := range lb.SelectedIndexes() {
							drop[i] = true
						}
						var keep []string
						for i, p := range picked {
							if !drop[i] {
								keep = append(keep, p)
							}
						}
						picked = keep
						refresh()
					}},
					HSpacer{},
				},
			},
			Label{Text: "Μέθοδος: " + methodLine() + ". Δεν πάνε στον Κάδο ανακύκλωσης.", TextColor: gdiColor(cMuted)},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &goBtn, Text: "Οριστική διαγραφή…", Enabled: false, OnClicked: func() { dlg.Accept() }},
					PushButton{AssignTo: &cancel, Text: "Άκυρο", OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK || len(picked) == 0 {
		return
	}
	a.confirmAndShred(picked, isDir, guard, nil)
}

// confirmAndShred asks once (default No), listing every item, then destroys them in a
// job: «Σβήσε αρχεία…» and Explorer's «Οριστική διαγραφή (Zzip)». refused lists items
// already turned down by the guard, so the user sees them in the same question.
func (a *app) confirmAndShred(picked []string, isDir map[string]bool, guard *wipeGuard, refused []string) {
	// every item by its FULL path, control and bidi characters written out (displayPath)
	list := make([]string, 0, len(picked))
	for _, p := range picked {
		if isDir[p] {
			list = append(list, displayPath(p)+"   (φάκελος, με όλα τα περιεχόμενα)")
		} else {
			list = append(list, displayPath(p))
		}
	}
	msg := "Μέθοδος: " + methodLine() + ", " + verifyLine() + ". Δεν πάνε στον Κάδο ανακύκλωσης.\n\n" + honestNote
	if len(refused) > 0 {
		safe := make([]string, len(refused))
		for i, r := range refused {
			safe[i] = displayPath(r)
		}
		msg += fmt.Sprintf("\n\nΔεν θα πειραχτούν (%d):\n%s", len(refused), strings.Join(safe, "\n"))
	}
	for _, p := range picked {
		if c, ok := insideCloud(p, a.clouds); ok {
			msg += "\n\nΠροσοχή: κάποια είναι στο " + c.Name + ". Το " + c.Name + " κρατά παλιές εκδόσεις και κάδο στο web: σβήσ' τα κι από εκεί."
			break
		}
	}
	title := fmt.Sprintf("Θα σβηστούν ΟΡΙΣΤΙΚΑ, χωρίς επαναφορά (%d):", len(picked))
	if !a.askShred(title, list, msg) {
		return
	}
	if !a.idle() {
		return
	}
	method := core.Method // the box is locked while the job runs, so core uses this one
	var others []string
	a.keepPw = true
	a.runThen("Οριστική διαγραφή…", func(ctx context.Context, prog core.Progress) (string, error) {
		var msg string
		cert := newCert(core.CertFiles, method)
		msg, others = shredPaths(ctx, picked, guard, method.Name(), prog, cert)
		return msg + a.keepCert(cert, ctx.Err() != nil), nil
	}, func() { a.offerOtherNames(others, guard) })
}

// offerOtherNames: some files had other names (hard links) elsewhere, so their data
// is still readable there. Offer to destroy those names too (through the guard).
func (a *app) offerOtherNames(others []string, guard *wipeGuard) {
	if len(others) == 0 {
		return
	}
	isDir := map[string]bool{}
	var ok, refused []string
	for _, p := range others {
		if why := guard.check(p); why != "" {
			refused = append(refused, p+": "+why)
			continue
		}
		ok = append(ok, p)
	}
	if len(ok) == 0 {
		return
	}
	a.beginShredQuestion() // no forwarded batch opens on top of this question
	yes := walk.MsgBox(a.mw, appName, fmt.Sprintf("Τα ίδια δεδομένα έχουν κι άλλα ονόματα (hard links) στον δίσκο, από όπου διαβάζονται ακόμα (%d).\n\nΝα σβηστούν οριστικά κι αυτά; Ολόκληρη η λίστα θα φανεί στην επόμενη ερώτηση.", len(ok)),
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) == walk.DlgCmdYes
	if yes {
		a.confirmAndShred(ok, isDir, guard, refused)
	}
	a.endShredQuestion()
}

// shredPaths destroys files and whole folders (never following links or junctions)
// and returns the report. Every file is checked again by where it really is right
// before it is destroyed. Runs on the worker goroutine.
// cert (may be nil) gets one item per file.
func shredPaths(ctx context.Context, picked []string, guard *wipeGuard, method string, prog core.Progress, cert *core.WipeCertificate) (string, []string) {
	record := func(p string, size int64, result, reason string) {
		if cert != nil {
			cert.Add(core.CertItem{Name: p, Size: size, Result: result, Reason: reason, IsPath: true})
		}
	}
	type item struct {
		path string
		size int64
		t    core.ShredTarget // its identity, recorded by the walk (Root: the picked folder)
	}
	var files []item
	var failed, refused, plainList, notes, others []string
	links := 0
	var total int64
	// each file is identified as it is found (volume serial + file index, real path):
	// a folder swapped for a junction later cannot send the overwrite elsewhere
	addFile := func(root *core.ShredRoot, p string, info fs.FileInfo) {
		var n int64 = 4096
		if info != nil {
			n += info.Size()
		}
		t, err := root.Target(p)
		if err != nil {
			failed = append(failed, p+": "+shredErr(err))
			record(p, n-4096, core.ResFailed, shredErr(err))
			return
		}
		files = append(files, item{p, n, t})
		total += n
	}
	type walkedDir struct{ root, path string }
	var dirs []walkedDir
	for _, root := range picked {
		st, err := os.Lstat(root)
		if err != nil {
			failed = append(failed, filepath.Base(root)+": δεν βρέθηκε")
			record(root, 0, core.ResFailed, "δεν βρέθηκε")
			continue
		}
		if isReparseDir(st) { // became a junction after it was picked
			links++
			record(root, 0, core.ResSkipped, "σύνδεσμος προς άλλον φάκελο (junction): δεν ακολουθήθηκε")
			continue
		}
		if !st.IsDir() {
			addFile(core.NewShredRoot(""), root, st)
			continue
		}
		sr := core.NewShredRoot(root) // its real path, taken once for the whole walk
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return filepath.SkipAll
			}
			if err != nil {
				failed = append(failed, p+": "+shredErr(err))
				record(p, 0, core.ResFailed, shredErr(err))
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, _ := d.Info()
			if isReparseDir(info) { // a junction or a link to a folder: left alone
				links++
				record(p, 0, core.ResSkipped, "σύνδεσμος προς άλλον φάκελο (junction): δεν ακολουθήθηκε")
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				dirs = append(dirs, walkedDir{root, p})
				return nil
			}
			addFile(sr, p, info) // a file link is removed itself, never its target
			return nil
		})
	}
	ok, plain := 0, 0
	var done int64
	// in small batches: every file is checked again right before its batch is destroyed,
	// and core.ShredTargets destroys each only if it is still the file the walk found,
	// and scrubs each folder's old names once per batch
	const batchSize = 32
	for i := 0; i < len(files) && ctx.Err() == nil; i += batchSize {
		batch := files[i:min(i+batchSize, len(files))]
		var targets []core.ShredTarget
		var size int64
		sizes := map[string]int64{}
		for _, f := range batch {
			size += f.size
			sizes[f.path] = f.size - 4096
			if why := guard.check(f.path); why != "" {
				refused = append(refused, f.path+": "+why)
				record(f.path, f.size-4096, core.ResSkipped, why)
				continue
			}
			targets = append(targets, f.t)
		}
		base := done
		outs, _ := core.ShredTargets(ctx, targets, func(d, t int64) {
			if t > 0 {
				prog(base+d*size/t, total)
			}
		})
		done += size
		prog(done, total)
		for _, o := range outs {
			size := sizes[o.Path]
			switch {
			case o.Err != nil:
				if !errors.Is(o.Err, context.Canceled) {
					failed = append(failed, o.Path+": "+shredErr(o.Err))
					record(o.Path, size, core.ResFailed, shredErr(o.Err))
				}
			case o.Overwritten:
				ok++
				record(o.Path, size, core.ResOverwritten, o.Reason)
			default:
				plain++
				why := o.Reason
				if why == "" {
					why = "διαγράφηκε χωρίς αντικατάσταση"
				}
				plainList = append(plainList, filepath.Base(o.Path)+": "+why)
				record(o.Path, size, core.ResDeletedOnly, why)
			}
			if o.Err == nil && o.Reason != "" && o.Overwritten {
				notes = append(notes, filepath.Base(o.Path)+": "+o.Reason)
			}
			others = append(others, o.OtherLinks...)
		}
	}
	prog(total, total)
	removed := 0
	if ctx.Err() == nil {
		sort.Slice(dirs, func(i, j int) bool { return len(dirs[i].path) > len(dirs[j].path) }) // deepest first
		for _, d := range dirs {
			if core.RemoveWalkedDir(d.root, d.path) {
				removed++
			}
		}
	}
	var msg string
	if ctx.Err() != nil {
		msg = "Σταμάτησε με «Ακύρωση». Σβήστηκαν " + countGR(ok+plain, "αρχείο", "αρχεία") + "· τα υπόλοιπα έμειναν όπως ήταν."
	} else {
		msg = fmt.Sprintf("Σβήστηκαν οριστικά %d από %d αρχεία (μέθοδος «%s», %s).", ok+plain, len(files), method, verifiedLine())
		if removed > 0 && cert != nil {
			cert.Notes = append(cert.Notes, fmt.Sprintf("Αφαιρέθηκαν %d άδειοι φάκελοι (με τυχαίο όνομα πρώτα).", removed))
		}
		if removed == 1 {
			msg += " Αφαιρέθηκε και 1 άδειος φάκελος."
		} else if removed > 1 {
			msg += fmt.Sprintf(" Αφαιρέθηκαν και %d άδειοι φάκελοι.", removed)
		}
	}
	if plain > 0 {
		msg += fmt.Sprintf("\n\nΔιαγράφηκαν χωρίς αντικατάσταση (συνδεδεμένα, συμπιεσμένα ή αρχεία cloud): %d", plain)
	}
	msg += "\n\n" + honestNote
	if links > 0 {
		msg += fmt.Sprintf("\n\nΔεν πειράχτηκαν %s, για να μη σβηστεί τίποτα έξω από ό,τι διάλεξες.", countGR(links, "σύνδεσμος προς άλλον φάκελο (junction)", "σύνδεσμοι προς άλλους φακέλους (junctions)"))
	}
	list := func(title string, l []string) {
		if len(l) == 0 {
			return
		}
		n := min(len(l), 8)
		msg += fmt.Sprintf("\n\n%s (%d):\n%s", title, len(l), strings.Join(l[:n], "\n"))
		if len(l) > n {
			msg += fmt.Sprintf("\n… και άλλα %d", len(l)-n)
		}
	}
	list("Δεν πειράχτηκαν, γιατί στην πραγματικότητα βρίσκονται σε προστατευμένο φάκελο", refused)
	list("Δεν σβήστηκαν", failed)
	list("Μόνο διαγράφηκαν (τα δεδομένα δεν γράφτηκαν από πάνω στη θέση τους)", plainList)
	list("Σημειώσεις", notes)
	if len(others) > 0 {
		msg += fmt.Sprintf("\n\n⚠ %s με κι άλλα ονόματα (hard links): τα δεδομένα διαβάζονται ακόμα από εκεί. Θα ερωτηθείς αν θέλεις να σβηστούν κι αυτά.", countGR(len(others), "αρχείο", "αρχεία"))
	}
	return msg, others
}

// shredBusy: the file is held open by another program.
func shredBusy(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

func shredErr(err error) string {
	switch {
	case errors.Is(err, core.ErrShredSwapped):
		return core.ErrShredSwapped.Error()
	case errors.Is(err, core.ErrShredNameKept):
		return core.ErrShredNameKept.Error()
	case errors.Is(err, core.ErrShredNoIdentity):
		return core.ErrShredNoIdentity.Error()
	case shredBusy(err):
		return "είναι ανοιχτό σε άλλο πρόγραμμα"
	case os.IsPermission(err):
		return "δεν υπάρχει άδεια"
	case os.IsNotExist(err):
		return "δεν βρέθηκε"
	}
	return err.Error()
}

// ---------- Καθαρισμός ελεύθερου χώρου ----------

// wipeFreeSpace overwrites the free space of a drive with the chosen method, so files
// deleted earlier the normal way cannot be recovered.
func (a *app) wipeFreeSpace() {
	if !a.idle() {
		return
	}
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: "Διάλεξε τον δίσκο ή το στικάκι (οποιονδήποτε φάκελό του)"}
	if ok, _ := dlg.ShowBrowseFolder(a.mw); !ok {
		return
	}
	vol := filepath.VolumeName(dlg.FilePath)
	if len(vol) != 2 || vol[1] != ':' {
		a.warn("Διάλεξε έναν τοπικό δίσκο ή στικάκι (όχι δικτυακό φάκελο).")
		return
	}
	root, _ := windows.UTF16PtrFromString(vol + `\`)
	if t := windows.GetDriveType(root); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
		a.warn("Ο " + vol + " δεν είναι τοπικός δίσκος ή στικάκι (π.χ. δικτυακός).")
		return
	}
	method := core.Method
	passes := len(method.Passes())
	system := strings.EqualFold(vol, os.Getenv("SystemDrive"))
	msg := "Θα γραφτεί από πάνω ο ελεύθερος χώρος του " + vol + " με τη μέθοδο «" + method.Name() + "», " + verifyLine() + ". Έτσι αρχεία που σβήστηκαν παλιότερα με τον συνηθισμένο τρόπο δεν ανακτώνται από τον ελεύθερο χώρο αυτού του δίσκου.\n\n" +
		fmt.Sprintf("Τα αρχεία σου δεν πειράζονται. Κρατά πολύ: %d φορές όσο χρειάζεται για να γεμίσει ο δίσκος (σε μεγάλο δίσκο, ώρες). Μπορείς να το σταματήσεις με «Ακύρωση».\n\n", passes) +
		"Σε ΟΛΗ τη διάρκεια ο δίσκος θα είναι σχεδόν γεμάτος. Μετά το πρώτο πέρασμα το Zzip αφήνει ελεύθερα μόνο 64 MB για το σύστημα, οπότε άλλα προγράμματα ίσως δεν μπορούν να αποθηκεύσουν. Καλύτερα να το τρέξεις όταν δεν χρησιμοποιείς αλλιώς τον υπολογιστή.\n\n"
	if system && method == core.WipeGutmann35 {
		msg += "Ο " + vol + " είναι ο δίσκος των Windows: εδώ ΔΕΝ συνιστάται το Gutmann (35 περάσματα, πολλές ώρες με γεμάτο δίσκο). Προτίμησε τα 7 περάσματα.\n\n"
	}
	msg += "Σε SSD τα επιπλέον περάσματα δεν φτάνουν πάντα σε όλα τα κελιά· εκεί η πλήρης λύση είναι το BitLocker.\n\nΞεκινάω;"
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	// a folder this user can write to on that disk (the root of C: needs administrator)
	dir := vol + `\`
	if system {
		dir = filepath.Join(os.Getenv("LOCALAPPDATA"), "Zzip")
		os.MkdirAll(dir, 0o700)
	}
	if !a.idle() {
		return
	}
	a.keepPw = true
	a.run(fmt.Sprintf("Καθαρισμός ελεύθερου χώρου του %s (%d περάσματα)…", vol, passes), func(ctx context.Context, prog core.Progress) (string, error) {
		cert := newCert(core.CertFreeSpace, method)
		cert.Description = vol
		n, err := core.WipeFreeSpace(ctx, dir, prog)
		if errors.Is(err, context.Canceled) {
			return "Σταμάτησε με «Ακύρωση». Τα αρχεία γεμίσματος σβήστηκαν.", nil
		}
		if err != nil {
			return "", err
		}
		cert.Add(core.CertItem{Name: "Ελεύθερος χώρος του " + vol, Size: n, Result: core.ResDone})
		return fmt.Sprintf("Ο ελεύθερος χώρος του %s (%s GB) γράφτηκε από πάνω %d φορές (μέθοδος «%s», %s).", vol, decGR(float64(n)/1e9), passes, method.Name(), verifiedLine()) + a.keepCert(cert, false), nil
	})
}

// decGR formats one decimal the Greek way: 12,5.
func decGR(v float64) string { return strings.Replace(fmt.Sprintf("%.1f", v), ".", ",", 1) }

// sizeGR is a human-readable size with a Greek decimal comma: 3,4 MB.

// ---------- Καθαρισμός ιχνών των Windows ----------

// Trace categories that only inform: nothing to tick.
const tracePagefile = "pagefile"

// cleanTraces looks for traces in the background («Ακύρωση» stops it), then shows them.
func (a *app) cleanTraces() {
	if !a.idle() {
		return
	}
	var cats []core.TraceCategory
	stopped := false
	a.keepPw = true
	a.runThen("Αναζήτηση ιχνών των Windows…", func(ctx context.Context, prog core.Progress) (string, error) {
		var err error
		cats, err = core.ScanTraces(ctx)
		if errors.Is(err, context.Canceled) {
			stopped = true
			return quietPrefix + "Ο έλεγχος για ίχνη σταμάτησε με «Ακύρωση».", nil
		}
		if err != nil {
			return "", err
		}
		return quietPrefix + "Ο έλεγχος για ίχνη τελείωσε.", nil
	}, func() {
		if !stopped {
			a.tracesDialog(cats)
		}
	})
}

func traceSummary(c core.TraceCategory) string {
	switch c.ID {
	case tracePagefile:
		return "μόνο πληροφορία"
	case "clipboard":
		return "αδειάζει το πρόχειρο"
	}
	var parts []string
	if len(c.Files) > 0 {
		parts = append(parts, countGR(len(c.Files), "αρχείο", "αρχεία")+", "+sizeGR(c.Bytes))
	}
	if len(c.Registry) > 0 {
		parts = append(parts, countGR(len(c.Registry), "εγγραφή μητρώου", "εγγραφές μητρώου"))
	}
	if c.InUse > 0 {
		parts = append(parts, fmt.Sprintf("%d σε χρήση (θα παραλειφθούν)", c.InUse))
	}
	if len(parts) == 0 {
		return "τίποτα για σβήσιμο"
	}
	return strings.Join(parts, " · ")
}

func (a *app) tracesDialog(cats []core.TraceCategory) {
	if len(cats) == 0 {
		walk.MsgBox(a.mw, appName, "Δεν βρέθηκαν ίχνη για καθαρισμό.", walk.MsgBoxIconInformation)
		return
	}
	muted := gdiColor(cMuted)
	checks := make([]*walk.CheckBox, len(cats))
	var rows []Widget
	for i, c := range cats {
		if c.ID == tracePagefile { // needs administrator: information only, not tickable
			rows = append(rows,
				Label{Text: "    " + c.Name},
				Label{Text: traceSummary(c), TextColor: muted},
			)
		} else {
			rows = append(rows,
				CheckBox{AssignTo: &checks[i], Alignment: AlignHNearVCenter, Text: c.Name,
					Checked: len(c.Files) > 0 || len(c.Registry) > 0 || c.ID == "clipboard"},
				Label{Text: traceSummary(c), TextColor: muted},
			)
		}
		if c.Note != "" {
			rows = append(rows, TextLabel{Text: c.Note, TextColor: muted, ColumnSpan: 2, MinSize: Size{Width: 560}})
		}
	}
	var dlg *walk.Dialog
	var okBtn, cancel *walk.PushButton
	var thumbs *walk.CheckBox
	var ids, chosen []string
	restartExplorer := false
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:         "Zzip — καθαρισμός ιχνών των Windows",
		DefaultButton: &okBtn,
		CancelButton:  &cancel,
		MinSize:       Size{Width: 660},
		Layout:        VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children: []Widget{
			Label{Text: "Ίχνη που κρατούν τα Windows και τα προγράμματα", Font: Font{Family: fontSemibold, PointSize: 12}},
			Label{Text: "Μόνο για τον δικό σου λογαριασμό. Ό,τι είναι ανοιχτό αυτή τη στιγμή παραλείπεται.", TextColor: muted},
			Composite{
				Layout:   Grid{Columns: 2, MarginsZero: true, Spacing: 6},
				Children: rows,
			},
			CheckBox{AssignTo: &thumbs, Alignment: AlignHNearVCenter, Text: "Και οι μικρογραφίες που κρατά ανοιχτές η Εξερεύνηση (κλείνει και ξανανοίγει για λίγο)"},
			Label{Text: "Μέθοδος: " + methodLine() + ". Χωρίς επαναφορά.", TextColor: muted},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &okBtn, Text: "Καθαρισμός", OnClicked: func() {
						ids, chosen = nil, nil
						for i, cb := range checks {
							if cb != nil && cb.Checked() {
								ids = append(ids, cats[i].ID)
								chosen = append(chosen, cats[i].Name+"  ("+traceSummary(cats[i])+")")
							}
						}
						restartExplorer = thumbs.Checked()
						if restartExplorer {
							chosen = append(chosen, "Μικρογραφίες σε χρήση από την Εξερεύνηση (κλείνει και ξανανοίγει)")
						}
						if len(ids) == 0 && !restartExplorer {
							walk.MsgBox(dlg, appName, "Τσέκαρε τουλάχιστον μία κατηγορία.", walk.MsgBoxIconWarning)
							return
						}
						dlg.Accept()
					}},
					PushButton{AssignTo: &cancel, Text: "Άκυρο", OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK || (len(ids) == 0 && !restartExplorer) {
		return
	}
	msg := "Θα σβηστούν ΟΡΙΣΤΙΚΑ, χωρίς επαναφορά:\n\n" + strings.Join(chosen, "\n") +
		"\n\nΜέθοδος: " + methodLine() + ", " + verifyLine() + ".\n\n" + honestNote + "\n\nΣυνέχεια;"
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	if !a.idle() {
		return
	}
	method := core.Method // the box is locked while the job runs
	var picked []core.TraceCategory
	for _, id := range ids {
		for _, c := range cats {
			if c.ID == id {
				picked = append(picked, c)
			}
		}
	}
	a.keepPw = true
	a.run("Καθαρισμός ιχνών…", func(ctx context.Context, prog core.Progress) (string, error) {
		cert := newCert(core.CertTraces, method)
		var res core.TraceResult
		var err error
		if len(ids) > 0 {
			res, err = cleanTraces(ctx, ids, prog)
			for _, id := range ids {
				if id == "recycle" {
					core.RecycleBinChanged(core.RecycleBinDirs())
				}
			}
		}
		if restartExplorer && err == nil {
			r2, err2 := core.RestartExplorerForThumbs(ctx)
			res.Cleaned += r2.Cleaned
			res.DeletedOnly += r2.DeletedOnly
			res.Skipped = append(res.Skipped, r2.Skipped...)
			err = err2
		}
		cancelled := errors.Is(err, context.Canceled)
		if err != nil && !cancelled && res.Cleaned == 0 && len(res.Skipped) == 0 {
			return "", err
		}
		done := countGR(res.Cleaned, "στοιχείο", "στοιχεία")
		var msg string
		switch {
		case cancelled:
			msg = "Σταμάτησε με «Ακύρωση». Καθαρίστηκαν " + done + "."
			if res.Cleaned == 1 {
				msg = "Σταμάτησε με «Ακύρωση». Καθαρίστηκε 1 στοιχείο."
			}
		case res.Cleaned == 1:
			msg = "Καθαρίστηκε 1 στοιχείο (μέθοδος «" + method.Name() + "», " + verifiedLine() + ")."
		default:
			msg = "Καθαρίστηκαν " + done + " (μέθοδος «" + method.Name() + "», " + verifiedLine() + ")."
		}
		if err != nil && !cancelled {
			msg += "\n\nΣταμάτησε: " + err.Error()
		}
		if res.DeletedOnly > 0 {
			msg += fmt.Sprintf("\n\nΔιαγράφηκαν χωρίς αντικατάσταση (συνδεδεμένα, συμπιεσμένα ή αρχεία cloud): %d", res.DeletedOnly)
		}
		if n := len(res.Skipped); n > 0 {
			k := min(n, 10)
			msg += fmt.Sprintf("\n\nΠαραλείφθηκαν %d (σε χρήση, σύνδεσμοι ή χωρίς άδεια):\n%s", n, strings.Join(res.Skipped[:k], "\n"))
			if n > k {
				msg += fmt.Sprintf("\n… και άλλα %d", n-k)
			}
		}
		if !cancelled && err == nil { // per category: what was found and cleaned
			traceCert(cert, picked, restartExplorer, res)
			msg += a.keepCert(cert, false)
		}
		return msg, nil
	})
}

// traceCert fills the certificate of a finished trace cleaning: one line per category
// (CleanTraces counts in total, not per category), and every skipped item.
func traceCert(cert *core.WipeCertificate, picked []core.TraceCategory, thumbs bool, res core.TraceResult) {
	for _, c := range picked {
		var parts []string
		if len(c.Files) > 0 {
			parts = append(parts, countGR(len(c.Files), "αρχείο", "αρχεία"))
		}
		if len(c.Registry) > 0 {
			parts = append(parts, countGR(len(c.Registry), "εγγραφή μητρώου", "εγγραφές μητρώου"))
		}
		reason := ""
		if len(parts) > 0 {
			reason = "βρέθηκαν " + strings.Join(parts, ", ")
		}
		cert.Add(core.CertItem{Name: c.Name, Size: c.Bytes, Result: core.ResDone, Reason: reason})
	}
	if thumbs {
		cert.Add(core.CertItem{Name: "Μικρογραφίες σε χρήση από την Εξερεύνηση", Result: core.ResDone})
	}
	for _, p := range res.Skipped {
		cert.Add(core.CertItem{Name: p, Result: core.ResSkipped, Reason: "σε χρήση, σύνδεσμος ή χωρίς άδεια", IsPath: true})
	}
	cert.Notes = append(cert.Notes, fmt.Sprintf("Καθαρίστηκαν συνολικά %d στοιχεία (αρχεία, εγγραφές μητρώου, πρόχειρο).", res.Cleaned))
	if res.DeletedOnly > 0 {
		cert.Notes = append(cert.Notes, fmt.Sprintf("Από αυτά %d αρχεία διαγράφηκαν χωρίς αντικατάσταση (συνδεδεμένα, συμπιεσμένα ή αρχεία cloud).", res.DeletedOnly))
	}
}

// ---------- Σβήσιμο ολόκληρου δίσκου ----------

const noDiskText = "Δεν βρέθηκε εξωτερικός δίσκος ή στικάκι για σβήσιμο.\n\n" +
	"Από τα Windows σβήνονται ολόκληροι μόνο εξωτερικοί δίσκοι και USB. Ο δίσκος των Windows (και όποιος έχει το Zzip ή το αρχείο σελιδοποίησης) δεν σβήνεται όσο τα Windows δουλεύουν από αυτόν.\n\n" +
	"Για να σβήσεις τον δίσκο του υπολογιστή:\n\n" +
	"• ShredOS ή DBAN: γράψε το σε ένα στικάκι, ξεκίνα τον υπολογιστή από αυτό και διάλεξε τον δίσκο.\n\n" +
	"• Σε SSD: το εργαλείο του κατασκευαστή (π.χ. Samsung Magician, Crucial Storage Executive) με «Secure Erase». Είναι ο πιο σίγουρος τρόπος για SSD.\n\n" +
	"• Πριν δώσεις ή πουλήσεις τον υπολογιστή: Ρυθμίσεις → Αποκατάσταση → Επαναφορά του υπολογιστή → «Κατάργηση όλων» με «Καθαρισμός μονάδας»."

const ssdNote = "Σε SSD και στικάκια η αντικατάσταση δεν φτάνει σε όλα τα κελιά μνήμης (ο ελεγκτής κρατά εφεδρικά κελιά). Για πλήρες σβήσιμο SSD χρησιμοποίησε το «Secure Erase» του κατασκευαστή."

// otherAdminText: the helper was started under a different administrator account
// (exit code 4, its run folder is not valid for that account).
const otherAdminText = "Τα Windows ζήτησαν άλλον λογαριασμό διαχειριστή· το σβήσιμο δίσκου γίνεται μόνο όταν είσαι συνδεδεμένος με λογαριασμό διαχειριστή. Ο δίσκος δεν πειράχτηκε."

func diskGB(d core.Disk) int64 { return (d.Size + 500_000_000) / 1_000_000_000 }

func diskSerial(d core.Disk) string { return strings.TrimSpace(d.Serial) }

func diskLine(d core.Disk) string {
	parts := []string{fmt.Sprintf("Δίσκος %d", d.Number)}
	if m := strings.TrimSpace(d.Model); m != "" {
		parts = append(parts, m)
	}
	parts = append(parts, fmt.Sprintf("%d GB", diskGB(d)))
	if d.Bus != "" {
		parts = append(parts, d.Bus)
	}
	if len(d.Letters) > 0 {
		parts = append(parts, strings.Join(d.Letters, ", "))
	} else {
		parts = append(parts, "χωρίς γράμμα")
	}
	if s := diskSerial(d); s != "" {
		parts = append(parts, "σειριακός "+s)
	} else {
		parts = append(parts, "χωρίς σειριακό")
	}
	return strings.Join(parts, "  ·  ")
}

// diskCode is what the user must type to confirm: the last 4 characters of the
// serial number, or the size in GB when there is no serial.
func diskCode(d core.Disk) string {
	if s := []rune(diskSerial(d)); len(s) > 0 {
		return string(s[max(0, len(s)-4):])
	}
	return strconv.FormatInt(diskGB(d), 10)
}

func diskCodeMatches(d core.Disk, typed string) bool {
	t := strings.TrimSpace(typed)
	if diskSerial(d) == "" {
		t = strings.TrimSpace(strings.TrimSuffix(strings.ToUpper(t), "GB"))
	}
	return t != "" && strings.EqualFold(t, diskCode(d))
}

// wipeDisk lists the disks in the background, then shows the choice.
func (a *app) wipeDisk() {
	if !a.idle() {
		return
	}
	var disks, protected []core.Disk
	a.keepPw = true
	a.runThen("Αναζήτηση δίσκων…", func(ctx context.Context, prog core.Progress) (string, error) {
		all, err := core.ListDisks()
		if err != nil {
			return "", err
		}
		for _, d := range all {
			if d.System {
				protected = append(protected, d)
			} else {
				disks = append(disks, d)
			}
		}
		if len(disks) == 1 {
			return quietPrefix + "Βρέθηκε 1 εξωτερικός δίσκος.", nil
		}
		return quietPrefix + fmt.Sprintf("Βρέθηκαν %d εξωτερικοί δίσκοι.", len(disks)), nil
	}, func() { a.diskDialog(disks, protected) })
}

// protectedText lists the disks that are never wiped, with the reason.
func protectedText(protected []core.Disk) string {
	if len(protected) == 0 {
		return ""
	}
	lines := make([]string, len(protected))
	for i, d := range protected {
		lines[i] = diskLine(d)
		if d.Reason != "" {
			lines[i] += ": " + d.Reason
		}
	}
	return "Προστατεύονται και δεν σβήνονται:\n" + strings.Join(lines, "\n")
}

func (a *app) diskDialog(disks, protected []core.Disk) {
	if len(disks) == 0 {
		msg := noDiskText
		if p := protectedText(protected); p != "" {
			msg += "\n\n" + p
		}
		walk.MsgBox(a.mw, appName, msg, walk.MsgBoxIconInformation)
		return
	}
	muted := gdiColor(cMuted)
	items := make([]string, len(disks))
	for i, d := range disks {
		items[i] = diskLine(d)
	}
	var dlg *walk.Dialog
	var lb *walk.ListBox
	var ask *walk.Label
	var code *walk.LineEdit
	var goBtn, cancel *walk.PushButton
	sel := -1
	update := func() {
		if lb == nil || ask == nil || code == nil || goBtn == nil {
			return
		}
		i := lb.CurrentIndex()
		if i < 0 || i >= len(disks) {
			ask.SetText("Διάλεξε πρώτα έναν δίσκο από τη λίστα.")
			goBtn.SetEnabled(false)
			return
		}
		if diskSerial(disks[i]) != "" {
			ask.SetText("Για επιβεβαίωση γράψε τους 4 τελευταίους χαρακτήρες του σειριακού του:")
		} else {
			ask.SetText("Ο δίσκος δεν έχει σειριακό. Για επιβεβαίωση γράψε το μέγεθός του σε GB:")
		}
		goBtn.SetEnabled(diskCodeMatches(disks[i], code.Text()))
	}
	children := []Widget{
		Label{Text: "Ποιον δίσκο να σβήσω ολόκληρο;", Font: Font{Family: fontSemibold, PointSize: 12}},
		Label{Text: "Εμφανίζονται μόνο εξωτερικοί δίσκοι και USB. Ο δίσκος των Windows δεν εμφανίζεται.", TextColor: muted},
		ListBox{AssignTo: &lb, Model: items, MinSize: Size{Height: 100}, OnCurrentIndexChanged: func() {
			if code != nil {
				code.SetText("")
			}
			update()
		}},
	}
	if p := protectedText(protected); p != "" { // greyed, never selectable
		children = append(children, TextLabel{Text: p, TextColor: muted, MinSize: Size{Width: 600}})
	}
	children = append(children,
		Label{AssignTo: &ask, Text: "Διάλεξε πρώτα έναν δίσκο από τη λίστα."},
		LineEdit{AssignTo: &code, MaxSize: Size{Width: 200}, OnTextChanged: update},
		TextLabel{Text: "Σβήνονται ΟΛΑ: αρχεία, φάκελοι και διαμερίσματα. Δεν υπάρχει επαναφορά. Μέθοδος: " + methodLine() + ", " + verifyLine() + ".", MinSize: Size{Width: 600}},
		TextLabel{Text: ssdNote, TextColor: muted, MinSize: Size{Width: 600}},
		Composite{
			Layout: HBox{MarginsZero: true},
			Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &goBtn, Text: "Σβήσιμο δίσκου…", Enabled: false, OnClicked: func() {
					i := lb.CurrentIndex()
					if i < 0 || i >= len(disks) || !diskCodeMatches(disks[i], code.Text()) {
						return
					}
					sel = i
					dlg.Accept()
				}},
				PushButton{AssignTo: &cancel, Text: "Άκυρο", OnClicked: func() { dlg.Cancel() }},
			},
		},
	)
	_, err := Dialog{Background: bgBrush{Color: gdiColor(uiPage)},
		Font: Font{Family: fontRegular, PointSize: 10}, AssignTo: &dlg,
		Title:        "Zzip — σβήσιμο ολόκληρου δίσκου",
		CancelButton: &cancel,
		MinSize:      Size{Width: 680, Height: 420},
		Layout:       VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 14}, Spacing: 10},
		Children:     children,
	}.Run(a.mw)
	if err != nil || dlg.Result() != walk.DlgCmdOK || sel < 0 {
		return
	}
	d := disks[sel]
	if d.System { // never: protected disks are not in the list
		return
	}
	method := core.Method
	msg := "Τελευταία ερώτηση.\n\nΘα σβηστεί ΟΛΟΚΛΗΡΟΣ ο δίσκος:\n\n" + diskLine(d) +
		"\n\nΌλα τα αρχεία και τα διαμερίσματά του χάνονται για πάντα. Μέθοδος: «" + method.Name() + "», " + verifyLine() +
		". Σε μεγάλο δίσκο κρατά πολλές ώρες. Μην αποσυνδέσεις τον δίσκο όσο σβήνεται.\n\nΘα ζητηθεί άδεια διαχειριστή.\n\nΝα σβηστεί;"
	if walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	if !a.idle() {
		return
	}
	run, err := startWipeDiskElevated(d, method)
	if err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			a.setStatus("Δεν δόθηκε άδεια διαχειριστή· ο δίσκος δεν πειράχτηκε.")
			return
		}
		a.fail(fmt.Errorf("Το σβήσιμο δεν ξεκίνησε: %v", err))
		return
	}
	a.keepPw = true
	a.run(fmt.Sprintf("Σβήσιμο του δίσκου %d…", d.Number), func(ctx context.Context, prog core.Progress) (string, error) {
		cert := newCert(core.CertDisk, method)
		cert.Description = diskLine(d)
		cert.Disk = &core.CertDiskInfo{Model: strings.TrimSpace(d.Model), Serial: diskSerial(d), Size: d.Size, Bus: d.Bus}
		msg, err := a.followDiskWipe(ctx, run, prog)
		if err == nil && strings.HasPrefix(msg, diskDoneMsg) {
			cert.Add(core.CertItem{Name: "Ολόκληρος ο δίσκος (όλοι οι τομείς, μαζί με τον πίνακα διαμερισμάτων)", Size: d.Size, Result: core.ResDone})
			msg += a.keepCert(cert, false)
		}
		return msg, err
	})
}

// diskDoneMsg starts the result of a finished disk wipe.
const diskDoneMsg = "Ο δίσκος σβήστηκε. Είναι πλέον χωρίς διαμέρισμα: για να ξαναχρησιμοποιηθεί, Διαχείριση δίσκων → Νέος απλός τόμος, ή διαμόρφωση."

// followDiskWipe follows the elevated helper once a second until it ends (Poll also
// watches the process). «Ακύρωση» asks the helper to stop and waits for it.
func (a *app) followDiskWipe(ctx context.Context, run *wipeRun, prog core.Progress) (string, error) {
	const (
		doneMsg = diskDoneMsg
		stopMsg = "Σταμάτησε με «Ακύρωση». Ο δίσκος σβήστηκε μόνο εν μέρει και δεν έχει πια διαμέρισμα: σβήσ' τον ξανά ή διαμόρφωσέ τον από τη Διαχείριση δίσκων."
	)
	defer run.Close()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	cancelled := ctx.Done()
	for {
		select {
		case <-cancelled:
			cancelled = nil // ask once, then keep following until the helper stops
			run.Stop()
			a.mw.Synchronize(func() { a.setStatus("Σταματάει… περίμενε να αφήσει τον δίσκο.") })
			continue
		case <-tick.C:
		}
		done, total, state, errMsg, finished := run.Poll()
		if total > 0 {
			prog(done, total)
		}
		if !finished {
			continue
		}
		switch state {
		case "done":
			return doneMsg + " (" + verifiedLine() + ")\n\n" + ssdNote, nil
		case "stopped":
			return stopMsg, nil
		}
		if strings.Contains(errMsg, "άλλος λογαριασμός διαχειριστή") {
			return "", errors.New(otherAdminText)
		}
		if errMsg == "" {
			errMsg = "άγνωστο σφάλμα"
		}
		return "", fmt.Errorf("Το σβήσιμο του δίσκου απέτυχε: %s", errMsg)
	}
}
