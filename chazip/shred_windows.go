package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"chazip/core"

	"github.com/lxn/walk"
)

// shredLabel is the checkbox of «Κλείδωμα» and «Κοινή χρήση»; its text is a catalogue
// key, translated at every use site (T(shredLabel)).
const shredLabel = "Οριστική διαγραφή των αρχικών (αφού ελεγχθεί ότι το .zzip ανοίγει σωστά)"

// syncShred keeps the two checkboxes (Κλείδωμα, Κοινή χρήση) and the setting in step.
func (a *app) syncShred(from *walk.CheckBox) {
	on := from.Checked()
	boolSetting("Shred", on)
	for _, cb := range []*walk.CheckBox{a.cbShred, a.cbShred2} {
		if cb != nil && cb != from && cb.Checked() != on {
			cb.SetChecked(on)
		}
	}
}

// confirmShred asks before anything is destroyed. It returns false to cancel the lock.
func (a *app) confirmShred(files []string) bool {
	if a.cbShred == nil || !a.cbShred.Checked() {
		return true
	}
	list := make([]string, 0, 6)
	for i, f := range files {
		if i == 5 {
			list = append(list, Tn(len(files)-5, "… και άλλο %d", "… και άλλα %d"))
			break
		}
		list = append(list, filepath.Base(f))
	}
	msg := Tf("Μετά το κλείδωμα, τα αρχικά θα διαγραφούν ΟΡΙΣΤΙΚΑ:\n\n%s\n\nΠρώτα το Zzip ξεκλειδώνει ολόκληρο το νέο .zzip και το συγκρίνει byte προς byte με τα αρχικά. Μόνο αν ταιριάζουν όλα, τα αρχικά γράφονται από πάνω (μέθοδος %s, %s) και σβήνονται (χωρίς Κάδο ανακύκλωσης).\n\nΑπό αυτόν τον δίσκο δεν επαναφέρονται. Αν ξεχάσεις τον κωδικό ή χάσεις το κλειδί σου, τα αρχεία χάνονται για πάντα.\n\nΣημείωση: παλιότερα αντίγραφα που κράτησαν μόνα τους τα Windows ή το Office (Επαναφορά Συστήματος, αυτόματη αποθήκευση, ιστορικό αρχείων) δεν βρίσκονται εδώ. Για αυτά: «Βαθύς καθαρισμός» στην καρτέλα «Έλεγχος & διαγραφή» και BitLocker.",
		strings.Join(list, "\n"), methodLine(), verifyLine())
	for _, f := range files {
		if c, ok := insideCloud(f, a.clouds); ok {
			msg += Tf("\n\nΠροσοχή: κάποια αρχικά είναι στο %[1]s. Το %[1]s κρατά παλιές εκδόσεις και κάδο στο web: σβήσ' τα κι από εκεί.", c.Name)
			break
		}
	}
	msg += "\n\n" + T("Συνέχεια;")
	return walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) == walk.DlgCmdYes
}

// shredAfter verifies the new archive and destroys the originals; it returns text for the
// final message. Called on the worker goroutine.
func (a *app) shredAfter(ctx context.Context, archive, password string, files []string, prog core.Progress) string {
	a.mw.Synchronize(func() {
		a.setStatus(T("Έλεγχος του .zzip και οριστική διαγραφή των αρχικών…"))
	})
	res, err := core.ShredVerified(ctx, archive, password, files, prog)
	gone := len(res.Shredded) + len(res.DeletedOnly)
	if err != nil {
		if errors.Is(err, core.ErrNotVerified) {
			return "\n\n⚠ " + errText(err) + "."
		}
		return Tf("\n\n⚠ Η διαγραφή σταμάτησε (%s). %s", errText(err),
			Tn(gone, "Σβήστηκε οριστικά %d αρχείο· τα υπόλοιπα έμειναν όπως ήταν.",
				"Σβήστηκαν οριστικά %d αρχεία· τα υπόλοιπα έμειναν όπως ήταν."))
	}
	msg := "\n\n" + Tn(len(res.Shredded), "Τα αρχικά διαγράφηκαν οριστικά (%d αρχείο).", "Τα αρχικά διαγράφηκαν οριστικά (%d αρχεία).")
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
			more = "\n" + Tn(len(l)-n, "… και άλλο %d", "… και άλλα %d")
		}
		msg += fmt.Sprintf("\n\n%s (%d):\n%s%s", title, len(l), strings.Join(names, "\n"), more)
	}
	list(T("⚠ ΔΕΝ σβήστηκαν, είναι ανοιχτά σε άλλο πρόγραμμα. Κλείσ' τα και ξανακλείδωσέ τα"), res.Failed)
	list(T("⚠ ΔΕΝ σβήστηκαν, άλλαξαν μετά το κλείδωμα (το .zzip έχει την παλιά μορφή τους)"), res.Changed)
	list(T("Σβήστηκαν, αλλά χωρίς αντικατάσταση (συμπιεσμένα, cloud ή με δεύτερο όνομα στον δίσκο)"), res.DeletedOnly)
	msg += deepCleanHint(files, a.clouds)
	return msg
}
