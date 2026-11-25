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
			list = append(list, fmt.Sprintf("… και άλλα %d", len(files)-5))
			break
		}
		list = append(list, filepath.Base(f))
	}
	msg := "Μετά το κλείδωμα, τα αρχικά θα διαγραφούν ΟΡΙΣΤΙΚΑ:\n\n" + strings.Join(list, "\n") +
		"\n\nΠρώτα το Zzip ξεκλειδώνει ολόκληρο το νέο .zzip και το συγκρίνει byte προς byte με τα αρχικά. " +
		"Μόνο αν ταιριάζουν όλα, τα αρχικά γράφονται από πάνω (μέθοδος " + methodLine() + ", " + verifyLine() + ") και σβήνονται (χωρίς Κάδο ανακύκλωσης).\n\n" +
		"Από αυτόν τον δίσκο δεν επαναφέρονται. Αν ξεχάσεις τον κωδικό ή χάσεις το κλειδί σου, τα αρχεία χάνονται για πάντα.\n\n" +
		"Σημείωση: παλιότερα αντίγραφα που κράτησαν μόνα τους τα Windows ή το Office (Επαναφορά Συστήματος, αυτόματη αποθήκευση, ιστορικό αρχείων) δεν βρίσκονται εδώ. " +
		"Για αυτά: «Βαθύς καθαρισμός» στην καρτέλα «Έλεγχος & διαγραφή» και BitLocker."
	for _, f := range files {
		if c, ok := insideCloud(f, a.clouds); ok {
			msg += "\n\nΠροσοχή: κάποια αρχικά είναι στο " + c.Name + ". Το " + c.Name + " κρατά παλιές εκδόσεις και κάδο στο web: σβήσ' τα κι από εκεί."
			break
		}
	}
	msg += "\n\nΣυνέχεια;"
	return walk.MsgBox(a.mw, appName, msg, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) == walk.DlgCmdYes
}

// shredAfter verifies the new archive and destroys the originals; it returns text for the
// final message. Called on the worker goroutine.
func (a *app) shredAfter(ctx context.Context, archive, password string, files []string, prog core.Progress) string {
	a.mw.Synchronize(func() {
		a.setStatus("Έλεγχος του .zzip και οριστική διαγραφή των αρχικών…")
	})
	res, err := core.ShredVerified(ctx, archive, password, files, prog)
	gone := len(res.Shredded) + len(res.DeletedOnly)
	if err != nil {
		if errors.Is(err, core.ErrNotVerified) {
			return "\n\n⚠ " + err.Error() + "."
		}
		return fmt.Sprintf("\n\n⚠ Η διαγραφή σταμάτησε (%v). Σβήστηκαν οριστικά %d αρχεία· τα υπόλοιπα έμειναν όπως ήταν.", err, gone)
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
	list("⚠ ΔΕΝ σβήστηκαν, είναι ανοιχτά σε άλλο πρόγραμμα. Κλείσ' τα και ξανακλείδωσέ τα", res.Failed)
	list("⚠ ΔΕΝ σβήστηκαν, άλλαξαν μετά το κλείδωμα (το .zzip έχει την παλιά μορφή τους)", res.Changed)
	list("Σβήστηκαν, αλλά χωρίς αντικατάσταση (συμπιεσμένα, cloud ή με δεύτερο όνομα στον δίσκο)", res.DeletedOnly)
	msg += deepCleanHint(files, a.clouds)
	return msg
}
