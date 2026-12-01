package main

// Texts of the browser-fill approval (autofill_windows.go, afapproveui_windows.go),
// shared with the preview tests.

import (
	"strings"
	"time"
)

// afApproveTimeout: no answer within this is «Όχι».
const afApproveTimeout = 60 * time.Second

const (
	afAskWinTitle   = "Zzip — συμπλήρωση κωδικού"
	afAskAlways     = "Πάντα σε αυτό το site"
	afAskOnce       = "Μόνο τώρα"
	afAskNo         = "Όχι"
	afAskNote       = "Το ζήτησε η επέκταση του Zzip στον browser. Αν δεν πάτησες εσύ αυτή τη στιγμή έναν λογαριασμό στο εικονίδιο του Zzip, πάτα «Όχι»."
	afAskAlwaysNote = "«Πάντα»: για αυτόν τον λογαριασμό σε αυτή τη διεύθυνση δεν θα ξαναρωτήσω. Το ακυρώνεις στους Κωδικούς με «Ξέχασε τις εγκρίσεις»."
	pwExactText     = "Μόνο σε αυτή ακριβώς τη διεύθυνση"
	pwForgetText    = "Ξέχασε τις εγκρίσεις"
	pwForgetAllText = "Ξέχασε όλες τις εγκρίσεις"
)

// afAskQuestion is the question itself.
func afAskQuestion(title, host string) string {
	title = strings.TrimSpace(title)
	if title == "" {
		title = T("(χωρίς τίτλο)")
	}
	if r := []rune(title); len(r) > 80 {
		title = string(r[:80]) + "…"
	}
	return Tf("Να συμπληρωθεί ο κωδικός «%s» στο %s;", title, host)
}

// afAskLeft is the countdown line.
func afAskLeft(d time.Duration) string {
	s := int((d + time.Second - 1) / time.Second)
	if s < 0 {
		s = 0
	}
	return Tf("Χωρίς απάντηση σε %d″ σημαίνει «Όχι».", s)
}

// pwApprovalsText: where the browser fills entry without asking.
func pwApprovalsText(hosts []string) string {
	if len(hosts) == 0 {
		return T("Ρωτά την πρώτη φορά σε κάθε site")
	}
	return Tf("Χωρίς ερώτηση σε: %s", strings.Join(hosts, ", "))
}
