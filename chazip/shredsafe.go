package main

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Paths that reach «Οριστική διαγραφή» from outside (Explorer's right-click, another
// Zzip process) are shown and checked as raw text first.

// displayPath makes a path safe to show in a question: control characters (C0, DEL,
// C1) and the bidirectional marks and overrides that could make a name read
// differently (U+061C, U+200E/F, U+202A–U+202E, U+2066–U+2069) are written out as
// "[U+XXXX]"; invalid UTF-8 as "[?]". Everything else is kept, so the path stays whole.
func displayPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); {
		r, n := utf8.DecodeRuneInString(p[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			b.WriteString("[?]")
		case unsafeRune(r):
			fmt.Fprintf(&b, "[U+%04X]", r)
		default:
			b.WriteString(p[i : i+n])
		}
		i += n
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7F, r >= 0x80 && r <= 0x9F:
		return true
	case r == 0x061C, r == 0x200E, r == 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// msgNotLocal is the refusal for anything that is not a file on a local disk. It is a
// catalogue key: rawPathRefusal returns it translated.
const msgNotLocal = "Σβήνονται μόνο αρχεία σε τοπικό δίσκο ή στικάκι (όχι σε δίκτυο ή συσκευή)."

// rawPathRefusal checks the TEXT of a path before anything touches the file system
// (an Lstat or open of "\\server\share\x" already connects to the server): only a full
// path on a drive letter ("C:\…") passes; network (UNC), device ("\\.\", "\\?\",
// "\??\"), rooted or relative paths and named streams ("file:stream") are refused.
// "" = may go on to the drive check.
func rawPathRefusal(p string) string {
	if len(p) < 3 || strings.ContainsRune(p, 0) {
		return T(msgNotLocal)
	}
	if p[0] == '\\' || p[0] == '/' {
		return T(msgNotLocal) // UNC, \\?\, \\.\, \??\ and rooted paths
	}
	c := p[0] | 0x20
	if c < 'a' || c > 'z' || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return T(msgNotLocal)
	}
	if strings.ContainsRune(p[2:], ':') {
		return T(msgNotLocal) // a named stream or a device name
	}
	return ""
}

// ---- the lock confirmation (askLockFiles) ----

func lockAskTitle(n int) string {
	return Tn(n, "Θα κλειδωθεί %d αρχείο με αυτόν τον κωδικό", "Θα κλειδωθούν %d αρχεία με αυτόν τον κωδικό")
}

func lockAskChip(del bool) string {
	if del {
		return T("Σβήνονται τα πρωτότυπα")
	}
	return T("Μένουν τα πρωτότυπα")
}

// lockAskItems: the full path of each file, safe to show (displayPath).
func lockAskItems(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = displayPath(p)
	}
	return out
}

// lockAskDetails: what the user must know before locking (cloud copies, shredding).
func lockAskDetails(inCloud int, del bool) string {
	var b strings.Builder
	b.WriteString(T("Κάθε αρχείο κλειδώνεται δίπλα του ως «όνομα.zzip». Χωρίς τον κωδικό δεν ανοίγει ποτέ ξανά."))
	if inCloud > 0 {
		b.WriteString("\n\n" + Tf("ΠΡΟΣΟΧΗ: %s σε φάκελο cloud. Τα ξεκλείδωτα έχουν ΗΔΗ ανέβει· μετά το κλείδωμα άδειασε τον κάδο και το ιστορικό εκδόσεων στη σελίδα του cloud. Εκεί τα κλειδωμένα παίρνουν ουδέτερο όνομα (zzip-…), για να μη φαίνεται το όνομα του εγγράφου.",
			Tn(inCloud, "%d αρχείο είναι", "%d αρχεία είναι")))
	}
	if del {
		b.WriteString("\n\n" + T("Τα ξεκλείδωτα πρωτότυπα θα ΣΒΗΣΤΟΥΝ αφού επαληθευτεί κάθε κλείδωμα."))
	} else {
		b.WriteString("\n\n" + T("Τα ξεκλείδωτα πρωτότυπα μένουν όπως είναι."))
	}
	return b.String()
}
