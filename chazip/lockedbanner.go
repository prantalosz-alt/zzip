package main

// What Zzip says about a locked file it opens (the banner on «Ξεκλείδωμα»), the marker
// every window showing an unlocked file carries, and the app's version line. Pure
// text, tested in lockedbanner_test.go.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chazip/core"
)

// archiveFormat reads the format version (byte 4 after the "ZZIP" magic) of path.
// ok=false: not a Zzip file (or unreadable).
func archiveFormat(path string) (ver int, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	head := make([]byte, 5)
	if _, err := io.ReadFull(f, head); err != nil {
		return 0, false
	}
	return archiveFormatOf(head)
}

func archiveFormatOf(head []byte) (int, bool) {
	if len(head) < 5 || string(head[:4]) != "ZZIP" {
		return 0, false
	}
	return int(head[4]), true
}

// formatLabel names a format version. v5 is ALWAYS only «Zzip v5»: the same format is
// written with and without a hidden part (and for every lock with «Όλα τα νέα αρχεία
// … σε μορφή κρυφής θυρίδας»), so nothing here may hint which one a file is.
func formatLabel(ver int) string {
	switch ver {
	case 1:
		return T("Zzip v1 (κωδικός)")
	case 2:
		return T("Zzip v2 (κοινόχρηστο, παλιά μορφή)")
	case 3:
		return T("Zzip v3 (κοινόχρηστο)")
	case 4:
		return T("Zzip v4 (κοινόχρηστο, κβαντικό)")
	case 5:
		return "Zzip v5"
	}
	return Tf("Zzip v%d (άγνωστη μορφή)", ver)
}

// fileInfoLabelEL names the format line; it is also what trimInfoPrefix takes off again.
const fileInfoLabelEL = "Πληροφορίες αρχείου"

// formatInfo is the «Πληροφορίες αρχείου» line.
func formatInfo(ver int, recipients int) string {
	s := T(fileInfoLabelEL) + ": " + Tf("μορφή %s", formatLabel(ver))
	switch ver {
	case 1:
		s += " · " + T("ανοίγει με κωδικό · XChaCha20-Poly1305, Argon2id")
	case 3, 4:
		s += " · " + T("ανοίγει με την ταυτότητα του παραλήπτη, υπογεγραμμένο από τον αποστολέα")
		if recipients > 0 {
			s += " · " + Tn(recipients, "%d παραλήπτης", "%d παραλήπτες")
		}
	case 5:
		s += " · " + T("ανοίγει με κωδικό")
	}
	return s
}

// lockedBanner: «🔒 Κλειδωμένο αρχείο Zzip · όνομα · μέγεθος · κλειδώθηκε με Zzip vN · ημερομηνία».
func lockedBanner(name string, size int64, ver int, known bool, mod time.Time) string {
	parts := []string{T("🔒 Κλειδωμένο αρχείο Zzip"), name, sizeGR(size)}
	if known {
		parts = append(parts, Tf("κλειδώθηκε με %s", formatLabel(ver)))
	} else {
		parts = append(parts, T("δεν αναγνωρίζεται ως αρχείο Zzip"))
	}
	if !mod.IsZero() {
		parts = append(parts, mod.Format("02/01/2006 15:04"))
	}
	return strings.Join(parts, " · ")
}

// arcState is the line under the banner.
type arcState int

const (
	arcNone     arcState = iota // nothing chosen
	arcTrying                   // the session is being tried
	arcNeedPw                   // ask for the password
	arcIdentity                 // shared: opens with the identity
	arcUnlocked                 // contents shown
	arcWrongPw                  // the typed password did not open it
)

func arcStateText(s arcState) string {
	switch s {
	case arcTrying:
		return T("Ξεκλειδώνω με τη συνεδρία…")
	case arcNeedPw:
		return T("Βάλε τον κωδικό για να το ξεκλειδώσεις.")
	case arcIdentity:
		return T("Κοινόχρηστο: ξεκλειδώνει με την ταυτότητά σου (καρτέλα «Κοινή χρήση»).")
	case arcUnlocked:
		return T("🔓 Ξεκλειδώθηκε · μόνο για εσένα, μέσα στο Zzip· ξανακλειδώνει όταν κλείσεις το αρχείο ή το Zzip.")
	case arcWrongPw:
		return T("Ο κωδικός δεν το ανοίγει. Βάλε τον κωδικό για να το ξεκλειδώσεις.")
	}
	return ""
}

// unlockedMarkerEL is in the title of every window that shows a file unlocked by Zzip.
// The Greek text is the catalogue key; unlockedMarker() is the marker in the UI language.
const unlockedMarkerEL = "ξεκλείδωτο από το Zzip (κλειδώνει όταν το κλείσεις)"

func unlockedMarker() string { return T(unlockedMarkerEL) }

// unlockedTitle: «🔓 έγγραφο.docx — ξεκλείδωτο από το Zzip (κλειδώνει όταν το κλείσεις)».
func unlockedTitle(name string) string { return "🔓 " + name + " — " + unlockedMarker() }

// hasUnlockedMarker: a window title already carries the marker, in the UI language or in
// Greek (a title another Zzip wrote before the language was switched).
func hasUnlockedMarker(title string) bool {
	return strings.Contains(title, unlockedMarker()) || strings.Contains(title, unlockedMarkerEL)
}

// mainTaglineEL is the tagline after the version in Zzip's window title.
const mainTaglineEL = "κρυπτογραφημένη συμπίεση"

// mainWindowTitle is Zzip's window title, with the version first.
func mainWindowTitle(version string) string {
	return "Zzip " + version + " — " + T(mainTaglineEL)
}

// isZzipMainTitle: the title of a running Zzip's main window, of this or any version
// (2.3 and older had no version in it) and in any of the two languages this copy knows
// (its own and Greek), for the single-instance check.
func isZzipMainTitle(t string) bool {
	if strings.Contains(t, unlockedMarker()) || strings.Contains(t, unlockedMarkerEL) {
		return false
	}
	for _, tag := range []string{T(mainTaglineEL), mainTaglineEL} {
		if t == "Zzip — "+tag || strings.HasPrefix(t, "Zzip ") && strings.HasSuffix(t, " — "+tag) {
			return true
		}
	}
	return false
}

// versionLineGR is the «Επισκόπηση» header line about the app version.
func versionLineGR(version string, in dashInputs) string {
	s := "Zzip " + version
	switch {
	case in.UpdateReady != "":
		return s + " · " + Tf("υπάρχει νέα έκδοση %s (ξεκινά στο επόμενο άνοιγμα)", in.UpdateReady)
	case in.UpdateOK:
		return s + " · " + T("ενημερωμένο")
	case !in.UpdateOn:
		return s + " · " + T("οι αυτόματες ενημερώσεις είναι κλειστές")
	case in.UpdateFailed:
		return s + " · " + T("ο έλεγχος για νέα έκδοση δεν συνδέθηκε")
	}
	return s + " · " + T("ελέγχω για νέα έκδοση…")
}

func human(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	f, i := float64(n), 0
	units := []string{"KB", "MB", "GB", "TB"}
	for f /= u; f >= u && i < len(units)-1; f /= u {
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

func sizeGR(n int64) string { return strings.Replace(human(n), ".", ",", 1) }

// isProgramFile: opening this entry starts a program or a script (asked first, «Όχι»
// by default).
func isProgramFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".exe", ".com", ".scr", ".pif", ".cpl", ".msi", ".msp", ".msix", ".appx", ".appinstaller",
		".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
		".lnk", ".url", ".reg", ".jar", ".dll", ".sys", ".inf", ".application", ".gadget",
		".settingcontent-ms", ".library-ms", ".scf", ".chm", ".xll", ".iso", ".img", ".vhd", ".vhdx",
		// consoles, connections, search/shell handlers and installers that run code
		".msc", ".rdp", ".search-ms", ".searchconnector-ms", ".appref-ms", ".diagcab", ".theme", ".themepack",
		".deskthemepack", ".wsc", ".sct", ".xbap", ".mht", ".mhtml", ".ocx", ".ws", ".vb", ".ps1xml", ".ps2",
		".ps2xml", ".psc1", ".psc2", ".psd1", ".msh", ".msh1", ".msh2", ".mshxml", ".msh1xml", ".msh2xml",
		".shb", ".shs", ".jnlp", ".hlp", ".msixbundle", ".appxbundle", ".wsb", ".website", ".mde", ".ade",
		".adp", ".accde", ".mam", ".ins", ".isp", ".job", ".pcd", ".prf":
		return true
	}
	return false
}

// singleDocument: the name of the only file in an archive ("" if there are more, or none).
func singleDocument(entries []core.Entry) string {
	name := ""
	for _, e := range entries {
		if e.IsDir {
			continue
		}
		if name != "" {
			return ""
		}
		name = e.Name
	}
	return name
}

// recipientNames lists who a shared archive was made for: «εσύ», a contact's name
// (✓ if verified), or «⚠ άγνωστο κλειδί» for a key that is neither.
func recipientNames(recips [][]byte, mine []byte, contacts []core.Contact) []string {
	var out []string
	for _, r := range recips {
		name := Tf("⚠ άγνωστο κλειδί %s", core.ShortTag(r))
		if string(r) == string(mine) {
			name = T("εσύ")
		} else {
			for _, c := range contacts {
				if string(c.Pub) == string(r) {
					name = "«" + c.Name + "»"
					if c.Verified {
						name += " ✓"
					} else {
						name += " " + T("(μη επαληθευμένη)")
					}
					break
				}
			}
		}
		out = append(out, name)
	}
	return out
}

// freeSpaceNote: after a lock that destroyed the originals (asked once per session).
// Its Greek text is the catalogue key: the call site shows T(freeSpaceNote).
const freeSpaceNote = "Τα πρωτότυπα σβήστηκαν οριστικά.\n\nΠαλιότερες εκδόσεις των αρχείων (από προηγούμενες αποθηκεύσεις) μπορεί να υπάρχουν ακόμα στον ελεύθερο χώρο του δίσκου. Καθαρισμός ελεύθερου χώρου τώρα;"

// isImageName: a picture Explorer would make a thumbnail of.
func isImageName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".heif", ".avif",
		".raw", ".cr2", ".nef", ".arw", ".dng", ".jxl", ".ico", ".mp4", ".mov", ".avi", ".mkv", ".wmv", ".m4v":
		return true
	}
	return false
}

func hasImages(files []core.ExtractedFile) bool {
	for _, f := range files {
		if isImageName(f.Path) {
			return true
		}
	}
	return false
}

// deniableAutoNote: after the first «Κρυφή θυρίδα», every new password lock uses the
// same format, so a file with a hidden part no longer stands out among the user's files.
// Its Greek text is the catalogue key: the call site shows T(deniableAutoNote).
const deniableAutoNote = "Από τώρα όλα τα νέα αρχεία με κωδικό γράφονται στην ίδια μορφή (v5), ώστε κανείς να μην ξεχωρίζει ποια έχουν κρυφό μέρος. Κοστίζει περίπου διπλάσιο μέγεθος (τουλάχιστον +256 KB ανά αρχείο). Το αλλάζεις στις «Ρυθμίσεις»."

// bannerOf is the banner card of lockedBanner's parts: the name, then «size ·
// κλειδώθηκε με Zzip vN · date», then the format line.
func bannerOf(name string, size int64, ver int, known bool, mod time.Time, info string) bannerSpec {
	parts := strings.Split(lockedBanner(name, size, ver, known, mod), " · ")
	meta := ""
	if len(parts) > 2 {
		meta = strings.Join(parts[2:], " · ")
	}
	return bannerSpec{Name: name, Meta: meta, Info: trimInfoPrefix(info)}
}

// trimInfoPrefix drops the «Πληροφορίες αρχείου: » that formatInfo puts in front (in the
// UI language, or in Greek), so the banner card shows the format line on its own.
func trimInfoPrefix(info string) string {
	for _, p := range []string{T(fileInfoLabelEL) + ": ", fileInfoLabelEL + ": "} {
		if s, ok := strings.CutPrefix(info, p); ok {
			return s
		}
	}
	return info
}

// withState puts the line under the banner, and its chip, into b.
func (b bannerSpec) withState(s arcState) bannerSpec {
	b.State = strings.TrimSpace(strings.TrimPrefix(arcStateText(s), "🔓"))
	b.Open = s == arcUnlocked
	switch s {
	case arcTrying:
		b.Chip, b.Tone = T("Ξεκλειδώνω…"), toneGrey
	case arcNeedPw:
		b.Chip, b.Tone = T("Κλειδωμένο"), toneWarn
	case arcIdentity:
		b.Chip, b.Tone = T("Κοινόχρηστο"), toneLime
	case arcUnlocked:
		b.Chip, b.Tone = T("Ξεκλειδώθηκε"), toneOK
	case arcWrongPw:
		b.Chip, b.Tone = T("Λάθος κωδικός"), toneDanger
	default:
		b.Chip, b.Tone = T("Κλειδωμένο"), toneGrey
	}
	return b
}
