package core

// Protection scores of the «Επισκόπηση»: «Προστασία εγγράφων», «Προστασία δίσκου» and
// «Προστασία browser». Each is a list of checks; a check that cannot be read
// («άγνωστο») is shown but never lowers a score. Pure Go: the Windows side fills the
// inputs (main package, dash files) and core/bitlocker_windows.go reads the drive.

import (
	"context"
	"math"
	"path/filepath"
	"strings"
	"time"
)

// CheckState is the chip of a check.
type CheckState int

const (
	CheckUnknown CheckState = iota // «άγνωστο»: not counted
	CheckOK                        // ✓
	CheckWarn                      // ⚠
	CheckBad                       // ✕
)

// Check is one line of a score card. Credit is 0…1 of Weight (ignored when unknown).
type Check struct {
	ID, Title, Sub string
	State          CheckState
	Weight, Credit float64
	Fix            string // what «Διόρθωσε» does ("" = nothing to do)
}

// ScoreChecks: the weighted share of credit, 0…100; known=false if every check is
// unknown (then the score means nothing and is not shown or counted).
func ScoreChecks(cs []Check) (score int, known bool) {
	var got, all float64
	for _, c := range cs {
		if c.State == CheckUnknown || c.Weight <= 0 {
			continue
		}
		got += c.Weight * math.Max(0, math.Min(1, c.Credit))
		all += c.Weight
	}
	if all == 0 {
		return 0, false
	}
	return int(math.Round(100 * got / all)), true
}

// FixedCheck returns cs with check id fully fixed (for «+N μονάδες»).
func FixedCheck(cs []Check, id string) []Check {
	out := append([]Check(nil), cs...)
	for i := range out {
		if out[i].ID == id && out[i].State != CheckUnknown {
			out[i].State, out[i].Credit = CheckOK, 1
		}
	}
	return out
}

// ---- the overall score ----

// Part is one score of the overall: its weight and value.
type Part struct {
	ID     string
	Weight float64
	Score  int
	Known  bool
}

// The weights of the overall score («Πώς υπολογίζεται»).
const (
	WeightBase    = 40 // the settings of Zzip («Προστασία» list, κιτ ανάκτησης)
	WeightDocs    = 25
	WeightDisk    = 20
	WeightBrowser = 15
)

// Overall combines the known parts by weight (100 if none is known).
func Overall(ps []Part) int {
	var got, all float64
	for _, p := range ps {
		if !p.Known || p.Weight <= 0 {
			continue
		}
		got += p.Weight * float64(max(0, min(100, p.Score)))
		all += p.Weight
	}
	if all == 0 {
		return 100
	}
	return int(math.Round(got / all))
}

// Tri is a yes/no that may be unknown.
type Tri int8

const (
	TriUnknown Tri = iota
	TriYes
	TriNo
)

// TriOf: a known bool.
func TriOf(b bool) Tri {
	if b {
		return TriYes
	}
	return TriNo
}

// ---- «Προστασία εγγράφων» ----

// DocType is one of the four document kinds of the card.
type DocType int

const (
	DocPDF DocType = iota
	DocWord
	DocExcel
	DocText
	DocTypes
)

// DocTypeNames: the row labels.
var DocTypeNames = [DocTypes]string{"PDF", "Word", "Excel", "Κείμενα"}

var docTypeExt = map[string]DocType{
	".pdf": DocPDF,
	".doc": DocWord, ".docx": DocWord, ".docm": DocWord, ".rtf": DocWord, ".odt": DocWord,
	".xls": DocExcel, ".xlsx": DocExcel, ".xlsm": DocExcel, ".csv": DocExcel, ".ods": DocExcel,
	".txt": DocText, ".md": DocText,
}

// DocTypeOf: the kind of a plain file name ("report.pdf").
func DocTypeOf(name string) (DocType, bool) {
	t, ok := docTypeExt[strings.ToLower(filepath.Ext(name))]
	return t, ok
}

// DocTypeOfLocked: the kind inside a .zzip named after its document ("report.pdf.zzip").
// Neutral names (cloud folders: "zzip-….zzip") have no kind.
func DocTypeOfLocked(name string) (DocType, bool) {
	l := strings.ToLower(name)
	if !strings.HasSuffix(l, ".zzip") {
		return 0, false
	}
	return DocTypeOf(strings.TrimSuffix(l, ".zzip"))
}

// DocPlace: where the last «Έλεγχος» found a plaintext document (a category, never a path).
type DocPlace int

const (
	PlaceDocuments DocPlace = iota
	PlaceDesktop
	PlaceDownloads
	PlaceCloud
	PlaceOther
	DocPlaces
)

// DocPlaceNames: as shown («Λήψεις 7 · Επιφάνεια 5»).
var DocPlaceNames = [DocPlaces]string{"Έγγραφα", "Επιφάνεια", "Λήψεις", "Cloud", "Άλλοι φάκελοι"}

// DocPlaceOf classifies path: a cloud folder first (it is uploaded), then the profile's
// Documents / Desktop / Downloads, else other. Case-insensitive, Windows or / paths.
func DocPlaceOf(path, home string, cloudRoots []string) DocPlace {
	norm := func(p string) string {
		return strings.TrimRight(strings.ToLower(strings.ReplaceAll(p, `\`, "/")), "/")
	}
	p := norm(path)
	under := func(root string) bool {
		r := norm(root)
		return r != "" && strings.HasPrefix(p, r+"/")
	}
	for _, c := range cloudRoots {
		if under(c) {
			return PlaceCloud
		}
	}
	if home != "" {
		for _, x := range []struct {
			dir string
			pl  DocPlace
		}{{"Documents", PlaceDocuments}, {"Desktop", PlaceDesktop}, {"Downloads", PlaceDownloads}} {
			if under(home + "/" + x.dir) {
				return x.pl
			}
		}
	}
	return PlaceOther
}

// DocCounts: locked documents per kind (in .zzip, locked folders, the cloud folder) and
// the plaintext ones the last scan found, per kind and place.
type DocCounts struct {
	Locked   [DocTypes]int
	Unlocked [DocTypes][DocPlaces]int
}

// UnlockedOf: plaintext documents of kind t, all places.
func (c DocCounts) UnlockedOf(t DocType) int {
	n := 0
	for _, v := range c.Unlocked[t] {
		n += v
	}
	return n
}

// DocInputs: what the documents card is computed from.
type DocInputs struct {
	Now             time.Time
	Scanned         bool      // a «Έλεγχος» result exists (this run or remembered)
	Scanning        bool      // one runs now
	ScanAt          time.Time // when the result is from
	Counts          DocCounts
	SessionUnlocked int  // files unlocked onto the disk right now (session)
	OfficeLeftovers int  // AutoRecover / unsaved copies of Office; -1 unknown
	FreeSpaceRisk   Tri  // a lock deleted plaintext since the last free-space wipe
	FreeSpaceSSD    bool // the system disk is an SSD (the wipe cannot reach every cell)
}

// Doc check weights.
const (
	wDocType    = 20 // PDF, Word, Excel each
	wDocText    = 10
	wDocSession = 10
	wDocOffice  = 8
	wDocFree    = 7
	wDocScanAge = 10
)

// DocTypeCheckID is the check of a kind ("doc:pdf"…).
func DocTypeCheckID(t DocType) string {
	return "doc:" + [DocTypes]string{"pdf", "word", "excel", "text"}[t]
}

// ScanAgeDays: whole days since the scan (−1 never).
func (in DocInputs) ScanAgeDays() int {
	if !in.Scanned || in.ScanAt.IsZero() {
		return -1
	}
	d := int(in.Now.Sub(in.ScanAt) / (24 * time.Hour))
	return max(0, d)
}

// DocChecks: one check per kind, then the session, Office copies, free space and the
// age of the scan.
func DocChecks(in DocInputs) []Check {
	var cs []Check
	for t := DocType(0); t < DocTypes; t++ {
		w := float64(wDocType)
		if t == DocText {
			w = wDocText
		}
		c := Check{ID: DocTypeCheckID(t), Title: DocTypeNames[t], Weight: w, Fix: "lock:" + DocTypeNames[t]}
		locked, open := in.Counts.Locked[t], in.Counts.UnlockedOf(t)
		switch {
		case !in.Scanned:
			c.State, c.Sub, c.Fix = CheckUnknown, "δεν έχει γίνει έλεγχος", "scan"
		case open == 0 && locked == 0:
			c.State, c.Sub, c.Fix = CheckUnknown, "δεν βρέθηκαν", ""
		case open == 0:
			c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "όλα κλειδωμένα", ""
		default:
			ratio := float64(locked) / float64(locked+open)
			c.Credit = 0.85 * ratio // never full while one is open
			c.State = CheckWarn
			if ratio < 0.5 || open > 20 {
				c.State = CheckBad
			}
			c.Sub = plural(open, "ξεκλείδωτο", "ξεκλείδωτα")
		}
		cs = append(cs, c)
	}

	c := Check{ID: "doc:session", Title: "Ξεκλείδωτα αυτή τη στιγμή", Weight: wDocSession, Fix: "relock"}
	if in.SessionUnlocked == 0 {
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κανένα αρχείο ξεκλείδωτο στον δίσκο", ""
	} else {
		c.State, c.Credit = CheckWarn, 0.5
		c.Sub = plural(in.SessionUnlocked, "αρχείο ξεκλείδωτο", "αρχεία ξεκλείδωτα") + " από τη συνεδρία"
	}
	cs = append(cs, c)

	c = Check{ID: "doc:office", Title: "Αντίγραφα του Office", Weight: wDocOffice, Fix: "deepclean"}
	switch {
	case in.OfficeLeftovers < 0:
		c.State, c.Sub, c.Fix = CheckUnknown, "δεν ελέγχθηκαν ακόμα", ""
	case in.OfficeLeftovers == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κανένα αυτόματο ή προσωρινό αντίγραφο", ""
	default:
		c.State, c.Credit = CheckWarn, 0.3
		c.Sub = plural(in.OfficeLeftovers, "αυτόματο/προσωρινό αντίγραφο", "αυτόματα/προσωρινά αντίγραφα") + " (AutoRecover)"
	}
	cs = append(cs, c)

	c = Check{ID: "doc:free", Title: "Παλιές εκδόσεις στον ελεύθερο χώρο", Weight: wDocFree, Fix: "freespace"}
	switch in.FreeSpaceRisk {
	case TriUnknown:
		c.State, c.Sub, c.Fix = CheckUnknown, "άγνωστο", ""
	case TriNo:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κανένα κλείδωμα με διαγραφή μετά τον τελευταίο καθαρισμό", ""
	default:
		c.State, c.Credit = CheckWarn, 0.4
		c.Sub = "κλειδώματα με διαγραφή μετά τον τελευταίο καθαρισμό ελεύθερου χώρου"
		if in.FreeSpaceSSD {
			c.Sub += " · σε SSD μετρά περισσότερο το BitLocker"
		}
	}
	cs = append(cs, c)

	c = Check{ID: "doc:scan", Title: "Τελευταίος έλεγχος", Weight: wDocScanAge, Fix: "scan"}
	switch d := in.ScanAgeDays(); {
	case in.Scanning:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "γίνεται έλεγχος τώρα…", ""
		if d < 0 {
			c.State = CheckUnknown
		}
	case d < 0:
		c.State, c.Credit, c.Sub = CheckBad, 0, "δεν έχει γίνει ακόμα · ο βαθμός είναι εκτίμηση"
	case d <= 7:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, ScanAgeGR(d), ""
	case d <= 30:
		c.State, c.Credit, c.Sub = CheckWarn, 0.5, ScanAgeGR(d)+" · λιγότερο βέβαιος βαθμός"
	default:
		c.State, c.Credit, c.Sub = CheckBad, 0.2, ScanAgeGR(d)+" · ο βαθμός είναι εκτίμηση"
	}
	cs = append(cs, c)
	return cs
}

// ScanAgeGR: «ο τελευταίος έλεγχος έγινε πριν 12 ημέρες».
func ScanAgeGR(days int) string {
	switch {
	case days <= 0:
		return "ο τελευταίος έλεγχος έγινε σήμερα"
	case days == 1:
		return "ο τελευταίος έλεγχος έγινε χθες"
	}
	return "ο τελευταίος έλεγχος έγινε πριν " + itoa(days) + " ημέρες"
}

// ---- «Προστασία δίσκου» ----

// BitLockerState is what the shell reports for a volume (System.Volume.BitLockerProtection).
type BitLockerState int

const (
	BLUnknown    BitLockerState = iota // not readable, or a value not documented
	BLOn                               // 1: encrypted, protection on
	BLOff                              // 2: not encrypted
	BLEncrypting                       // 3: encryption in progress or paused
	BLDecrypting                       // 4: decryption in progress or paused
	BLSuspended                        // 5: encrypted, protection suspended (the key is in the clear)
	BLLocked                           // 6: encrypted and locked
	BLWaiting                          // 8: «waiting for activation» (Device Encryption, key not yet protected)
)

// BitLockerFromShell maps the value of System.Volume.BitLockerProtection (ok=false: the
// property is missing, e.g. a volume or edition without BitLocker support).
func BitLockerFromShell(v int, ok bool) BitLockerState {
	if !ok {
		return BLUnknown
	}
	switch v {
	case 1:
		return BLOn
	case 2:
		return BLOff
	case 3:
		return BLEncrypting
	case 4:
		return BLDecrypting
	case 5:
		return BLSuspended
	case 6:
		return BLLocked
	case 8:
		return BLWaiting
	}
	return BLUnknown
}

// Encrypted: the data on the disk is protected at rest now.
func (s BitLockerState) Encrypted() bool { return s == BLOn || s == BLLocked }

// DriveInputs: one fixed drive.
type DriveInputs struct {
	Letter          string // "C:"
	System          bool
	BitLocker       BitLockerState
	SSD             Tri
	RestorePoints   Tri   // system protection / shadow copies on (old versions kept)
	Hiberfil        Tri   // hiberfil.sys present
	PagefileCleared Tri   // ClearPageFileAtShutdown = 1
	ThumbBytes      int64 // Explorer thumbnail cache; −1 unknown / not this drive
	BinItems        int   // Recycle Bin items on this drive; −1 unknown
	Indexing        Tri   // Windows Search indexes the document folders; unknown on other drives
	LastFreeWipe    time.Time
	LastDelete      time.Time // the last lock that deleted plaintext on this drive
	Leftovers       int       // leftovers of locked files (last scan); −1 unknown
	Now             time.Time
}

// Disk check weights: BitLocker is the biggest.
const (
	wBitLocker = 40
	wSSD       = 6
	wLeftovers = 10
	wFreeWipe  = 10
	wBin       = 8
	wRestore   = 6
	wHiber     = 5
	wPagefile  = 5
	wThumbs    = 5
	wIndex     = 5
)

// ThumbWarnBytes: a thumbnail cache bigger than this holds pictures of real files.
const ThumbWarnBytes = 64 << 20

// DiskChecks: the checks of one drive.
func DiskChecks(d DriveInputs) []Check {
	enc := d.BitLocker.Encrypted()
	encNote := "κρυπτογραφημένο από το BitLocker"
	var cs []Check

	c := Check{ID: "bitlocker", Title: "BitLocker / Κρυπτογράφηση συσκευής", Weight: wBitLocker, Fix: "bitlocker"}
	switch d.BitLocker {
	case BLOn:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "ενεργό · ο δίσκος είναι κρυπτογραφημένος", ""
	case BLLocked:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "ενεργό · κλειδωμένος δίσκος", ""
	case BLEncrypting:
		c.State, c.Credit, c.Sub = CheckWarn, 0.6, "κρυπτογραφείται τώρα (ή σε παύση)"
	case BLSuspended:
		c.State, c.Credit, c.Sub = CheckWarn, 0.3, "σε αναστολή · το κλειδί είναι ακάλυπτο στον δίσκο"
	case BLWaiting:
		c.State, c.Credit, c.Sub = CheckWarn, 0.2, "αναμονή ενεργοποίησης · το κλειδί δεν προστατεύεται ακόμα"
	case BLDecrypting:
		c.State, c.Credit, c.Sub = CheckWarn, 0.2, "αποκρυπτογραφείται"
	case BLOff:
		c.State, c.Credit, c.Sub = CheckBad, 0, "ανενεργό · όποιος πάρει τον δίσκο διαβάζει ό,τι δεν είναι κλειδωμένο"
	default:
		c.State, c.Sub, c.Fix = CheckUnknown, BitLockerUnknownNote, ""
	}
	cs = append(cs, c)

	c = Check{ID: "ssd", Title: "Τύπος δίσκου", Weight: wSSD, Fix: "bitlocker"}
	switch {
	case d.SSD == TriUnknown:
		c.State, c.Sub, c.Fix = CheckUnknown, "άγνωστο", ""
	case d.SSD == TriNo:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "σκληρός δίσκος (HDD) · η οριστική διαγραφή φτάνει στα δεδομένα", ""
	case enc:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "SSD · προστατεύεται από το BitLocker", ""
	default:
		c.State, c.Credit, c.Sub = CheckWarn, 0.4, "SSD · η οριστική διαγραφή δεν είναι εγγυημένη, μετρά περισσότερο το BitLocker"
	}
	cs = append(cs, c)

	c = Check{ID: "leftovers", Title: "Υπολείμματα κλειδωμένων αρχείων", Weight: wLeftovers, Fix: "leftovers"}
	switch {
	case d.Leftovers < 0:
		c.State, c.Sub = CheckUnknown, "δεν έχει γίνει αναζήτηση"
	case d.Leftovers == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κανένα στην τελευταία αναζήτηση", ""
	default:
		c.State, c.Credit = CheckWarn, 0.3
		c.Sub = plural(d.Leftovers, "υπόλειμμα", "υπολείμματα") + " (αντίγραφα, κάδος, «Πρόσφατα»)"
	}
	cs = append(cs, c)

	c = Check{ID: "freewipe", Title: "Καθαρισμός ελεύθερου χώρου", Weight: wFreeWipe, Fix: "freespace"}
	last := "ποτέ"
	if !d.LastFreeWipe.IsZero() {
		last = dayAgoGR(d.LastFreeWipe, d.Now)
	}
	switch {
	case enc:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "τελευταίος: "+last+" · ο ελεύθερος χώρος είναι "+encNote, ""
	case d.LastDelete.IsZero():
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "τελευταίος: "+last+" · καμία διαγραφή από τότε", ""
		if d.LastFreeWipe.IsZero() {
			c.Sub = "δεν χρειάστηκε · καμία καταγεγραμμένη διαγραφή"
		}
	case !d.LastFreeWipe.IsZero() && !d.LastFreeWipe.Before(d.LastDelete):
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "τελευταίος: "+last+" · μετά την τελευταία διαγραφή", ""
	default:
		c.State, c.Credit = CheckWarn, 0.3
		c.Sub = "τελευταίος: " + last + " · μετά διαγράφηκαν πρωτότυπα"
	}
	cs = append(cs, c)

	c = Check{ID: "bin", Title: "Κάδος ανακύκλωσης", Weight: wBin, Fix: "recyclebin"}
	switch {
	case d.BinItems < 0:
		c.State, c.Sub, c.Fix = CheckUnknown, "άγνωστο", ""
	case d.BinItems == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "άδειος", ""
	default:
		c.State, c.Credit = CheckWarn, 0.4
		c.Sub = plural(d.BinItems, "αρχείο", "αρχεία") + " που ανακτώνται εύκολα"
	}
	cs = append(cs, c)

	risky := func(id, title string, w float64, t Tri, yes, no, fix string, credit float64) Check {
		c := Check{ID: id, Title: title, Weight: w, Fix: fix}
		switch {
		case t == TriUnknown:
			c.State, c.Sub, c.Fix = CheckUnknown, "άγνωστο", ""
		case t == TriNo:
			c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, no, ""
		case enc:
			c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, yes+" · "+encNote, ""
		default:
			c.State, c.Credit, c.Sub = CheckWarn, credit, yes
		}
		return c
	}
	cs = append(cs, risky("restore", "Σημεία επαναφοράς / σκιώδη αντίγραφα", wRestore, d.RestorePoints,
		"ενεργά · κρατούν παλιές εκδόσεις αρχείων", "ανενεργά", "deepclean", 0.5))
	cs = append(cs, risky("hiber", "Αρχείο αδρανοποίησης", wHiber, d.Hiberfil,
		"υπάρχει · κρατά τη μνήμη (και ανοιχτά έγγραφα) στον δίσκο", "δεν υπάρχει", "traces", 0.5))
	pf := d.PagefileCleared
	switch pf { // the risk is a pagefile NOT cleared
	case TriYes:
		pf = TriNo
	case TriNo:
		pf = TriYes
	}
	if !d.System {
		pf = TriUnknown
	}
	cs = append(cs, risky("pagefile", "Καθαρισμός pagefile στο κλείσιμο", wPagefile, pf,
		"ανενεργός · κομμάτια της μνήμης μένουν στο pagefile.sys", "ενεργός", "traces", 0.5))
	th := TriUnknown
	if d.ThumbBytes >= 0 {
		th = TriOf(d.ThumbBytes > ThumbWarnBytes)
	}
	thSub := "μικρό"
	if d.ThumbBytes > ThumbWarnBytes {
		thSub = sizeMB(d.ThumbBytes) + " μικρογραφίες εικόνων και εγγράφων"
	}
	cs = append(cs, risky("thumbs", "Μικρογραφίες της Εξερεύνησης", wThumbs, th, thSub, "μικρή ("+sizeMB(max(0, d.ThumbBytes))+")", "traces", 0.5))
	cs = append(cs, risky("index", "Ευρετήριο αναζήτησης των Windows", wIndex, d.Indexing,
		"ενεργό · κρατά κείμενο των εγγράφων σου", "ανενεργό", "indexing", 0.5))
	return cs
}

// BitLockerUnknownNote: the line of the BitLocker check when Windows does not report it
// (the shell property is missing on this edition or volume, or has a value not known).
const BitLockerUnknownNote = "BitLocker: άγνωστο — έλεγξε στις Ρυθμίσεις"

// DiskScoreCapBitLockerUnknown: the most a drive scores while its BitLocker state is
// unknown. An unknown check is not counted (ScoreChecks), so without this cap a drive
// with BitLocker OFF, but not reported, would score as if its biggest check (40 of
// 100) did not exist and could look great while nothing on it is encrypted. 70 keeps
// such a drive out of the "good" range until BitLocker is known; the other checks
// are scored as for an unencrypted drive (enc is false), which is the safe side.
const DiskScoreCapBitLockerUnknown = 70

// DriveScore: one drive's score from its checks cs, capped while BitLocker is unknown.
func DriveScore(d DriveInputs, cs []Check) (int, bool) {
	s, ok := ScoreChecks(cs)
	if ok && d.BitLocker == BLUnknown {
		s = min(s, DiskScoreCapBitLockerUnknown)
	}
	return s, ok
}

// DiskScore: the drives' scores, the system drive counting twice.
func DiskScore(ds []DriveInputs) (int, bool) { return DiskScoreFixing(ds, "", "") }

// DiskScoreFixing: DiskScore with check id of drive letter fully fixed.
func DiskScoreFixing(ds []DriveInputs, letter, id string) (int, bool) {
	var got, all float64
	for _, d := range ds {
		cs := DiskChecks(d)
		if d.Letter == letter {
			cs = FixedCheck(cs, id)
		}
		s, ok := DriveScore(d, cs)
		if !ok {
			continue
		}
		w := 1.0
		if d.System {
			w = 2
		}
		got += w * float64(s)
		all += w
	}
	if all == 0 {
		return 0, false
	}
	return int(math.Round(got / all)), true
}

// ---- «Προστασία browser» ----

// Sync of the normal profile.
const (
	SyncUnknown = -1
	SyncOff     = 0
	SyncSignin  = 1 // an account is signed in (data may sync)
	SyncOn      = 2 // «sync.has_setup_completed»
)

// BrowserInputs: one installed Chromium browser.
type BrowserInputs struct {
	ID, Name          string
	VaultSetup        bool
	Migrated          bool // a verified move into the locked profile
	NormalHasData     Tri  // the normal profile still holds passwords / history / cookies
	Sync              int
	DefaultBrowser    bool // links open the locked one (UserChoice)
	ShortcutsReplaced bool
	URLRegistered     bool
	CSVLeft           int // password CSV exports on the disk; −1 unknown
	Leftover          bool
	RelockOn          bool
}

// Browser check weights: the locked profile is the biggest.
const (
	wBrVault    = 35
	wBrWiped    = 20
	wBrSync     = 10
	wBrDefault  = 10
	wBrCSV      = 10
	wBrLeftover = 10
	wBrRelock   = 5
)

// BrowserChecks: the checks of one browser.
func BrowserChecks(b BrowserInputs) []Check {
	var cs []Check
	c := Check{ID: "vault", Title: "Κλειδωμένο προφίλ", Weight: wBrVault, Fix: "br:setup"}
	switch {
	case !b.VaultSetup:
		c.State, c.Credit, c.Sub = CheckBad, 0, "δεν έχει ενεργοποιηθεί · όλα μένουν ανοιχτά στον δίσκο"
	case !b.Migrated:
		c.State, c.Credit, c.Sub, c.Fix = CheckWarn, 0.5, "ενεργό · η μεταφορά του κανονικού προφίλ δεν έγινε", "br:migrate"
	default:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "ενεργό · η μεταφορά ελέγχθηκε", ""
	}
	cs = append(cs, c)

	c = Check{ID: "wiped", Title: "Κανονικό προφίλ σβησμένο", Weight: wBrWiped, Fix: "br:wipe"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, "μετά την ενεργοποίηση", ""
	case b.NormalHasData == TriUnknown:
		c.State, c.Sub, c.Fix = CheckUnknown, "άγνωστο", ""
	case b.NormalHasData == TriNo:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κωδικοί, ιστορικό, σελιδοδείκτες, cookies: δεν υπάρχουν", ""
	default:
		c.State, c.Credit, c.Sub = CheckBad, 0, "κωδικοί, ιστορικό ή cookies μένουν ανοιχτά στο κανονικό προφίλ"
	}
	cs = append(cs, c)

	c = Check{ID: "sync", Title: "Συγχρονισμός λογαριασμού", Weight: wBrSync, Fix: "br:sync"}
	switch b.Sync {
	case SyncOff:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "ανενεργός στο κανονικό προφίλ", ""
	case SyncSignin:
		c.State, c.Credit, c.Sub = CheckWarn, 0.5, "συνδεδεμένος λογαριασμός στο κανονικό προφίλ"
	case SyncOn:
		c.State, c.Credit, c.Sub = CheckBad, 0, "ενεργός · τα δεδομένα ξανακατεβαίνουν από τον λογαριασμό"
	default:
		c.State, c.Sub, c.Fix = CheckUnknown, "άγνωστο", ""
	}
	cs = append(cs, c)

	c = Check{ID: "default", Title: "Προεπιλογή και συντομεύσεις", Weight: wBrDefault, Fix: "br:takeover"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, "μετά την ενεργοποίηση", ""
	case b.DefaultBrowser:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "οι σύνδεσμοι ανοίγουν το κλειδωμένο", ""
	case b.ShortcutsReplaced || b.URLRegistered:
		c.State, c.Credit, c.Sub = CheckWarn, 0.5, "οι συντομεύσεις ✓ · οι σύνδεσμοι ανοίγουν ακόμα το κανονικό"
		if !b.ShortcutsReplaced {
			c.Sub = "δηλωμένο, όχι προεπιλογή · οι συντομεύσεις ανοίγουν το κανονικό"
		}
	default:
		c.State, c.Credit, c.Sub = CheckWarn, 0, "συντομεύσεις και σύνδεσμοι ανοίγουν το κανονικό"
	}
	cs = append(cs, c)

	c = Check{ID: "csv", Title: "Αρχείο CSV κωδικών", Weight: wBrCSV, Fix: "br:csv"}
	switch {
	case b.CSVLeft < 0:
		c.State, c.Sub, c.Fix = CheckUnknown, "άγνωστο", ""
	case b.CSVLeft == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κανένα στις Λήψεις, στα Έγγραφα, στην Επιφάνεια", ""
	default:
		c.State, c.Credit, c.Sub = CheckBad, 0, plural(b.CSVLeft, "αρχείο", "αρχεία")+" με κωδικούς σε απλό κείμενο"
	}
	cs = append(cs, c)

	c = Check{ID: "leftover", Title: "Υπόλειμμα από διακοπή", Weight: wBrLeftover, Fix: "br:recover"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, "μετά την ενεργοποίηση", ""
	case b.Leftover:
		c.State, c.Credit, c.Sub = CheckBad, 0, "ξεκλείδωτο προφίλ έμεινε στον δίσκο"
	default:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κανένα", ""
	}
	cs = append(cs, c)

	c = Check{ID: "relock", Title: "Κλείδωμα με Win+L / αναστολή", Weight: wBrRelock, Fix: "settings"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, "μετά την ενεργοποίηση", ""
	case b.RelockOn:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, "κλειδώνει με τη συνεδρία", ""
	default:
		c.State, c.Credit, c.Sub = CheckWarn, 0, "μένει ανοιχτό όταν κλειδώνεις τα Windows"
	}
	cs = append(cs, c)
	return cs
}

// BrowsersCounted: the browsers the card score is about: those set up; else those
// whose normal profile holds data; else the first installed.
func BrowsersCounted(bs []BrowserInputs) []BrowserInputs {
	var out []BrowserInputs
	for _, b := range bs {
		if b.VaultSetup {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		for _, b := range bs {
			if b.NormalHasData == TriYes {
				out = append(out, b)
			}
		}
	}
	if len(out) == 0 && len(bs) > 0 {
		out = bs[:1]
	}
	return out
}

// BrowserScore: the average of the counted browsers.
func BrowserScore(bs []BrowserInputs) (int, bool) { return BrowserScoreFixing(bs, "", "") }

// BrowserScoreFixing: BrowserScore with check id of browser bid fully fixed. Fixing
// a browser that is not counted yet (setting it up) makes it counted.
func BrowserScoreFixing(bs []BrowserInputs, bid, id string) (int, bool) {
	if bid != "" && id == "vault" { // setting one up makes it counted
		bs = append([]BrowserInputs(nil), bs...)
		for i := range bs {
			if bs[i].ID == bid {
				bs[i].VaultSetup = true
			}
		}
	}
	counted := BrowsersCounted(bs)
	var sum, n int
	for _, b := range counted {
		cs := BrowserChecks(b)
		if b.ID == bid {
			cs = FixedCheck(cs, id)
		}
		if s, ok := ScoreChecks(cs); ok {
			sum += s
			n++
		}
	}
	if n == 0 {
		return 0, false
	}
	return int(math.Round(float64(sum) / float64(n))), true
}

// ---- Recycle Bin per drive ----

// RecycleBinByDrive: items in the current user's bin, per drive ("C:").
func RecycleBinByDrive() map[string]int {
	out := map[string]int{}
	for _, d := range recycleDirsFn() {
		v := strings.ToUpper(filepath.VolumeName(d))
		if v == "" {
			v = "?"
		}
		out[v] += len(scanRecycleDir(context.Background(), d, false))
	}
	return out
}

// ---- small helpers ----

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}

func itoa(n int) string {
	if n < 0 {
		return "-" + itoa(-n)
	}
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

func sizeMB(b int64) string {
	mb := float64(b) / (1 << 20)
	if mb < 10 {
		s := strings.Replace(strings.TrimRight(strings.TrimRight(ftoa1(mb), "0"), "."), ".", ",", 1)
		return s + " MB"
	}
	return itoa(int(math.Round(mb))) + " MB"
}

func ftoa1(v float64) string {
	i := int(math.Round(v * 10))
	return itoa(i/10) + "." + itoa(i%10)
}

var grMonths = [...]string{"Ιαν", "Φεβ", "Μαρ", "Απρ", "Μαΐ", "Ιουν", "Ιουλ", "Αυγ", "Σεπ", "Οκτ", "Νοε", "Δεκ"}

func dayAgoGR(t, now time.Time) string {
	y1, m1, d1 := t.Date()
	y2, m2, d2 := now.Date()
	days := int(time.Date(y2, m2, d2, 0, 0, 0, 0, time.UTC).Sub(time.Date(y1, m1, d1, 0, 0, 0, 0, time.UTC)) / (24 * time.Hour))
	switch {
	case days == 0:
		return "σήμερα"
	case days == 1:
		return "χθες"
	case days > 1 && days < 7:
		return "πριν " + itoa(days) + " ημέρες"
	}
	return itoa(t.Day()) + " " + grMonths[t.Month()-1]
}
