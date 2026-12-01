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
		c := Check{ID: DocTypeCheckID(t), Title: msg(DocTypeNames[t]), Weight: w, Fix: "lock:" + DocTypeNames[t]}
		locked, open := in.Counts.Locked[t], in.Counts.UnlockedOf(t)
		switch {
		case !in.Scanned:
			c.State, c.Sub, c.Fix = CheckUnknown, msg("δεν έχει γίνει έλεγχος"), "scan"
		case open == 0 && locked == 0:
			c.State, c.Sub, c.Fix = CheckUnknown, msg("δεν βρέθηκαν"), ""
		case open == 0:
			c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("όλα κλειδωμένα"), ""
		default:
			ratio := float64(locked) / float64(locked+open)
			c.Credit = 0.85 * ratio // never full while one is open
			c.State = CheckWarn
			if ratio < 0.5 || open > 20 {
				c.State = CheckBad
			}
			c.Sub = msgn(open, "%d ξεκλείδωτο", "%d ξεκλείδωτα")
		}
		cs = append(cs, c)
	}

	c := Check{ID: "doc:session", Title: msg("Ξεκλείδωτα αυτή τη στιγμή"), Weight: wDocSession, Fix: "relock"}
	if in.SessionUnlocked == 0 {
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κανένα αρχείο ξεκλείδωτο στον δίσκο"), ""
	} else {
		c.State, c.Credit = CheckWarn, 0.5
		c.Sub = msgn(in.SessionUnlocked, "%d αρχείο ξεκλείδωτο από τη συνεδρία", "%d αρχεία ξεκλείδωτα από τη συνεδρία")
	}
	cs = append(cs, c)

	c = Check{ID: "doc:office", Title: msg("Αντίγραφα του Office"), Weight: wDocOffice, Fix: "deepclean"}
	switch {
	case in.OfficeLeftovers < 0:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("δεν ελέγχθηκαν ακόμα"), ""
	case in.OfficeLeftovers == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κανένα αυτόματο ή προσωρινό αντίγραφο"), ""
	default:
		c.State, c.Credit = CheckWarn, 0.3
		c.Sub = msgn(in.OfficeLeftovers, "%d αυτόματο/προσωρινό αντίγραφο (AutoRecover)", "%d αυτόματα/προσωρινά αντίγραφα (AutoRecover)")
	}
	cs = append(cs, c)

	c = Check{ID: "doc:free", Title: msg("Παλιές εκδόσεις στον ελεύθερο χώρο"), Weight: wDocFree, Fix: "freespace"}
	switch in.FreeSpaceRisk {
	case TriUnknown:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("άγνωστο"), ""
	case TriNo:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κανένα κλείδωμα με διαγραφή μετά τον τελευταίο καθαρισμό"), ""
	default:
		c.State, c.Credit = CheckWarn, 0.4
		c.Sub = msg("κλειδώματα με διαγραφή μετά τον τελευταίο καθαρισμό ελεύθερου χώρου")
		if in.FreeSpaceSSD {
			c.Sub = msgf("%s · σε SSD μετρά περισσότερο το BitLocker", c.Sub)
		}
	}
	cs = append(cs, c)

	c = Check{ID: "doc:scan", Title: msg("Τελευταίος έλεγχος"), Weight: wDocScanAge, Fix: "scan"}
	switch d := in.ScanAgeDays(); {
	case in.Scanning:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("γίνεται έλεγχος τώρα…"), ""
		if d < 0 {
			c.State = CheckUnknown
		}
	case d < 0:
		c.State, c.Credit, c.Sub = CheckBad, 0, msg("δεν έχει γίνει ακόμα · ο βαθμός είναι εκτίμηση")
	case d <= 7:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, ScanAgeGR(d), ""
	case d <= 30:
		c.State, c.Credit, c.Sub = CheckWarn, 0.5, msgf("%s · λιγότερο βέβαιος βαθμός", ScanAgeGR(d))
	default:
		c.State, c.Credit, c.Sub = CheckBad, 0.2, msgf("%s · ο βαθμός είναι εκτίμηση", ScanAgeGR(d))
	}
	cs = append(cs, c)
	return cs
}

// ScanAgeGR: «ο τελευταίος έλεγχος έγινε πριν 12 ημέρες».
func ScanAgeGR(days int) string {
	switch {
	case days <= 0:
		return msg("ο τελευταίος έλεγχος έγινε σήμερα")
	case days == 1:
		return msg("ο τελευταίος έλεγχος έγινε χθες")
	}
	return msgf("ο τελευταίος έλεγχος έγινε πριν %d ημέρες", days)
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
	var cs []Check

	c := Check{ID: "bitlocker", Title: msg("BitLocker / Κρυπτογράφηση συσκευής"), Weight: wBitLocker, Fix: "bitlocker"}
	switch d.BitLocker {
	case BLOn:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("ενεργό · ο δίσκος είναι κρυπτογραφημένος"), ""
	case BLLocked:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("ενεργό · κλειδωμένος δίσκος"), ""
	case BLEncrypting:
		c.State, c.Credit, c.Sub = CheckWarn, 0.6, msg("κρυπτογραφείται τώρα (ή σε παύση)")
	case BLSuspended:
		c.State, c.Credit, c.Sub = CheckWarn, 0.3, msg("σε αναστολή · το κλειδί είναι ακάλυπτο στον δίσκο")
	case BLWaiting:
		c.State, c.Credit, c.Sub = CheckWarn, 0.2, msg("αναμονή ενεργοποίησης · το κλειδί δεν προστατεύεται ακόμα")
	case BLDecrypting:
		c.State, c.Credit, c.Sub = CheckWarn, 0.2, msg("αποκρυπτογραφείται")
	case BLOff:
		c.State, c.Credit, c.Sub = CheckBad, 0, msg("ανενεργό · όποιος πάρει τον δίσκο διαβάζει ό,τι δεν είναι κλειδωμένο")
	default:
		c.State, c.Sub, c.Fix = CheckUnknown, msg(BitLockerUnknownNote), ""
	}
	cs = append(cs, c)

	c = Check{ID: "ssd", Title: msg("Τύπος δίσκου"), Weight: wSSD, Fix: "bitlocker"}
	switch {
	case d.SSD == TriUnknown:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("άγνωστο"), ""
	case d.SSD == TriNo:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("σκληρός δίσκος (HDD) · η οριστική διαγραφή φτάνει στα δεδομένα"), ""
	case enc:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("SSD · προστατεύεται από το BitLocker"), ""
	default:
		c.State, c.Credit, c.Sub = CheckWarn, 0.4, msg("SSD · η οριστική διαγραφή δεν είναι εγγυημένη, μετρά περισσότερο το BitLocker")
	}
	cs = append(cs, c)

	c = Check{ID: "leftovers", Title: msg("Υπολείμματα κλειδωμένων αρχείων"), Weight: wLeftovers, Fix: "leftovers"}
	switch {
	case d.Leftovers < 0:
		c.State, c.Sub = CheckUnknown, msg("δεν έχει γίνει αναζήτηση")
	case d.Leftovers == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κανένα στην τελευταία αναζήτηση"), ""
	default:
		c.State, c.Credit = CheckWarn, 0.3
		c.Sub = msgn(d.Leftovers, "%d υπόλειμμα (αντίγραφα, κάδος, «Πρόσφατα»)", "%d υπολείμματα (αντίγραφα, κάδος, «Πρόσφατα»)")
	}
	cs = append(cs, c)

	c = Check{ID: "freewipe", Title: msg("Καθαρισμός ελεύθερου χώρου"), Weight: wFreeWipe, Fix: "freespace"}
	last := msg("ποτέ")
	if !d.LastFreeWipe.IsZero() {
		last = dayAgoGR(d.LastFreeWipe, d.Now)
	}
	switch {
	case enc:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msgf("τελευταίος: %s · ο ελεύθερος χώρος είναι κρυπτογραφημένος από το BitLocker", last), ""
	case d.LastDelete.IsZero():
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msgf("τελευταίος: %s · καμία διαγραφή από τότε", last), ""
		if d.LastFreeWipe.IsZero() {
			c.Sub = msg("δεν χρειάστηκε · καμία καταγεγραμμένη διαγραφή")
		}
	case !d.LastFreeWipe.IsZero() && !d.LastFreeWipe.Before(d.LastDelete):
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msgf("τελευταίος: %s · μετά την τελευταία διαγραφή", last), ""
	default:
		c.State, c.Credit = CheckWarn, 0.3
		c.Sub = msgf("τελευταίος: %s · μετά διαγράφηκαν πρωτότυπα", last)
	}
	cs = append(cs, c)

	c = Check{ID: "bin", Title: msg("Κάδος ανακύκλωσης"), Weight: wBin, Fix: "recyclebin"}
	switch {
	case d.BinItems < 0:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("άγνωστο"), ""
	case d.BinItems == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("άδειος"), ""
	default:
		c.State, c.Credit = CheckWarn, 0.4
		c.Sub = msgn(d.BinItems, "%d αρχείο που ανακτάται εύκολα", "%d αρχεία που ανακτώνται εύκολα")
	}
	cs = append(cs, c)

	risky := func(id, title string, w float64, t Tri, yes, no, fix string, credit float64) Check {
		c := Check{ID: id, Title: title, Weight: w, Fix: fix}
		switch {
		case t == TriUnknown:
			c.State, c.Sub, c.Fix = CheckUnknown, msg("άγνωστο"), ""
		case t == TriNo:
			c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, no, ""
		case enc:
			c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msgf("%s · κρυπτογραφημένο από το BitLocker", yes), ""
		default:
			c.State, c.Credit, c.Sub = CheckWarn, credit, yes
		}
		return c
	}
	cs = append(cs, risky("restore", msg("Σημεία επαναφοράς / σκιώδη αντίγραφα"), wRestore, d.RestorePoints,
		msg("ενεργά · κρατούν παλιές εκδόσεις αρχείων"), msg("ανενεργά"), "deepclean", 0.5))
	cs = append(cs, risky("hiber", msg("Αρχείο αδρανοποίησης"), wHiber, d.Hiberfil,
		msg("υπάρχει · κρατά τη μνήμη (και ανοιχτά έγγραφα) στον δίσκο"), msg("δεν υπάρχει"), "traces", 0.5))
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
	cs = append(cs, risky("pagefile", msg("Καθαρισμός pagefile στο κλείσιμο"), wPagefile, pf,
		msg("ανενεργός · κομμάτια της μνήμης μένουν στο pagefile.sys"), msg("ενεργός"), "traces", 0.5))
	th := TriUnknown
	if d.ThumbBytes >= 0 {
		th = TriOf(d.ThumbBytes > ThumbWarnBytes)
	}
	thSub := msg("μικρό")
	if d.ThumbBytes > ThumbWarnBytes {
		thSub = msgf("%s μικρογραφίες εικόνων και εγγράφων", sizeMB(d.ThumbBytes))
	}
	cs = append(cs, risky("thumbs", msg("Μικρογραφίες της Εξερεύνησης"), wThumbs, th, thSub,
		msgf("μικρή (%s)", sizeMB(max(0, d.ThumbBytes))), "traces", 0.5))
	cs = append(cs, risky("index", msg("Ευρετήριο αναζήτησης των Windows"), wIndex, d.Indexing,
		msg("ενεργό · κρατά κείμενο των εγγράφων σου"), msg("ανενεργό"), "indexing", 0.5))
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
	c := Check{ID: "vault", Title: msg("Κλειδωμένο προφίλ"), Weight: wBrVault, Fix: "br:setup"}
	switch {
	case !b.VaultSetup:
		c.State, c.Credit, c.Sub = CheckBad, 0, msg("δεν έχει ενεργοποιηθεί · όλα μένουν ανοιχτά στον δίσκο")
	case !b.Migrated:
		c.State, c.Credit, c.Sub, c.Fix = CheckWarn, 0.5, msg("ενεργό · η μεταφορά του κανονικού προφίλ δεν έγινε"), "br:migrate"
	default:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("ενεργό · η μεταφορά ελέγχθηκε"), ""
	}
	cs = append(cs, c)

	c = Check{ID: "wiped", Title: msg("Κανονικό προφίλ σβησμένο"), Weight: wBrWiped, Fix: "br:wipe"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("μετά την ενεργοποίηση"), ""
	case b.NormalHasData == TriUnknown:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("άγνωστο"), ""
	case b.NormalHasData == TriNo:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κωδικοί, ιστορικό, σελιδοδείκτες, cookies: δεν υπάρχουν"), ""
	default:
		c.State, c.Credit, c.Sub = CheckBad, 0, msg("κωδικοί, ιστορικό ή cookies μένουν ανοιχτά στο κανονικό προφίλ")
	}
	cs = append(cs, c)

	c = Check{ID: "sync", Title: msg("Συγχρονισμός λογαριασμού"), Weight: wBrSync, Fix: "br:sync"}
	switch b.Sync {
	case SyncOff:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("ανενεργός στο κανονικό προφίλ"), ""
	case SyncSignin:
		c.State, c.Credit, c.Sub = CheckWarn, 0.5, msg("συνδεδεμένος λογαριασμός στο κανονικό προφίλ")
	case SyncOn:
		c.State, c.Credit, c.Sub = CheckBad, 0, msg("ενεργός · τα δεδομένα ξανακατεβαίνουν από τον λογαριασμό")
	default:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("άγνωστο"), ""
	}
	cs = append(cs, c)

	c = Check{ID: "default", Title: msg("Προεπιλογή και συντομεύσεις"), Weight: wBrDefault, Fix: "br:takeover"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("μετά την ενεργοποίηση"), ""
	case b.DefaultBrowser:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("οι σύνδεσμοι ανοίγουν το κλειδωμένο"), ""
	case b.ShortcutsReplaced || b.URLRegistered:
		c.State, c.Credit, c.Sub = CheckWarn, 0.5, msg("οι συντομεύσεις ✓ · οι σύνδεσμοι ανοίγουν ακόμα το κανονικό")
		if !b.ShortcutsReplaced {
			c.Sub = msg("δηλωμένο, όχι προεπιλογή · οι συντομεύσεις ανοίγουν το κανονικό")
		}
	default:
		c.State, c.Credit, c.Sub = CheckWarn, 0, msg("συντομεύσεις και σύνδεσμοι ανοίγουν το κανονικό")
	}
	cs = append(cs, c)

	c = Check{ID: "csv", Title: msg("Αρχείο CSV κωδικών"), Weight: wBrCSV, Fix: "br:csv"}
	switch {
	case b.CSVLeft < 0:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("άγνωστο"), ""
	case b.CSVLeft == 0:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κανένα στις Λήψεις, στα Έγγραφα, στην Επιφάνεια"), ""
	default:
		c.State, c.Credit, c.Sub = CheckBad, 0, msgn(b.CSVLeft, "%d αρχείο με κωδικούς σε απλό κείμενο", "%d αρχεία με κωδικούς σε απλό κείμενο")
	}
	cs = append(cs, c)

	c = Check{ID: "leftover", Title: msg("Υπόλειμμα από διακοπή"), Weight: wBrLeftover, Fix: "br:recover"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("μετά την ενεργοποίηση"), ""
	case b.Leftover:
		c.State, c.Credit, c.Sub = CheckBad, 0, msg("ξεκλείδωτο προφίλ έμεινε στον δίσκο")
	default:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κανένα"), ""
	}
	cs = append(cs, c)

	c = Check{ID: "relock", Title: msg("Κλείδωμα με Win+L / αναστολή"), Weight: wBrRelock, Fix: "settings"}
	switch {
	case !b.VaultSetup:
		c.State, c.Sub, c.Fix = CheckUnknown, msg("μετά την ενεργοποίηση"), ""
	case b.RelockOn:
		c.State, c.Credit, c.Sub, c.Fix = CheckOK, 1, msg("κλειδώνει με τη συνεδρία"), ""
	default:
		c.State, c.Credit, c.Sub = CheckWarn, 0, msg("μένει ανοιχτό όταν κλειδώνεις τα Windows")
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
		s := strings.TrimRight(strings.TrimRight(ftoa1(mb), "0"), ".")
		if i, f, ok := strings.Cut(s, "."); ok { // the decimal mark is part of the key: «1,5 MB», "1.5 MB"
			return msgf("%s,%s MB", i, f)
		}
		return msgf("%s MB", s)
	}
	return msgf("%d MB", int(math.Round(mb)))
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
		return msg("σήμερα")
	case days == 1:
		return msg("χθες")
	case days > 1 && days < 7:
		return msgf("πριν %d ημέρες", days)
	}
	return msgf("%d %s", t.Day(), msg(grMonths[t.Month()-1]))
}
