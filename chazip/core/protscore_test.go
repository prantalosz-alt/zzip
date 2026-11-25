package core

import (
	"testing"
	"time"
)

var pt0 = time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)

func checkByID(cs []Check, id string) Check {
	for _, c := range cs {
		if c.ID == id {
			return c
		}
	}
	return Check{ID: "missing"}
}

func TestScoreChecksUnknownAndWeights(t *testing.T) {
	cs := []Check{
		{ID: "a", State: CheckOK, Weight: 30, Credit: 1},
		{ID: "b", State: CheckBad, Weight: 10, Credit: 0},
		{ID: "c", State: CheckUnknown, Weight: 60, Credit: 0}, // never counted
	}
	if s, ok := ScoreChecks(cs); !ok || s != 75 {
		t.Fatalf("score %d %v, want 75", s, ok)
	}
	if s, _ := ScoreChecks(FixedCheck(cs, "b")); s != 100 {
		t.Errorf("fixed: %d", s)
	}
	if s, _ := ScoreChecks(FixedCheck(cs, "c")); s != 75 {
		t.Errorf("fixing an unknown must not change the score: %d", s)
	}
	if _, ok := ScoreChecks([]Check{{State: CheckUnknown, Weight: 5}}); ok {
		t.Error("only unknowns: known")
	}
	// the overall: unknown parts drop out, the weights are shared by the rest
	if s := Overall([]Part{{"base", WeightBase, 80, true}, {"docs", WeightDocs, 40, true}, {"disk", WeightDisk, 0, false}}); s != 65 {
		t.Errorf("overall %d, want (40·80+25·40)/65 = 65", s) // 4200/65 = 64.6
	}
	if s := Overall(nil); s != 100 {
		t.Errorf("no parts: %d", s)
	}
	if WeightBase+WeightDocs+WeightDisk+WeightBrowser != 100 {
		t.Error("the weights must add up to 100 %")
	}
}

func TestDocTypesAndPlaces(t *testing.T) {
	for name, want := range map[string]DocType{"a.PDF": DocPDF, "b.docx": DocWord, "c.rtf": DocWord, "d.odt": DocWord,
		"e.xls": DocExcel, "f.csv": DocExcel, "g.ods": DocExcel, "h.txt": DocText, "i.md": DocText} {
		if got, ok := DocTypeOf(name); !ok || got != want {
			t.Errorf("%s: %v %v", name, got, ok)
		}
	}
	if _, ok := DocTypeOf("x.jpg"); ok {
		t.Error("jpg is not a document")
	}
	if got, ok := DocTypeOfLocked("Report.PDF.zzip"); !ok || got != DocPDF {
		t.Error("report.pdf.zzip")
	}
	for _, n := range []string{"zzip-3fa9.zzip", "x.pdf", "x.jpg.zzip"} {
		if _, ok := DocTypeOfLocked(n); ok {
			t.Errorf("%s has no document kind", n)
		}
	}
	home, clouds := `C:\Users\Maria`, []string{`C:\Users\Maria\OneDrive`}
	for p, want := range map[string]DocPlace{
		`C:\Users\Maria\Documents\a.pdf`:         PlaceDocuments,
		`c:\users\maria\desktop\x\b.docx`:        PlaceDesktop,
		`C:\Users\Maria\Downloads\c.txt`:         PlaceDownloads,
		`C:\Users\Maria\OneDrive\Documents\d.md`: PlaceCloud, // uploaded: the cloud wins
		`C:\Users\Maria\Pictures\e.pdf`:          PlaceOther,
		`C:\Users\Maria\DocumentsOld\f.pdf`:      PlaceOther, // not a prefix match
	} {
		if got := DocPlaceOf(p, home, clouds); got != want {
			t.Errorf("%s: %s, want %s", p, DocPlaceNames[got], DocPlaceNames[want])
		}
	}
}

func docIn() DocInputs {
	var c DocCounts
	c.Locked = [DocTypes]int{10, 10, 10, 10}
	return DocInputs{Now: pt0, Scanned: true, ScanAt: pt0.Add(-time.Hour), Counts: c, FreeSpaceRisk: TriNo}
}

func TestDocChecks(t *testing.T) {
	in := docIn()
	if s, ok := ScoreChecks(DocChecks(in)); !ok || s != 100 {
		t.Fatalf("all locked, fresh scan: %d", s)
	}
	// unlocked PDFs: warn, then bad when most are open; credit below full
	in.Counts.Unlocked[DocPDF][PlaceDownloads] = 2
	c := checkByID(DocChecks(in), "doc:pdf")
	if c.State != CheckWarn || c.Credit >= 1 || c.Credit <= 0 || c.Sub != "2 ξεκλείδωτα" {
		t.Errorf("2 open PDFs: %+v", c)
	}
	in.Counts.Unlocked[DocPDF][PlaceDesktop] = 30
	if c := checkByID(DocChecks(in), "doc:pdf"); c.State != CheckBad {
		t.Errorf("32 open of 42: %+v", c)
	}
	// no documents of a kind: not counted
	in = docIn()
	in.Counts.Locked[DocText] = 0
	if c := checkByID(DocChecks(in), "doc:text"); c.State != CheckUnknown {
		t.Errorf("no texts at all: %+v", c)
	}
	// each other factor lowers the score
	for name, f := range map[string]func(*DocInputs){
		"session":   func(i *DocInputs) { i.SessionUnlocked = 2 },
		"office":    func(i *DocInputs) { i.OfficeLeftovers = 3 },
		"freespace": func(i *DocInputs) { i.FreeSpaceRisk = TriYes },
		"old scan":  func(i *DocInputs) { i.ScanAt = pt0.AddDate(0, 0, -12) },
	} {
		in := docIn()
		f(&in)
		if s, _ := ScoreChecks(DocChecks(in)); s >= 100 {
			t.Errorf("%s: still 100", name)
		}
	}
	// unknowns do not lower it
	in = docIn()
	in.OfficeLeftovers, in.FreeSpaceRisk = -1, TriUnknown
	if s, _ := ScoreChecks(DocChecks(in)); s != 100 {
		t.Errorf("unknowns lowered the score: %d", s)
	}
	// the scan's age: the older, the lower; never scanned: the types are unknown
	prev := 101
	for _, days := range []int{0, 12, 45} {
		in := docIn()
		in.ScanAt = pt0.AddDate(0, 0, -days)
		s, _ := ScoreChecks(DocChecks(in))
		if s >= prev {
			t.Errorf("scan %d days old: %d, not lower than %d", days, s, prev)
		}
		prev = s
	}
	if got := checkByID(DocChecks(func() DocInputs { i := docIn(); i.ScanAt = pt0.AddDate(0, 0, -12); return i }()), "doc:scan").Sub; got != "ο τελευταίος έλεγχος έγινε πριν 12 ημέρες · λιγότερο βέβαιος βαθμός" {
		t.Errorf("scan age line: %q", got)
	}
	in = docIn()
	in.Scanned = false
	cs := DocChecks(in)
	if checkByID(cs, "doc:pdf").State != CheckUnknown || checkByID(cs, "doc:scan").State != CheckBad {
		t.Errorf("never scanned: %+v", cs)
	}
}

func driveIn() DriveInputs {
	return DriveInputs{Letter: "C:", System: true, BitLocker: BLOn, SSD: TriYes, RestorePoints: TriNo, Hiberfil: TriNo,
		PagefileCleared: TriYes, ThumbBytes: 1 << 20, BinItems: 0, Indexing: TriNo, Leftovers: 0, Now: pt0}
}

func TestDiskChecks(t *testing.T) {
	d := driveIn()
	if s, ok := ScoreChecks(DiskChecks(d)); !ok || s != 100 {
		t.Fatalf("all good: %d", s)
	}
	// BitLocker is the biggest weight
	off := d
	off.BitLocker = BLOff
	sOff, _ := ScoreChecks(DiskChecks(off))
	for _, f := range []func(*DriveInputs){
		func(d *DriveInputs) { d.BinItems = 30 },
		func(d *DriveInputs) { d.Leftovers = 5 },
	} {
		x := driveIn()
		f(&x)
		s, _ := ScoreChecks(DiskChecks(x))
		if s >= 100 || s <= sOff {
			t.Errorf("a smaller problem (%d) must weigh less than BitLocker off (%d)", s, sOff)
		}
	}
	// with BitLocker the at-rest risks (hiberfil, pagefile, free space, SSD) are covered
	enc := driveIn()
	enc.Hiberfil, enc.PagefileCleared, enc.LastDelete = TriYes, TriNo, pt0
	if s, _ := ScoreChecks(DiskChecks(enc)); s != 100 {
		t.Errorf("encrypted drive: %d", s)
	}
	plain := enc
	plain.BitLocker = BLOff
	cs := DiskChecks(plain)
	for _, id := range []string{"hiber", "pagefile", "freewipe", "ssd"} {
		if c := checkByID(cs, id); c.State != CheckWarn {
			t.Errorf("unencrypted %s: %+v", id, c)
		}
	}
	// a free-space wipe after the last delete clears it
	plain.LastFreeWipe = pt0.Add(time.Hour)
	if c := checkByID(DiskChecks(plain), "freewipe"); c.State != CheckOK {
		t.Errorf("wiped after the delete: %+v", c)
	}
	// unknowns do not count
	u := driveIn()
	u.BitLocker, u.SSD, u.RestorePoints, u.Hiberfil, u.Indexing, u.ThumbBytes, u.BinItems, u.Leftovers = BLUnknown, TriUnknown, TriUnknown, TriUnknown, TriUnknown, -1, -1, -1
	u.PagefileCleared = TriUnknown
	cs = DiskChecks(u)
	for _, id := range []string{"bitlocker", "ssd", "restore", "hiber", "index", "thumbs", "bin", "leftovers", "pagefile"} {
		if c := checkByID(cs, id); c.State != CheckUnknown {
			t.Errorf("%s: %+v, want unknown", id, c)
		}
	}
	// the system drive counts twice
	other := driveIn()
	other.Letter, other.System, other.BitLocker = "D:", false, BLOff
	sD, _ := ScoreChecks(DiskChecks(other))
	if s, _ := DiskScore([]DriveInputs{driveIn(), other}); s != (2*100+sD+1)/3 {
		t.Errorf("C: 100 ×2, D: %d: got %d", sD, s)
	}
	if s, _ := DiskScoreFixing([]DriveInputs{driveIn(), other}, "D:", "bitlocker"); s <= (2*100+sD)/3 {
		t.Errorf("fixing D: BitLocker: %d", s)
	}
}

func TestBitLockerMapping(t *testing.T) {
	for v, want := range map[int]BitLockerState{1: BLOn, 2: BLOff, 3: BLEncrypting, 4: BLDecrypting, 5: BLSuspended, 6: BLLocked, 8: BLWaiting, 0: BLUnknown, 7: BLUnknown, 99: BLUnknown} {
		if got := BitLockerFromShell(v, true); got != want {
			t.Errorf("%d: %v, want %v", v, got, want)
		}
	}
	if BitLockerFromShell(1, false) != BLUnknown {
		t.Error("missing property: unknown")
	}
	for s, enc := range map[BitLockerState]bool{BLOn: true, BLLocked: true, BLSuspended: false, BLEncrypting: false, BLWaiting: false, BLOff: false} {
		if s.Encrypted() != enc {
			t.Errorf("%v encrypted: %v", s, s.Encrypted())
		}
	}
	// suspended or waiting: not counted as protected, but better than off
	sc := func(s BitLockerState) float64 {
		return checkByID(DiskChecks(DriveInputs{Letter: "C:", BitLocker: s}), "bitlocker").Credit
	}
	if !(sc(BLOn) == 1 && sc(BLEncrypting) > sc(BLSuspended) && sc(BLSuspended) > sc(BLOff) && sc(BLWaiting) > sc(BLOff)) {
		t.Error("BitLocker credits out of order")
	}
}

func TestBrowserChecks(t *testing.T) {
	good := BrowserInputs{ID: "chrome", Name: "Chrome", VaultSetup: true, Migrated: true, NormalHasData: TriNo, Sync: SyncOff,
		DefaultBrowser: true, CSVLeft: 0, RelockOn: true}
	if s, ok := ScoreChecks(BrowserChecks(good)); !ok || s != 100 {
		t.Fatalf("all good: %d", s)
	}
	for name, f := range map[string]func(*BrowserInputs){
		"not migrated": func(b *BrowserInputs) { b.Migrated = false },
		"normal data":  func(b *BrowserInputs) { b.NormalHasData = TriYes },
		"sync on":      func(b *BrowserInputs) { b.Sync = SyncOn },
		"signed in":    func(b *BrowserInputs) { b.Sync = SyncSignin },
		"not default":  func(b *BrowserInputs) { b.DefaultBrowser = false },
		"csv left":     func(b *BrowserInputs) { b.CSVLeft = 1 },
		"leftover":     func(b *BrowserInputs) { b.Leftover = true },
		"relock off":   func(b *BrowserInputs) { b.RelockOn = false },
	} {
		b := good
		f(&b)
		if s, _ := ScoreChecks(BrowserChecks(b)); s >= 100 {
			t.Errorf("%s: still 100", name)
		}
	}
	u := good
	u.Sync, u.CSVLeft, u.NormalHasData = SyncUnknown, -1, TriUnknown
	if s, _ := ScoreChecks(BrowserChecks(u)); s != 100 {
		t.Errorf("unknowns lowered it: %d", s)
	}
	// not set up: the vault check is the biggest; the rest wait
	none := BrowserInputs{ID: "edge", Name: "Edge", Sync: SyncUnknown, CSVLeft: 0}
	if s, _ := ScoreChecks(BrowserChecks(none)); s > 30 {
		t.Errorf("not set up: %d", s)
	}
	// counted: the set-up ones; an unused Edge does not lower Chrome's card
	if s, _ := BrowserScore([]BrowserInputs{good, none}); s != 100 {
		t.Errorf("Chrome locked, Edge unused: %d", s)
	}
	// nothing set up: the browser with data counts; setting it up gains points
	used := none
	used.NormalHasData = TriYes
	s0, _ := BrowserScore([]BrowserInputs{none, used})
	s1, _ := BrowserScoreFixing([]BrowserInputs{none, used}, "edge", "vault")
	if s1 <= s0 {
		t.Errorf("setting up the used browser: %d -> %d", s0, s1)
	}
}
