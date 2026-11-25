package main

import (
	"strings"
	"testing"
	"time"

	"chazip/core"
)

func TestArchiveFormatOf(t *testing.T) {
	if v, ok := archiveFormatOf([]byte("ZZIP\x05\x01")); !ok || v != 5 {
		t.Fatal(v, ok)
	}
	for _, b := range [][]byte{nil, []byte("ZZI"), []byte("PK\x03\x04\x00")} {
		if _, ok := archiveFormatOf(b); ok {
			t.Errorf("%q is not Zzip", b)
		}
	}
}

func TestLockedBannerEveryFormat(t *testing.T) {
	mod := time.Date(2026, 11, 21, 14, 5, 0, 0, time.Local)
	want := map[int]string{1: "Zzip v1 (κωδικός)", 2: "Zzip v2 (κοινόχρηστο", 3: "Zzip v3 (κοινόχρηστο)", 4: "Zzip v4 (κοινόχρηστο, κβαντικό)", 5: "Zzip v5", 9: "Zzip v9 (άγνωστη μορφή)"}
	for ver, w := range want {
		b := lockedBanner("έγγραφα.zzip", 1536, ver, true, mod)
		for _, part := range []string{"🔒 Κλειδωμένο αρχείο Zzip", "έγγραφα.zzip", "1,5 KB", "κλειδώθηκε με " + w, "21/11/2026 14:05"} {
			if !strings.Contains(b, part) {
				t.Errorf("v%d: %q lacks %q", ver, b, part)
			}
		}
		if !strings.Contains(formatInfo(ver, 2), "Πληροφορίες αρχείου: μορφή "+w) {
			t.Errorf("v%d info: %q", ver, formatInfo(ver, 2))
		}
	}
	if b := lockedBanner("x.zzip", 10, 0, false, time.Time{}); !strings.Contains(b, "δεν αναγνωρίζεται") {
		t.Fatal(b)
	}
}

// v5 is written with and without a hidden part: nothing may tell which.
func TestV5NeverRevealsHiddenPart(t *testing.T) {
	texts := []string{formatLabel(5), formatInfo(5, 0), formatInfo(5, 3), lockedBanner("a.zzip", 1, 5, true, time.Now())}
	for s := arcNone; s <= arcWrongPw; s++ {
		texts = append(texts, arcStateText(s))
	}
	for _, s := range texts {
		l := strings.ToLower(s)
		for _, bad := range []string{"κρυφ", "θυρίδ", "δύο κωδικ", "deniab", "hidden", "decoy", "δόλωμ"} {
			if strings.Contains(l, bad) {
				t.Errorf("%q says %q", s, bad)
			}
		}
	}
	if formatLabel(5) != "Zzip v5" {
		t.Fatal(formatLabel(5))
	}
	if formatInfo(5, 0) != formatInfo(5, 7) {
		t.Fatal("v5 info must not depend on anything else")
	}
}

func TestArcStateTexts(t *testing.T) {
	if arcStateText(arcTrying) != "Ξεκλειδώνω με τη συνεδρία…" || !strings.HasPrefix(arcStateText(arcUnlocked), "🔓 Ξεκλειδώθηκε") ||
		!strings.Contains(arcStateText(arcNeedPw), "Βάλε τον κωδικό για να το ξεκλειδώσεις") || arcStateText(arcNone) != "" {
		t.Fatal("state texts")
	}
}

func TestUnlockedTitleAndVersion(t *testing.T) {
	if got := unlockedTitle("έγγραφο.docx"); got != "🔓 έγγραφο.docx — ξεκλείδωτο από το Zzip (κλειδώνει όταν το κλείσεις)" || !hasUnlockedMarker(got) {
		t.Fatal(got)
	}
	if mainWindowTitle("2.4.0") != "Zzip 2.4.0 — κρυπτογραφημένη συμπίεση" {
		t.Fatal(mainWindowTitle("2.4.0"))
	}
	for title, want := range map[string]bool{
		"Zzip — κρυπτογραφημένη συμπίεση":                  true, // 2.3 and older
		"Zzip 2.4.0 — κρυπτογραφημένη συμπίεση":            true,
		"Zzip 2.5.1 — κρυπτογραφημένη συμπίεση":            true,
		unlockedTitle("Zzip 1 — κρυπτογραφημένη συμπίεση"): false, // a viewer
		"Zzip — συνεδρία εργασίας":                         false,
		"Έγγραφο - Word": false,
	} {
		if isZzipMainTitle(title) != want {
			t.Errorf("%q: %v", title, !want)
		}
	}
	in := dashInputs{UpdateOn: true}
	if s := versionLineGR("2.4.0", dashInputs{UpdateOn: true, UpdateOK: true}); s != "Zzip 2.4.0 · ενημερωμένο" {
		t.Fatal(s)
	}
	if s := versionLineGR("2.4.0", dashInputs{UpdateOn: true, UpdateReady: "2.5.0"}); !strings.HasPrefix(s, "Zzip 2.4.0 · υπάρχει νέα έκδοση 2.5.0") {
		t.Fatal(s)
	}
	if s := versionLineGR("2.4.0", in); !strings.HasPrefix(s, "Zzip 2.4.0") {
		t.Fatal(s)
	}
}

func TestOpeningHelpers(t *testing.T) {
	for n, want := range map[string]bool{"a.exe": true, "x.PS1": true, "run.bat": true, "s.lnk": true, "a.hta": true, "doc.docx": false, "p.pdf": false, "a.txt": false,
		"c.msc": true, "h.RDP": true, "q.search-ms": true, "q.searchconnector-ms": true, "a.appref-ms": true, "d.diagcab": true,
		"t.theme": true, "t.themepack": true, "w.wsc": true, "s.sct": true, "x.xbap": true, "p.mht": true, "p.mhtml": true,
		"b.wsb": true, "a.ocx": true, "pic.png": false, "s.xlsx": false} {
		if isProgramFile(n) != want {
			t.Errorf("%s", n)
		}
	}
	if singleDocument([]core.Entry{{Name: "d", IsDir: true}, {Name: "d/a.docx"}}) != "d/a.docx" ||
		singleDocument([]core.Entry{{Name: "a"}, {Name: "b"}}) != "" || singleDocument(nil) != "" {
		t.Fatal("singleDocument")
	}
	mine, a, b, x := []byte{1}, []byte{2}, []byte{3}, []byte{9}
	got := strings.Join(recipientNames([][]byte{mine, a, b, x}, mine, []core.Contact{{Name: "Άννα", Pub: a, Verified: true}, {Name: "Βασίλης", Pub: b}}), ", ")
	for _, w := range []string{"εσύ", "«Άννα» ✓", "«Βασίλης» (μη επαληθευμένη)", "⚠ άγνωστο κλειδί"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q lacks %q", got, w)
		}
	}
}

func TestOfficeLeftovers(t *testing.T) {
	tag, ok := officeTag(`C:\x\Έγγραφο-a1b2c3.docx`)
	if !ok || tag != "γραφο-a1b2c3" {
		t.Fatal(tag, ok)
	}
	for _, bad := range []string{`C:\x\report.docx`, `C:\x\Έγγραφο-zz.docx`, `C:\x\Έγγραφο-A1B2C3G.docx`} {
		if _, ok := officeTag(bad); ok {
			t.Errorf("%s is not ours", bad)
		}
	}
	for name, want := range map[string]bool{
		"AutoRecovery save of Έγγραφο-a1b2c3.asd": true,
		"~$γραφο-a1b2c3.docx":                     true, // Word's owner file drops two letters
		"Έγγραφο-a1b2c3_123456":                   true, // Excel's folder
		"Έγγραφο-a1b2c4.asd":                      false,
		"Report.asd":                              false,
	} {
		if officeLeftoverMatch(name, tag) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
	if officeLeftoverMatch("anything", "") {
		t.Fatal("empty tag matches nothing")
	}
}
