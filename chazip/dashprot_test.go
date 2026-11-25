package main

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"chazip/core"
)

func TestScanMemoCountsPerTypeAndPlace(t *testing.T) {
	home := `C:\Users\Maria`
	found := []finding{
		{Path: home + `\Downloads\a.pdf`, Kind: "PDF"},
		{Path: home + `\Downloads\b.PDF`, Kind: "PDF"},
		{Path: home + `\Desktop\c.docx`, Kind: "Word"},
		{Path: home + `\OneDrive\d.xlsx`, Kind: "Excel"},
		{Path: home + `\Documents\notes.md`, Kind: "Κείμενο"},
		{Path: home + `\Pictures\photo.jpg`, Kind: kindPhoto}, // not a document
	}
	var m protMemo
	m = newProtMemo()
	scanMemo(&m, t0, found, home, []string{home + `\OneDrive`})
	want := map[[2]int]int{
		{int(core.DocPDF), int(core.PlaceDownloads)}:  2,
		{int(core.DocWord), int(core.PlaceDesktop)}:   1,
		{int(core.DocExcel), int(core.PlaceCloud)}:    1,
		{int(core.DocText), int(core.PlaceDocuments)}: 1,
	}
	for ty := range m.Unlocked {
		for p, n := range m.Unlocked[ty] {
			if n != want[[2]int{ty, p}] {
				t.Errorf("%s in %s: %d", core.DocTypeNames[ty], core.DocPlaceNames[p], n)
			}
		}
	}
	if m.ScanAt != t0.Unix() {
		t.Error("scan time")
	}
	if got := lockedArchiveCounts([]string{"a.pdf.zzip", "b.docx.zzip", "zzip-123.zzip", "c.txt.zzip", "d.pdf.zzip"}); got != [core.DocTypes]int{2, 1, 0, 1} {
		t.Errorf("locked archives: %v", got)
	}
	if got := lockedEntryCounts([]string{"Φορολογικά/2025.pdf", "x.ods", "y.png"}); got != [core.DocTypes]int{1, 0, 1, 0} {
		t.Errorf("locked entries: %v", got)
	}
	if w := whereGR(m.Unlocked[core.DocPDF]); w != "Λήψεις 2" {
		t.Errorf("where: %q", w)
	}
}

func TestProtStoreRoundTripAndPrivacy(t *testing.T) {
	l := newActLog()
	l.setScore(t0, 70)
	l.updateMemo(func(m *protMemo) {
		scanMemo(m, t0, []finding{{Path: `C:\Users\Maria\Desktop\Μυστικό συμβόλαιο.pdf`}}, `C:\Users\Maria`, nil)
		m.Locked[srcArchives], m.LockedKnown[srcArchives] = [core.DocTypes]int{40, 3, 0, 1}, true
		m.FreeWipe['c'] = t0.Add(-48 * time.Hour).Unix()
		m.Deleted['d'] = t0.Unix()
		m.Leftovers = 4
	})
	for d := 0; d < 40; d++ {
		l.setPart(t0.AddDate(0, 0, -d), partDocs, 50+d%7)
	}
	l.setPart(t0, partDisk, 81)
	enc := l.encode()
	if regexp.MustCompile(`[^0-9a-z|;:=,-]`).MatchString(enc) || strings.Contains(strings.ToLower(enc), "pdf") {
		t.Fatalf("the store may hold only counts: %q", enc)
	}
	back := decodeActLog(enc)
	if back.encode() != enc {
		t.Fatalf("round trip:\n%s\n%s", enc, back.encode())
	}
	m := back.memoCopy()
	if m.Unlocked[core.DocPDF][core.PlaceDesktop] != 1 || m.Locked[srcArchives][core.DocPDF] != 40 || !m.LockedKnown[srcArchives] ||
		m.LockedKnown[srcFolders] || m.FreeWipe['c'] == 0 || m.Deleted['d'] != t0.Unix() || m.Leftovers != 4 {
		t.Errorf("memo: %+v", m)
	}
	// 30 days (+1 for the 30-day delta) are kept
	if tr := back.partTrend(partDocs, trendDays, t0); len(tr) != trendDays || tr[trendDays-1] != 50 || tr[0] < 0 {
		t.Errorf("trend: %v", tr)
	}
	if _, ok := back.partBefore(partDocs, wallDay(t0)-35, wallDay(t0)); !ok {
		t.Error("partBefore falls back to the oldest kept")
	}
	if v, ok := back.partBefore(partDocs, wallDay(t0)-7, wallDay(t0)); !ok || v != 50+7%7 {
		t.Errorf("7 days ago: %d", v)
	}
	if tr := back.partTrend(partBrowser, 5, t0); tr[4] != -1 {
		t.Errorf("no browser history: %v", tr)
	}
	// junk is skipped, not fatal
	j := decodeActLog(actFormat + "|mzz=1;mu99=3;ml0x=2;p9abc=50;mw1=5;mn=-3;ma=zz")
	if j.memoCopy().Leftovers != -1 && j.memoCopy().Leftovers != 0 {
		t.Errorf("junk: %+v", j.memoCopy())
	}
	if driveKey(`D:\x`) != 'd' || driveKey("C:") != 'c' || driveKey(`\\srv\x`) != 0 {
		t.Error("driveKey")
	}
}

func TestProtCardsInDash(t *testing.T) {
	in := allGood()
	base := dashScore(in)
	addSampleScores(&in)
	in.Now = t0
	in.Docs.Now = t0
	parts := dashParts(in, scoreOf(baseFactors(in)))
	if len(parts) != 4 {
		t.Fatalf("parts: %+v", parts)
	}
	if got := dashScore(in); got != core.Overall(parts) || got >= base {
		t.Errorf("overall %d (base alone %d)", got, base)
	}
	// the legacy «scan» and browser needs give way to the cards' own
	needs := dashNeeds(in, snoozes{})
	for i, n := range needs {
		if n.ID == "scan" || strings.HasPrefix(n.ID, "browser-") {
			t.Errorf("legacy need %s still there", n.ID)
		}
		if i > 0 && n.Gain > needs[i-1].Gain {
			t.Errorf("needs not ranked by points: %d after %d", n.Gain, needs[i-1].Gain)
		}
	}
	if len(needs) == 0 || len(needs) > maxNeeds {
		t.Fatalf("needs: %d", len(needs))
	}
	// a card need's gain is what fixing it adds to the overall score
	top := needs[0]
	if top.Go != goProt || top.Gain < 1 {
		t.Errorf("top need: %+v", top)
	}
	// snoozing hides it
	sn := snoozes{}
	sn.snooze(top.ID, top.Count, t0)
	for _, n := range dashNeeds(in, sn) {
		if n.ID == top.ID {
			t.Error("snoozed need shown")
		}
	}
	// the view: three cards, the selector follows the selection, «Πώς υπολογίζεται»
	in.SelDrive, in.SelBrowser = "D:", "edge"
	v := makeDashView(in, nil, snoozes{}, range7)
	if len(v.Cards) != 3 || v.Cards[1].Ctx != "D:" || v.Cards[2].Ctx != "edge" || len(v.Parts) != 4 {
		t.Errorf("cards: %d, %+v", len(v.Cards), v.Parts)
	}
	w := 0
	for _, p := range v.Parts {
		w += p.Weight
	}
	if w != 100 {
		t.Errorf("weights add to %d", w)
	}
	// no card inputs: the old score and needs, unchanged
	plain := allGood()
	if len(dashParts(plain, 100)) != 1 || dashScore(plain) != 100 {
		t.Error("without cards the score is the «Προστασία» part")
	}
}

func TestProtCardDeltaAndTrend(t *testing.T) {
	in := allGood()
	addSampleScores(&in)
	log := newActLog()
	s, _ := core.ScoreChecks(core.DocChecks(in.Docs))
	log.setPart(t0.AddDate(0, 0, -1), partDocs, s-5)
	log.setPart(t0.AddDate(0, 0, -3), partDocs, s+2)
	in.Now = t0
	cards := protCards(in, log, rangeToday)
	d := cards[0]
	if !d.DeltaKnown || d.Delta != 5 || d.DeltaText != "5 από χθες" {
		t.Errorf("delta: %+v %q", d.Delta, d.DeltaText)
	}
	if d.Trend[trendDays-1] != s || d.Trend[trendDays-2] != s-5 || d.Trend[trendDays-3] != -1 || d.Trend[trendDays-4] != s+2 {
		t.Errorf("trend: %v", d.Trend[trendDays-5:])
	}
	if cards[1].DeltaKnown {
		t.Error("disk: no history, no delta")
	}
	// logging off: no history shown
	in.LogOn = false
	if c := protCards(in, log, rangeToday)[0]; c.DeltaKnown || c.Trend[trendDays-2] != -1 {
		t.Error("log off")
	}
}
