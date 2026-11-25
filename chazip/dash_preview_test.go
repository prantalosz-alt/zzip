package main

import (
	"image"
	"image/draw"
	"image/png"
	"math"
	"os"
	"testing"
	"time"

	"chazip/core"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
)

// sampleDash: a realistic overview (session on, some activity, things to do).
func sampleDash(rng int) dashView { return sampleDashMod(rng, nil) }

// sampleDashMod: sampleDash with its inputs changed by mod before the view is made.
func sampleDashMod(rng int, mod func(in *dashInputs)) dashView {
	now := time.Date(2026, 11, 21, 15, 20, 0, 0, time.Local)
	log := newActLog()
	for h, n := range map[int]int{8: 2, 9: 5, 10: 3, 11: 1, 13: 4, 14: 6, 15: 2} {
		t := time.Date(2026, 11, 21, h, 10, 0, 0, time.Local)
		log.add(t, actLock, areaArchive, n)
		log.add(t, actUnlock, areaArchive, n/2+1)
		if h%3 == 0 {
			log.add(t, actShred, areaWipe, 1)
		}
	}
	for d := 1; d < 30; d++ {
		t := now.AddDate(0, 0, -d)
		log.add(t, actLock, areaArchive, (d*7)%9)
		log.add(t, actUnlock, areaSession, (d*5)%4)
		log.add(t, actUnlock, areaBrowser, d%3)
		log.add(t, actLock, areaCloud, (d*3)%5)
		log.add(t, actShred, areaWipe, d%4/3)
	}
	log.setScore(now.AddDate(0, 0, -1), 66)
	log.setScore(now.AddDate(0, 0, -7), 58)
	for d := 1; d < 30; d++ { // the cards' history: slowly better
		t := now.AddDate(0, 0, -d)
		log.setPart(t, partDocs, 38+(30-d)/2+(d*7)%5)
		log.setPart(t, partDisk, 61+(30-d)/4)
		if d < 20 {
			log.setPart(t, partBrowser, 22+(20-d)*2)
		}
	}
	in := dashInputs{
		Now: now, SessionActive: true, SessionLeft: 27 * time.Minute, Unlocked: 3, OpenFiles: 1,
		Scanned: true, Unencrypted: 12,
		Browsers:      []dashBrowser{{"chrome", "Chrome", brNone}, {"edge", "Edge", brNone}},
		CloudDetected: true, CloudConfigured: true,
		Folders: 2, FoldersOpen: 1,
		PwVault: true, PwKnown: true, PwTotal: 84, PwWeak: 2, PwPwned: 1,
		SchedEnabled: true, SchedLast: now.Add(-20 * time.Hour), SchedFailed: true, SchedError: "ο δίσκος D: δεν βρέθηκε",
		SchedNext: now.Add(6 * time.Hour),
		UpdateOn:  true, UpdateFailed: true,
		Kit: 0, Archives: 142, LastShred: now.Add(-95 * time.Minute), LogOn: true,
	}
	addSampleScores(&in)
	if mod != nil {
		mod(&in)
	}
	return makeDashView(in, log, snoozes{}, rng)
}

// addSampleScores: documents, two drives and two browsers, with a bit of everything.
func addSampleScores(in *dashInputs) {
	now := in.Now
	var c core.DocCounts
	c.Locked = [core.DocTypes]int{41, 23, 9, 4}
	c.Unlocked[core.DocPDF][core.PlaceDownloads] = 7
	c.Unlocked[core.DocPDF][core.PlaceDesktop] = 3
	c.Unlocked[core.DocWord][core.PlaceDocuments] = 2
	c.Unlocked[core.DocText][core.PlaceCloud] = 14
	c.Unlocked[core.DocText][core.PlaceDesktop] = 2
	in.DocsOn = true
	in.Docs = core.DocInputs{Now: now, Scanned: true, ScanAt: now.AddDate(0, 0, -12), Counts: c,
		SessionUnlocked: 3, OfficeLeftovers: 2, FreeSpaceRisk: core.TriYes, FreeSpaceSSD: true}
	in.Drives = []core.DriveInputs{
		{Letter: "C:", System: true, BitLocker: core.BLOff, SSD: core.TriYes, RestorePoints: core.TriYes, Hiberfil: core.TriYes,
			PagefileCleared: core.TriNo, ThumbBytes: 212 << 20, BinItems: 18, Indexing: core.TriYes,
			LastFreeWipe: now.AddDate(0, -2, 0), LastDelete: now.AddDate(0, 0, -3), Leftovers: 4, Now: now},
		{Letter: "D:", BitLocker: core.BLOn, SSD: core.TriNo, RestorePoints: core.TriUnknown, Hiberfil: core.TriNo,
			PagefileCleared: core.TriNo, ThumbBytes: -1, BinItems: 0, Indexing: core.TriUnknown, Leftovers: -1, Now: now},
	}
	in.BrowserInfo = []core.BrowserInputs{
		{ID: "chrome", Name: "Chrome", VaultSetup: true, Migrated: true, NormalHasData: core.TriYes, Sync: core.SyncOn,
			ShortcutsReplaced: true, CSVLeft: 1, RelockOn: true},
		{ID: "edge", Name: "Edge", NormalHasData: core.TriNo, Sync: core.SyncUnknown, CSVLeft: 1},
	}
}

// previewDash renders the scene with its texts (Inter; Go Mono for the Consolas labels).
func previewDash(t *testing.T, v dashView, w int, scale, fs float64, hover, path string) *dashScene {
	m := newTextMeasure()
	s := buildDash(&v, w, scale, fs, hover, m)
	c := s.render()
	mono, err := opentype.Parse(gomono.TTF)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range s.texts {
		spec := dashFontSpec[tx.F]
		var face font.Face
		if spec.mono {
			face, _ = opentype.NewFace(mono, &opentype.FaceOptions{Size: tx.Px * 0.92, DPI: 72, Hinting: font.HintingFull})
		} else {
			face = m.face(spec.semi, tx.Px)
		}
		wd := float64(font.MeasureString(face, tx.S).Ceil())
		x := tx.R.x
		switch tx.Align {
		case alignCenter:
			x += (tx.R.w - wd) / 2
		case alignRight:
			x += tx.R.w - wd
		}
		d := font.Drawer{Dst: c.img, Src: image.NewUniform(tx.Col), Face: face,
			Dot: fixed.P(int(math.Round(x)), int(math.Round(tx.R.y+m.ascent(tx.F, tx.Px))))}
		d.DrawString(tx.S)
	}
	if path != "" {
		out := image.NewRGBA(image.Rect(0, 0, s.W+44, s.H+44))
		draw.Draw(out, out.Bounds(), image.NewUniform(cBg), image.Point{}, draw.Src)
		draw.Draw(out, c.img.Bounds().Add(image.Pt(22, 22)), c.img, image.Point{}, draw.Src)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		png.Encode(f, out)
		f.Close()
	}
	return s
}

func TestPreviewDashboard(t *testing.T) {
	// 586 px: the content width at the 860 px minimum window width (230 sidebar, 2×22 margins)
	previewDash(t, sampleDash(rangeToday), 586, 1, 1, "row:browsers", "/tmp/dash-100.png")
	previewDash(t, sampleDash(range7), 586, 1, 1.75, "", "/tmp/dash-175.png")
	previewDash(t, sampleDash(range30), 1100, 1, 1, "col:27", "/tmp/dash-wide-100.png")
	previewDash(t, sampleDash(rangeToday), 1100, 1, 1.75, "", "/tmp/dash-wide-175.png")
	previewDash(t, sampleDash(rangeToday), 586, 1.5, 1, "col:14", "/tmp/dash-150dpi.png")

	// the score cards
	wide := sampleDash(range7)
	wide.HowOpen = true
	previewDash(t, wide, 1100, 1, 1, "dtype:0", "/tmp/dash-scores-wide.png")
	previewDash(t, sampleDash(rangeToday), 586, 1, 1.75, "", "/tmp/dash-scores-narrow-175.png")
	// BitLocker not reported by Windows: «BitLocker: άγνωστο — έλεγξε στις Ρυθμίσεις»,
	// and the drive's score capped (core.DiskScoreCapBitLockerUnknown)
	unk := sampleDashMod(range7, func(in *dashInputs) {
		in.Drives = in.Drives[1:2]
		in.Drives[0].Letter, in.Drives[0].System, in.Drives[0].BitLocker = "C:", true, core.BLUnknown
		in.SelDrive = "C:"
	})
	previewDash(t, unk, 1100, 1, 1, "", "/tmp/dash-scores-bitlocker-unknown.png")

	// the sidebar: nine rows (the new first one «Επισκόπηση»), «Σχετικά» in the footer
	sb := image.NewRGBA(image.Rect(0, 0, 460, 9*46+footerHeight+20))
	draw.Draw(sb, sb.Bounds(), image.NewUniform(cSide), image.Point{}, draw.Src)
	icons := []int{iconOverview, iconLock, iconUnlock, iconPeople, iconCloud, iconKey, iconGlobe, iconMail, iconSearch}
	nav := renderNav(230, 9*46, 9, 46, 0, 4, 1, icons, 1)
	draw.Draw(sb, nav.img.Bounds(), nav.img, image.Point{}, draw.Src)
	foot := renderSideFooter(230, footerHeight, true, true, footAbout, 1, 1)
	draw.Draw(sb, foot.img.Bounds().Add(image.Pt(0, 9*46+10)), foot.img, image.Point{}, draw.Src)
	big := image.NewRGBA(image.Rect(0, 0, 4*40, 2*40))
	draw.Draw(big, big.Bounds(), image.NewUniform(cCard), image.Point{}, draw.Src)
	bc := &canvas{big, big.Bounds().Dx(), big.Bounds().Dy()}
	for i, ic := range []int{iconOverview, iconFolder, iconClock, iconRefresh, iconCheck, iconLock, iconAlert, iconGlobe} {
		drawIcon(bc, ic, float64(20+40*(i%4)), float64(20+40*(i/4)), 12, cDashInk, cCard)
	}
	draw.Draw(sb, big.Bounds().Add(image.Pt(260, 20)), big, image.Point{}, draw.Src)
	f, _ := os.Create("/tmp/dash-sidebar.png")
	png.Encode(f, sb)
	f.Close()
}

// TestDashLayoutFits: nothing is drawn outside the page, nothing overlaps the next
// line, at every width and font size.
func TestDashLayoutFits(t *testing.T) {
	m := newTextMeasure()
	for _, w := range []int{586, 700, 900, 1400} {
		for _, fs := range []float64{1, 1.15, 1.3, 1.45, 1.6, 1.75} {
			for _, sc := range []float64{1, 1.5} {
				for rng := 0; rng < rangeCount; rng++ {
					v := sampleDash(rng)
					W := int(float64(w) * sc)
					s := buildDash(&v, W, sc, fs, "", m)
					for _, tx := range s.texts {
						if tx.R.x < -0.5 || tx.R.x+tx.R.w > float64(W)+0.5 || tx.R.y < 0 || tx.R.y+tx.R.h > float64(s.H) {
							t.Errorf("w=%d fs=%.2f sc=%.1f: %q outside the page: %+v (H %d)", w, fs, sc, tx.S, tx.R, s.H)
						}
						if m.width(tx.F, tx.Px, tx.S) > tx.R.w+1 {
							t.Errorf("w=%d fs=%.2f sc=%.1f: %q does not fit its box", w, fs, sc, tx.S)
						}
					}
					for _, h := range s.hits {
						if h.R.x < -0.5 || h.R.x+h.R.w > float64(W)+0.5 {
							t.Errorf("w=%d fs=%.2f: hit %s outside: %+v", w, fs, h.ID, h.R)
						}
					}
				}
			}
		}
	}
}
