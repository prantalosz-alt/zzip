package main

// The three score cards of «Επισκόπηση»: «Προστασία εγγράφων», «Προστασία δίσκου» and
// «Προστασία browser» (scores in core/protscore.go), how they make the big number,
// and what they add to «Χρειάζεσαι εσύ». Pure Go, tested; dashlayout_prot.go draws it.

import (
	"fmt"
	"sort"
	"strings"

	"chazip/core"
)

// partNames: the lines of «Πώς υπολογίζεται». A function, not a var: the translation
// must happen after setLang, which runs long after package variables are built.
func partNames() [4]string {
	return [4]string{T("Ρυθμίσεις του Zzip"), T("Έγγραφα"), T("Δίσκος"), T("Browser")}
}

// dashParts: the parts of the overall score; base is the «Προστασία» part.
func dashParts(in dashInputs, base int) []core.Part {
	ps := []core.Part{{ID: "base", Weight: core.WeightBase, Score: base, Known: true}}
	if in.DocsOn {
		s, ok := core.ScoreChecks(core.DocChecks(in.Docs))
		ps = append(ps, core.Part{ID: "docs", Weight: core.WeightDocs, Score: s, Known: ok})
	}
	if len(in.Drives) > 0 {
		s, ok := core.DiskScore(in.Drives)
		ps = append(ps, core.Part{ID: "disk", Weight: core.WeightDisk, Score: s, Known: ok})
	}
	if len(in.BrowserInfo) > 0 {
		s, ok := core.BrowserScore(in.BrowserInfo)
		ps = append(ps, core.Part{ID: "browser", Weight: core.WeightBrowser, Score: s, Known: ok})
	}
	return ps
}

// partGain: overall points gained when a card's check is fully fixed.
func partGain(in dashInputs, card, ctx, id string) int {
	base := scoreOf(baseFactors(in))
	ps := dashParts(in, base)
	before := core.Overall(ps)
	for i := range ps {
		if ps[i].ID != card {
			continue
		}
		switch card {
		case "docs":
			ps[i].Score, ps[i].Known = core.ScoreChecks(core.FixedCheck(core.DocChecks(in.Docs), id))
		case "disk":
			ps[i].Score, ps[i].Known = core.DiskScoreFixing(in.Drives, ctx, id)
		case "browser":
			ps[i].Score, ps[i].Known = core.BrowserScoreFixing(in.BrowserInfo, ctx, id)
		}
	}
	return core.Overall(ps) - before
}

// protCard is one card as shown.
type protCard struct {
	ID, Title  string
	Score      int
	Known      bool
	Delta      int
	DeltaText  string
	DeltaKnown bool
	Trend      []int // 30 days, today last (−1: none)
	Meaning    string
	Tabs       []string // drives / browsers (one: no selector)
	TabIDs     []string
	Sel        int
	Ctx        string         // the selected drive letter / browser id
	Types      []docTypeRow   // documents only
	Checks     []core.Check   // the check rows
	Gains      map[string]int // check id -> overall points
}

// docTypeRow: one row of «Προστασία εγγράφων».
type docTypeRow struct {
	Type             core.DocType
	Locked, Unlocked int
	Where            string // «Λήψεις 7 · Επιφάνεια 5»
	State            core.CheckState
	Known            bool // a scan result exists
}

// partLine: one line of «Πώς υπολογίζεται».
type partLine struct {
	Name          string
	Weight, Score int
	Known         bool
}

const trendDays = 30

// protMeaning: «Τι σημαίνει» of one card. A function, not a map var, so the text is
// translated when it is shown and not when the package is loaded.
func protMeaning(card string) string {
	switch card {
	case "docs":
		return T("Τι σημαίνει: Μετρά πόσα PDF, Word, Excel και κείμενα είναι κλειδωμένα και πού έμειναν ανοιχτά. Δεν εγγυάται ότι δεν υπάρχει κανένα ίχνος.")
	case "disk":
		return T("Τι σημαίνει: Μετρά πόσο προστατεύει ο δίσκος ό,τι σβήνεις ή αφήνεις ανοιχτό· το BitLocker μετρά περισσότερο. Ό,τι είναι «άγνωστο» δεν μετρά.")
	case "browser":
		return T("Τι σημαίνει: Μετρά αν κωδικοί, ιστορικό και cookies υπάρχουν μόνο κλειδωμένα. Δεν βλέπει τι κρατά ο λογαριασμός σου στο cloud.")
	}
	return ""
}

// protCards builds the cards (only those with inputs).
func protCards(in dashInputs, log *actLog, rng int) []protCard {
	var out []protCard
	if in.DocsOn {
		c := protCard{ID: "docs", Title: T("Προστασία εγγράφων")}
		cs := core.DocChecks(in.Docs)
		c.Score, c.Known = core.ScoreChecks(cs)
		for t := core.DocType(0); t < core.DocTypes; t++ {
			r := docTypeRow{Type: t, Locked: in.Docs.Counts.Locked[t], Unlocked: in.Docs.Counts.UnlockedOf(t), State: cs[t].State, Known: in.Docs.Scanned}
			r.Where = whereGR(in.Docs.Counts.Unlocked[t])
			c.Types = append(c.Types, r)
		}
		c.Checks = cs[core.DocTypes:]
		out = append(out, c)
	}
	if len(in.Drives) > 0 {
		c := protCard{ID: "disk", Title: T("Προστασία δίσκου")}
		c.Score, c.Known = core.DiskScore(in.Drives)
		sel := 0
		for i, d := range in.Drives {
			label := d.Letter
			if d.SSD == core.TriYes {
				label += " SSD"
			} else if d.SSD == core.TriNo {
				label += " HDD"
			}
			c.Tabs, c.TabIDs = append(c.Tabs, label), append(c.TabIDs, d.Letter)
			if d.Letter == in.SelDrive {
				sel = i
			}
		}
		c.Sel, c.Ctx = sel, in.Drives[sel].Letter
		c.Checks = core.DiskChecks(in.Drives[sel])
		out = append(out, c)
	}
	if len(in.BrowserInfo) > 0 {
		c := protCard{ID: "browser", Title: T("Προστασία browser")}
		c.Score, c.Known = core.BrowserScore(in.BrowserInfo)
		sel := 0
		for i, b := range in.BrowserInfo {
			c.Tabs, c.TabIDs = append(c.Tabs, b.Name), append(c.TabIDs, b.ID)
			if b.ID == in.SelBrowser {
				sel = i
			}
		}
		c.Sel, c.Ctx = sel, in.BrowserInfo[sel].ID
		c.Checks = core.BrowserChecks(in.BrowserInfo[sel])
		out = append(out, c)
	}
	today := wallDay(in.Now)
	back := map[int]int64{rangeToday: 1, range7: 7, range30: 30}[rng]
	for i := range out {
		c := &out[i]
		c.Meaning = protMeaning(c.ID)
		if len(c.Tabs) < 2 {
			c.Tabs, c.TabIDs = nil, nil
		}
		c.Gains = map[string]int{}
		for _, ch := range c.Checks {
			if ch.State == core.CheckWarn || ch.State == core.CheckBad {
				c.Gains[ch.ID] = partGain(in, c.ID, c.Ctx, ch.ID)
			}
		}
		pi := map[string]int{"docs": partDocs, "disk": partDisk, "browser": partBrowser}[c.ID]
		c.Trend = make([]int, trendDays)
		for k := range c.Trend {
			c.Trend[k] = -1
		}
		if log != nil && in.LogOn {
			c.Trend = log.partTrend(pi, trendDays, in.Now)
			if prev, ok := log.partBefore(pi, today-back, today); ok && c.Known {
				c.Delta, c.DeltaKnown = c.Score-prev, true
				c.DeltaText = deltaTextGR(c.Delta, rng)
			}
		}
		if c.Known {
			c.Trend[trendDays-1] = c.Score
		}
	}
	return out
}

// deltaTextGR: «12 από χθες», «ίδιο με χθες».
func deltaTextGR(d, rng int) string {
	if d < 0 {
		d = -d
	}
	switch rng {
	case rangeToday:
		if d == 0 {
			return T("ίδιο με χθες")
		}
		return Tf("%d από χθες", d)
	case range7:
		if d == 0 {
			return T("ίδιο με πριν 7 ημέρες")
		}
		return Tf("%d από πριν 7 ημέρες", d)
	case range30:
		if d == 0 {
			return T("ίδιο με πριν 30 ημέρες")
		}
		return Tf("%d από πριν 30 ημέρες", d)
	}
	return ""
}

// whereGR: the places with plaintext documents, most first («Λήψεις 7 · Επιφάνεια 5»).
func whereGR(n [core.DocPlaces]int) string {
	idx := []int{}
	for p, v := range n {
		if v > 0 {
			idx = append(idx, p)
		}
	}
	sort.SliceStable(idx, func(a, b int) bool { return n[idx[a]] > n[idx[b]] })
	var parts []string
	for _, p := range idx {
		parts = append(parts, fmt.Sprintf("%s %d", T(core.DocPlaceNames[p]), n[p]))
	}
	return strings.Join(parts, " · ")
}

// protPartLines: «Πώς υπολογίζεται».
func protPartLines(in dashInputs) []partLine {
	var out []partLine
	pn := partNames()
	names := map[string]string{"base": pn[0], "docs": pn[1], "disk": pn[2], "browser": pn[3]}
	for _, p := range dashParts(in, scoreOf(baseFactors(in))) {
		out = append(out, partLine{Name: names[p.ID], Weight: int(p.Weight), Score: p.Score, Known: p.Known})
	}
	return out
}

// protFixButton: the label of «Διόρθωσε» for a fix.
func protFixButton(fix string) string {
	switch {
	case strings.HasPrefix(fix, "lock:"):
		return T("Κλείδωσέ τα")
	case fix == "scan":
		return T("Σάρωση τώρα")
	}
	return T("Διόρθωσε")
}

// protNeeds: «Χρειάζεσαι εσύ» items from the cards' checks (every drive and every
// counted browser, not only the one shown), each with the points it gives back.
func protNeeds(in dashInputs, sn snoozes) []dashNeed {
	var out []dashNeed
	add := func(card, ctx, ctxName string, c core.Check, count int) {
		if (c.State != core.CheckWarn && c.State != core.CheckBad) || c.Fix == "" {
			return
		}
		id := "p:" + card + ":" + ctx + ":" + c.ID
		if sn.hidden(id, count, in.Now) {
			return
		}
		g := partGain(in, card, ctx, c.ID)
		if g < 1 {
			return
		}
		title := c.Title
		if ctxName != "" {
			title = Tf("%s · %s", title, ctxName)
		}
		out = append(out, dashNeed{ID: id, Count: count, Title: title, Sub: capFirst(c.Sub) + ".",
			Button: protFixButton(c.Fix), Go: goProt, Arg: c.Fix + "|" + ctx, Gain: g})
	}
	if in.DocsOn {
		cs := core.DocChecks(in.Docs)
		for i, c := range cs {
			n := 0
			if i < int(core.DocTypes) {
				n = in.Docs.Counts.UnlockedOf(core.DocType(i))
				if pluralIsOne(curLang(), n) {
					c.Title = Tf("1 ξεκλείδωτο %s", T(core.DocTypeNames[i]))
				} else {
					c.Title = Tf("%d ξεκλείδωτα %s", n, T(core.DocTypeNames[i]))
				}
				if w := whereGR(in.Docs.Counts.Unlocked[i]); w != "" {
					c.Sub = Tf("Στα %s. Κλείδωσέ τα με τον κωδικό της συνεδρίας· τα πρωτότυπα σβήνονται αφού επαληθευτεί το κλείδωμα", w)
				}
			}
			add("docs", "", "", c, n)
		}
	}
	for _, d := range in.Drives {
		for _, c := range core.DiskChecks(d) {
			add("disk", d.Letter, d.Letter, c, 0)
		}
	}
	for _, b := range core.BrowsersCounted(in.BrowserInfo) {
		for _, c := range core.BrowserChecks(b) {
			add("browser", b.ID, b.Name, c, 0)
		}
	}
	return out
}
