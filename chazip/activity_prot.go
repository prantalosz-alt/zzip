package main

// What the three score cards of «Επισκόπηση» keep in the activity log (the same
// DPAPI-sealed store, activity_windows.go): one score per day per card (30 days, for
// the sparkline and the delta pill) and a few counts: documents per kind and folder
// category from the last «Έλεγχος», locked documents per kind, and the dates of the
// last free-space wipe / plaintext deletion per drive letter. Never a name or a path:
// the API takes only numbers, kinds and drive letters.

import (
	"strconv"
	"strings"
	"time"

	"chazip/core"
)

// The cards with a history.
const (
	partDocs = iota
	partDisk
	partBrowser
	partCount
)

// Where locked documents are counted.
const (
	srcArchives = iota // «όνομα.pdf.zzip» files («Τα αρχεία μου»)
	srcFolders         // locked folders (counted while one is open)
	srcCloud           // the cloud folder (counted while it is open)
	lockSrcs
)

type protMemo struct {
	ScanAt      int64 // unix seconds of the last full «Έλεγχος» (0: none)
	Unlocked    [core.DocTypes][core.DocPlaces]int
	Locked      [lockSrcs][core.DocTypes]int
	LockedKnown [lockSrcs]bool
	FreeWipe    map[byte]int64 // drive letter 'c' -> unix seconds
	Deleted     map[byte]int64
	Leftovers   int // −1: never searched
}

func newProtMemo() protMemo {
	return protMemo{FreeWipe: map[byte]int64{}, Deleted: map[byte]int64{}, Leftovers: -1}
}

func (m protMemo) clone() protMemo {
	c := m
	c.FreeWipe, c.Deleted = map[byte]int64{}, map[byte]int64{}
	for k, v := range m.FreeWipe {
		c.FreeWipe[k] = v
	}
	for k, v := range m.Deleted {
		c.Deleted[k] = v
	}
	return c
}

// driveKey: 'c' for "C:", "c:\\…" (0 if not a drive letter).
func driveKey(s string) byte {
	if len(s) < 2 || s[1] != ':' {
		return 0
	}
	c := s[0] | 0x20
	if c < 'a' || c > 'z' {
		return 0
	}
	return c
}

func b36(v int64) string { return strconv.FormatInt(v, 36) }

// encode: tokens "m<…>" of the store, only [0-9a-z=] characters.
func (m protMemo) encode() []string {
	var out []string
	if m.ScanAt > 0 {
		out = append(out, "ma="+b36(m.ScanAt))
		for t := range m.Unlocked {
			for p, n := range m.Unlocked[t] {
				if n > 0 {
					out = append(out, "mu"+strconv.Itoa(t)+strconv.Itoa(p)+"="+b36(int64(n)))
				}
			}
		}
	}
	for s := range m.Locked {
		if !m.LockedKnown[s] {
			continue
		}
		out = append(out, "mk"+strconv.Itoa(s)+"=1")
		for t, n := range m.Locked[s] {
			if n > 0 {
				out = append(out, "ml"+strconv.Itoa(s)+strconv.Itoa(t)+"="+b36(int64(n)))
			}
		}
	}
	for c := byte('a'); c <= 'z'; c++ {
		if v := m.FreeWipe[c]; v > 0 {
			out = append(out, "mw"+string(c)+"="+b36(v))
		}
		if v := m.Deleted[c]; v > 0 {
			out = append(out, "mx"+string(c)+"="+b36(v))
		}
	}
	if m.Leftovers >= 0 {
		out = append(out, "mn="+b36(int64(m.Leftovers)))
	}
	return out
}

// decode reads one token (without its "m"); anything unreadable is skipped.
func (m *protMemo) decode(tok string) {
	key, val, ok := strings.Cut(tok, "=")
	v, err := strconv.ParseInt(val, 36, 64)
	if !ok || err != nil || v < 0 || key == "" {
		return
	}
	digit := func(i int, lim int) (int, bool) {
		if i >= len(key) {
			return 0, false
		}
		d := int(key[i] - '0')
		return d, d >= 0 && d < lim
	}
	n := int(min(v, 1<<30))
	switch key[0] {
	case 'a':
		m.ScanAt = v
	case 'u':
		t, ok1 := digit(1, int(core.DocTypes))
		p, ok2 := digit(2, int(core.DocPlaces))
		if ok1 && ok2 && len(key) == 3 {
			m.Unlocked[t][p] = n
		}
	case 'k':
		if s, ok := digit(1, lockSrcs); ok && len(key) == 2 {
			m.LockedKnown[s] = true
		}
	case 'l':
		s, ok1 := digit(1, lockSrcs)
		t, ok2 := digit(2, int(core.DocTypes))
		if ok1 && ok2 && len(key) == 3 {
			m.Locked[s][t] = n
		}
	case 'w', 'x':
		if len(key) == 2 && key[1] >= 'a' && key[1] <= 'z' {
			if key[0] == 'w' {
				m.FreeWipe[key[1]] = v
			} else {
				m.Deleted[key[1]] = v
			}
		}
	case 'n':
		m.Leftovers = n
	}
}

// setPart remembers today's score of card i; true if it changed.
func (l *actLog) setPart(now time.Time, i, score int) bool {
	score = max(0, min(100, score))
	l.mu.Lock()
	defer l.mu.Unlock()
	d := wallDay(now)
	if v, ok := l.parts[i][d]; ok && v == score {
		return false
	}
	l.parts[i][d] = score
	l.pruneLocked(now)
	return true
}

// partBefore: as scoreBefore, for card i.
func (l *actLog) partBefore(i int, target, today int64) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, _, ok := dayBefore(l.parts[i], target, today)
	return s, ok
}

// partTrend: the card's score per day for the last days days (today last; −1: none).
func (l *actLog) partTrend(i, days int, now time.Time) []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	day := wallDay(now)
	out := make([]int, days)
	for k := range out {
		v, ok := l.parts[i][day-int64(days-1-k)]
		if !ok {
			v = -1
		}
		out[k] = v
	}
	return out
}

// memoCopy: the remembered counts.
func (l *actLog) memoCopy() protMemo {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.memo.clone()
}

// updateMemo changes the remembered counts.
func (l *actLog) updateMemo(f func(m *protMemo)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f(&l.memo)
}

// scanMemo: what a finished «Έλεγχος» leaves: documents per kind and place, its time.
func scanMemo(m *protMemo, at time.Time, found []finding, home string, clouds []string) {
	m.ScanAt = at.Unix()
	m.Unlocked = [core.DocTypes][core.DocPlaces]int{}
	for _, f := range found {
		if t, ok := core.DocTypeOf(f.Path); ok {
			m.Unlocked[t][core.DocPlaceOf(f.Path, home, clouds)]++
		}
	}
}

// lockedArchiveCounts: documents per kind among .zzip names.
func lockedArchiveCounts(names []string) (out [core.DocTypes]int) {
	for _, n := range names {
		if t, ok := core.DocTypeOfLocked(n); ok {
			out[t]++
		}
	}
	return out
}

// lockedEntryCounts: documents per kind among plain names (locked folder / cloud folder).
func lockedEntryCounts(names []string) (out [core.DocTypes]int) {
	for _, n := range names {
		if t, ok := core.DocTypeOf(n); ok {
			out[t]++
		}
	}
	return out
}

// noteDeleted: plaintext originals at paths were deleted at now (only their drive
// letters are kept); false if none had one, so nothing needs saving.
func (m *protMemo) noteDeleted(paths []string, now int64) bool {
	changed := false
	for _, p := range paths {
		if k := driveKey(p); k != 0 {
			if m.Deleted == nil {
				m.Deleted = map[byte]int64{}
			}
			m.Deleted[k] = now
			changed = true
		}
	}
	return changed
}
