package main

// «Καταγραφή δραστηριότητας (μόνο αριθμοί)»: how many times Zzip locked, unlocked,
// shredded and relocked something, per hour of the local clock, for the «Επισκόπηση»
// chart. Only counts are kept: the API takes no names or paths, so none can be
// stored. 30 days are kept, plus one protection score per day (for the delta pill).
// The Windows side keeps it DPAPI-protected in the settings (activity_windows.go).

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type actKind uint8

const (
	actLock   actKind = iota // a new .zzip, files put in the cloud folder / a locked folder, a browser locked
	actUnlock                // an archive opened or extracted, a vault / folder / browser unlocked, a session started
	actShred                 // a wipe job that destroyed something
	actRelock                // files Zzip had unlocked, locked again at the session end
	actKinds
)

type actArea uint8

const (
	areaArchive   actArea = iota // .zzip files
	areaSession                  // «Συνεδρία εργασίας»
	areaBrowser                  // locked Chrome / Edge / Brave
	areaCloud                    // «Φάκελος cloud»
	areaFolder                   // «Κλειδωμένοι φάκελοι»
	areaPasswords                // «Κωδικοί»
	areaWipe                     // «Οριστική διαγραφή» and the other wipe tools
	areaSchedule                 // scheduled cleaning (from the schedule's own run log, never stored here)
	areaBackup                   // «Αντίγραφα ασφαλείας»: a backup (actLock) or a restore (actUnlock)
	actAreas
)

const (
	actKeepDays  = 30 // activity: today and the 29 days before it
	actScoreDays = 31 // scores: also the day 30 days ago (the «30 ημέρες» delta)
	actFormat    = "a1"
)

type actCounts [actKinds][actAreas]uint16

// actLog is safe for concurrent use (events come from worker goroutines).
type actLog struct {
	mu     sync.Mutex
	hours  map[int64]*actCounts     // wall-clock hour index (see wallHour) -> counts
	scores map[int64]int            // wall-clock day index -> protection score 0…100
	parts  [partCount]map[int64]int // the same for the three cards (documents, disk, browser)
	memo   protMemo                 // counts the cards remember between runs
}

func newActLog() *actLog {
	l := &actLog{hours: map[int64]*actCounts{}, scores: map[int64]int{}}
	for i := range l.parts {
		l.parts[i] = map[int64]int{}
	}
	l.memo = newProtMemo()
	return l
}

// wallHour numbers the hours of the local wall clock (a day always has 24, whatever
// the time zone or summer time), so "14:00–15:00 on the 3rd" is one bucket.
func wallHour(t time.Time) int64 {
	y, m, d := t.Date()
	return time.Date(y, m, d, t.Hour(), 0, 0, 0, time.UTC).Unix() / 3600
}

func wallDay(t time.Time) int64 { return floorDiv(wallHour(t), 24) }

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// wallTime is the local time at the start of wall-clock hour h.
func wallTime(h int64, loc *time.Location) time.Time {
	u := time.Unix(h*3600, 0).UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), u.Hour(), 0, 0, 0, loc)
}

// add counts n events at time t (older than the kept days: ignored).
func (l *actLog) add(t time.Time, k actKind, a actArea, n int) {
	if k >= actKinds || a >= actAreas || n <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	h := wallHour(t)
	c := l.hours[h]
	if c == nil {
		c = &actCounts{}
		l.hours[h] = c
	}
	v := int(c[k][a]) + n
	if v > 0xFFFF {
		v = 0xFFFF
	}
	c[k][a] = uint16(v)
}

// actFutureDays: buckets this many days after today are kept, further ones are dropped.
// A clock a little ahead (a wrong time zone, a bad RTC, a VM resuming) must lose
// nothing, but a clock that jumps years forward used to leave a bucket per hour it
// visited, for ever: nothing deleted what was in the future, and every single event
// re-sealed the whole log into the settings.
const actFutureDays = 2

// prune drops what is older than the kept days and what is further ahead than
// actFutureDays. Events shortly after now are kept (a clock set back must not lose
// them). Only the callers that pass the real clock (actRecordN, the start-up load) prune
// the future: setScore / setPart are also called with a day in the past and must never
// delete today's buckets.
func (l *actLog) prune(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	l.pruneFutureLocked(now)
}

func (l *actLog) pruneLocked(now time.Time) {
	day := wallDay(now)
	firstHour := (day - actKeepDays + 1) * 24
	for h := range l.hours {
		if h < firstHour {
			delete(l.hours, h)
		}
	}
	for d := range l.scores {
		if d < day-actScoreDays+1 {
			delete(l.scores, d)
		}
	}
	for _, m := range l.parts {
		for d := range m {
			if d < day-actScoreDays+1 {
				delete(m, d)
			}
		}
	}
}

// pruneFutureLocked drops everything dated after day + actFutureDays. Caller holds mu.
func (l *actLog) pruneFutureLocked(now time.Time) {
	day := wallDay(now)
	lastDay := day + actFutureDays
	lastHour := (lastDay+1)*24 - 1 // the last hour of that day
	for h := range l.hours {
		if h > lastHour {
			delete(l.hours, h)
		}
	}
	for d := range l.scores {
		if d > lastDay {
			delete(l.scores, d)
		}
	}
	for _, m := range l.parts {
		for d := range m {
			if d > lastDay {
				delete(m, d)
			}
		}
	}
}

// setScore remembers today's protection score; true if it changed.
func (l *actLog) setScore(now time.Time, score int) bool {
	score = max(0, min(100, score))
	l.mu.Lock()
	defer l.mu.Unlock()
	d := wallDay(now)
	if v, ok := l.scores[d]; ok && v == score {
		return false
	}
	l.scores[d] = score
	l.pruneLocked(now)
	return true
}

// scoreBefore is the score to compare with: the last one saved on or before day
// target, else the oldest one between target and today (exclusive). ok false: none.
func (l *actLog) scoreBefore(target, today int64) (score int, day int64, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return dayBefore(l.scores, target, today)
}

func dayBefore(m map[int64]int, target, today int64) (score int, day int64, ok bool) {
	best, found := int64(0), false
	for d := range m {
		if d <= target && (!found || d > best) {
			best, found = d, true
		}
	}
	if !found {
		for d := range m {
			if d > target && d < today && (!found || d < best) {
				best, found = d, true
			}
		}
	}
	if !found {
		return 0, 0, false
	}
	return m[best], best, true
}

// count sums the events of the kinds and areas (nil = all) in hours [from, to).
func (l *actLog) count(from, to int64, kinds []actKind, areas []actArea) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for h, c := range l.hours {
		if h < from || h >= to {
			continue
		}
		for k := actKind(0); k < actKinds; k++ {
			if kinds != nil && !hasKind(kinds, k) {
				continue
			}
			for a := actArea(0); a < actAreas; a++ {
				if areas == nil || hasArea(areas, a) {
					n += int(c[k][a])
				}
			}
		}
	}
	return n
}

func hasKind(l []actKind, k actKind) bool {
	for _, v := range l {
		if v == k {
			return true
		}
	}
	return false
}

func hasArea(l []actArea, a actArea) bool {
	for _, v := range l {
		if v == a {
			return true
		}
	}
	return false
}

// last is the latest hour with an event of kind k (ok false: none).
func (l *actLog) last(k actKind) (int64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	best, ok := int64(0), false
	for h, c := range l.hours {
		n := 0
		for a := actArea(0); a < actAreas; a++ {
			n += int(c[k][a])
		}
		if n > 0 && (!ok || h > best) {
			best, ok = h, true
		}
	}
	return best, ok
}

func (l *actLog) clone() *actLog {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := newActLog()
	for h, v := range l.hours {
		cp := *v
		c.hours[h] = &cp
	}
	for d, v := range l.scores {
		c.scores[d] = v
	}
	for i, m := range l.parts {
		for d, v := range m {
			c.parts[i][d] = v
		}
	}
	c.memo = l.memo.clone()
	return c
}

// encode: "a1|h<hour>:<kind><area>=<n>,…;s<day>=<score>;…" (base 36, sorted). Only
// the characters [0-9a-z|;:=,-] can ever appear.
func (l *actLog) encode() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var parts []string
	hs := make([]int64, 0, len(l.hours))
	for h := range l.hours {
		hs = append(hs, h)
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
	for _, h := range hs {
		c := l.hours[h]
		var cells []string
		for k := actKind(0); k < actKinds; k++ {
			for a := actArea(0); a < actAreas; a++ {
				if n := c[k][a]; n > 0 {
					cells = append(cells, strconv.Itoa(int(k))+strconv.Itoa(int(a))+"="+strconv.FormatInt(int64(n), 36))
				}
			}
		}
		if len(cells) > 0 {
			parts = append(parts, "h"+strconv.FormatInt(h, 36)+":"+strings.Join(cells, ","))
		}
	}
	ds := make([]int64, 0, len(l.scores))
	for d := range l.scores {
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	for _, d := range ds {
		parts = append(parts, "s"+strconv.FormatInt(d, 36)+"="+strconv.Itoa(l.scores[d]))
	}
	for i, m := range l.parts {
		ds := make([]int64, 0, len(m))
		for d := range m {
			ds = append(ds, d)
		}
		sort.Slice(ds, func(a, b int) bool { return ds[a] < ds[b] })
		for _, d := range ds {
			parts = append(parts, "p"+strconv.Itoa(i)+strconv.FormatInt(d, 36)+"="+strconv.Itoa(m[d]))
		}
	}
	parts = append(parts, l.memo.encode()...)
	return actFormat + "|" + strings.Join(parts, ";")
}

// decodeActLog reads encode's text; anything unreadable is skipped (an empty log at
// worst), never an error that would stop Zzip.
func decodeActLog(s string) *actLog {
	l := newActLog()
	head, body, ok := strings.Cut(s, "|")
	if !ok || head != actFormat {
		return l
	}
	for _, p := range strings.Split(body, ";") {
		switch {
		case strings.HasPrefix(p, "h"):
			hs, cells, ok := strings.Cut(p[1:], ":")
			h, err := strconv.ParseInt(hs, 36, 64)
			if !ok || err != nil {
				continue
			}
			c := &actCounts{}
			any := false
			for _, cell := range strings.Split(cells, ",") {
				key, val, ok := strings.Cut(cell, "=")
				n, err := strconv.ParseInt(val, 36, 64)
				if !ok || err != nil || len(key) != 2 || n <= 0 {
					continue
				}
				k, a := actKind(key[0]-'0'), actArea(key[1]-'0')
				if k >= actKinds || a >= actAreas {
					continue
				}
				c[k][a] = uint16(min(n, 0xFFFF))
				any = true
			}
			if any {
				l.hours[h] = c
			}
		case strings.HasPrefix(p, "s"):
			ds, val, ok := strings.Cut(p[1:], "=")
			d, err1 := strconv.ParseInt(ds, 36, 64)
			v, err2 := strconv.Atoi(val)
			if ok && err1 == nil && err2 == nil && v >= 0 && v <= 100 {
				l.scores[d] = v
			}
		case strings.HasPrefix(p, "p") && len(p) > 2:
			i := int(p[1] - '0')
			ds, val, ok := strings.Cut(p[2:], "=")
			d, err1 := strconv.ParseInt(ds, 36, 64)
			v, err2 := strconv.Atoi(val)
			if ok && err1 == nil && err2 == nil && i >= 0 && i < partCount && v >= 0 && v <= 100 {
				l.parts[i][d] = v
			}
		case strings.HasPrefix(p, "m"):
			l.memo.decode(p[1:])
		}
	}
	return l
}

// ---- chart data ----

// dashRange is the «Σήμερα / 7 ημέρες / 30 ημέρες» switch.
const (
	rangeToday = iota
	range7
	range30
	rangeCount
)

// actBucket is one column of the dot chart.
type actBucket struct {
	start          int64 // first wall-clock hour
	lock, unlock   int   // lock includes relock
	shred          int
	future, isLast bool
}

func (b actBucket) total() int { return b.lock + b.unlock + b.shred }

// buckets: per hour of today, or per day of the last 7 / 30 days (today last).
// nowPos is where «ΤΩΡΑ» goes, in columns from the left edge.
func (l *actLog) buckets(rng int, now time.Time) (out []actBucket, nowPos float64) {
	day := wallDay(now)
	n, width, first := 24, int64(1), day*24
	switch rng {
	case range7:
		n, width, first = 7, 24, (day-6)*24
	case range30:
		n, width, first = 30, 24, (day-29)*24
	}
	cur := wallHour(now)
	frac := float64(now.Minute())/60 + float64(now.Second())/3600
	for i := 0; i < n; i++ {
		s := first + int64(i)*width
		b := actBucket{start: s, future: s > cur, isLast: i == n-1}
		if !b.future {
			b.lock = l.count(s, s+width, []actKind{actLock, actRelock}, nil)
			b.unlock = l.count(s, s+width, []actKind{actUnlock}, nil)
			b.shred = l.count(s, s+width, []actKind{actShred}, nil)
		}
		out = append(out, b)
	}
	if rng == rangeToday {
		nowPos = float64(now.Hour()) + frac
	} else {
		nowPos = float64(n-1) + (float64(now.Hour())+frac)/24
	}
	return out, nowPos
}

// spark is the events of the areas per day, for the last days days (today last).
func (l *actLog) spark(areas []actArea, days int, now time.Time) []int {
	day := wallDay(now)
	out := make([]int, days)
	for i := range out {
		d := day - int64(days-1-i)
		out[i] = l.count(d*24, d*24+24, nil, areas)
	}
	return out
}

// dotSplit gives how many of rows dots each kind fills in a column: one dot stands
// for unit events (the same unit for the whole chart); a kind with any event gets at
// least one dot; the column never has more than rows dots.
func dotSplit(b actBucket, unit, rows int) (lock, unlock, shred int) {
	if unit < 1 {
		unit = 1
	}
	f := func(v int) int {
		if v <= 0 {
			return 0
		}
		return max(1, (v+unit/2)/unit)
	}
	d := []int{f(b.lock), f(b.unlock), f(b.shred)}
	for d[0]+d[1]+d[2] > rows {
		big := 0
		for i := range d {
			if d[i] > d[big] {
				big = i
			}
		}
		d[big]--
	}
	return d[0], d[1], d[2]
}

// dotUnit: events per dot so the busiest column fits in rows dots.
func dotUnit(bs []actBucket, rows int) int {
	m := 0
	for _, b := range bs {
		m = max(m, b.total())
	}
	return max(1, (m+rows-1)/rows)
}
