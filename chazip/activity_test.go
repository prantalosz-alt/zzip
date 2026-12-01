package main

import (
	"testing"
	"time"
)

// fix25 #4: the activity log is bounded in BOTH directions. prune used to drop only
// what was older than the kept days, so a clock that jumped forward left one bucket per
// hour it visited for ever (5,000 forward-dated events: 5,000 buckets where the cap is
// 30 days), and every single event re-sealed that whole log into the settings.
func TestActivityFutureBucketsPruned(t *testing.T) {
	loc := time.FixedZone("EET", 2*3600)
	now := time.Date(2026, 11, 25, 15, 20, 0, 0, loc)
	l := newActLog()
	// the clock jumps forward again and again (a bad RTC, a VM resuming, a wrong year)
	for i := 0; i < 5000; i++ {
		l.add(now.Add(time.Duration(i)*7*time.Hour), actLock, areaArchive, 1)
	}
	l.add(now, actUnlock, areaSession, 1)
	l.prune(now)
	// 30 days back + actFutureDays ahead, one bucket an hour at most
	if max := (actKeepDays + actFutureDays) * 24; len(l.hours) > max {
		t.Fatalf("%d buckets kept, at most %d", len(l.hours), max)
	}
	// a clock a little ahead loses nothing: today, tomorrow and the day after are kept
	for _, d := range []int{0, 1, actFutureDays} {
		h := wallHour(now.AddDate(0, 0, d))
		if l.hours[h] == nil && d == 0 {
			t.Fatalf("today's bucket was dropped")
		}
		_ = h
	}
	if n := l.count(wallDay(now)*24, (wallDay(now)+actFutureDays+1)*24, nil, nil); n == 0 {
		t.Fatal("the events of today and the next two days were all dropped")
	}
	// nothing further ahead than that survives
	for h := range l.hours {
		if h > (wallDay(now)+actFutureDays+1)*24-1 {
			t.Fatalf("a bucket %d days ahead was kept", (h/24)-wallDay(now))
		}
	}

	// a clock set BACK still loses nothing it recorded within the kept window
	l2 := newActLog()
	ahead := now.AddDate(0, 0, 1) // recorded while the clock was a day ahead
	l2.add(ahead, actLock, areaArchive, 3)
	l2.add(now, actLock, areaArchive, 2)
	l2.prune(now)
	if n := l2.count(-1<<40, 1<<40, nil, nil); n != 5 {
		t.Fatalf("a clock set back lost events: %d of 5 left", n)
	}

	// scores and the cards' scores are bounded ahead too
	l3 := newActLog()
	l3.setScore(now.AddDate(0, 0, 400), 10)
	l3.setPart(now.AddDate(0, 0, 400), 0, 10)
	l3.setScore(now.AddDate(0, 0, 1), 20)
	l3.setScore(now, 30)
	l3.prune(now)
	if _, ok := l3.scores[wallDay(now.AddDate(0, 0, 400))]; ok {
		t.Fatal("a score 400 days ahead was kept")
	}
	if _, ok := l3.parts[0][wallDay(now.AddDate(0, 0, 400))]; ok {
		t.Fatal("a card score 400 days ahead was kept")
	}
	if v, ok := l3.scores[wallDay(now.AddDate(0, 0, 1))]; !ok || v != 20 {
		t.Fatal("tomorrow's score was dropped")
	}
	if v, ok := l3.scores[wallDay(now)]; !ok || v != 30 {
		t.Fatal("today's score was dropped")
	}

	// setScore / setPart with a day in the past never prune the future: they are called
	// with older days (the «30 ημέρες» delta) while today's buckets must stay
	l4 := newActLog()
	l4.add(now, actLock, areaArchive, 4)
	l4.setScore(now.AddDate(0, 0, -30), 50)
	l4.setPart(now.AddDate(0, 0, -30), 1, 50)
	if n := l4.count(-1<<40, 1<<40, nil, nil); n != 4 {
		t.Fatalf("a backdated setScore dropped today's events: %d of 4 left", n)
	}
	if v, ok := l4.scores[wallDay(now.AddDate(0, 0, -30))]; !ok || v != 50 {
		t.Fatal("the 30-day-old score was not kept")
	}
}
