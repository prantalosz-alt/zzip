package main

// The activity log on Windows: kept in HKCU\Software\Zzip\ActivityData, sealed with
// DPAPI for this Windows account (only counts per hour inside, see activity.go).

import (
	"encoding/base64"
	"sync"
	"time"

	"chazip/core"
)

const (
	actOnSetting   = "ActivityLog"  // «Καταγραφή δραστηριότητας (μόνο αριθμοί)», default on
	actDataSetting = "ActivityData" // the sealed log
)

var act struct {
	once   sync.Once
	l      *actLog
	saveMu sync.Mutex
}

func actLogOn() bool { return settingOn(actOnSetting, true) }

// actLoaded is the log (read once).
func actLoaded() *actLog {
	act.once.Do(func() {
		act.l = newActLog()
		raw, err := base64.StdEncoding.DecodeString(getSetting(actDataSetting))
		if err != nil || len(raw) == 0 {
			return
		}
		if plain, err := core.DPAPIJournal.Unprotect(raw); err == nil {
			act.l = decodeActLog(string(plain))
			act.l.prune(time.Now())
		}
	})
	return act.l
}

// actRecord counts one event now (any goroutine). Nothing when logging is off.
func actRecord(k actKind, a actArea) { actRecordN(k, a, 1) }

// actRecordN: n actions at once (a batch), one save.
func actRecordN(k actKind, a actArea, n int) {
	if n <= 0 || !actLogOn() {
		return
	}
	l := actLoaded()
	now := time.Now()
	l.add(now, k, a, n)
	l.prune(now)
	actSave(l)
}

func actSave(l *actLog) {
	act.saveMu.Lock()
	defer act.saveMu.Unlock()
	if !actLogOn() {
		return
	}
	sealed, err := core.DPAPIJournal.Protect([]byte(l.encode()))
	if err != nil {
		return
	}
	setSetting(actDataSetting, base64.StdEncoding.EncodeToString(sealed))
}

// actClear forgets the whole log (logging switched off).
func actClear() {
	act.saveMu.Lock()
	defer act.saveMu.Unlock()
	l := actLoaded()
	l.mu.Lock()
	l.hours, l.scores = map[int64]*actCounts{}, map[int64]int{}
	for i := range l.parts {
		l.parts[i] = map[int64]int{}
	}
	l.memo = newProtMemo()
	l.mu.Unlock()
	setSetting(actDataSetting, "")
}
