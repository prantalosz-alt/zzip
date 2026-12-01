package main

// Defences that need no Windows API, so they are tested on Linux:
//
//   - wrong passwords: a counter of failed unlocks (time and count only: never the
//     password, never a file name), a growing wait before the next try, and a
//     one-time notice at the next successful unlock;
//   - the owner/writers check of the folder Zzip.exe runs from (aclVerdict), whose
//     Windows half (reading the security descriptor) is in aclwarn_windows.go.

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

// kvStore is where the counter is kept: the app's settings (HKCU\Software\Zzip) on
// Windows, a map in tests.
type kvStore interface {
	get(name string) string
	set(name, value string)
}

// pwFailSetting holds «count,unix-seconds of the last failure».
const pwFailSetting = "PwFails"

// pwMaxDelay caps the wait between tries.
const pwMaxDelay = 30 * time.Second

// pwDelay is the wait before the next try after n failures in a row:
// 0, 0, 1, 2, 4, 8, 16, 30, 30 … seconds.
func pwDelay(n int) time.Duration {
	if n < 2 {
		return 0
	}
	if n-2 >= 5 { // 2^5 s = 32 s > the cap
		return pwMaxDelay
	}
	return min(time.Duration(1<<(n-2))*time.Second, pwMaxDelay)
}

type pwFails struct {
	n    int
	last time.Time
}

func loadPwFails(s kvStore) pwFails {
	c, l, ok := strings.Cut(s.get(pwFailSetting), ",")
	if !ok {
		return pwFails{}
	}
	n, err1 := strconv.Atoi(c)
	t, err2 := strconv.ParseInt(l, 10, 64)
	if err1 != nil || err2 != nil || n <= 0 {
		return pwFails{}
	}
	return pwFails{n: n, last: time.Unix(t, 0)}
}

func (f pwFails) save(s kvStore) {
	if f.n <= 0 {
		s.set(pwFailSetting, "")
		return
	}
	s.set(pwFailSetting, strconv.Itoa(f.n)+","+strconv.FormatInt(f.last.Unix(), 10))
}

// pwMu serialises the read-modify-write of the counter (unlocks run in jobs).
var pwMu sync.Mutex

// pwWaitLeft is how long the next try must still wait at now. A clock turned back
// counts as «no time has passed», so it never shortens the wait (and never makes it
// longer than one full step either).
func pwWaitLeft(s kvStore, now time.Time) time.Duration {
	pwMu.Lock()
	f := loadPwFails(s)
	pwMu.Unlock()
	d := pwDelay(f.n)
	if d == 0 {
		return 0
	}
	passed := now.Sub(f.last)
	if passed < 0 {
		passed = 0
	}
	if passed >= d {
		return 0
	}
	return d - passed
}

// pwWait sleeps for what pwWaitLeft says; it returns early with ctx's error.
func pwWait(ctx context.Context, s kvStore, now func() time.Time) error {
	d := pwWaitLeft(s, now())
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// pwFailed records one wrong password at now.
func pwFailed(s kvStore, now time.Time) {
	pwMu.Lock()
	defer pwMu.Unlock()
	f := loadPwFails(s)
	f.n++
	if now.After(f.last) {
		f.last = now
	}
	f.save(s)
}

// pwSucceeded resets the counter and returns the notice for the user, once: empty
// when there were no failures since the last success.
func pwSucceeded(s kvStore) string {
	pwMu.Lock()
	f := loadPwFails(s)
	if f.n > 0 {
		pwFails{}.save(s)
	}
	pwMu.Unlock()
	return pwFailNotice(f.n, f.last)
}

// pwFailNotice: «Έγιναν N λάθος προσπάθειες, τελευταία στις HH:MM» (local time).
func pwFailNotice(n int, last time.Time) string {
	if n <= 0 {
		return ""
	}
	hm := last.Local().Format("15:04")
	if !sameDay(last.Local(), time.Now()) {
		hm = last.Local().Format("02/01 15:04")
	}
	if pluralIsOne(curLang(), n) {
		return Tf("Από το προηγούμενο ξεκλείδωμα έγινε %d λάθος προσπάθεια κωδικού, στις %s.", n, hm)
	}
	return Tf("Από το προηγούμενο ξεκλείδωμα έγιναν %d λάθος προσπάθειες κωδικού, τελευταία στις %s.", n, hm)
}

func sameDay(a, b time.Time) bool {
	ya, ma, da := a.Date()
	yb, mb, db := b.Date()
	return ya == yb && ma == mb && da == db
}

// ---------- who may change the folder Zzip.exe runs from ----------

// Well-known SIDs (string form) that may own or write the folder of Zzip.exe.
const (
	sidSystem         = "S-1-5-18"
	sidAdmins         = "S-1-5-32-544"
	sidTrustedInst    = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	sidCreatorOwner   = "S-1-3-0" // on the object itself it grants nothing (it is a template)
	sidOwnerRights    = "S-1-3-4" // the owner's rights: the owner is checked on its own
	nullDACLWriterSID = "*"       // a NULL DACL: everyone may do everything
)

// aclVerdict decides on the owner and the SIDs that hold write rights on a path:
// badOwner when the owner is not the current user, SYSTEM, Administrators or
// TrustedInstaller; foreign lists the writers that are none of the current user,
// SYSTEM, Administrators or TrustedInstaller (in the order given, no duplicates).
// An empty owner (not readable) is not reported.
func aclVerdict(owner string, writers []string, current string) (badOwner bool, foreign []string) {
	trusted := func(s string) bool {
		switch strings.ToUpper(s) {
		case sidSystem, sidAdmins, sidTrustedInst:
			return true
		}
		return current != "" && strings.EqualFold(s, current)
	}
	badOwner = owner != "" && !trusted(owner)
	seen := map[string]bool{}
	for _, w := range writers {
		u := strings.ToUpper(w)
		if trusted(w) || u == sidCreatorOwner || u == sidOwnerRights || seen[u] {
			continue
		}
		seen[u] = true
		foreign = append(foreign, w)
	}
	return badOwner, foreign
}
