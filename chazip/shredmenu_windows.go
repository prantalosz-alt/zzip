package main

// Explorer's right-click «Οριστική διαγραφή (Zzip)» on files and folders. Explorer starts
// Zzip once per selected item; every copy hands its path to the running Zzip, which
// collects them for a moment and asks ONE question for all of them.

import (
	"os"
	"strings"
	"time"
)

// shredRequest marks a path sent by «Οριστική διαγραφή (Zzip)» («--shred <path>»).
const shredRequest = "::shred:"

var (
	shredQueue []string    // UI thread only
	shredTimer *time.Timer // collects a multi-selection (one process per item)
)

// splitShredRequests takes the «Οριστική διαγραφή» paths out of a list of paths.
func splitShredRequests(paths []string) (rest, shred []string) {
	for _, p := range paths {
		if strings.HasPrefix(p, shredRequest) {
			if q := strings.TrimPrefix(p, shredRequest); q != "" {
				shred = append(shred, q)
			}
			continue
		}
		rest = append(rest, p)
	}
	return rest, shred
}

// queueShred waits ~700 ms after the last request, then asks about all of them at once.
func (a *app) queueShred(paths []string) {
	shredQueue = append(shredQueue, paths...)
	if shredTimer != nil {
		shredTimer.Reset(700 * time.Millisecond)
		return
	}
	shredTimer = time.AfterFunc(700*time.Millisecond, func() {
		a.mw.Synchronize(func() { safely(a.shredQueued) })
	})
}

// shredQueued runs the same guarded flow as «Σβήσε αρχεία…»: every item checked by the
// guard, one confirmation (default No), then the job. Refused while another job runs.
// While another shred question is open the requests stay queued: they are asked about
// in their own question once it closes (endShredQuestion), never in a second dialog.
func (a *app) shredQueued() {
	if shredAsking > 0 {
		shredTimer = nil // shredQueue is kept
		return
	}
	items := shredQueue
	shredQueue, shredTimer = nil, nil
	if len(items) == 0 || !a.idle() {
		return
	}
	a.beginShredQuestion()
	defer a.endShredQuestion()
	a.restoreFromTray()
	guard := newWipeGuard(a.clouds)
	isDir := map[string]bool{}
	var picked, refused []string
	seen := map[string]bool{}
	for _, p := range items {
		k := strings.ToLower(p)
		if seen[k] {
			continue
		}
		seen[k] = true
		if why := localPathRefusal(p); why != "" { // by its text, before any file-system call
			refused = append(refused, Tf("%s: %s", p, why))
			continue
		}
		st, err := os.Lstat(p)
		switch {
		case err != nil:
			refused = append(refused, Tf("%s: δεν βρέθηκε", p))
		case isReparseDir(st):
			refused = append(refused, Tf("%s: σύνδεσμος προς άλλον φάκελο (junction), δεν ακολουθείται", p))
		default:
			if why := guard.check(p); why != "" {
				refused = append(refused, Tf("%s: %s", p, why))
				continue
			}
			isDir[p] = st.IsDir()
			picked = append(picked, p)
		}
	}
	if len(picked) == 0 {
		for i, r := range refused {
			refused[i] = displayPath(r)
		}
		a.warn(Tf("Τίποτα δεν θα σβηστεί:\n\n%s", strings.Join(refused, "\n")))
		return
	}
	a.confirmAndShred(picked, isDir, guard, refused)
}
