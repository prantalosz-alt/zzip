package main

// Panic-safety net for background goroutines (pentest #4). An unrecovered panic in any
// goroutine ends the whole process at once: no relock, no shredding of unlocked copies,
// keys left in RAM until the OS reclaims it. safeGo recovers it, logs it WITHOUT the
// panic value or any argument (they may hold a path, a file name or a password), and
// calls the emergency hook, which the app wires to the session end (lock everything).

import (
	"fmt"
	"log"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	emergencyMu   sync.Mutex
	emergencyHook func(job string) // called after a recovered panic in a safeGo job
	bgPanics      atomic.Int64     // recovered panics since start (for the dashboard / tests)
)

// setEmergencyHook registers what safeGo calls after a recovered panic (nil: nothing).
// The hook runs on the panicking goroutine: it must hand the work to the UI thread
// (e.g. a.mw.Synchronize(...)) and must not panic itself (it is recovered too).
func setEmergencyHook(f func(job string)) {
	emergencyMu.Lock()
	emergencyHook = f
	emergencyMu.Unlock()
}

// safeGo runs f on a new goroutine. A panic in f is recovered, logged without secrets,
// and the emergency hook is called with name. Use it for every background job that
// touches unlocked files, passwords or keys.
func safeGo(name string, f func()) {
	go func() {
		defer recoverJob(name, nil, true)
		f()
	}()
}

// safeGoRecover is safeGo for jobs that hold no secrets (network checks…): after a
// panic onPanic runs (e.g. to reset a "busy" flag) and the emergency hook is NOT called.
func safeGoRecover(name string, onPanic func(), f func()) {
	go func() {
		defer recoverJob(name, onPanic, false)
		f()
	}()
}

// recoverJob is the deferred part of safeGo / safeGoRecover.
func recoverJob(name string, onPanic func(), emergency bool) {
	r := recover()
	if r == nil {
		return
	}
	bgPanics.Add(1)
	log.Print(panicReport(name, r))
	if onPanic != nil {
		func() {
			defer func() { recover() }()
			onPanic()
		}()
	}
	if !emergency {
		return
	}
	emergencyMu.Lock()
	h := emergencyHook
	emergencyMu.Unlock()
	if h != nil {
		func() {
			defer func() { recover() }()
			h(name)
		}()
	}
}

// panicReport describes a recovered panic without secrets: the job name, the Go TYPE of
// the panic value (never its text, which may contain data, except for runtime errors such
// as "index out of range", which never do) and the function names of the stack (no
// arguments, no values).
func panicReport(name string, r any) string {
	what := fmt.Sprintf("%T", r)
	if re, ok := r.(runtime.Error); ok {
		what = "runtime error: " + firstWords(re.Error())
	}
	pcs := make([]uintptr, 32)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var fns []string
	for {
		f, more := frames.Next()
		if f.Function != "" && !strings.HasPrefix(f.Function, "runtime.") {
			fns = append(fns, f.Function)
		}
		if !more || len(fns) == 12 {
			break
		}
	}
	return fmt.Sprintf("zzip: background job %q panicked (%s) at %s", name, what, strings.Join(fns, " < "))
}

// firstWords keeps a runtime error's fixed words ("index out of range [5] with length 3"
// has only numbers; nil map / nil pointer messages have none).
func firstWords(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// endStep runs one step of a job that must go on whatever happens (the session end): a
// panic in f is recovered and logged without secrets, and false is returned so the
// caller counts it as a failure and goes on with its other steps. It never calls the
// emergency hook: the session end is what the hook would start.
func endStep(name string, f func()) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			bgPanics.Add(1)
			log.Print(panicReport(name, r))
			ok = false
		}
	}()
	f()
	return true
}

// ---- background jobs the exit waits for (rev24 B2) ----

// jobTracker counts running jobs. Unlike a WaitGroup, a job may start while someone
// waits (a job started then is waited for too). Each running job keeps its name, so the
// session end can say in the «Κλειδώνω όλα…» note which job it is waiting for.
type jobTracker struct {
	mu   sync.Mutex
	n    int
	seq  int64
	jobs map[int64]string // running jobs: id (order started) -> name
	zero chan struct{}    // closed when n drops to 0
}

// add records a running job and returns the id done() takes.
func (j *jobTracker) add(name string) int64 {
	j.mu.Lock()
	if j.n == 0 {
		j.zero = make(chan struct{})
	}
	j.n++
	j.seq++
	id := j.seq
	if j.jobs == nil {
		j.jobs = map[int64]string{}
	}
	j.jobs[id] = name
	j.mu.Unlock()
	return id
}

func (j *jobTracker) done(id int64) {
	j.mu.Lock()
	delete(j.jobs, id)
	if j.n > 0 {
		if j.n--; j.n == 0 {
			close(j.zero)
		}
	}
	j.mu.Unlock()
}

// running: how many jobs run now.
func (j *jobTracker) running() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.n
}

// blocking: the names of the jobs running now, the one started first in front (the
// names are Zzip's own fixed strings: never a path, a file name or anything the user
// typed, so they can be shown and logged as they are).
func (j *jobTracker) blocking() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	ids := make([]int64, 0, len(j.jobs))
	for id := range j.jobs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, j.jobs[id])
	}
	return out
}

// wait until no job runs; d > 0: at most d. true = none runs any more.
func (j *jobTracker) wait(d time.Duration) bool {
	var deadline <-chan time.Time
	if d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		deadline = t.C
	}
	for {
		j.mu.Lock()
		if j.n == 0 {
			j.mu.Unlock()
			return true
		}
		ch := j.zero
		j.mu.Unlock()
		select {
		case <-ch: // another job may have started meanwhile: look again
		case <-deadline:
			return false
		}
	}
}

var (
	// userJobs: the jobs of the main window (a.run / a.runThen: unlocking into a folder,
	// locking, shredding…). The session end cancels them and waits for them to stop
	// (a cancelled extraction shreds its half-written folder) before it relocks.
	userJobs jobTracker
	// bgJobs: work started for the session end itself (the Recycle Bin auto-empty, locked
	// folders). The exit waits for them as well.
	bgJobs jobTracker
)

// safeGoJob is safeGo for a job counted in t: done once the job and its panic
// handling (the emergency hook) are over.
func safeGoJob(t *jobTracker, name string, f func()) {
	id := t.add(name)
	go func() {
		defer t.done(id)
		defer recoverJob(name, nil, true)
		f()
	}()
}

// safeGoRecoverJob is safeGoRecover for a job counted in t (done after onPanic ran).
func safeGoRecoverJob(t *jobTracker, name string, onPanic func(), f func()) {
	id := t.add(name)
	go func() {
		defer t.done(id)
		defer recoverJob(name, onPanic, false)
		f()
	}()
}

// exitJobWaitMax: the hard cap on the exit's wait for the running jobs. A job that
// touches a dead network drive, a file another program holds, a hung shellOpen or a
// removable drive that was pulled can stay in a kernel call for ever, and a goroutine
// cannot be stopped from outside: without a cap the exit never finished, a.exitReady
// was never set, mw.Closing() kept cancelling the close and the tray «Έξοδος» did
// nothing, so the only way out was Task Manager — which skips the relock altogether and
// leaves plaintext extraction folders behind. With the cap the exit gives up on the job
// and goes on exactly as while Windows shuts down: what the job wrote stays in the
// relock journal and in the list of half-written extraction folders and is finished at
// the next start, and what was left running is recorded (noteJobsLeft).
var exitJobWaitMax = 90 * time.Second // a var only so the tests need not wait a minute

// exitJobWait: how long the session end waits for running jobs. Exit: up to
// exitJobWaitMax (they shred what they wrote: given up on only when stuck), less while
// Windows shuts down (it does not wait for us). Other session ends: Zzip keeps running,
// so the jobs finish anyway; a short wait lets their files be relocked now.
func exitJobWait(exit, shuttingDown bool) time.Duration {
	switch {
	case shuttingDown:
		return 15 * time.Second
	case exit:
		return exitJobWaitMax
	}
	return 10 * time.Second
}

// jobDisplay names a background job for the «Κλειδώνω όλα…» note (the names come from
// the safeGoJob calls, never from the user's files).
func jobDisplay(name string) string {
	switch name {
	case "", "job":
		return T("η εργασία του παραθύρου")
	case "recycle bin auto empty":
		return T("το άδειασμα του Κάδου Ανακύκλωσης")
	case "locked folders session end":
		return T("το κλείδωμα των κλειδωμένων φακέλων")
	case "partial extraction leftovers":
		return T("το σβήσιμο μισοτελειωμένων εξαγωγών")
	}
	return name
}

// jobWaitText is the «Κλειδώνω όλα…» note while the exit waits: it names the job that
// is holding the exit up and how many seconds are left before Zzip gives up on it.
func jobWaitText(names []string, left time.Duration) string {
	if len(names) == 0 {
		return T("Περιμένω να σταματήσει η εργασία…")
	}
	s := Tf("Περιμένω να σταματήσει: %s", jobDisplay(names[0]))
	if n := len(names) - 1; n > 0 {
		s += Tf(" (+%d ακόμα)", n)
	}
	if left > 0 {
		s += Tf("… απομένουν %d δευτ.", max(1, int((left+time.Second-1)/time.Second)))
	} else {
		s += "…"
	}
	return s
}

// waitNote is wait with a note: every second, while jobs still run, onWait is called
// with the names of the running jobs (the one started first in front) and the time left
// before the wait gives up (0: no limit). true = none runs any more.
func (j *jobTracker) waitNote(d time.Duration, onWait func(names []string, left time.Duration)) bool {
	if onWait == nil {
		return j.wait(d)
	}
	start := time.Now()
	for {
		if j.running() == 0 {
			return true
		}
		var left time.Duration
		if d > 0 {
			if left = d - time.Since(start); left <= 0 {
				return false
			}
		}
		onWait(j.blocking(), left)
		step := time.Second
		if d > 0 && left < step {
			step = left
		}
		if j.wait(step) {
			return true
		}
	}
}

// jobsLeft: what the exit gave up waiting for (names only), for the status line and the
// log. The relock journal and the list of half-written extraction folders still hold
// their files: the next start finishes them.
var jobsLeft struct {
	mu    sync.Mutex
	names []string
}

// noteJobsLeft records the jobs the exit gave up on (nothing when none).
func noteJobsLeft(names []string) {
	if len(names) == 0 {
		return
	}
	disp := make([]string, 0, len(names))
	for _, n := range names {
		disp = append(disp, jobDisplay(n))
	}
	jobsLeft.mu.Lock()
	for _, d := range disp {
		if !slices.Contains(jobsLeft.names, d) {
			jobsLeft.names = append(jobsLeft.names, d)
		}
	}
	jobsLeft.mu.Unlock()
	log.Printf("zzip: the session end gave up waiting for %s; left in the journals for the next start", strings.Join(disp, ", "))
}

// takeJobsLeftText names what the exit gave up on, for the «Κλειδώνω όλα…» report, and
// forgets it (so a later session end does not report it again); "" when every job
// stopped in time.
func takeJobsLeftText() string {
	jobsLeft.mu.Lock()
	defer jobsLeft.mu.Unlock()
	if len(jobsLeft.names) == 0 {
		return ""
	}
	names := jobsLeft.names
	jobsLeft.names = nil
	return Tf("⚠ Δεν σταμάτησε έγκαιρα: %s. Ό,τι άφησε πίσω είναι καταγραμμένο και θα ολοκληρωθεί στο επόμενο άνοιγμα του Zzip.",
		strings.Join(names, ", "))
}

// withTimeout runs f in its own goroutine and waits at most d for it. ok=false if f
// panicked (logged as a background panic) or did not finish in time; f is then left
// to end on its own and its result is dropped (for a call that may hang in the kernel,
// such as a query to a dead drive).
func withTimeout[T any](name string, d time.Duration, f func() T) (v T, ok bool) {
	type res struct {
		v  T
		ok bool
	}
	ch := make(chan res, 1)
	go func() {
		var r res
		defer func() { ch <- r }()
		defer recoverJob(name, nil, false)
		r.v = f()
		r.ok = true
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.v, r.ok
	case <-t.C:
		return v, false
	}
}

// jobDisplayName turns the status line of a user job («Αποσυμπίεση…», «Κλείδωμα 3
// αρχείων…») into the short name the exit note shows when that job is the one still
// running. Only Zzip's own words: the status line never holds a path.
func jobDisplayName(msg string) string {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(msg), "…"))
	if s == "" {
		return T("η εργασία του παραθύρου")
	}
	if i := strings.IndexAny(s, ":("); i > 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}
