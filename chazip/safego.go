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
// waits (a job started then is waited for too).
type jobTracker struct {
	mu   sync.Mutex
	n    int
	zero chan struct{} // closed when n drops to 0
}

func (j *jobTracker) add() {
	j.mu.Lock()
	if j.n == 0 {
		j.zero = make(chan struct{})
	}
	j.n++
	j.mu.Unlock()
}

func (j *jobTracker) done() {
	j.mu.Lock()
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
	t.add()
	go func() {
		defer t.done()
		defer recoverJob(name, nil, true)
		f()
	}()
}

// safeGoRecoverJob is safeGoRecover for a job counted in t (done after onPanic ran).
func safeGoRecoverJob(t *jobTracker, name string, onPanic func(), f func()) {
	t.add()
	go func() {
		defer t.done()
		defer recoverJob(name, onPanic, false)
		f()
	}()
}

// exitJobWait: how long the session end waits for running jobs. Exit: until they stop
// (they shred what they wrote: never cut short), except while Windows shuts down (it
// does not wait: then what is left is in the relock journal and the list of half-written
// extraction folders, finished at the next start). Other session ends: Zzip keeps
// running, so the jobs finish anyway; a short wait lets their files be relocked now.
func exitJobWait(exit, shuttingDown bool) time.Duration {
	switch {
	case shuttingDown:
		return 15 * time.Second
	case exit:
		return 0 // no limit
	}
	return 10 * time.Second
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
