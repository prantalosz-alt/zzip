package core

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"
)

// DeepCleanAdmin are the administrator-only steps of the deep clean, run by the
// elevated helper "Zzip.exe --deep-clean-admin …" (see RunDeepCleanHelper).
type DeepCleanAdmin struct {
	Volumes       []string // the volumes the per-volume steps apply to: "C:", "D:"
	DeleteShadows bool     // vssadmin delete shadows /for=X: /all /quiet (restore points, old versions)
	DeleteUSN     bool     // fsutil usn deletejournal /d X: (the change journal with recent file names)
	HibernateOff  bool     // powercfg /h off (deletes hiberfil.sys, a copy of the memory)
	ClearPagefile bool     // ClearPageFileAtShutdown = 1 (pagefile.sys emptied at every shutdown)
	Retrim        bool     // defrag X: /L (SSD: tells the drive which blocks are free)
}

var deepFlags = []string{"shadows", "usn", "hiber", "pagefile", "retrim"}

// DeepCleanArgs is the helper's command line for o in run folder dir (NewWipeRun).
func DeepCleanArgs(o DeepCleanAdmin, dir, id string) []string {
	var fl []string
	for i, on := range []bool{o.DeleteShadows, o.DeleteUSN, o.HibernateOff, o.ClearPagefile, o.Retrim} {
		if on {
			fl = append(fl, deepFlags[i])
		}
	}
	v := strings.Join(o.Volumes, ",")
	if v == "" {
		v = "-"
	}
	f := strings.Join(fl, ",")
	if f == "" {
		f = "-"
	}
	return []string{"--deep-clean-admin", dir, id, v, f}
}

func validVolume(v string) bool {
	return len(v) == 2 && v[1] == ':' && (v[0]|0x20) >= 'a' && (v[0]|0x20) <= 'z'
}

// parseDeepClean reads the helper's arguments (after "--deep-clean-admin").
func parseDeepClean(args []string) (o DeepCleanAdmin, dir, id string, ok bool) {
	if len(args) != 4 {
		return o, "", "", false
	}
	dir, id = args[0], args[1]
	if args[2] != "-" {
		for _, v := range strings.Split(args[2], ",") {
			if !validVolume(v) || len(o.Volumes) >= 26 {
				return o, "", "", false
			}
			o.Volumes = append(o.Volumes, strings.ToUpper(v))
		}
	}
	if args[3] != "-" {
		for _, f := range strings.Split(args[3], ",") {
			switch f {
			case "shadows":
				o.DeleteShadows = true
			case "usn":
				o.DeleteUSN = true
			case "hiber":
				o.HibernateOff = true
			case "pagefile":
				o.ClearPagefile = true
			case "retrim":
				o.Retrim = true
			default:
				return o, "", "", false
			}
		}
	}
	return o, dir, id, true
}

type deepStep struct {
	name string
	run  func(ctx context.Context) error
}

// Platform hooks (tests replace them): a System32 tool run hidden, and the registry write.
var (
	deepTool        = runSystemTool
	deepSetPagefile = setClearPageFile
)

func deepSteps(o DeepCleanAdmin) []deepStep {
	var st []deepStep
	tool := func(name, exe string, args ...string) {
		st = append(st, deepStep{name, func(ctx context.Context) error { return deepTool(ctx, exe, args...) }})
	}
	for _, v := range o.Volumes {
		if o.DeleteShadows {
			v := v
			// vssadmin fails when the volume has no shadow copies at all: that is the
			// state we want, so its exit code is not reported as a failure.
			st = append(st, deepStep{msgf("Σβήσιμο των σκιωδών αντιγράφων του %s", v), func(ctx context.Context) error {
				err := deepTool(ctx, "vssadmin.exe", "delete", "shadows", "/for="+v, "/all", "/quiet")
				if ctx.Err() != nil {
					return ctx.Err()
				}
				_ = err
				return nil
			}})
		}
		if o.DeleteUSN {
			tool(msgf("Διαγραφή του ημερολογίου αλλαγών (USN) του %s", v), "fsutil.exe", "usn", "deletejournal", "/d", v)
		}
	}
	if o.HibernateOff {
		tool(msg("Απενεργοποίηση της αδρανοποίησης"), "powercfg.exe", "/h", "off")
	}
	if o.ClearPagefile {
		st = append(st, deepStep{msg("Σβήσιμο του αρχείου σελιδοποίησης σε κάθε τερματισμό"), func(context.Context) error { return deepSetPagefile() }})
	}
	if o.Retrim {
		for _, v := range o.Volumes {
			tool(msgf("Retrim (TRIM) του %s", v), "defrag.exe", v, "/L")
		}
	}
	return st
}

// deepCleanQuestion names every step the helper is about to run, and the drives.
func deepCleanQuestion(o DeepCleanAdmin, steps []deepStep) string {
	var b strings.Builder
	b.WriteString(msg("Το Zzip πήρε δικαιώματα διαχειριστή για τον βαθύ καθαρισμό. Θα γίνουν αυτές οι μόνιμες αλλαγές στο σύστημα:\n\n"))
	for _, s := range steps {
		b.WriteString("• " + s.name + "\n")
	}
	if len(o.Volumes) > 0 {
		b.WriteString(msgf("\nΜονάδες: %s\n", strings.Join(o.Volumes, " ")))
	}
	if o.DeleteShadows {
		b.WriteString(msg("\nΤα σκιώδη αντίγραφα (σημεία επαναφοράς, προηγούμενες εκδόσεις αρχείων) χάνονται οριστικά.\n"))
	}
	b.WriteString(msg("\nΑν δεν το ζήτησες εσύ μόλις τώρα από το Zzip, πάτησε «Όχι».\n\nΝα γίνουν;"))
	return b.String()
}

// RunDeepCleanHelper is the elevated process
//
//	Zzip.exe --deep-clean-admin run-folder run-id volumes steps
//
// (volumes "C:,D:" or "-", steps "shadows,usn,hiber,pagefile,retrim" or "-"). It uses
// the run folder protocol of RunWipeDiskHelper: status.json every second (done/total
// count steps; Step names the current one), stops between steps when "stop" appears.
// A failed step does not stop the others; the failed ones are listed in Error.
// Exit code: 0 all done, 1 some step failed, 2 bad arguments, 3 stopped, 4 bad run folder.
func RunDeepCleanHelper(args []string) int {
	o, dir, id, ok := parseDeepClean(args)
	if !ok {
		return wipeExitArgs
	}
	hardenHelper()
	rd, ok := openRunDir(dir, id)
	if !ok {
		return wipeExitRunDir
	}
	defer rd.Close()
	steps := deepSteps(o)
	// the user confirms here, inside the elevated process, the exact steps and drives
	if !elevatedConfirmed(deepCleanQuestion(o, steps)) {
		rd.writeStatus(WipeDiskStatus{Run: id, Total: int64(len(steps)), State: "stopped", Error: errNotConfirmed})
		return wipeExitStopped
	}
	var done atomic.Int64
	var cur atomic.Value
	cur.Store("")
	total := int64(len(steps))
	rd.writeStatus(WipeDiskStatus{Run: id, Total: total, State: "starting"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished, ticked := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ticked)
		t := time.NewTicker(wipeDiskTick)
		defer t.Stop()
		for {
			select {
			case <-finished:
				return
			case <-t.C:
				if rd.stopRequested() {
					cancel()
				}
				rd.writeStatus(WipeDiskStatus{Run: id, Done: done.Load(), Total: total, State: "running", Step: cur.Load().(string)})
			}
		}
	}()
	var failed []string
	stopped := false
	for _, s := range steps {
		if ctx.Err() != nil {
			stopped = true
			break
		}
		cur.Store(s.name)
		if err := s.run(ctx); err != nil {
			if errors.Is(err, context.Canceled) {
				stopped = true
				break
			}
			failed = append(failed, s.name+" ("+err.Error()+")")
		}
		done.Add(1)
	}
	close(finished)
	<-ticked
	st := WipeDiskStatus{Run: id, Done: done.Load(), Total: total, State: "done"}
	code := wipeExitDone
	switch {
	case stopped:
		st.State, code = "stopped", wipeExitStopped
	case len(failed) > 0:
		st.State, st.Error, code = "error", msgf("Απέτυχαν: %s", strings.Join(failed, "· ")), wipeExitError
	}
	rd.writeStatus(st)
	return code
}
