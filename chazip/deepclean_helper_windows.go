package main

import (
	"errors"
	"os"

	"chazip/core"
)

// The elevated deep-clean helper starts here, before anything else of the app runs:
// "Zzip.exe --deep-clean-admin run-folder run-id volumes steps" (see
// core.RunDeepCleanHelper). It is an init so main_windows.go needs no branch for it.
func init() {
	if len(os.Args) >= 2 && os.Args[1] == "--deep-clean-admin" {
		core.ElevatedConfirm = elevatedConfirm // asks the user again, inside the elevated process
		os.Exit(core.RunDeepCleanHelper(os.Args[2:]))
	}
}

// startDeepCleanElevated starts the administrator steps of the deep clean (UAC prompt;
// windows.ERROR_CANCELLED if the user says no). Follow it like a disk wipe: Poll every
// second (done/total count steps), Stop to stop between steps, Close when finished.
func startDeepCleanElevated(o core.DeepCleanAdmin) (*wipeRun, error) {
	if len(o.Volumes) == 0 && !o.HibernateOff && !o.ClearPagefile {
		return nil, errors.New(T("δεν επιλέχτηκε τίποτα"))
	}
	dir, id, err := core.NewWipeRun()
	if err != nil {
		return nil, err
	}
	h, err := launchElevated(core.DeepCleanArgs(o, dir, id))
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return &wipeRun{dir: dir, id: id, proc: h}, nil
}
