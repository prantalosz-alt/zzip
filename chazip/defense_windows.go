package main

import (
	"context"
	"errors"
	"time"

	"github.com/lxn/walk"

	"chazip/core"
)

// regStore keeps the defence counters with the rest of the settings (HKCU\Software\Zzip).
type regStore struct{}

func (regStore) get(name string) string { return getSetting(name) }
func (regStore) set(name, value string) { setSetting(name, value) }

// pwGate runs inside an unlock job, before a TYPED password is tried: it waits for
// the delay the earlier wrong passwords earned (0 s for the first two). The wait is in
// the job's goroutine, so the window stays responsive and «Ακύρωση» ends it.
func (a *app) pwGate(ctx context.Context, typed bool) error {
	if !typed {
		return nil
	}
	return pwWait(ctx, regStore{}, time.Now)
}

// pwResult runs inside the job right after the try. A wrong TYPED password is
// counted (the session's own silent tries are not); any successful unlock resets the
// counter and, if there were failures, tells the user once.
func (a *app) pwResult(typed bool, err error) {
	switch {
	case err == nil:
		if msg := pwSucceeded(regStore{}); msg != "" {
			a.mw.Synchronize(func() {
				a.queueModal(func() { walk.MsgBox(a.mw, appName, msg, walk.MsgBoxIconWarning) })
			})
		}
	case typed && isWrongPassword(err):
		pwFailed(regStore{}, time.Now())
	}
}

// isWrongPassword: the error says the password did not open it (each kind of file has
// its own sentinel). Damaged, missing or cancelled is not counted.
func isWrongPassword(err error) bool {
	for _, w := range []error{core.ErrWrongPassword, core.ErrCVWrongPassword, core.ErrMsgOpen, core.ErrBKWrongPassword} {
		if errors.Is(err, w) {
			return true
		}
	}
	return false
}
