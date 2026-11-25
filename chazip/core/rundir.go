package core

import (
	"encoding/json"
	"errors"
	"time"
)

// The elevated helpers (--wipe-disk, --deep-clean-admin) write their status into a run
// folder that lives in the user's own profile. The user can change that folder while
// the helper runs, so the helper never works on it by path: it opens the folder once
// (openRunDir: no link, owned by this user, exactly the folder that was checked) and
// creates, writes and looks up its two files only relative to that open folder, never
// following a link (runDir.writeFile, runDir.exists). status.json is written in place,
// never deleted or renamed.

// errRunFileUnsafe: the status file is a link, has other names or is not a plain file.
var errRunFileUnsafe = errors.New("το αρχείο προόδου δεν είναι απλό αρχείο")

// openRunDir checks the run folder by path (checkRunDir), then opens it and checks it
// again by the open handle. ok=false: the helper must not run (exit wipeExitRunDir).
func openRunDir(dir, id string) (*runDir, bool) {
	if !checkRunDir(dir, id) {
		return nil, false
	}
	r, err := openRunDirHandle(dir)
	if err != nil {
		return nil, false
	}
	return r, true
}

// statusBytes is the JSON of st padded with spaces to at least min bytes, so that a
// shorter status written in place over a longer one never leaves old bytes behind for
// a reader that comes before the file is cut (JSON ignores trailing spaces).
func statusBytes(st WipeDiskStatus, min int) []byte {
	b, _ := json.Marshal(st)
	for len(b) < min {
		b = append(b, ' ')
	}
	return b
}

// writeStatus writes status.json in place (relative to the open folder), retrying
// while a reader holds it.
func (r *runDir) writeStatus(st WipeDiskStatus) error {
	b := statusBytes(st, r.lastLen)
	var err error
	for i := 0; i < 20; i++ {
		if err = r.writeFile("status.json", b); err == nil || errors.Is(err, errRunFileUnsafe) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err == nil {
		r.lastLen = len(b)
	}
	return err
}

// stopRequested: the parent created "stop" in the run folder.
func (r *runDir) stopRequested() bool { return r.exists("stop") }
