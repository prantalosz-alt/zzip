package core

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

// Journal churn: NTFS keeps recent metadata changes in $LogFile (typically 64 MiB,
// circular) and a change journal in $Extend\$UsnJrnl (typically 32-128 MiB, circular).
// Both hold the names of files created, renamed and deleted lately. Without
// administrator rights they cannot be deleted, but they can be pushed out: every
// create, rename and delete of a file with a long name adds records to both.

const churnPrefix = "ZzipChurn-"

// Churn tunables (tests lower them).
var (
	churnBytes  int64 = 256 << 20 // 2 × 64 MiB of $LogFile + 128 MiB of $UsnJrnl
	churnBudget       = 15 * time.Minute
	churnBatch        = 256
)

// churnOpBytes estimates the journal records one create + write + rename + delete of a
// ~200-character name adds (USN records alone are ~460 bytes each, several per step).
const churnOpBytes = 2048

// churnOps is the number of operations ChurnJournals makes.
func churnOps() int64 { return max(churnBytes/churnOpBytes, 1) }

// ChurnJournals pushes old records (with the names of deleted files) out of the NTFS
// journals of dir's volume: in a new folder "ZzipChurn-…" next to dir (never inside a
// Zzip folder) it creates, renames and deletes tiny files with ~200-character random
// names, enough for about twice the usual size of $LogFile and of $UsnJrnl, or until
// 15 minutes pass. No administrator rights needed; run it BEFORE wiping the free space
// (the churn's own leftovers are then wiped too). prog gets operations. On cancellation
// everything is removed and the error satisfies errors.Is(err, context.Canceled).
func ChurnJournals(ctx context.Context, dir string, prog Progress) error {
	parent := wipeWorkParent(dir)
	work := filepath.Join(parent, churnPrefix+randomName())
	if err := os.Mkdir(work, 0o700); err != nil {
		return err
	}
	defer func() {
		os.RemoveAll(work)
		ScrubDirNames([]string{parent})
	}()
	total := churnOps()
	start := time.Now()
	data := make([]byte, 64)
	var done int64
	for done < total && time.Since(start) < churnBudget {
		var names []string
		for i := 0; i < churnBatch && done < total; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			a := filepath.Join(work, randomNameLen(200))
			f, err := os.OpenFile(a, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			newPassGen(WipePass{}).fill(data, 0)
			f.Write(data)
			f.Close()
			b := filepath.Join(work, randomNameLen(200))
			if os.Rename(a, b) == nil {
				a = b
			}
			names = append(names, a)
			done++
			if done%32 == 0 {
				syncDir(work) // Linux: one journal commit (jbd2 logs a block once per commit)
			}
		}
		for _, n := range names {
			os.Remove(n)
		}
		if prog != nil {
			prog(done, total)
		}
	}
	return nil
}
