package core

// Retention (which snapshots stay), the two-phase prune of chunks nobody uses, and
// «Έλεγχος αντιγράφου».

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BackupRetention: how many daily, weekly and monthly snapshots stay.
type BackupRetention struct{ Daily, Weekly, Monthly int }

// DefaultRetention: 7 daily, 4 weekly, 12 monthly.
var DefaultRetention = BackupRetention{Daily: 7, Weekly: 4, Monthly: 12}

// RetentionKeep: the ids that stay. Always the newest complete snapshot; then the
// newest one of each calendar day of the last Daily days, of each ISO week of the last
// Weekly weeks and of each month of the last Monthly months (in loc), counted back from
// the newest complete snapshot (not from the clock: a disk left unplugged for a month
// keeps its history). Partial snapshots stay only while no complete one is newer.
func RetentionKeep(snaps []BackupSnapInfo, pol BackupRetention, loc *time.Location) map[string]bool {
	var full []BackupSnapInfo
	keep := map[string]bool{}
	var newest time.Time
	for _, s := range snaps {
		if !s.Partial {
			full = append(full, s)
			if s.Time.After(newest) {
				newest = s.Time
			}
		}
	}
	for _, s := range snaps {
		if s.Partial && !s.Time.Before(newest) {
			keep[s.ID] = true // an interrupted run after the last complete one: resumes from it
		}
	}
	sort.Slice(full, func(i, j int) bool { return full[i].Time.After(full[j].Time) })
	if len(full) == 0 {
		return keep
	}
	keep[full[0].ID] = true
	ref := full[0].Time.In(loc)
	// period numbers: days since 2000-01-01, ISO weeks since then, months since year 0
	dayNo := func(t time.Time) int {
		return int(time.Date(t.Year(), t.Month(), t.Day(), 12, 0, 0, 0, time.UTC).Sub(time.Date(2000, 1, 1, 12, 0, 0, 0, time.UTC)).Hours() / 24)
	}
	weekNo := func(t time.Time) int { return (dayNo(t) - (int(t.Weekday())+6)%7 + 5) / 7 } // Monday-based
	monthNo := func(t time.Time) int { return t.Year()*12 + int(t.Month()) - 1 }
	bucket := func(n int, no func(time.Time) int) {
		top := no(ref)
		seen := map[int]bool{}
		for _, s := range full { // newest first: the first one seen in a period is its newest
			k := no(s.Time.In(loc))
			if k > top-n && k <= top && !seen[k] {
				seen[k] = true
				keep[s.ID] = true
			}
		}
	}
	bucket(pol.Daily, dayNo)
	bucket(pol.Weekly, weekNo)
	bucket(pol.Monthly, monthNo)
	return keep
}

// PruneReport is the result of a prune.
type PruneReport struct {
	Forgotten int   // snapshots removed by the retention
	Kept      int   // snapshots that stay
	Deleted   int   // chunks deleted
	Freed     int64 // bytes
	Resumed   bool  // a prune interrupted earlier was finished
}

// bkPruneAfterMark is a test hook: called after the plan is written; an error stops the
// prune there (as a crash between mark and sweep would).
var bkPruneAfterMark func() error

// errBKPruneDamaged: unreadable snapshots stop the prune (their chunks cannot be told
// apart from garbage) until the user removes them from «Έλεγχος αντιγράφου».
func errBKPruneDamaged(n int) error {
	return errors.New(msgf("%d αντίγραφα δεν διαβάζονται (αλλοιωμένα)· ο καθαρισμός σταμάτησε για να μη σβηστεί τίποτα που χρειάζονται. Τρέξε «Έλεγχος αντιγράφου»: προσφέρει να αφαιρεθούν τα χαλασμένα", n))
}

// referenced: every chunk id the snapshots on the disk use. An unreadable snapshot
// stops the prune: its chunks cannot be told apart from garbage.
func (r *BackupRepo) referenced(ctx context.Context) (map[bkID]bool, []BackupSnapInfo, error) {
	snaps, bad, err := r.Snapshots()
	if err != nil {
		return nil, nil, err
	}
	if len(bad) > 0 {
		return nil, nil, errBKPruneDamaged(len(bad))
	}
	refs := map[bkID]bool{}
	for _, s := range snaps {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		full, err := r.LoadSnapshot(s.ID)
		if err != nil {
			return nil, nil, errors.New(msgf("το αντίγραφο της %s δεν διαβάζεται· ο καθαρισμός σταμάτησε για να μη σβηστεί τίποτα που χρειάζεται (ο «Έλεγχος αντιγράφου» προσφέρει να αφαιρεθεί)", s.Time.Local().Format("02/01/2006 15:04")))
		}
		for i := range full.Entries {
			for _, id := range full.Entries[i].Chunks {
				refs[id] = true
			}
		}
	}
	return refs, snaps, nil
}

// Prune applies the retention, then deletes the chunks no snapshot uses, in two phases:
// mark (write the list of candidates to prune.zzp), sweep (compute the references again
// and delete only candidates still unused), so a crash in between is harmless. It also
// holds the readers lock: while a restore or a viewer reads, it does nothing
// (ErrBKReading) and the next one does it.
func (r *BackupRepo) Prune(ctx context.Context, pol BackupRetention, loc *time.Location) (PruneReport, error) {
	var rep PruneReport
	release, err := r.lockRepo()
	if err != nil {
		return rep, err
	}
	defer release()
	readers, err := bkRepoLock(filepath.Join(r.Dir, bkReadLockName)) // no restore or viewer reads meanwhile
	if errors.Is(err, ErrBKBusy) {
		return rep, ErrBKReading
	}
	if err != nil {
		return rep, err
	}
	defer readers()
	if _, err := os.Stat(filepath.Join(r.Dir, bkPlanName)); err == nil {
		rep.Resumed = true // the sweep below finishes it
	}
	snaps, bad, err := r.Snapshots()
	if err != nil {
		return rep, err
	}
	if len(bad) > 0 {
		return rep, errBKPruneDamaged(len(bad))
	}
	keep := RetentionKeep(snaps, pol, loc)
	for _, s := range snaps {
		if !keep[s.ID] {
			if err := r.removeSnapshot(s.ID); err != nil && !os.IsNotExist(err) {
				return rep, err
			}
			rep.Forgotten++
		}
	}
	rep.Kept = len(snaps) - rep.Forgotten
	// mark
	refs, _, err := r.referenced(ctx)
	if err != nil {
		return rep, err
	}
	have, tmps, err := r.listChunks(ctx)
	if err != nil {
		return rep, err
	}
	var cand []bkID
	if old, err := r.readPlan(); err == nil {
		cand = append(cand, old...) // an interrupted prune
	}
	for id := range have {
		if !refs[id] {
			cand = append(cand, id)
		}
	}
	if err := r.writePlan(cand); err != nil {
		return rep, err
	}
	if bkPruneAfterMark != nil {
		if err := bkPruneAfterMark(); err != nil {
			return rep, err
		}
	}
	// sweep: the references again, from what is on the disk now
	refs, _, err = r.referenced(ctx)
	if err != nil {
		return rep, err
	}
	seen := map[bkID]bool{}
	for _, id := range cand {
		if refs[id] || seen[id] {
			continue
		}
		seen[id] = true
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		p := r.chunkPath(id)
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if err := os.Remove(p); err == nil {
			rep.Deleted++
			rep.Freed += info.Size()
		}
	}
	for _, t := range tmps {
		os.Remove(t)
	}
	if err := os.Remove(filepath.Join(r.Dir, bkPlanName)); err != nil && !os.IsNotExist(err) {
		return rep, err
	}
	return rep, nil
}

func (r *BackupRepo) writePlan(ids []bkID) error {
	w := &bkW{}
	w.raw([]byte(bkPlanMagic))
	w.u(uint64(len(ids)))
	for _, id := range ids {
		w.raw(id[:])
	}
	blob, err := r.sealPart(w.b, r.snapAD("", "plan", nil), bkPad)
	if err != nil {
		return err
	}
	return cvWriteAtomic(filepath.Join(r.Dir, bkPlanName), blob)
}

func (r *BackupRepo) readPlan() ([]bkID, error) {
	blob, err := os.ReadFile(filepath.Join(r.Dir, bkPlanName))
	if err != nil {
		return nil, err
	}
	plain, err := r.openPart(blob, r.snapAD("", "plan", nil), bkMaxBody)
	if err != nil {
		return nil, err
	}
	rd := &bkR{b: plain}
	if string(rd.raw(4)) != bkPlanMagic {
		return nil, errBKIndex
	}
	n := rd.n(uint64(len(rd.b) / 32))
	out := make([]bkID, n)
	for i := range out {
		copy(out[i][:], rd.raw(32))
	}
	if rd.err != nil || len(rd.b) != 0 {
		return nil, errBKIndex
	}
	return out, nil
}

// ---- «Έλεγχος αντιγράφου» ----

// BackupAffected is a file a damaged or missing chunk makes unrestorable.
type BackupAffected struct {
	Snapshot time.Time
	Root     string // the source label
	Path     string
	Problem  string // «λείπει» / «αλλοιωμένο»
}

// BackupCheckReport is the result of a check.
type BackupCheckReport struct {
	Full               bool
	Snapshots          int
	BadSnapshots       []BackupProblem
	Chunks             int // referenced chunks
	Checked            int // read and verified
	Missing, Corrupt   int
	Unused             int // on the disk, used by no snapshot (prune removes them)
	Affected           []BackupAffected
	AffectedTotal      int
	MaxSeq             uint64
	CheckedBytes       int64
	Quarantined        int // damaged chunks moved aside, so the next backup writes them again
	InterruptedPrune   bool
	LeftoverTempFiles  int
	NewestSnapshotTime time.Time
}

// OK: nothing is damaged or missing.
func (c *BackupCheckReport) OK() bool {
	return len(c.BadSnapshots) == 0 && c.Missing == 0 && c.Corrupt == 0
}

const bkMaxAffected = 200

// Check verifies the repository. Quick: every snapshot, the presence of every chunk
// and a random sample (5 %, at least 64) read and verified; full: every chunk read.
func (r *BackupRepo) Check(ctx context.Context, full bool, prog Progress) (BackupCheckReport, error) {
	rep := BackupCheckReport{Full: full}
	if prog == nil {
		prog = func(int64, int64) {}
	}
	release, err := r.lockRepo()
	if err != nil {
		return rep, err
	}
	defer release()
	snaps, bad, err := r.Snapshots()
	if err != nil {
		return rep, err
	}
	rep.BadSnapshots = bad
	have, tmps, err := r.listChunks(ctx)
	if err != nil {
		return rep, err
	}
	rep.LeftoverTempFiles = len(tmps)
	if _, err := os.Stat(filepath.Join(r.Dir, bkPlanName)); err == nil {
		rep.InterruptedPrune = true
	}
	type use struct {
		snap  *BackupSnapshot
		entry int
	}
	users := map[bkID][]use{}
	for _, s := range snaps {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		rep.MaxSeq = max(rep.MaxSeq, s.Seq)
		if !s.Partial && s.Time.After(rep.NewestSnapshotTime) {
			rep.NewestSnapshotTime = s.Time
		}
		ls, err := r.LoadSnapshot(s.ID)
		if err != nil {
			rep.BadSnapshots = append(rep.BadSnapshots, BackupProblem{Name: s.ID + bkSnapExt, Err: err})
			continue
		}
		rep.Snapshots++
		for i := range ls.Entries {
			for _, id := range ls.Entries[i].Chunks {
				users[id] = append(users[id], use{ls, i})
			}
		}
	}
	rep.Chunks = len(users)
	for id := range have {
		if _, ok := users[id]; !ok {
			rep.Unused++
		}
	}
	ids := make([]bkID, 0, len(users))
	for id := range users {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return string(ids[i][:]) < string(ids[j][:]) })
	verify := ids
	if !full {
		verify = bkSample(ids, max(64, len(ids)/20))
	}
	damaged := map[bkID]string{}
	for _, id := range ids {
		if _, ok := have[id]; !ok {
			damaged[id] = msg("λείπει")
			rep.Missing++
		}
	}
	var total int64
	for _, id := range verify {
		total += have[id]
	}
	var done int64
	for _, id := range verify {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		if _, ok := have[id]; !ok {
			continue
		}
		if _, err := r.readChunk(id); err != nil {
			if errors.Is(err, ErrBKLocked) {
				return rep, err
			}
			damaged[id] = msg("αλλοιωμένο")
			rep.Corrupt++
			if errors.Is(err, ErrBKCorrupt) && r.quarantineChunk(id) == nil {
				rep.Quarantined++
			}
		}
		rep.Checked++
		done += have[id]
		rep.CheckedBytes += have[id]
		prog(done, total)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		why, bad := damaged[id]
		if !bad {
			continue
		}
		for _, u := range users[id] {
			e := &u.snap.Entries[u.entry]
			key := u.snap.ID + "\x00" + e.Path + fmt.Sprint(e.Root)
			if seen[key] {
				continue
			}
			seen[key] = true
			rep.AffectedTotal++
			if len(rep.Affected) < bkMaxAffected {
				rep.Affected = append(rep.Affected, BackupAffected{Snapshot: u.snap.Time, Root: u.snap.Roots[e.Root].Label, Path: e.Path, Problem: why})
			}
		}
	}
	sort.SliceStable(rep.Affected, func(i, j int) bool { return rep.Affected[i].Snapshot.After(rep.Affected[j].Snapshot) })
	return rep, nil
}

// quarantineChunk moves a chunk that failed its check aside (a temp name, removed by the
// next prune). The next backup no longer finds it, so a file that still has that
// content is read again and the chunk written anew: the advice «κάνε νέο αντίγραφο»
// heals what can be healed. Called under the repository lock.
func (r *BackupRepo) quarantineChunk(id bkID) error {
	p := r.chunkPath(id)
	return os.Rename(p, filepath.Join(filepath.Dir(p), bkTmpPrefix+"bad-"+filepath.Base(p)))
}

// RemoveDamagedSnapshots deletes the snapshots named (as BackupCheckReport.BadSnapshots
// names them) that are still unreadable: their content cannot be decrypted (or the file
// is broken), so nothing can be restored from them, and while they are there a prune
// cannot tell which chunks they need. A snapshot that reads now, or that fails for
// another reason (a read error of the disk), stays. The chunks only they used go at the
// next prune.
func (r *BackupRepo) RemoveDamagedSnapshots(names []string) (int, error) {
	release, err := r.lockRepo()
	if err != nil {
		return 0, err
	}
	defer release()
	n := 0
	for _, name := range names {
		id := strings.TrimSuffix(name, bkSnapExt)
		if !bkSnapName(id) || id+bkSnapExt != name {
			continue
		}
		if _, err := r.LoadSnapshot(id); err == nil || !errors.Is(err, errBKIndex) {
			continue
		}
		if err := r.removeSnapshot(id); err == nil {
			n++
		}
	}
	return n, nil
}

// bkSample: n ids chosen at random (all of them if n ≥ len).
func bkSample(ids []bkID, n int) []bkID {
	if n >= len(ids) {
		return ids
	}
	out := append([]bkID(nil), ids...)
	for i := 0; i < n; i++ {
		j := i + bkRandInt(len(out)-i)
		out[i], out[j] = out[j], out[i]
	}
	return out[:n]
}

func bkRandInt(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		var b [8]byte
		rand.Read(b[:])
		return int(binary.LittleEndian.Uint64(b[:]) % uint64(n))
	}
	return int(v.Int64())
}

// BackupRolledBack: the disk has gone back in time compared to what this PC remembers
// writing (knownSeq, the highest sequence number, and knownSnap, the id of its newest
// complete snapshot): its highest number is lower, or that snapshot is gone and nothing
// newer took its place. The disk was replaced by an older copy, or snapshots were
// deleted. Snapshots newer than knownSeq (another PC) are not a rollback.
func BackupRolledBack(snaps []BackupSnapInfo, knownSeq uint64, knownSnap string) bool {
	if knownSeq == 0 && knownSnap == "" {
		return false
	}
	var top uint64
	found := knownSnap == ""
	for _, s := range snaps {
		top = max(top, s.Seq)
		found = found || s.ID == knownSnap
	}
	return top < knownSeq || (!found && top <= knownSeq)
}

// MaxSeq: the highest snapshot sequence number on the disk (rollback detection: this PC
// remembers the highest it wrote).
func (r *BackupRepo) MaxSeq() (uint64, error) {
	snaps, _, err := r.Snapshots()
	if err != nil {
		return 0, err
	}
	var m uint64
	for _, s := range snaps {
		m = max(m, s.Seq)
	}
	return m, nil
}
