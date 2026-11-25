package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// freeSpaceLimit caps how much WipeFreeSpace writes (tests only; 0 = fill the disk).
var freeSpaceLimit int64

// freeSpaceLimitFull: reaching freeSpaceLimit counts as a full disk (tests only).
var freeSpaceLimitFull bool

// freeChunk is the size of each filler file: below FAT32's 4 GiB limit, so USB sticks
// formatted FAT32 are filled too.
const freeChunk = 1 << 30

// freeReserve is left free after the first pass, so Windows and other programs (and
// Zzip's own vault and identity) can still save while the other passes run. That last
// 64 MiB of free space is overwritten by the first pass only.
const freeReserve = 64 << 20

// fillerPrefix names the filler folder: "ZzipFreeSpaceWipe-" + 16 hex digits.
const fillerPrefix = "ZzipFreeSpaceWipe-"

// wipeWorkParent is where the filler folder goes: never inside a Zzip folder (vault,
// identity, inbox); a Zzip folder is replaced by its parent.
func wipeWorkParent(dir string) string {
	d := filepath.Clean(dir)
	for p := d; ; p = filepath.Dir(p) {
		if strings.EqualFold(filepath.Base(p), "zzip") {
			d = filepath.Dir(p)
		}
		if filepath.Dir(p) == p {
			return d
		}
	}
}

// FreeSpaceOptions tune WipeFreeSpaceOpts.
type FreeSpaceOptions struct {
	// MFT also overwrites the free records of the NTFS Master File Table, where the
	// names of deleted files and the whole content of small ones (up to ~700 bytes)
	// stay: filling the free space does not reach them.
	MFT bool
	// Churn first pushes old records out of the NTFS journals (ChurnJournals), so the
	// names of deleted files do not stay in $LogFile / $UsnJrnl.
	Churn bool
	// NoCaps lifts the MFT step's time and count caps (deep clean): it runs until the
	// MFT cannot give any more records.
	NoCaps bool
}

// FreeSpaceResult is what WipeFreeSpaceOpts did.
type FreeSpaceResult struct {
	Bytes      int64 // free space overwritten
	MFTFiles   int   // tiny files made by the MFT step (free MFT records overwritten)
	MFTPartial bool  // the MFT step stopped at its time/count cap, not because the MFT was full
}

// The MFT step (tests lower these). On the Windows drive the caps are tighter.
var (
	mftMaxFiles    = 500_000
	mftBudget      = 30 * time.Minute
	mftMaxFilesSys = 200_000
	mftBudgetSys   = 10 * time.Minute
	mftDirFiles    = 2000 // tiny files per subfolder (small directories)
	systemVolumeFn = isSystemVolume
	mftRecordFn    = mftRecordSize
	fillerParentFn = defaultFillerParents
)

// mftSlack is given back before the MFT step elsewhere than the Windows drive: room
// for the subfolders' indexes (on the Windows drive the whole reserve is given back).
const mftSlack = 16 << 20

// tinySizeFor: content that stays inside an MFT record of recSize bytes (resident).
func tinySizeFor(recSize int) int {
	if recSize < 1024 || recSize > 65536 {
		recSize = 1024
	}
	return recSize * 5 / 8 // 640 for 1 KiB records
}

// fillerName: a name the filler or churn code makes (16 to 255 hex digits).
func fillerName(n string) bool {
	if len(n) < 16 || len(n) > 255 {
		return false
	}
	for _, c := range n {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// staleFiller: dir is a filler folder left by an interrupted wipe: exactly the name
// pattern, and nothing inside but filler files and MFT-step subfolders of them.
func staleFiller(dir string) bool {
	b := filepath.Base(dir)
	switch {
	case strings.HasPrefix(b, fillerPrefix) && fillerName(strings.TrimPrefix(b, fillerPrefix)):
	case strings.HasPrefix(b, churnPrefix) && fillerName(strings.TrimPrefix(b, churnPrefix)):
	default:
		return false
	}
	var ok func(d string, depth int) bool
	ok = func(d string, depth int) bool {
		fi, err := os.Lstat(d)
		if err != nil || linkLike(fi) || !fi.IsDir() {
			return false
		}
		ents, err := os.ReadDir(d)
		if err != nil {
			return false
		}
		for _, e := range ents {
			p := filepath.Join(d, e.Name())
			fi, err := os.Lstat(p)
			switch {
			case err != nil || linkLike(fi):
				return false
			case fi.IsDir():
				var n int
				if depth > 0 || len(e.Name()) != 6 || e.Name()[0] != 'm' {
					return false
				}
				if _, err := fmt.Sscanf(e.Name()[1:], "%05d", &n); err != nil || !ok(p, 1) {
					return false
				}
			case !fi.Mode().IsRegular() || !fillerName(e.Name()):
				return false
			}
		}
		return true
	}
	return ok(dir, 0)
}

// cleanupFillersIn removes stale filler folders directly inside the parents.
func cleanupFillersIn(parents []string) {
	for _, p := range parents {
		ents, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		for _, e := range ents {
			d := filepath.Join(p, e.Name())
			if e.IsDir() && staleFiller(d) {
				os.RemoveAll(d) // random content: no need to overwrite
			}
		}
	}
}

// CleanupStaleWipeFillers removes filler folders left by an interrupted free-space wipe
// (power cut, crash) in %LOCALAPPDATA% and at the root of every local drive. Only
// folders named exactly like Zzip's and holding nothing but filler files are removed.
// Call it when the app starts; WipeFreeSpace also calls it.
func CleanupStaleWipeFillers() { cleanupFillersIn(fillerParentFn()) }

// WipeFreeSpace is WipeFreeSpaceOpts with the MFT step on NTFS volumes.
func WipeFreeSpace(ctx context.Context, dir string, prog Progress) (int64, error) {
	r, err := WipeFreeSpaceOpts(ctx, dir, prog, FreeSpaceOptions{MFT: isNTFS(dir)})
	return r.Bytes, err
}

// WipeFreeSpaceOpts overwrites the free space of the disk that holds dir with the passes of
// Method (7-pass DoD 5220.22-M ECE by default), so files deleted earlier the ordinary way
// cannot be recovered from it. It fills the disk with filler files inside a new folder
// "ZzipFreeSpaceWipe-…" next to dir (never inside a Zzip folder) with the first pass,
// gives back a 64 MiB reserve (freeReserve), rewrites the rest with the remaining passes
// (each pass flushed to the disk, the last one read back and checked), then empties and
// deletes them. Existing files are not touched. While the first pass runs the disk is
// full for a moment: other programs may fail to save then. Filler folders left by an
// interrupted earlier run are removed first.
//
// With o.MFT, while the disk is full it also creates tiny files (5/8 of an MFT record,
// 640 bytes for 1 KiB records), 2,000 per subfolder, until no new file can be made (the
// MFT cannot grow any more, so every free MFT record is in use) or the count/time cap
// is reached (Result.MFTPartial). Before this step mftSlack is given back for the
// folder indexes; on the Windows drive the whole 64 MiB reserve is given back first and
// the caps are tighter, so Windows keeps working. Each tiny file is written with every
// pass of the method from offset 0 (write-through on Windows, one flush per file),
// which overwrites the names and small contents left in those records; at the end they
// are renamed and deleted. The progress total grows while this step runs.
// On cancellation everything is removed and the error satisfies
// errors.Is(err, context.Canceled).
func WipeFreeSpaceOpts(ctx context.Context, dir string, prog Progress, o FreeSpaceOptions) (FreeSpaceResult, error) {
	var res FreeSpaceResult
	parent := wipeWorkParent(dir)
	cleanupFillersIn(append([]string{parent}, fillerParentFn()...))
	work := filepath.Join(parent, fillerPrefix+randomName())
	if err := os.Mkdir(work, 0o700); err != nil {
		return res, err
	}
	defer ScrubDirNames([]string{parent}) // after the cleanup below (defers run last-first)
	var files []*os.File
	var sizes []int64
	cleanup := func() {
		for _, f := range files {
			f.Truncate(0)
			f.Close()
			os.Remove(f.Name())
		}
		os.RemoveAll(work)
	}
	defer cleanup()

	passes := Method.Passes()
	free, _ := diskFree(dir)
	limit := freeSpaceLimit
	estimate := int64(free)
	if limit > 0 {
		estimate = limit
	}
	total := estimate * verifyWork(len(passes))
	var done int64
	const churnUnit = 64 << 10 // progress weight of one churn operation
	if o.Churn {
		total += churnOps() * churnUnit
	}
	report := func(n int64) {
		done += n
		if prog != nil {
			prog(min(done, total), total)
		}
	}

	if o.Churn { // before the fill: the churn's own leftovers are then wiped too
		var last int64
		err := ChurnJournals(ctx, dir, func(d, _ int64) {
			report((d - last) * churnUnit)
			last = d
		})
		if err != nil {
			return res, err
		}
	}

	// pass 1: create filler files until the disk is full
	first := newPassGen(passes[0])
	buf := make([]byte, wipeChunk)
	var filled int64
	diskFull := false
	for stop := false; !stop; {
		f, err := os.OpenFile(filepath.Join(work, randomName()), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			diskFull = true // no room even for a new file
			break
		}
		files = append(files, f)
		var size int64
		for size < freeChunk {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			k := int64(len(buf))
			if limit > 0 && filled+k > limit {
				k = limit - filled
			}
			if k <= 0 {
				stop, diskFull = true, freeSpaceLimitFull
				break
			}
			first.fill(buf[:k], size)
			n, err := f.Write(buf[:k])
			size += int64(n)
			filled += int64(n)
			report(int64(n))
			if err != nil { // disk full
				stop, diskFull = true, true
				break
			}
		}
		f.Sync()
		sizes = append(sizes, size)
	}
	res.Bytes = filled
	if filled == 0 {
		return res, errors.New("δεν ήταν δυνατό να γραφτεί στον δίσκο")
	}
	giveBack := func(n int64) { // from the last filler files
		for i := len(files) - 1; i >= 0 && n > 0; i-- {
			cut := min(n, sizes[i])
			sizes[i] -= cut
			n -= cut
			files[i].Truncate(sizes[i])
		}
	}
	reserved := false
	var tiny []string
	if o.MFT {
		maxFiles, budget := mftMaxFiles, mftBudget
		if o.NoCaps {
			maxFiles, budget = 1<<31-1, 1<<62
		}
		if systemVolumeFn(dir) && !o.NoCaps {
			maxFiles, budget = min(maxFiles, mftMaxFilesSys), min(budget, mftBudgetSys)
			if diskFull {
				giveBack(freeReserve) // Windows needs room while this step runs
				reserved = true
			}
		} else if diskFull {
			giveBack(mftSlack)
		}
		tsize := tinySizeFor(mftRecordFn(dir))
		start := time.Now()
		gens := make([]*passGen, len(passes))
		for j, p := range passes {
			gens[j] = newPassGen(p)
		}
		tb := make([]byte, tsize)
		var sub string
		res.MFTPartial = true // unless creation fails below
		for i := 0; i < maxFiles && time.Since(start) < budget; i++ {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if i%mftDirFiles == 0 {
				sub = filepath.Join(work, fmt.Sprintf("m%05d", i/mftDirFiles))
				if os.Mkdir(sub, 0o700) != nil {
					res.MFTPartial = false
					break
				}
			}
			p := filepath.Join(sub, randomName())
			f, err := createTiny(p)
			if err != nil {
				res.MFTPartial = false // no free MFT record left (or no room for the folder index)
				break
			}
			tiny = append(tiny, p)
			res.MFTFiles++
			total += int64(tsize) * verifyWork(len(passes))
			ok := true
			for _, g := range gens { // every pass rewrites the whole record from offset 0
				g.fill(tb, int64(i)*int64(tsize))
				if _, err := f.WriteAt(tb, 0); err != nil {
					ok = false
					break
				}
				report(int64(tsize))
			}
			ok = ok && f.Sync() == nil
			if ok && VerifyFull { // read the record back: it must hold the last pass
				got := make([]byte, tsize)
				k, _ := f.ReadAt(got, 0)
				if k != tsize || string(got) != string(tb) {
					f.Close()
					return res, ErrWipeVerify
				}
				report(int64(tsize))
			}
			f.Close()
			if !ok {
				res.MFTPartial = false
				break
			}
		}
	}
	if diskFull && !reserved { // give back the reserve
		giveBack(freeReserve)
	}
	// the remaining passes over the same space, file by file
	for i, f := range files {
		if sizes[i] == 0 {
			continue
		}
		t := wipeTarget{w: f, r: f, sync: f.Sync, size: sizes[i]}
		var u *os.File
		if VerifyFull {
			if u, _ = openUncached(f.Name()); u != nil {
				t.vr = u // read back from the disk, not the cache
			}
		}
		err := runPasses(ctx, t, passes[1:], report)
		if u != nil {
			u.Close()
		}
		if err != nil {
			return res, err
		}
	}
	for _, p := range tiny { // already overwritten: rename (hide the name) and delete
		if err := ctx.Err(); err != nil {
			return res, err
		}
		q := filepath.Join(filepath.Dir(p), randomName())
		if os.Rename(p, q) == nil {
			p = q
		}
		os.Remove(p)
	}
	if prog != nil {
		prog(total, total)
	}
	return res, nil
}
