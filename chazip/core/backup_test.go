package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const bkTestPw = "Qz7#vLm2!pR9@xT4$kW8&nB3%cY6"

var bkTestParams = testKDFFloor

func bkRand(seed int64, n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

func writeTree(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for p, data := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// readTree: every file and folder under root ("dir/" for folders).
func readTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			out[rel+"/"] = nil
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[rel] = b
		return nil
	})
	return out
}

func newTestRepo(t *testing.T) (*BackupRepo, string) {
	t.Helper()
	disk := t.TempDir()
	r, err := CreateBackupRepo(disk, bkTestPw, bkTestParams)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Lock)
	return r, disk
}

func latest(t *testing.T, r *BackupRepo) *BackupSnapshot {
	t.Helper()
	snaps, bad, err := r.Snapshots()
	if err != nil || len(bad) > 0 || len(snaps) == 0 {
		t.Fatalf("snapshots: %v %v %d", err, bad, len(snaps))
	}
	s, err := r.LoadSnapshot(snaps[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func greekTree() map[string][]byte {
	return map[string][]byte{
		"Συμβόλαιο ενοικίου 2026.pdf":             bkRand(1, 300_000),
		"Φορολογικά/Ε1 2025.xlsx":                 bkRand(2, 45_000),
		"Φορολογικά/Αποδείξεις/κενό.txt":          {},
		"Φορολογικά/Αποδείξεις/σημείωση.txt":      []byte("Γεια σου κόσμε\n"),
		"Φωτογραφίες διακοπών/IMG_0001.jpg":       bkRand(3, 1_700_000),
		"Φωτογραφίες διακοπών/Νάξος/IMG_0002.jpg": bkRand(4, 2_600_000),
		"Άδειος φάκελος/":                         nil,
		"Κλειδωμένο.pdf.zzip":                     bkRand(5, 70_000),
		"κείμενο με πολλές επαναλήψεις.txt":       bytes.Repeat([]byte("Αντίγραφα ασφαλείας · "), 40_000),
		// excluded
		"node_modules/x.js":     []byte("no"),
		"~$Έγγραφο.docx":        []byte("lock"),
		"προσωρινό.tmp":         []byte("tmp"),
		".zzip-open/secret.txt": []byte("no"),
	}
}

func TestBackupRoundTrip(t *testing.T) {
	r, _ := newTestRepo(t)
	src := filepath.Join(t.TempDir(), "Έγγραφα")
	files := greekTree()
	writeTree(t, src, files)
	old := time.Date(2024, 3, 9, 10, 11, 12, 0, time.UTC)
	os.Chtimes(filepath.Join(src, "Φορολογικά", "Ε1 2025.xlsx"), old, old)

	rep, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"Έγγραφα", src}}, Host: "PC"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := rep.Snapshot.Stats
	if st.Files != 8 || st.Excluded != 4 || st.NewChunks == 0 || st.Unchanged != 0 {
		t.Fatalf("stats %+v", st)
	}
	// no plaintext name anywhere in the repository
	filepath.WalkDir(r.Dir, func(p string, d fs.DirEntry, err error) error {
		if d != nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			for _, w := range []string{"Συμβόλαιο", "Φορολογικά", "Γεια σου", "Αντίγραφα ασφαλείας"} {
				if bytes.Contains(b, []byte(w)) || strings.Contains(p, w) {
					t.Errorf("%s leaks %q", p, w)
				}
			}
			if n := d.Name(); strings.HasSuffix(n, ".zzb") || strings.HasSuffix(n, ".zzs") {
				if info, _ := d.Info(); info.Size()%4096 != 0 && info.Size() < 64<<10 {
					t.Errorf("%s: %d bytes, not padded", n, info.Size())
				}
			}
		}
		return nil
	})
	s := latest(t, r)
	if s.Host != "PC" || len(s.Roots) != 1 || s.Roots[0].Label != "Έγγραφα" {
		t.Fatalf("head %+v", s.BackupSnapInfo)
	}
	out := t.TempDir()
	rr, err := r.Restore(context.Background(), s, BackupRestoreOptions{ToDir: out}, nil)
	if err != nil || len(rr.Failed) > 0 || rr.Files != 8 || rr.Verified != 8 {
		t.Fatalf("restore %+v %v", rr, err)
	}
	got := readTree(t, filepath.Join(out, "Έγγραφα"))
	for p, want := range files {
		if BackupExcluded(filepath.Base(strings.TrimSuffix(p, "/")), strings.HasSuffix(p, "/"), nil) || strings.HasPrefix(p, "node_modules") || strings.HasPrefix(p, ".zzip-open") {
			if _, ok := got[p]; ok {
				t.Errorf("excluded %s restored", p)
			}
			continue
		}
		if g, ok := got[p]; !ok || !bytes.Equal(g, want) {
			t.Errorf("%s: restored %v (%d bytes), want %d", p, ok, len(g), len(want))
		}
	}
	info, err := os.Stat(filepath.Join(out, "Έγγραφα", "Φορολογικά", "Ε1 2025.xlsx"))
	if err != nil || !info.ModTime().Equal(old) {
		t.Errorf("mtime not kept: %v %v", info.ModTime(), err)
	}
	// browse and search
	if ch := s.Children(0, "Φορολογικά"); len(ch) != 2 || !ch[0].IsDir() || ch[0].Name() != "Αποδείξεις" {
		t.Errorf("children %+v", ch)
	}
	if f := s.Search("ναξ", 10); len(f) != 1 || f[0].Path != "Φωτογραφίες διακοπών/Νάξος" {
		t.Errorf("search %+v", f)
	}
	e := s.Find(0, "Φορολογικά/Αποδείξεις/σημείωση.txt")
	if b, err := r.ReadEntry(context.Background(), e, 1<<20); err != nil || string(b) != "Γεια σου κόσμε\n" {
		t.Errorf("read entry %q %v", b, err)
	}
	if _, err := r.ReadEntry(context.Background(), s.Find(0, "Συμβόλαιο ενοικίου 2026.pdf"), 1000); !errors.Is(err, ErrBKTooBig) {
		t.Errorf("too big: %v", err)
	}
}

func rssKB(t *testing.T) int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip("no /proc")
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			f := strings.Fields(l)
			n, _ := strconv.ParseInt(f[1], 10, 64)
			return n
		}
	}
	return 0
}

// TestBackupBigFileBoundedMemory: a 220 MB file is streamed (memory stays bounded) and
// comes back identical.
func TestBackupBigFileBoundedMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("big file")
	}
	r, _ := newTestRepo(t)
	src := t.TempDir()
	big := filepath.Join(src, "μεγάλο βίντεο.mp4")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	rng := rand.New(rand.NewSource(7))
	w := bufio.NewWriterSize(io.MultiWriter(f, h), 1<<20)
	const size = 220 << 20
	if _, err := io.CopyN(w, rng, size); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	f.Close()
	want := h.Sum(nil)

	runtime.GC()
	debug.FreeOSMemory()
	base := rssKB(t)
	var peak atomic.Int64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if v := rssKB(t); v > peak.Load() {
				peak.Store(v)
			}
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	rep, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"Βίντεο", src}}}, nil)
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	grew := (peak.Load() - base) / 1024
	t.Logf("220 MB file: %d chunks, RSS %d MB → peak %d MB (+%d MB)", rep.Snapshot.Stats.NewChunks, base/1024, peak.Load()/1024, grew)
	if grew > 150 {
		t.Errorf("memory grew by %d MB while backing up a 220 MB file", grew)
	}
	if n := rep.Snapshot.Stats.NewChunks; n < 40 || n > 440 {
		t.Errorf("%d chunks for 220 MB (average ~1 MiB expected)", n)
	}
	s := latest(t, r)
	out := t.TempDir()
	if rr, err := r.Restore(context.Background(), s, BackupRestoreOptions{ToDir: out}, nil); err != nil || rr.Files != 1 || len(rr.Failed) > 0 {
		t.Fatalf("restore %+v %v", rr, err)
	}
	rf, _ := os.Open(filepath.Join(out, "Βίντεο", "μεγάλο βίντεο.mp4"))
	h.Reset()
	io.Copy(h, rf)
	rf.Close()
	if !bytes.Equal(h.Sum(nil), want) {
		t.Error("restored big file differs")
	}
}

func chunkFiles(t *testing.T, r *BackupRepo) int {
	have, _, err := r.listChunks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(have)
}

func TestBackupIncrementalAndDedup(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	big := bkRand(11, 6<<20)
	writeTree(t, src, map[string][]byte{
		"α.bin":         big,
		"αντίγραφο.bin": big, // the same content twice
		"φάκελος/β.bin": big, // and a third time elsewhere
		"γ.txt":         []byte("μικρό"),
		"δ.txt":         []byte("άλλο"),
	})
	opt := BackupOptions{Sources: []BackupSource{{"Πηγή", src}}}
	rep1, err := r.Backup(context.Background(), opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	n1 := chunkFiles(t, r)
	c := 0
	for _, e := range latest(t, r).Entries {
		if e.Path == "α.bin" {
			c = len(e.Chunks)
		}
	}
	if n1 != c+2 || rep1.Snapshot.Stats.NewChunks != n1 {
		t.Fatalf("dedup: %d chunk files for %d chunks of the big file (+2 small); new %d", n1, c, rep1.Snapshot.Stats.NewChunks)
	}
	// nothing changed: nothing read, nothing written
	time.Sleep(10 * time.Millisecond)
	rep2, err := r.Backup(context.Background(), opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st := rep2.Snapshot.Stats; st.NewChunks != 0 || st.BytesRead != 0 || st.Unchanged != 5 {
		t.Fatalf("second run %+v", st)
	}
	// one byte changed in the middle of the big file: only the chunks around it are new
	mod := append([]byte{}, big...)
	mod[3<<20] ^= 0xFF
	os.WriteFile(filepath.Join(src, "α.bin"), mod, 0o644)
	os.WriteFile(filepath.Join(src, "ε.txt"), []byte("νέο"), 0o644)
	rep3, err := r.Backup(context.Background(), opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := rep3.Snapshot.Stats
	if st.Unchanged != 4 || st.NewChunks < 2 || st.NewChunks > 3 || st.BytesRead != int64(len(mod))+int64(len("νέο")) {
		t.Fatalf("incremental %+v", st)
	}
	if st.NewBytes > 9<<20 {
		t.Errorf("incremental stored %d bytes for a one-byte change", st.NewBytes)
	}
	snaps, _, _ := r.Snapshots()
	if len(snaps) != 3 || snaps[0].Seq != 3 || snaps[2].Seq != 1 || snaps[0].Parent != snaps[1].ID {
		t.Fatalf("snapshots %+v", snaps)
	}
	// the old version still restores
	old, _ := r.LoadSnapshot(snaps[2].ID)
	if b, err := r.ReadEntry(context.Background(), old.Find(0, "α.bin"), 1<<30); err != nil || !bytes.Equal(b, big) {
		t.Error("old version lost")
	}
}

func TestBackupRestoreSelectedConflicts(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{
		"Έγγραφα/α.txt":        []byte("ένα"),
		"Έγγραφα/β.txt":        []byte("δύο"),
		"Έγγραφα/υπο/γ.txt":    []byte("τρία"),
		"Μουσική/τραγούδι.mp3": bkRand(9, 5000),
	})
	if _, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"Αρχεία", src}}}, nil); err != nil {
		t.Fatal(err)
	}
	s := latest(t, r)
	// the user changed α.txt and deleted β.txt
	os.WriteFile(filepath.Join(src, "Έγγραφα", "α.txt"), []byte("άλλαξε"), 0o644)
	os.Remove(filepath.Join(src, "Έγγραφα", "β.txt"))
	ctx := context.Background()
	sel := []BackupSel{{0, "Έγγραφα"}}
	// to the original place, skip: the changed file stays, the deleted one comes back
	rep, err := r.Restore(ctx, s, BackupRestoreOptions{Select: sel, Conflict: RestoreSkip}, nil)
	if err != nil || rep.Skipped != 2 || rep.Files != 1 || len(rep.Failed) > 0 { // α (changed) and γ (same) skipped, β restored
		t.Fatalf("skip %+v %v", rep, err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "Έγγραφα", "α.txt")); string(b) != "άλλαξε" {
		t.Fatal("skip overwrote")
	}
	if b, _ := os.ReadFile(filepath.Join(src, "Έγγραφα", "β.txt")); string(b) != "δύο" {
		t.Fatal("deleted file not restored")
	}
	// keep both
	rep, err = r.Restore(ctx, s, BackupRestoreOptions{Select: []BackupSel{{0, "Έγγραφα/α.txt"}}, Conflict: RestoreKeepBoth}, nil)
	if err != nil || rep.Renamed != 1 || rep.Files != 1 {
		t.Fatalf("keep both %+v %v", rep, err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "Έγγραφα", "α (2).txt")); string(b) != "ένα" {
		t.Fatal("keep both: no «α (2).txt»")
	}
	if b, _ := os.ReadFile(filepath.Join(src, "Έγγραφα", "α.txt")); string(b) != "άλλαξε" {
		t.Fatal("keep both overwrote")
	}
	r.Restore(ctx, s, BackupRestoreOptions{Select: []BackupSel{{0, "Έγγραφα/α.txt"}}, Conflict: RestoreKeepBoth}, nil)
	if _, err := os.Stat(filepath.Join(src, "Έγγραφα", "α (3).txt")); err != nil {
		t.Fatal("no «α (3).txt»")
	}
	// replace (also a read-only file)
	os.Chmod(filepath.Join(src, "Έγγραφα", "α.txt"), 0o444)
	rep, err = r.Restore(ctx, s, BackupRestoreOptions{Select: []BackupSel{{0, "Έγγραφα/α.txt"}}, Conflict: RestoreReplace}, nil)
	if err != nil || rep.Replaced != 1 {
		t.Fatalf("replace %+v %v", rep, err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "Έγγραφα", "α.txt")); string(b) != "ένα" {
		t.Fatal("replace did not")
	}
	// a damaged chunk: the restore fails for that file, the target is left alone
	e := s.Find(0, "Μουσική/τραγούδι.mp3")
	p := r.chunkPath(e.Chunks[0])
	blob, _ := os.ReadFile(p)
	blob[len(blob)-20] ^= 1
	os.WriteFile(p, blob, 0o644)
	os.WriteFile(filepath.Join(src, "Μουσική", "τραγούδι.mp3"), []byte("τοπικό"), 0o644)
	rep, err = r.Restore(ctx, s, BackupRestoreOptions{Select: []BackupSel{{0, "Μουσική"}}, Conflict: RestoreReplace}, nil)
	if err != nil || len(rep.Failed) != 1 || rep.Files != 0 {
		t.Fatalf("damaged %+v %v", rep, err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "Μουσική", "τραγούδι.mp3")); string(b) != "τοπικό" {
		t.Fatal("a failed restore touched the target")
	}
	left, _ := os.ReadDir(filepath.Join(src, "Μουσική"))
	if len(left) != 1 {
		t.Fatalf("temp files left: %v", left)
	}
	// a path that is not safe is refused
	bad := &BackupSnapshot{BackupSnapInfo: BackupSnapInfo{Roots: []BackupRoot{{"x", src}}}}
	if _, _, err := restorePlace(bad, &BackupEntry{Path: "../έξω"}, ""); err == nil {
		t.Error("../ accepted")
	}
	if keepBothName(filepath.Join(src, ".bashrc")) != filepath.Join(src, ".bashrc (2)") {
		t.Error("keep both name of a dot file")
	}
}

// TestBackupRestoreNoLinks: a symlink planted inside the place a restore writes to (where
// a folder of the snapshot goes) leads to nothing written outside the restore base: the
// folder fails, everything inside it is skipped, and a link swapped in right before the
// final rename is caught by the second check.
func TestBackupRestoreNoLinks(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{
		"sub/α.txt":       []byte("ένα"),
		"sub/βαθύ/β.txt":  []byte("δύο"),
		"άλλο/γ.txt":      []byte("τρία"),
		"πάνω.txt":        []byte("τέσσερα"),
		"sub/βαθύ/κενός/": nil,
	})
	ctx := context.Background()
	if _, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"Src", src}}}, nil); err != nil {
		t.Fatal(err)
	}
	s := latest(t, r)
	outside := t.TempDir()
	plant := func(at string) {
		t.Helper()
		if err := os.RemoveAll(at); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, at); err != nil {
			t.Skip("no symlinks here:", err)
		}
	}
	empty := func(what string) {
		t.Helper()
		if got := readTree(t, outside); len(got) != 0 {
			t.Fatalf("%s: written outside the base: %v", what, got)
		}
	}
	// 1. to the original place: Src/sub is now a link
	plant(filepath.Join(src, "sub"))
	for _, conf := range []int{RestoreSkip, RestoreReplace, RestoreKeepBoth} {
		rep, err := r.Restore(ctx, s, BackupRestoreOptions{Conflict: conf}, nil)
		if err != nil {
			t.Fatal(err)
		}
		empty(fmt.Sprint("original place, conflict ", conf))
		if rep.Files+rep.Skipped != 2 || len(rep.Failed) != 5 { // άλλο/γ.txt, πάνω.txt; sub, its 2 files, βαθύ and κενός fail
			t.Fatalf("conflict %d: %+v", conf, rep)
		}
		for _, f := range rep.Failed {
			if !errors.Is(f.Err, errBKLinkInPath) && !errors.Is(f.Err, errBKParentFail) {
				t.Errorf("%s: %v", f.Path, f.Err)
			}
		}
	}
	// 2. selected files only (no folder entry): every file checks its own folders
	rep, err := r.Restore(ctx, s, BackupRestoreOptions{Select: []BackupSel{{0, "sub/α.txt"}, {0, "sub/βαθύ/β.txt"}}}, nil)
	if err != nil || rep.Files != 0 || len(rep.Failed) != 2 {
		t.Fatalf("files under a link: %+v %v", rep, err)
	}
	empty("selected files")
	// 3. to another folder: <ToDir>/Src is a link, and then <ToDir>/Src/sub/βαθύ
	to := t.TempDir()
	plant(filepath.Join(to, "Src"))
	if rep, err := r.Restore(ctx, s, BackupRestoreOptions{ToDir: to}, nil); err != nil || rep.Files != 0 || rep.Dirs != 0 {
		t.Fatalf("label folder is a link: %+v %v", rep, err)
	}
	empty("label folder")
	os.Remove(filepath.Join(to, "Src"))
	writeTree(t, to, map[string][]byte{"Src/sub/": nil})
	plant(filepath.Join(to, "Src", "sub", "βαθύ"))
	rep, err = r.Restore(ctx, s, BackupRestoreOptions{ToDir: to}, nil)
	if err != nil || rep.Files != 3 || len(rep.Failed) != 3 { // α, γ, πάνω come back; βαθύ, β, κενός do not
		t.Fatalf("deep link: %+v %v", rep, err)
	}
	empty("deep link")
	if b, _ := os.ReadFile(filepath.Join(to, "Src", "sub", "α.txt")); string(b) != "ένα" {
		t.Fatal("the files beside the link were not restored")
	}
	// 4. the folder is swapped for a link after the first check, right before the rename
	to2 := t.TempDir()
	swapped := false
	bkBeforeRename = func(target string) {
		if swapped || filepath.Base(target) != "α.txt" {
			return
		}
		swapped = true
		dir := filepath.Dir(target)
		os.Rename(dir, dir+"-moved")
		os.Symlink(outside, dir)
	}
	t.Cleanup(func() { bkBeforeRename = nil })
	rep, err = r.Restore(ctx, s, BackupRestoreOptions{ToDir: to2, Select: []BackupSel{{0, "sub/α.txt"}}}, nil)
	if err != nil || !swapped || rep.Files != 0 || len(rep.Failed) != 1 || !errors.Is(rep.Failed[0].Err, errBKLinkInPath) {
		t.Fatalf("swap before rename: %+v %v", rep, err)
	}
	empty("swap before rename")
}

// TestBackupRestoreNoReplace: a file that appears after the conflict check is never
// replaced when the choice was not «Αντικατάσταση».
func TestBackupRestoreNoReplace(t *testing.T) {
	dir := t.TempDir()
	tmp, target := filepath.Join(dir, "tmp"), filepath.Join(dir, "target")
	os.WriteFile(tmp, []byte("νέο"), 0o644)
	os.WriteFile(target, []byte("του χρήστη"), 0o644)
	if err := bkRenameNoReplace(tmp, target); !errors.Is(err, errBKAppeared) {
		t.Fatalf("replaced: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "του χρήστη" {
		t.Fatal("target changed")
	}
	os.Remove(target)
	if err := bkRenameNoReplace(tmp, target); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "νέο" {
		t.Fatal("not moved")
	}
	if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
		t.Fatal("temp file left")
	}
	// through Restore: the hook creates the file between the check and the rename
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{"α.txt": []byte("από το αντίγραφο")})
	ctx := context.Background()
	if _, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"Src", src}}}, nil); err != nil {
		t.Fatal(err)
	}
	s := latest(t, r)
	os.Remove(filepath.Join(src, "α.txt"))
	bkBeforeRename = func(target string) { os.WriteFile(target, []byte("μόλις γράφτηκε"), 0o644) }
	t.Cleanup(func() { bkBeforeRename = nil })
	rep, err := r.Restore(ctx, s, BackupRestoreOptions{Conflict: RestoreSkip}, nil)
	if err != nil || len(rep.Failed) != 1 || !errors.Is(rep.Failed[0].Err, errBKAppeared) {
		t.Fatalf("%+v %v", rep, err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "α.txt")); string(b) != "μόλις γράφτηκε" {
		t.Fatal("the file that appeared was replaced")
	}
	if left, _ := os.ReadDir(src); len(left) != 1 {
		t.Fatalf("temp files left: %v", left)
	}
}

// TestBackupReadersLock: a prune never runs while a restore or a viewer reads, and a
// restore never starts while a prune runs; backups and checks are not blocked by readers.
func TestBackupReadersLock(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{"α.txt": []byte("ένα")})
	ctx := context.Background()
	if _, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"Src", src}}}, nil); err != nil {
		t.Fatal(err)
	}
	s := latest(t, r)
	release, err := r.readLock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Prune(ctx, DefaultRetention, time.UTC); !errors.Is(err, ErrBKReading) {
		t.Fatalf("prune while reading: %v", err)
	}
	if b, err := r.ReadEntry(ctx, s.Find(0, "α.txt"), 1<<20); err != nil || string(b) != "ένα" { // readers share
		t.Fatalf("a second reader: %q %v", b, err)
	}
	if _, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"Src", src}}}, nil); err != nil {
		t.Fatalf("backup while reading: %v", err)
	}
	if _, err := r.Check(ctx, false, nil); err != nil {
		t.Fatalf("check while reading: %v", err)
	}
	release()
	if _, err := r.Prune(ctx, DefaultRetention, time.UTC); err != nil {
		t.Fatalf("prune after: %v", err)
	}
	// a prune holds it: a restore does not start
	held, err := bkRepoLock(filepath.Join(r.Dir, bkReadLockName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Restore(ctx, s, BackupRestoreOptions{ToDir: t.TempDir()}, nil); !errors.Is(err, ErrBKBusy) {
		t.Errorf("restore during prune: %v", err)
	}
	held()
	// a snapshot pruned since the wizard loaded it
	r.removeSnapshot(s.ID)
	if _, err := r.Restore(ctx, s, BackupRestoreOptions{ToDir: t.TempDir()}, nil); err == nil {
		t.Error("restore of a snapshot that is gone")
	}
}

// TestBackupRollback: the new snapshot is numbered above both the disk and what this PC
// wrote, and a disk that went back in time is reported by Backup itself.
func TestBackupRollback(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{"α.txt": []byte("ένα")})
	ctx := context.Background()
	run := func(seq uint64, snap string) BackupReport {
		t.Helper()
		rep, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"Src", src}}, KnownSeq: seq, KnownSnap: snap}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	first := run(0, "")
	second := run(first.Snapshot.Seq, first.Snapshot.ID)
	if second.RolledBack || second.Snapshot.Seq != first.Snapshot.Seq+1 {
		t.Fatalf("normal run: %+v", second)
	}
	// the disk lost the newest snapshot (an older copy of the disk)
	r.removeSnapshot(second.Snapshot.ID)
	third := run(second.Snapshot.Seq, second.Snapshot.ID)
	if !third.RolledBack || third.Snapshot.Seq != second.Snapshot.Seq+1 {
		t.Fatalf("rollback: %+v", third)
	}
	// the same number but another snapshot: replaced
	snaps, _, _ := r.Snapshots()
	if !BackupRolledBack(snaps, third.Snapshot.Seq, "AAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Error("a replaced newest snapshot not reported")
	}
	// another PC wrote newer ones: not a rollback
	if BackupRolledBack(snaps, first.Snapshot.Seq, first.Snapshot.ID+"x") || BackupRolledBack(snaps, 0, "") {
		t.Error("false rollback")
	}
	if !BackupRolledBack(snaps, third.Snapshot.Seq+5, "") {
		t.Error("a lower number not reported")
	}
}

// TestBackupRememberedKey: the remembered key is bound to its repository.
func TestBackupRememberedKey(t *testing.T) {
	mk := bkRand(8, 32)
	b, err := SealBackupKey("00112233445566778899aabbccddeeff", mk)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenBackupKey("00112233445566778899AABBCCDDEEFF", b); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := OpenBackupKey("ffeeddccbbaa99887766554433221100", b); err == nil {
		t.Error("opened for another repository")
	}
}

func TestBackupRetention(t *testing.T) {
	loc := time.UTC
	var snaps []BackupSnapInfo
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, loc)
	for d := 0; d < 400; d++ { // two a day for 400 days
		for h := 0; h < 2; h++ {
			tm := start.AddDate(0, 0, d).Add(time.Duration(h) * 6 * time.Hour)
			snaps = append(snaps, BackupSnapInfo{ID: fmt.Sprint(d, "-", h), Time: tm, Seq: uint64(2*d + h + 1)})
		}
	}
	snaps = append(snaps, BackupSnapInfo{ID: "partial-old", Time: start.AddDate(0, 0, 10), Partial: true},
		BackupSnapInfo{ID: "partial-new", Time: start.AddDate(0, 0, 401), Partial: true})
	keep := RetentionKeep(snaps, DefaultRetention, loc)
	if !keep["399-1"] || !keep["partial-new"] || keep["partial-old"] || keep["399-0"] {
		t.Fatalf("keep %v", keep)
	}
	n := 0
	for range keep {
		n++
	}
	// 7 days + the extra weeks and months (overlaps are counted once) + the partial
	if n < 7+3+10 || n > 7+4+12+1 {
		t.Errorf("kept %d", n)
	}
	if !keep["393-1"] || keep["393-0"] {
		t.Errorf("daily: %v", keep)
	}
	if len(RetentionKeep(nil, DefaultRetention, loc)) != 0 {
		t.Error("empty")
	}
}

// TestBackupPruneCrashBetweenMarkAndSweep: a chunk marked as garbage but re-used by a
// backup that ran after a crash must survive the finished prune.
func TestBackupPruneCrashBetweenMarkAndSweep(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	keepData, goneData := bkRand(21, 900_000), bkRand(22, 700_000)
	writeTree(t, src, map[string][]byte{"μένει.bin": keepData, "φεύγει.bin": goneData})
	opt := BackupOptions{Sources: []BackupSource{{"Π", src}}}
	ctx := context.Background()
	if _, err := r.Backup(ctx, opt, nil); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(src, "φεύγει.bin"))
	if _, err := r.Backup(ctx, opt, nil); err != nil {
		t.Fatal(err)
	}
	// keep only the newest snapshot; crash after the mark
	crash := errors.New("crash")
	bkPruneAfterMark = func() error { return crash }
	defer func() { bkPruneAfterMark = nil }()
	if _, err := r.Prune(ctx, BackupRetention{Daily: 1}, time.UTC); err != crash {
		t.Fatalf("prune: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.Dir, bkPlanName)); err != nil {
		t.Fatal("no plan after the mark")
	}
	plan, err := r.readPlan()
	if err != nil || len(plan) == 0 {
		t.Fatalf("plan %v %v", plan, err)
	}
	// the file comes back before the prune is finished: the backup re-uses the marked chunk
	os.WriteFile(filepath.Join(src, "φεύγει.bin"), goneData, 0o644)
	rep, err := r.Backup(ctx, opt, nil)
	if err != nil || rep.Snapshot.Stats.NewChunks != 0 {
		t.Fatalf("backup after crash %+v %v (the marked chunk should be re-used)", rep.Snapshot.Stats, err)
	}
	bkPruneAfterMark = nil
	prep, err := r.Prune(ctx, BackupRetention{Daily: 1}, time.UTC)
	if err != nil || !prep.Resumed {
		t.Fatalf("resume %+v %v", prep, err)
	}
	s := latest(t, r)
	if b, err := r.ReadEntry(ctx, s.Find(0, "φεύγει.bin"), 1<<30); err != nil || !bytes.Equal(b, goneData) {
		t.Fatalf("the re-used chunk was swept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.Dir, bkPlanName)); !os.IsNotExist(err) {
		t.Error("plan left")
	}
	chk, err := r.Check(ctx, true, nil)
	if err != nil || !chk.OK() || chk.Unused != 0 || chk.Snapshots != 1 {
		t.Fatalf("check after prune %+v %v", chk, err)
	}
	// now really garbage: deleted
	os.Remove(filepath.Join(src, "φεύγει.bin"))
	r.Backup(ctx, opt, nil)
	before := chunkFiles(t, r)
	prep, _ = r.Prune(ctx, BackupRetention{Daily: 1}, time.UTC)
	if prep.Deleted == 0 || chunkFiles(t, r) != before-prep.Deleted {
		t.Errorf("garbage not deleted %+v", prep)
	}
}

func TestBackupTamperDetection(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{"α/πρώτο.bin": bkRand(31, 200_000), "β/δεύτερο.bin": bkRand(32, 300_000), "γ.txt": []byte("γ")})
	ctx := context.Background()
	if _, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"Έγγραφα", src}}}, nil); err != nil {
		t.Fatal(err)
	}
	s := latest(t, r)
	if c, err := r.Check(ctx, true, nil); err != nil || !c.OK() || c.Checked != 3 {
		t.Fatalf("clean check %+v %v", c, err)
	}
	// a flipped byte in a chunk
	p1 := r.chunkPath(s.Find(0, "α/πρώτο.bin").Chunks[0])
	b, _ := os.ReadFile(p1)
	b[100] ^= 0x40
	os.WriteFile(p1, b, 0o644)
	// a missing chunk
	os.Remove(r.chunkPath(s.Find(0, "β/δεύτερο.bin").Chunks[0]))
	c, err := r.Check(ctx, true, nil)
	if err != nil || c.OK() || c.Corrupt != 1 || c.Missing != 1 || c.AffectedTotal != 2 || c.Quarantined != 1 {
		t.Fatalf("check %+v %v", c, err)
	}
	got := map[string]string{}
	for _, a := range c.Affected {
		if a.Root != "Έγγραφα" {
			t.Errorf("root %q", a.Root)
		}
		got[a.Path] = a.Problem
	}
	if got["α/πρώτο.bin"] != "αλλοιωμένο" || got["β/δεύτερο.bin"] != "λείπει" {
		t.Errorf("affected %v", got)
	}
	// the quick check sees the missing ones (every chunk's presence is checked): the damaged
	// chunk was moved aside, so it is missing now and the next backup writes it again
	if q, _ := r.Check(ctx, false, nil); q.Missing != 2 {
		t.Errorf("quick %+v", q)
	}
	// a chunk renamed to another id (valid AEAD for its own id): refused
	idA, idB := s.Find(0, "γ.txt").Chunks[0], s.Find(0, "β/δεύτερο.bin").Chunks[0]
	data, _ := os.ReadFile(r.chunkPath(idA))
	os.MkdirAll(filepath.Dir(r.chunkPath(idB)), 0o700)
	os.WriteFile(r.chunkPath(idB), data, 0o644)
	if _, err := r.readChunk(idB); !errors.Is(err, ErrBKCorrupt) {
		t.Errorf("swapped chunk: %v", err)
	}
	// a flipped byte in the snapshot body, then in the head
	sp := filepath.Join(r.Dir, bkSnapDir, s.ID+bkSnapExt)
	orig, _ := os.ReadFile(sp)
	mod := append([]byte{}, orig...)
	mod[len(mod)-30] ^= 1
	os.WriteFile(sp, mod, 0o644)
	if _, err := r.LoadSnapshot(s.ID); err == nil {
		t.Error("tampered body loaded")
	}
	if c, _ := r.Check(ctx, false, nil); len(c.BadSnapshots) != 1 {
		t.Errorf("bad snapshot not reported %+v", c)
	}
	if _, err := r.Prune(ctx, DefaultRetention, time.UTC); err == nil {
		t.Error("prune ran with a damaged snapshot")
	}
	mod = append([]byte{}, orig...)
	mod[40] ^= 1
	os.WriteFile(sp, mod, 0o644)
	if list, bad, _ := r.Snapshots(); len(list) != 0 || len(bad) != 1 {
		t.Errorf("tampered head: %d ok, %d bad", len(list), len(bad))
	}
	// a snapshot renamed: refused (the id is in the AD)
	os.WriteFile(sp, orig, 0o644)
	other := filepath.Join(r.Dir, bkSnapDir, strings.Repeat("A", 26)+bkSnapExt)
	os.Rename(sp, other)
	if list, bad, _ := r.Snapshots(); len(list) != 0 || len(bad) != 1 {
		t.Errorf("renamed snapshot accepted")
	}
}

func TestBackupPasswords(t *testing.T) {
	r, disk := newTestRepo(t)
	dir := r.Dir
	r.Lock()
	if !r.Locked() {
		t.Fatal("not locked")
	}
	if _, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"x", disk}}}, nil); !errors.Is(err, ErrBKLocked) {
		t.Errorf("locked backup: %v", err)
	}
	if _, err := OpenBackupRepo(dir, bkTestPw+"x"); !errors.Is(err, ErrBKWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	r2, err := OpenBackupRepo(dir, bkTestPw)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Lock()
	if got := FindBackupRepos(disk); len(got) != 1 || got[0] != dir {
		t.Errorf("find %v", got)
	}
	// weak / short new passwords
	if err := r2.ChangePassword(bkTestPw, "short", bkTestParams); !errors.Is(err, ErrShortPassword) {
		t.Errorf("short: %v", err)
	}
	if err := r2.ChangePassword(bkTestPw, "aaaaaaaaaaaaaaaaaaaaaaaaaaaa", bkTestParams); !errors.Is(err, ErrCVWeak) {
		t.Errorf("weak: %v", err)
	}
	if err := r2.ChangePassword("λάθος κωδικός σίγουρα 123!", "Ny4!rT8@wQ2#zK6$mP9%vL3&", bkTestParams); !errors.Is(err, ErrBKWrongPassword) {
		t.Errorf("old wrong: %v", err)
	}
	newPw := "Ny4!rT8@wQ2#zK6$mP9%vL3&"
	if err := r2.ChangePassword(bkTestPw, newPw, bkTestParams); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBackupRepo(dir, bkTestPw); err == nil {
		t.Error("old password still opens")
	}
	r3, err := OpenBackupRepo(dir, newPw)
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := r3.MasterKey()
	r3.Lock()
	if r4, err := OpenBackupRepoKey(dir, mk); err != nil { // the remembered key (DPAPI on Windows)
		t.Errorf("by key: %v", err)
	} else {
		r4.Lock()
	}
	mk[0] ^= 1
	if _, err := OpenBackupRepoKey(dir, mk); !errors.Is(err, ErrBKForeignKey) {
		t.Errorf("foreign key: %v", err)
	}
	// repo.json tampered (cheaper KDF, or any authenticated field)
	cfgPath := filepath.Join(dir, bkConfigName)
	orig, _ := os.ReadFile(cfgPath)
	c, _ := parseBKConfig(orig)
	c.Time++
	writeBKConfig(dir, c)
	if _, err := OpenBackupRepo(dir, newPw); !errors.Is(err, ErrBKWrongPassword) {
		t.Errorf("tampered config: %v", err)
	}
	c.Time, c.MemKiB = testKDFFloor.Time, testKDFFloor.MemKiB/2
	writeBKConfig(dir, c)
	if _, err := OpenBackupRepo(dir, newPw); !errors.Is(err, ErrKDFBelowFloor) {
		t.Errorf("below the floor: %v", err)
	}
	os.WriteFile(cfgPath, append(append([]byte{}, orig[:len(orig)-1]...), []byte(`,"x":1}`)...), 0o600)
	if _, err := OpenBackupRepo(dir, newPw); err == nil {
		t.Error("unknown field accepted")
	}
	// a repo.json copied into another repo's folder is refused (the folder is the id)
	os.WriteFile(cfgPath, orig, 0o600)
	moved := filepath.Join(disk, BackupDirName, strings.Repeat("0", 32))
	os.MkdirAll(moved, 0o700)
	os.WriteFile(filepath.Join(moved, bkConfigName), orig, 0o600)
	if _, err := OpenBackupRepo(moved, newPw); err == nil {
		t.Error("moved repo.json accepted")
	}
	// busy: one run at a time
	r5, err := OpenBackupRepo(dir, newPw)
	if err != nil {
		t.Fatal(err)
	}
	defer r5.Lock()
	rel, err := r5.lockRepo()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r5.lockRepo(); !errors.Is(err, ErrBKBusy) {
		t.Errorf("second lock: %v", err)
	}
	rel()
	if rel2, err := r5.lockRepo(); err != nil {
		t.Errorf("relock: %v", err)
	} else {
		rel2()
	}
}

func TestBackupRecoveryKit(t *testing.T) {
	r, disk := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{"σημαντικό.txt": []byte("μην το χάσεις")})
	if _, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"Π", src}}}, nil); err != nil {
		t.Fatal(err)
	}
	rk, _ := NewRecoveryKey()
	if err := r.SealBackupRecovery(rk.Public()); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(r.Dir, BackupRecoveryName)
	cfg := NewRecoveryConfig(rk, time.Now())
	if st := RecoverySlotState(slot, cfg, StoreBind(PurposeBackup, r.IDBytes())); st != SlotCurrent {
		t.Errorf("slot state %v", st)
	}
	dir := r.Dir
	r.Lock()
	newPw := "Hv5!jK8@pW2#sD7$fG4%qZ9&"
	other, _ := NewRecoveryKey()
	if _, err := RecoverBackupRepo(dir, other, newPw, bkTestParams); err == nil {
		t.Fatal("another kit opened it")
	}
	if _, err := RecoverBackupRepo(dir, rk, "weak", bkTestParams); err == nil {
		t.Fatal("weak password accepted")
	}
	r2, err := RecoverBackupRepo(dir, rk, newPw, bkTestParams)
	if err != nil {
		t.Fatal(err)
	}
	r2.Lock()
	r3, err := OpenBackupRepo(dir, newPw)
	if err != nil {
		t.Fatal(err)
	}
	defer r3.Lock()
	s := latest(t, r3)
	if b, err := r3.ReadEntry(context.Background(), s.Find(0, "σημαντικό.txt"), 100); err != nil || string(b) != "μην το χάσεις" {
		t.Errorf("data after recovery: %q %v", b, err)
	}
	// a slot copied from another repository is refused (bound to the repo id)
	q, err := CreateBackupRepo(disk, bkTestPw, bkTestParams)
	if err != nil {
		t.Fatal(err)
	}
	q.SealBackupRecovery(rk.Public())
	qdir := q.Dir
	q.Lock()
	blob, _ := os.ReadFile(filepath.Join(qdir, BackupRecoveryName))
	os.WriteFile(filepath.Join(dir, BackupRecoveryName), blob, 0o600)
	if _, err := RecoverBackupRepo(dir, rk, newPw, bkTestParams); err == nil {
		t.Error("a slot of another repository opened this one")
	}
}

func TestBackupCancelResume(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	files := map[string][]byte{}
	for i := 0; i < 30; i++ {
		files[fmt.Sprintf("αρχείο %02d.bin", i)] = bkRand(int64(100+i), 100_000+i)
	}
	writeTree(t, src, files)
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	opt := BackupOptions{Sources: []BackupSource{{"Π", src}}}
	rep, err := r.Backup(ctx, opt, func(p BackupProgress) {
		if p.Phase == BackupCopying && p.Files >= 12 {
			n++
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || !rep.Cancelled {
		t.Fatalf("cancel: %v %+v", err, rep)
	}
	snaps, _, _ := r.Snapshots()
	if len(snaps) != 1 || !snaps[0].Partial {
		t.Fatalf("checkpoint %+v", snaps)
	}
	if c, err := r.Check(context.Background(), true, nil); err != nil || !c.OK() {
		t.Fatalf("repo after cancel %+v %v", c, err)
	}
	rep, err = r.Backup(context.Background(), opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st := rep.Snapshot.Stats; st.Unchanged < 12 || st.Files != 30 {
		t.Errorf("resume %+v", st)
	}
	snaps, _, _ = r.Snapshots()
	if len(snaps) != 1 || snaps[0].Partial {
		t.Errorf("after resume %+v", snaps)
	}
	// checkpoints during a run
	os.WriteFile(filepath.Join(src, "νέο.bin"), bkRand(5, 2000), 0o644)
	opt.CheckpointBytes = 1
	if _, err := r.Backup(context.Background(), opt, nil); err != nil {
		t.Fatal(err)
	}
	if snaps, _, _ = r.Snapshots(); len(snaps) != 2 || snaps[0].Partial || snaps[1].Partial {
		t.Errorf("checkpoints left %+v", snaps)
	}
}

func TestBackupSkipsLinksAndNotes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	r, _ := newTestRepo(t)
	src := t.TempDir()
	outside := t.TempDir()
	writeTree(t, outside, map[string][]byte{"ξένο.txt": []byte("έξω")})
	writeTree(t, src, map[string][]byte{"ok.txt": []byte("ok")})
	os.Symlink(outside, filepath.Join(src, "σύνδεσμος"))
	os.Symlink(filepath.Join(outside, "ξένο.txt"), filepath.Join(src, "link.txt"))
	rep, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"Π", src}, {"Λείπει", filepath.Join(src, "δεν υπάρχει")}}, Exclude: []string{"*.iso"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st := rep.Snapshot.Stats; st.Files != 1 || st.Links != 2 || len(rep.Errors) != 1 {
		t.Errorf("links %+v %v", st, rep.Errors)
	}
	if !BackupExcluded("Ταινία.ISO", false, []string{"*.iso"}) || BackupExcluded("Ταινία.mp4", false, []string{"*.iso"}) {
		t.Error("user pattern")
	}
	for _, n := range []string{"~$Αναφορά.docx", "a.TMP", "Thumbs.db"} {
		if !BackupExcluded(n, false, nil) {
			t.Errorf("%s not excluded", n)
		}
	}
	for _, n := range []string{"node_modules", "Temp", ".zzip-open", "ZzipWipe-3", "ZzipBackup"} {
		if !BackupExcluded(n, true, nil) {
			t.Errorf("dir %s not excluded", n)
		}
	}
	if BackupExcluded("Έγγραφα", true, nil) || BackupExcluded("εργασία.zzip", false, nil) {
		t.Error("over-excluded")
	}
	if !bkUnderAny(filepath.Join(src, "a", "b"), []string{src}) || bkUnderAny(src+"x", []string{src}) {
		t.Error("under")
	}
}

func TestBackupDriveMatch(t *testing.T) {
	repoOn := map[string]bool{`E:\`: true, `G:\`: true}
	has := func(root, id string) bool { return id == "r1" && repoOn[root] }
	dest := BackupDest{RepoID: "r1", GUID: `\\?\Volume{AAA}\`, Serial: 0x1234, Label: "WD 1TB", Size: 1 << 40}
	drives := []BackupDrive{
		{Root: `D:\`, GUID: `\\?\Volume{AAA}\`, Serial: 0x1234, Label: "WD 1TB", Size: 1 << 40}, // same GUID but no repo (reformatted)
		{Root: `E:\`, GUID: `\\?\Volume{BBB}\`, Serial: 0x1234, Label: "WD 1TB", Size: 1 << 40}, // another PC: new GUID, same serial
		{Root: `G:\`, GUID: `\\?\Volume{CCC}\`, Serial: 0x9999, Label: "Άλλο", Size: 1 << 39},
	}
	if d, how := MatchBackupDrive(dest, drives, has); how != DriveBySerial || d.Root != `E:\` {
		t.Errorf("serial: %v %v", d.Root, how)
	}
	drives[0].Root, repoOn[`F:\`] = `F:\`, true
	if d, how := MatchBackupDrive(dest, drives, has); how != DriveByGUID || d.Root != `F:\` {
		t.Errorf("guid (letter changed): %v %v", d.Root, how)
	}
	if d, how := MatchBackupDrive(BackupDest{RepoID: "r1", GUID: "x", Serial: 7}, drives[2:], has); how != DriveByRepo || d.Root != `G:\` {
		t.Errorf("by repo: %v %v", d.Root, how)
	}
	// the same serial (clone) but neither size nor label: not by serial
	if _, how := MatchBackupDrive(BackupDest{RepoID: "r1", Serial: 0x9999, Size: 5, Label: "x"}, []BackupDrive{{Root: `H:\`, Serial: 0x9999, Size: 6}}, func(string, string) bool { return true }); how != DriveByRepo {
		t.Errorf("weak serial match: %v", how)
	}
	if _, how := MatchBackupDrive(dest, nil, has); how != DriveNotFound {
		t.Error("nothing mounted")
	}
	if _, how := MatchBackupDrive(BackupDest{}, drives, has); how != DriveNotFound {
		t.Error("no destination")
	}
	if DriveName(BackupDrive{Root: `E:\`, Label: "WD 1TB"}) != "WD 1TB (E:)" || DriveName(BackupDrive{Root: `E:\`}) != "Δίσκος E:" {
		t.Error("names")
	}
	if d := DestOf(drives[1], "r1"); d.Serial != 0x1234 || d.RepoID != "r1" || d.GUID == "" {
		t.Error("dest")
	}
}

func TestBackupHelpers(t *testing.T) {
	for _, n := range []int64{0, 1, 4096, 4097, 65536, 65537, 1 << 20, 3<<20 + 5, 1 << 30} {
		p := bkPad(n)
		if p < n || (n > 64<<10 && float64(p-n)/float64(n) > 0.13) {
			t.Errorf("pad %d → %d", n, p)
		}
	}
	if _, eta := bkETA(time.Second, 10, 10); eta != -1 {
		t.Error("eta too early")
	}
	if sp, eta := bkETA(10*time.Second, 100<<20, 50<<20); sp != 10<<20 || eta != 5*time.Second {
		t.Errorf("eta %v %v", sp, eta)
	}
	for _, s := range []string{"CON", "aux.txt", "a:b", "x.", "COM1.log", "", "..", "CONIN$", "conout$.txt", "COM¹", "lpt³.log", "LPT2",
		"CON .txt", "nul. .txt", "Aux  ", "PRN.tar.gz", "x ", "COM0"} {
		if bkSafeName(s) {
			t.Errorf("%q safe", s)
		}
	}
	if !bkSafeName("Έγγραφα (2).docx") || !bkSafeName("COM10") || !bkSafeName("CONSOLE.txt") || !bkSafeName(".bashrc") {
		t.Error("safe names refused")
	}
	if labelDir("a/b:c") != "a_b_c" || labelDir("..") != "Αντίγραφο" {
		t.Error("label dir")
	}
	// the chunker: every boundary between min and max; the same data, the same cuts
	r, _ := newTestRepo(t)
	_, _, _, gear, _ := r.keys()
	data := bkRand(77, 20<<20)
	cuts := func(b []byte) []int {
		c := newChunker(bytes.NewReader(b), gear)
		var out []int
		for {
			x, err := c.next()
			if err == io.EOF {
				return out
			}
			out = append(out, len(x))
		}
	}
	a := cuts(data)
	tot := 0
	for i, n := range a {
		tot += n
		if n > bkChunkMax || (n < bkChunkMin && i != len(a)-1) {
			t.Errorf("chunk %d: %d bytes", i, n)
		}
	}
	if tot != len(data) {
		t.Fatal("lost bytes")
	}
	shifted := cuts(append([]byte("ένα μικρό πρόθεμα"), data...)) // an insertion at the start shifts, then re-synchronises
	same := 0
	for i := 1; i <= min(len(a), len(shifted)); i++ {
		if a[len(a)-i] == shifted[len(shifted)-i] {
			same++
		}
	}
	if same < len(a)-3 {
		t.Errorf("chunker did not re-synchronise: %d of %d", same, len(a))
	}
}

// ---- fuzzing the decoders ----

func FuzzBackupConfig(f *testing.F) {
	c, _ := bkSeal(bkTestPw, make([]byte, 32), make([]byte, 16), testKDFFloor)
	b, _ := json.MarshalIndent(c, "", "  ")
	f.Add(b)
	f.Add([]byte(`{"format":"zzip-backup"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := parseBKConfig(b)
		if err != nil {
			return
		}
		if len(c.Salt) != saltLen || len(c.RepoID) != bkIDLen || !c.params().valid() {
			t.Fatal("accepted an invalid config")
		}
		c.ad()
	})
}

func FuzzBackupIndex(f *testing.F) {
	s := &BackupSnapshot{BackupSnapInfo: BackupSnapInfo{Time: time.Unix(1700000000, 0), Seq: 3, Host: "PC", Parent: strings.Repeat("A", 26),
		Roots: []BackupRoot{{"Έγγραφα", `C:\Users\Μ\Documents`}, {"Β", "/b"}}, Stats: BackupStats{Files: 2, Bytes: 9}}}
	s.Entries = []BackupEntry{
		{Root: 0, Path: "α", Flags: BackupEntryDir},
		{Root: 0, Path: "α/β.txt", Size: 5, MTime: 1, Chunks: []bkID{{1}, {2}}},
		{Root: 1, Path: "γ", Size: 4, Flags: BackupEntryStale, Chunks: []bkID{{3}}},
	}
	f.Add(encodeSnapHead(&s.BackupSnapInfo), encodeSnapBody(s.Entries))
	f.Add([]byte(bkHeadMagic), []byte(bkBodyMagic+"\x01"))
	f.Fuzz(func(t *testing.T, head, body []byte) {
		if h, err := decodeSnapHead(head); err == nil {
			again, err := decodeSnapHead(encodeSnapHead(h))
			if err != nil || again.Seq != h.Seq || len(again.Roots) != len(h.Roots) {
				t.Fatalf("head does not round-trip: %v", err)
			}
		}
		es, err := decodeSnapBody(body, 2)
		if err != nil {
			return
		}
		for i := range es {
			if !bkValidRel(es[i].Path) || es[i].Root > 1 {
				t.Fatalf("invalid entry accepted: %+v", es[i])
			}
		}
		again, err := decodeSnapBody(encodeSnapBody(es), 2)
		if err != nil || len(again) != len(es) {
			t.Fatalf("body does not round-trip: %v", err)
		}
	})
}

func TestBackupIndexRoundTrip(t *testing.T) {
	es := []BackupEntry{
		{Root: 0, Path: "Έγγραφα", Flags: BackupEntryDir, MTime: -5},
		{Root: 0, Path: "Έγγραφα/Ελλάδα.txt", Size: 3, MTime: 9, CTime: 8, Attrs: 0x21, Hash: [32]byte{7}, Chunks: []bkID{{1}}},
		{Root: 0, Path: "Έγγραφα/Ελλάς.txt", Size: 0},
		{Root: 2, Path: "ω", Size: 1, Chunks: []bkID{{9}, {8}}},
	}
	got, err := decodeSnapBody(encodeSnapBody(es), 3)
	if err != nil || len(got) != len(es) {
		t.Fatal(err)
	}
	for i := range es {
		if fmt.Sprint(got[i]) != fmt.Sprint(es[i]) {
			t.Errorf("%d: %+v != %+v", i, got[i], es[i])
		}
	}
	if _, err := decodeSnapBody(encodeSnapBody(es), 2); err == nil {
		t.Error("root out of range accepted")
	}
	dup := append([]BackupEntry{}, es[1], es[1])
	if _, err := decodeSnapBody(encodeSnapBody(dup), 3); err == nil {
		t.Error("duplicate accepted")
	}
	if _, err := decodeSnapBody(encodeSnapBody([]BackupEntry{{Path: "../x"}}), 1); err == nil {
		t.Error("../ accepted")
	}
}

func TestBackupTaskXML(t *testing.T) {
	o := TaskOptions{Exe: `C:\Program Files\Zzip\Zzip.exe`, UserID: `PC\Μαρία`, Now: time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)}
	x, err := BackupTaskXML(ScheduleConfig{Periodic: PeriodicWeekly, Weekday: time.Sunday, Hour: 20}, o)
	if err != nil || !strings.Contains(x, "<Arguments>--backup-run</Arguments>") || !strings.Contains(x, `\Zzip\Αντίγραφα ασφαλείας`) || !strings.Contains(x, "<Sunday />") {
		t.Fatalf("%v\n%s", err, x)
	}
	if _, err := BackupTaskXML(ScheduleConfig{}, o); err == nil {
		t.Error("no schedule accepted")
	}
	c, _ := TaskXML(ScheduleConfig{Periodic: PeriodicDaily, Traces: []string{TraceCategoryList()[0].ID}}, o)
	if !strings.Contains(c, "<Arguments>--scheduled-clean</Arguments>") || !strings.Contains(c, `\Zzip\Καθαρισμός`) {
		t.Error("the cleaning task changed")
	}
}

// ---- QA 2.6 (role 5): the repros, as tests ----

// A full backup disk fails the run: no complete snapshot, a clear error.
func TestBackupDiskFull(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	files := map[string][]byte{"a_small.txt": []byte("hello")}
	for i := 0; i < 6; i++ {
		files[fmt.Sprintf("big%02d.bin", i)] = bkRand(int64(i+50), 300_000)
	}
	writeTree(t, src, files)
	n := 0
	bkWriteChunkHook = func() error {
		if n++; n > 3 {
			return &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}
		}
		return nil
	}
	t.Cleanup(func() { bkWriteChunkHook = nil })
	rep, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"S", src}}}, nil)
	if !errors.Is(err, ErrBKDiskFull) || rep.Cancelled {
		t.Fatalf("disk full: %v %+v", err, rep)
	}
	if !strings.Contains(err.Error(), "γέμισε") {
		t.Errorf("message %q", err)
	}
	if snaps, _, _ := r.Snapshots(); len(snaps) != 0 {
		t.Errorf("a snapshot was written: %+v", snaps)
	}
	// any other write error of the backup disk fails too (a source error does not)
	bkWriteChunkHook = func() error { return &os.PathError{Op: "write", Path: "x", Err: syscall.EIO} }
	if _, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"S", src}}}, nil); !bkIsDest(err) || !strings.Contains(err.Error(), "ΔΕΝ ολοκληρώθηκε") {
		t.Fatalf("write error: %v", err)
	}
	bkWriteChunkHook = nil
	if _, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"S", src}}}, nil); err != nil {
		t.Fatal(err)
	}
	if s := latest(t, r); s.Partial || s.Stats.Files != 7 {
		t.Errorf("after room was made: %+v", s.Stats)
	}
	// a real small file system, when the machine has one (QA: a 3 MiB tmpfs)
	if _, err := os.Stat("/tmp/qasmall"); err == nil {
		os.RemoveAll(filepath.Join("/tmp/qasmall", BackupDirName))
		defer os.RemoveAll(filepath.Join("/tmp/qasmall", BackupDirName))
		rs, err := CreateBackupRepo("/tmp/qasmall", bkTestPw, bkTestParams)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Lock()
		big := t.TempDir()
		for i := 0; i < 8; i++ {
			os.WriteFile(filepath.Join(big, fmt.Sprint(i)), bkRand(int64(i+50), 700_000), 0o644)
		}
		if _, err := rs.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"S", big}}}, nil); !errors.Is(err, ErrBKDiskFull) {
			t.Errorf("tmpfs full: %v", err)
		}
	}
}

// A chunk the check found damaged is moved aside; the advised new backup writes it again.
func TestBackupCorruptChunkHealed(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "a.pdf"), bkRand(9, 200_000), 0o644)
	opt := BackupOptions{Sources: []BackupSource{{"S", src}}}
	ctx := context.Background()
	if _, err := r.Backup(ctx, opt, nil); err != nil {
		t.Fatal(err)
	}
	s := latest(t, r)
	p := r.chunkPath(s.Find(0, "a.pdf").Chunks[0])
	b, _ := os.ReadFile(p)
	b[100] ^= 1
	os.WriteFile(p, b, 0o644)
	if c, _ := r.Check(ctx, true, nil); c.Corrupt != 1 || c.Quarantined != 1 {
		t.Fatalf("check %+v", c)
	}
	rep, err := r.Backup(ctx, opt, nil) // the file did not change
	if err != nil || rep.Snapshot.Stats.NewChunks != 1 {
		t.Fatalf("backup after check: %v %+v", err, rep.Snapshot.Stats)
	}
	if _, err := r.ReadEntry(ctx, latest(t, r).Find(0, "a.pdf"), 1<<30); err != nil {
		t.Fatalf("still not restorable: %v", err)
	}
	if c, _ := r.Check(ctx, true, nil); !c.OK() { // the old snapshot uses the same chunk: healed too
		t.Errorf("after: %+v", c)
	}
	if _, err := r.Prune(ctx, DefaultRetention, time.UTC); err != nil {
		t.Fatal(err)
	}
	if c, _ := r.Check(ctx, true, nil); c.LeftoverTempFiles != 0 {
		t.Errorf("the moved-aside chunk stays: %+v", c)
	}
}

// A file that keeps changing while it is read is stored as read, marked stale, and read
// again by the next run.
func TestBackupChangedWhileReadReread(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	p := filepath.Join(src, "db.bin")
	os.WriteFile(p, bkRand(1, 6<<20), 0o644)
	opt := BackupOptions{Sources: []BackupSource{{"S", src}}}
	calls := 0
	_, err := r.Backup(context.Background(), opt, func(pg BackupProgress) {
		if pg.Phase != BackupCopying || pg.Read%(6<<20) == 0 {
			return
		}
		calls++
		f, _ := os.OpenFile(p, os.O_WRONLY, 0)
		f.WriteAt(bytes.Repeat([]byte{byte(calls)}, 4096), 5<<20)
		f.Close()
		ts := time.Now().Add(time.Duration(calls) * time.Second)
		os.Chtimes(p, ts, ts)
	})
	if err != nil {
		t.Fatal(err)
	}
	s := latest(t, r)
	if s.Stats.ChangedWhileRead != 1 || s.Find(0, "db.bin").Flags&BackupEntryStale == 0 {
		t.Fatalf("torn file not marked: %+v", s.Stats)
	}
	rep, err := r.Backup(context.Background(), opt, nil)
	if err != nil || rep.Snapshot.Stats.Unchanged != 0 {
		t.Fatalf("not read again: %v %+v", err, rep.Snapshot.Stats)
	}
	got, err := r.ReadEntry(context.Background(), latest(t, r).Find(0, "db.bin"), 1<<30)
	want, _ := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the newest snapshot holds a torn copy: %v", err)
	}
}

// A file deleted during the run is «deleted meanwhile», not unreadable.
func TestBackupDeletedDuringRun(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{"a.bin": bkRand(1, 100_000), "b.bin": bkRand(2, 100_000), "c.bin": bkRand(3, 100_000)})
	once := false
	rep, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"S", src}}}, func(pg BackupProgress) {
		if pg.Phase == BackupCopying && !once {
			once = true
			os.Remove(filepath.Join(src, "c.bin"))
		}
	})
	if err != nil || rep.Vanished != 1 || rep.Snapshot.Stats.Unreadable != 0 || len(rep.Errors) != 0 || rep.Snapshot.Stats.Files != 2 {
		t.Fatalf("%v vanished=%d %+v %q", err, rep.Vanished, rep.Snapshot.Stats, rep.Errors)
	}
}

// Two sources with the same name restored to another folder do not merge.
func TestBackupSameLabelRestore(t *testing.T) {
	r, _ := newTestRepo(t)
	a, b := filepath.Join(t.TempDir(), "Projects"), filepath.Join(t.TempDir(), "Projects")
	writeTree(t, a, map[string][]byte{"notes.txt": []byte("from A")})
	writeTree(t, b, map[string][]byte{"notes.txt": []byte("from B")})
	if _, err := r.Backup(context.Background(), BackupOptions{Sources: []BackupSource{{"Projects", a}, {"projects", b}}}, nil); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	rr, err := r.Restore(context.Background(), latest(t, r), BackupRestoreOptions{ToDir: dst, Conflict: RestoreSkip}, nil)
	if err != nil || rr.Skipped != 0 || rr.Files != 2 {
		t.Fatalf("%+v %v", rr, err)
	}
	x, _ := os.ReadFile(filepath.Join(dst, "Projects", "notes.txt"))
	y, _ := os.ReadFile(filepath.Join(dst, "projects (2)", "notes.txt"))
	if string(x) != "from A" || string(y) != "from B" {
		t.Errorf("%q %q", x, y)
	}
}

// «Διακοπή» while scanning is a cancel, not an error.
func TestBackupCancelDuringScan(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	writeTree(t, src, map[string][]byte{"a/b/c.txt": []byte("x")})
	ctx, cancel := context.WithCancel(context.Background())
	rep, err := r.Backup(ctx, BackupOptions{Sources: []BackupSource{{"S", src}}}, func(p BackupProgress) {
		if p.Phase == BackupScanning {
			cancel()
		}
	})
	if err == nil || !rep.Cancelled {
		t.Fatalf("err=%v cancelled=%v", err, rep.Cancelled)
	}
}

// The repository lock admits one holder at a time (QA: remove-before-close race).
func TestBackupLockStress(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")
	var inside, overlap atomic.Int32
	done := make(chan bool)
	for g := 0; g < 8; g++ {
		go func() {
			defer func() { done <- true }()
			for i := 0; i < 1500; i++ {
				rel, err := bkRepoLock(p)
				if err != nil {
					continue
				}
				if inside.Add(1) > 1 {
					overlap.Add(1)
				}
				time.Sleep(time.Microsecond)
				inside.Add(-1)
				rel()
			}
		}()
	}
	for g := 0; g < 8; g++ {
		<-done
	}
	if overlap.Load() > 0 {
		t.Errorf("%d times two holders held the lock at once", overlap.Load())
	}
}

// A prune during a restore deletes nothing under it (it waits for the next time).
func TestBackupPruneDuringRestore(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "a.bin"), bkRand(1, 3<<20), 0o644)
	os.WriteFile(filepath.Join(src, "b.bin"), bkRand(2, 3<<20), 0o644)
	opt := BackupOptions{Sources: []BackupSource{{"S", src}}}
	ctx := context.Background()
	if _, err := r.Backup(ctx, opt, nil); err != nil {
		t.Fatal(err)
	}
	old := latest(t, r)
	os.WriteFile(filepath.Join(src, "b.bin"), bkRand(3, 3<<20), 0o644)
	if _, err := r.Backup(ctx, opt, nil); err != nil {
		t.Fatal(err)
	}
	var perr error
	pruned := false
	rr, err := r.Restore(ctx, old, BackupRestoreOptions{ToDir: t.TempDir()}, func(done, total int64) {
		if !pruned && done > 0 {
			pruned = true
			_, perr = r.Prune(ctx, BackupRetention{Daily: 1}, time.Local)
		}
	})
	if err != nil || len(rr.Failed) > 0 || rr.Files != 2 || !errors.Is(perr, ErrBKReading) {
		t.Fatalf("restore %v %+v, prune %v", err, rr.Failed, perr)
	}
}

// A path the index cannot hold is skipped when written, never makes the snapshot unreadable.
func TestBackupLongPathIndex(t *testing.T) {
	r, _ := newTestRepo(t)
	long := strings.Repeat(strings.Repeat("α", 120)+"/", 139) + strings.Repeat("α", 120)
	s := &BackupSnapshot{BackupSnapInfo: BackupSnapInfo{Roots: []BackupRoot{{"S", "/x"}}, Time: time.Now()}}
	s.Entries = []BackupEntry{{Root: 0, Path: long, Size: 1}, {Root: 0, Path: "short.txt", Size: 1}}
	if err := r.writeSnapshot(s); err != nil {
		t.Fatal(err)
	}
	got, err := r.LoadSnapshot(s.ID)
	if err != nil || len(got.Entries) != 1 || got.Entries[0].Path != "short.txt" {
		t.Fatalf("%v %+v", err, got)
	}
}

// Damaged snapshots: stray names are ignored, damaged ones block prune until the check
// removes them, and only snapshots that are really unreadable go.
func TestBackupDamagedSnapshots(t *testing.T) {
	r, _ := newTestRepo(t)
	src := t.TempDir()
	opt := BackupOptions{Sources: []BackupSource{{"S", src}}}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		os.WriteFile(filepath.Join(src, "a.txt"), []byte(fmt.Sprint("v", i)), 0o644)
		if _, err := r.Backup(ctx, opt, nil); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(r.Dir, bkSnapDir, "junk.zzs"), []byte("x"), 0o644)
	if _, bad, _ := r.Snapshots(); len(bad) != 0 {
		t.Fatalf("a stray name counts as damage: %v", bad)
	}
	snaps, _, _ := r.Snapshots()
	p := filepath.Join(r.Dir, bkSnapDir, snaps[2].ID+bkSnapExt)
	b, _ := os.ReadFile(p)
	b[len(b)-5] ^= 1
	os.WriteFile(p, b, 0o644)
	os.WriteFile(filepath.Join(r.Dir, bkSnapDir, strings.Repeat("A", 26)+bkSnapExt), nil, 0o644)
	if _, err := r.Prune(ctx, DefaultRetention, time.UTC); err == nil || !strings.Contains(err.Error(), "Έλεγχος αντιγράφου") {
		t.Fatalf("prune with damage: %v", err)
	}
	c, err := r.Check(ctx, false, nil)
	if err != nil || len(c.BadSnapshots) != 2 {
		t.Fatalf("check %v %+v", err, c.BadSnapshots)
	}
	var names []string
	for _, b := range c.BadSnapshots {
		names = append(names, b.Name)
	}
	names = append(names, snaps[0].ID+bkSnapExt, "../repo.json") // a good one and a bad name: stay
	if n, err := r.RemoveDamagedSnapshots(names); err != nil || n != 2 {
		t.Fatalf("removed %d %v", n, err)
	}
	if list, bad, _ := r.Snapshots(); len(list) != 2 || len(bad) != 0 {
		t.Fatalf("after: %d ok %d bad", len(list), len(bad))
	}
	if _, err := r.Prune(ctx, DefaultRetention, time.UTC); err != nil { // junk.zzs is still there
		t.Fatalf("prune after removal: %v", err)
	}
	if c, _ := r.Check(ctx, true, nil); !c.OK() {
		t.Errorf("%+v", c)
	}
}

// Retention counts calendar days, weeks and months back from the newest snapshot.
func TestBackupRetentionCalendar(t *testing.T) {
	loc := time.UTC
	at := func(d string) time.Time { tm, _ := time.ParseInLocation("2006-01-02 15:04", d, loc); return tm }
	var monthly []BackupSnapInfo
	for i := 0; i < 10; i++ {
		monthly = append(monthly, BackupSnapInfo{ID: fmt.Sprint("m", i), Time: time.Date(2026, time.Month(10-i), 1, 12, 0, 0, 0, loc)})
	}
	if keep := RetentionKeep(monthly, BackupRetention{Daily: 7}, loc); len(keep) != 1 {
		t.Errorf("7 daily of monthly snapshots keep %d (calendar: only the newest is in the last 7 days)", len(keep))
	}
	if keep := RetentionKeep(monthly, BackupRetention{Daily: 1, Monthly: 3}, loc); len(keep) != 3 || !keep["m2"] || keep["m3"] {
		t.Errorf("3 monthly: %v", keep)
	}
	snaps := []BackupSnapInfo{
		{ID: "sun2", Time: at("2026-11-22 20:00")}, {ID: "sun1", Time: at("2026-11-22 09:00")},
		{ID: "mon", Time: at("2026-11-16 09:00")}, {ID: "sunPrev", Time: at("2026-11-15 09:00")},
		{ID: "old", Time: at("2026-11-01 09:00")},
	}
	keep := RetentionKeep(snaps, BackupRetention{Daily: 7, Weekly: 2}, loc)
	want := map[string]bool{"sun2": true, "mon": true, "sunPrev": true}
	if fmt.Sprint(keep) != fmt.Sprint(want) {
		t.Errorf("keep %v, want %v", keep, want)
	}
}
