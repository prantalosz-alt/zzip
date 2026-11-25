package core

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type memCVStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memCVStore) LoadCVState(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[id], nil
}

func (s *memCVStore) SaveCVState(id string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[id] = append([]byte{}, b...)
	return nil
}

// useStore makes st the state store for vaults unlocked from now on in this test.
func useStore(t *testing.T, st CVStateStore) {
	old := CVState
	CVState = st
	t.Cleanup(func() { CVState = old })
}

// snapshot / restore the cloud folder (what a cloud "restore old version" does).
func cvSnap(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = b
		}
		return nil
	})
	return out
}

func cvRestore(t *testing.T, dir string, snap map[string][]byte, sub ...string) {
	t.Helper()
	for _, s := range sub {
		os.RemoveAll(filepath.Join(dir, s))
	}
	for p, b := range snap {
		for _, s := range sub {
			if strings.HasPrefix(p, filepath.Join(dir, s)+string(filepath.Separator)) {
				os.MkdirAll(filepath.Dir(p), 0o700)
				os.WriteFile(p, b, 0o600)
			}
		}
	}
}

func cvWarned(v *CVault, kind int, path string) bool {
	for _, w := range v.Warnings() {
		if w.Kind == kind && (path == "" || w.Path == path) {
			return true
		}
	}
	return false
}

func mustOpen(t *testing.T, dir, pw string) *CVault {
	t.Helper()
	v, err := OpenCVault(context.Background(), dir, pw)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCVManifestRollback(t *testing.T) {
	useStore(t, &memCVStore{})
	ctx := context.Background()
	v, dir, pw := newTestCV(t)
	v.WriteFile(ctx, "a.txt", []byte("one"))
	e, _ := v.WriteFile(ctx, "doc.txt", []byte("version 1"))
	if len(v.Warnings()) != 0 {
		t.Fatal(v.Warnings())
	}
	old := cvSnap(t, dir)
	// a rename (same id, new version) and a save (new id, old one deleted)
	if _, err := v.Move(ctx, "a.txt", "", "b.txt"); err != nil {
		t.Fatal(err)
	}
	_, got, _ := v.ReadAll(ctx, e.File, 100)
	if _, err := v.Replace(ctx, e.File, got.Ver, []byte("version 2")); err != nil {
		t.Fatal(err)
	}
	v.Lock()

	// the cloud brings back only the old files (manifest current)
	cvRestore(t, dir, old, cvDataDir)
	v = mustOpen(t, dir, pw)
	if !cvWarned(v, CVWarnRolledBack, "") || !cvWarned(v, CVWarnReappeared, "doc.txt") || !cvWarned(v, CVWarnMissing, "doc.txt") {
		t.Fatalf("file rollback not reported: %+v", v.Warnings())
	}
	if cvWarned(v, CVWarnManifestBack, "") {
		t.Fatalf("manifest is current: %+v", v.Warnings())
	}
	v.Lock()

	// the cloud brings back files AND manifests: only this PC's high-water mark knows
	cvRestore(t, dir, old, cvDataDir, cvManDir)
	v = mustOpen(t, dir, pw)
	if !cvWarned(v, CVWarnManifestBack, "") || !cvWarned(v, CVWarnRolledBack, "") || !cvWarned(v, CVWarnReappeared, "doc.txt") {
		t.Fatalf("whole rollback not reported: %+v", v.Warnings())
	}
	for _, w := range v.Warnings() {
		if !strings.Contains(w.Text, "cloud") && !strings.Contains(w.Text, "Λείπει") {
			t.Fatalf("wording: %q", w.Text)
		}
	}
	// accepting makes the current state the trusted one
	if err := v.AcceptWarnings(ctx); err != nil {
		t.Fatal(err)
	}
	if len(v.Warnings()) != 0 {
		t.Fatalf("after accept: %+v", v.Warnings())
	}
	v.Lock()
	v = mustOpen(t, dir, pw)
	if len(v.Warnings()) != 0 {
		t.Fatalf("after accept and reopen: %+v", v.Warnings())
	}
	v.Lock()
}

func TestCVManifestDeletionAndReinsertion(t *testing.T) {
	useStore(t, &memCVStore{})
	ctx := context.Background()
	v, dir, pw := newTestCV(t)
	a, _ := v.WriteFile(ctx, "a.txt", []byte("aaa"))
	b, _ := v.WriteFile(ctx, "b.txt", []byte("bbb"))
	pa := filepath.Join(dir, filepath.FromSlash(a.File))
	ab, _ := os.ReadFile(pa)

	// deleted outside Zzip (or dropped by the cloud): missing
	os.Remove(filepath.Join(dir, filepath.FromSlash(b.File)))
	if err := v.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if !cvWarned(v, CVWarnMissing, "b.txt") {
		t.Fatalf("missing not reported: %+v", v.Warnings())
	}
	// deleted in Zzip: tombstone, no warning; brought back: reappeared
	if _, err := v.Delete("", a.File); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	v = mustOpen(t, dir, pw)
	if cvWarned(v, CVWarnMissing, "a.txt") || !cvWarned(v, CVWarnMissing, "b.txt") {
		t.Fatalf("%+v", v.Warnings())
	}
	os.WriteFile(pa, ab, 0o600)
	v.Refresh(ctx)
	if !cvWarned(v, CVWarnReappeared, "a.txt") {
		t.Fatalf("reinsertion not reported: %+v", v.Warnings())
	}
	if len(v.Entries()) != 1 { // still listed: the user decides
		t.Fatal(v.Entries())
	}
	v.Lock()
}

func TestCVManifestConcurrentDevices(t *testing.T) {
	ctx := context.Background()
	stA, stB := &memCVStore{}, &memCVStore{}
	useStore(t, stA)
	vA, dir, pw := newTestCV(t)
	x, _ := vA.WriteFile(ctx, "x.txt", []byte("x"))
	useStore(t, stB) // a second PC unlocks the same folder
	vB := mustOpen(t, dir, pw)
	if len(vB.Warnings()) != 0 {
		t.Fatal(vB.Warnings())
	}
	// both change the vault at the same time
	vB.WriteFile(ctx, "y.txt", []byte("y"))
	if _, err := vA.Delete("", x.File); err != nil {
		t.Fatal(err)
	}
	vA.WriteFile(ctx, "z.txt", []byte("z"))
	if _, err := vB.Move(ctx, "y.txt", "", "y2.txt"); err != nil {
		t.Fatal(err)
	}
	mans, _ := os.ReadDir(filepath.Join(dir, cvManDir))
	if len(mans) != 2 {
		t.Fatalf("one manifest per device expected, got %d", len(mans))
	}
	for _, v := range []*CVault{vA, vB} {
		if err := v.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if len(v.Warnings()) != 0 {
			t.Fatalf("false alarm: %+v", v.Warnings())
		}
		var paths []string
		for _, e := range v.Entries() {
			paths = append(paths, e.Path)
		}
		if strings.Join(paths, ",") != "y2.txt,z.txt" {
			t.Fatal(paths)
		}
	}
	// B's manifest rolled back by the cloud: A (which saw the newer one) notices
	bm := filepath.Join(dir, cvManDir, cvB32.EncodeToString(vB.man.dev)+cvManExt)
	oldB, _ := os.ReadFile(bm)
	vB.WriteFile(ctx, "w.txt", []byte("w"))
	vA.Refresh(ctx)
	os.WriteFile(bm, oldB, 0o600)
	vA.Refresh(ctx)
	if !cvWarned(vA, CVWarnManifestBack, "") {
		t.Fatalf("rolled back device manifest not reported: %+v", vA.Warnings())
	}
	vA.Lock()
	vB.Lock()
}

func TestCVManifestOldVault(t *testing.T) {
	ctx := context.Background()
	st := &memCVStore{}
	useStore(t, st)
	v, dir, pw := newTestCV(t)
	// a vault from before manifests: version 0 files, no m/, no high-water mark
	for _, p := range []string{"a.txt", "b.txt"} {
		raw, _ := newCVID()
		key, _ := newCVKey()
		if _, err := v.writeRec(ctx, raw, cvMeta{Path: p, Size: 1, Key: key}, strings.NewReader("x"), nil); err != nil {
			t.Fatal(err)
		}
	}
	v.Lock()
	os.RemoveAll(filepath.Join(dir, cvManDir))
	st.m = nil

	v = mustOpen(t, dir, pw)
	if len(v.Warnings()) != 0 || len(v.Entries()) != 2 {
		t.Fatalf("old vault: %+v %+v", v.Warnings(), v.Entries())
	}
	if mans, _ := os.ReadDir(filepath.Join(dir, cvManDir)); len(mans) != 1 {
		t.Fatal("manifest not created on first unlock")
	}
	a := cvByPath(t, v, "a.txt")
	old := cvSnap(t, dir)
	if _, err := v.Move(ctx, "a.txt", "", "a2.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Delete("b.txt", ""); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	cvRestore(t, dir, old, cvDataDir)
	v = mustOpen(t, dir, pw)
	if !cvWarned(v, CVWarnRolledBack, "a.txt") || !cvWarned(v, CVWarnReappeared, "b.txt") {
		t.Fatalf("%+v", v.Warnings())
	}
	_ = a
	v.Lock()
}

func TestCVManifestTamper(t *testing.T) {
	st := &memCVStore{}
	useStore(t, st)
	ctx := context.Background()
	v, dir, pw := newTestCV(t)
	v.WriteFile(ctx, "a.txt", []byte("a"))
	mans, _ := os.ReadDir(filepath.Join(dir, cvManDir))
	mp := filepath.Join(dir, cvManDir, mans[0].Name())
	b, _ := os.ReadFile(mp)
	b[len(b)-3] ^= 1
	os.WriteFile(mp, b, 0o600)
	v.Refresh(ctx)
	if !cvWarned(v, CVWarnManifestBack, "") {
		t.Fatalf("damaged manifest not reported: %+v", v.Warnings())
	}
	v.Lock()
	for k := range st.m {
		st.m[k][10] ^= 1
	}
	v = mustOpen(t, dir, pw)
	if !cvWarned(v, CVWarnLocal, "") {
		t.Fatalf("damaged high-water mark not reported: %+v", v.Warnings())
	}
	v.Lock()
	// a file store keeps it across "restarts"
	fs := CVFileStateStore(t.TempDir())
	useStore(t, fs)
	v = mustOpen(t, dir, pw)
	v.Lock()
	vid, _ := CVaultID(dir)
	if b, err := fs.LoadCVState(hexOf(vid)); err != nil || len(b) == 0 {
		t.Fatal("file store empty", err)
	}
}

func hexOf(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, h[c>>4], h[c&15])
	}
	return string(out)
}
