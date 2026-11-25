package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var cvFast = Params{MemKiB: 64, Time: 1, Threads: 1}

func cvPw(t *testing.T) string {
	t.Helper()
	pw, err := GeneratePassword(24)
	if err != nil {
		t.Fatal(err)
	}
	return pw
}

func newTestCV(t *testing.T) (*CVault, string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "Έγγραφα"+CVaultExt)
	pw := cvPw(t)
	v, err := CreateCVault(dir, pw, cvFast)
	if err != nil {
		t.Fatal(err)
	}
	return v, dir, pw
}

func cvByPath(t *testing.T, v *CVault, p string) CVEntry {
	t.Helper()
	for _, e := range v.Entries() {
		if e.Path == p && !e.Conflict {
			return e
		}
	}
	t.Fatalf("no entry %q in %+v", p, v.Entries())
	return CVEntry{}
}

func cvFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(filepath.Join(dir, cvDataDir), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func TestCVaultRoundTripAndHiddenNames(t *testing.T) {
	v, dir, pw := newTestCV(t)
	src := t.TempDir()
	in := filepath.Join(src, "Μυστικός-φάκελος")
	os.MkdirAll(filepath.Join(in, "υπο", "άδειος"), 0o755)
	secret := []byte("ΠΟΛΥ-ΜΥΣΤΙΚΟ-ΠΕΡΙΕΧΟΜΕΝΟ ")
	os.WriteFile(filepath.Join(in, "σχέδιο-εξαγοράς.txt"), secret, 0o644)
	os.WriteFile(filepath.Join(in, "υπο", "empty.bin"), nil, 0o644)
	single := filepath.Join(src, "invoice-secret-name.pdf")
	os.WriteFile(single, bytes.Repeat(secret, 300), 0o644)

	added, skipped, err := v.AddPaths(context.Background(), []string{in, single}, "", nil)
	if err != nil || len(skipped) != 0 || len(added) != 3 {
		t.Fatal(added, skipped, err)
	}
	// adding the same again gets " (2)"
	if _, _, err := v.AddPaths(context.Background(), []string{single}, "", nil); err != nil {
		t.Fatal(err)
	}
	cvByPath(t, v, "invoice-secret-name (2).pdf")
	v.Lock()

	// nothing of the names or contents is on disk in clear
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		for _, word := range []string{"Μυστικός", "σχέδιο", "εξαγοράς", "υπο", "άδειος", "invoice", "secret", "empty"} {
			if strings.Contains(rel, word) {
				t.Errorf("plaintext name in path %q", rel)
			}
		}
		if d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, word := range []string{"Μυστικός", "σχέδιο", "εξαγοράς", "invoice-secret-name", "empty.bin", "ΜΥΣΤΙΚΟ"} {
			if bytes.Contains(b, []byte(word)) {
				t.Errorf("plaintext %q found in %s", word, rel)
			}
		}
		return nil
	})

	if _, err := OpenCVault(context.Background(), dir, pw+"x"); !errors.Is(err, ErrCVWrongPassword) {
		t.Fatal("wrong password:", err)
	}
	v, err = OpenCVault(context.Background(), dir, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Lock()
	if p := v.Problems(); len(p) != 0 {
		t.Fatal(p)
	}
	want := map[string]int64{
		"Μυστικός-φάκελος/σχέδιο-εξαγοράς.txt": int64(len(secret)),
		"Μυστικός-φάκελος/υπο/empty.bin":       0,
		"Μυστικός-φάκελος/υπο/άδειος":          0,
		"invoice-secret-name.pdf":              int64(len(secret) * 300),
		"invoice-secret-name (2).pdf":          int64(len(secret) * 300),
	}
	got := v.Entries()
	if len(got) != len(want) {
		t.Fatalf("entries %+v", got)
	}
	for _, e := range got {
		if sz, ok := want[e.Path]; !ok || sz != e.Size || e.Conflict {
			t.Fatalf("unexpected %+v", e)
		}
		if e.Path == "Μυστικός-φάκελος/υπο/άδειος" && !e.IsDir {
			t.Fatal("empty folder lost")
		}
	}
	data, _, err := v.ReadAll(context.Background(), cvByPath(t, v, "Μυστικός-φάκελος/σχέδιο-εξαγοράς.txt").File, 1<<20)
	if err != nil || !bytes.Equal(data, secret) {
		t.Fatal(string(data), err)
	}
	if _, _, err := v.ReadAll(context.Background(), cvByPath(t, v, "invoice-secret-name.pdf").File, 100); !errors.Is(err, ErrEntryTooBig) {
		t.Fatal("limit:", err)
	}

	// export a folder
	var files []string
	for _, e := range v.Entries() {
		if strings.HasPrefix(e.Path, "Μυστικός-φάκελος/") {
			files = append(files, e.File)
		}
	}
	out := t.TempDir()
	if _, err := v.Export(context.Background(), files, "Μυστικός-φάκελος", out, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "σχέδιο-εξαγοράς.txt")); !bytes.Equal(b, secret) {
		t.Fatal("export")
	}
	if st, err := os.Stat(filepath.Join(out, "υπο", "άδειος")); err != nil || !st.IsDir() {
		t.Fatal("empty dir not exported")
	}
	// exporting again never overwrites
	w, err := v.Export(context.Background(), files[:1], "Μυστικός-φάκελος", out, nil)
	if err != nil || len(w) != 1 || !strings.Contains(filepath.Base(w[0]), "(2)") {
		t.Fatal(w, err)
	}
}

func TestCVaultSwapRenameDetected(t *testing.T) {
	v, dir, _ := newTestCV(t)
	a, _ := v.WriteFile(context.Background(), "a.txt", []byte("AAAA"))
	b, _ := v.WriteFile(context.Background(), "b.txt", []byte("BBBB"))
	pa := filepath.Join(dir, filepath.FromSlash(a.File))
	pb := filepath.Join(dir, filepath.FromSlash(b.File))
	ba, _ := os.ReadFile(pa)
	bb, _ := os.ReadFile(pb)
	// swap the two files' contents (names stay): both must be refused
	os.WriteFile(pa, bb, 0o600)
	os.WriteFile(pb, ba, 0o600)
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(v.Entries()) != 0 || len(v.Problems()) != 2 {
		t.Fatalf("swap not detected: %+v %+v", v.Entries(), v.Problems())
	}
	if _, _, err := v.ReadAll(context.Background(), a.File, 1<<20); err == nil {
		t.Fatal("swapped file read")
	}
	// rename to another valid id in the right bucket: refused
	os.WriteFile(pa, ba, 0o600)
	os.WriteFile(pb, bb, 0o600)
	raw, _ := newCVID()
	raw[0] = mustRaw(t, a.File)[0]
	os.Rename(pa, filepath.Join(dir, filepath.FromSlash(cvRel(raw))))
	// and to a wrong bucket
	raw2 := mustRaw(t, b.File)
	os.MkdirAll(filepath.Join(dir, cvDataDir, "zz"), 0o700)
	wrong := filepath.Join(dir, cvDataDir, "00", cvB32.EncodeToString(raw2)+cvExt)
	if raw2[0] == 0 {
		wrong = filepath.Join(dir, cvDataDir, "01", cvB32.EncodeToString(raw2)+cvExt)
	}
	os.MkdirAll(filepath.Dir(wrong), 0o700)
	os.Rename(pb, wrong)
	os.WriteFile(filepath.Join(dir, cvDataDir, filepath.Base(filepath.Dir(wrong)), "notes.txt"), []byte("x"), 0o600)
	v.Refresh(context.Background())
	if len(v.Entries()) != 0 || len(v.Problems()) != 4 { // renamed, wrong bucket, unknown file, unknown dir zz
		t.Fatalf("rename not detected: %+v %+v", v.Entries(), v.Problems())
	}
	v.Lock()
}

func mustRaw(t *testing.T, rel string) []byte {
	raw, _, ok := cvParseName(filepath.Base(rel))
	if !ok {
		t.Fatal("bad name", rel)
	}
	return raw
}

func TestCVaultTamperTruncate(t *testing.T) {
	v, dir, pw := newTestCV(t)
	big := make([]byte, 2*ChunkSize+5000)
	rand.Read(big)
	e, err := v.WriteFile(context.Background(), "big.bin", big)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, filepath.FromSlash(e.File))
	orig, _ := os.ReadFile(p)

	// truncated by a whole chunk: refused at listing and when read
	cut := orig[:len(orig)-int(cvStreamLen(cvPad(int64(len(big))))-cvStreamLen(2*ChunkSize))]
	os.WriteFile(p, cut, 0o600)
	if _, _, err := v.ReadAll(context.Background(), e.File, 1<<30); err == nil {
		t.Fatal("truncated file read")
	}
	v.Refresh(context.Background())
	if len(v.Entries()) != 0 || len(v.Problems()) != 1 {
		t.Fatalf("%+v %+v", v.Entries(), v.Problems())
	}
	// one flipped bit in the content
	bad := append([]byte{}, orig...)
	bad[len(bad)-100] ^= 1
	os.WriteFile(p, bad, 0o600)
	os.Chtimes(p, e.ModTime, e.ModTime)
	v.Refresh(context.Background()) // metadata is fine: listed
	if _, _, err := v.ReadAll(context.Background(), e.File, 1<<30); !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrTruncated) {
		t.Fatal("tampered content read:", err)
	}
	// one flipped bit in the metadata
	bad = append([]byte{}, orig...)
	bad[cvHeadLen+3] ^= 1
	os.WriteFile(p, bad, 0o600)
	v.Refresh(context.Background())
	if len(v.Entries()) != 0 {
		t.Fatal("tampered metadata listed")
	}
	os.WriteFile(p, orig, 0o600)
	v.Refresh(context.Background())
	if len(v.Entries()) != 1 {
		t.Fatal("restored file not listed")
	}
	v.Lock()

	// vault.json: a changed field or an extra field is refused
	cfgPath := filepath.Join(dir, cvConfigName)
	good, _ := os.ReadFile(cfgPath)
	var m map[string]any
	json.Unmarshal(good, &m)
	m["time"] = 2.0
	b, _ := json.Marshal(m)
	os.WriteFile(cfgPath, b, 0o600)
	if _, err := OpenCVault(context.Background(), dir, pw); err == nil {
		t.Fatal("tampered vault.json accepted")
	}
	m["time"] = 1.0
	m["extra"] = "x"
	b, _ = json.Marshal(m)
	os.WriteFile(cfgPath, b, 0o600)
	if _, err := OpenCVault(context.Background(), dir, pw); err == nil {
		t.Fatal("unknown field accepted")
	}
	os.WriteFile(cfgPath, good, 0o600)
	v, err = OpenCVault(context.Background(), dir, pw)
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
}

func TestCVaultPasswordChange(t *testing.T) {
	v, dir, pw := newTestCV(t)
	v.WriteFile(context.Background(), "x/y.txt", []byte("hello"))
	pw2 := cvPw(t)
	if err := v.ChangePassword(pw+"!", pw2, cvFast); !errors.Is(err, ErrCVWrongPassword) {
		t.Fatal("wrong old password accepted:", err)
	}
	if err := v.ChangePassword(pw, "aaaaaaaaaaaaaaaaaaaaaaaaaaaa", cvFast); err == nil {
		t.Fatal("weak password accepted")
	}
	if err := v.ChangePassword(pw, pw2, cvFast); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if _, err := OpenCVault(context.Background(), dir, pw); err == nil {
		t.Fatal("old password still opens")
	}
	v, err := OpenCVault(context.Background(), dir, pw2)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Lock()
	if d, _, err := v.ReadAll(context.Background(), cvByPath(t, v, "x/y.txt").File, 100); err != nil || string(d) != "hello" {
		t.Fatal(string(d), err)
	}
}

func TestCVaultConflictCopies(t *testing.T) {
	v, dir, _ := newTestCV(t)
	defer v.Lock()
	e, _ := v.WriteFile(context.Background(), "doc.txt", []byte("one"))
	p := filepath.Join(dir, filepath.FromSlash(e.File))
	b, _ := os.ReadFile(p)
	base := strings.TrimSuffix(p, cvExt)
	os.WriteFile(base+" (1)"+cvExt, b, 0o600)        // Google Drive / Dropbox style
	os.WriteFile(base+"-DESKTOP-7Q"+cvExt, b, 0o600) // OneDrive style
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	list := v.Entries()
	if len(list) != 3 || list[0].Conflict || !list[1].Conflict || !list[2].Conflict || len(v.Problems()) != 0 {
		t.Fatalf("%+v %+v", list, v.Problems())
	}
	for _, x := range list {
		if d, _, err := v.ReadAll(context.Background(), x.File, 100); err != nil || string(d) != "one" {
			t.Fatal(err)
		}
	}
	// a second file with the same path (two PCs added the same name) is a conflict too
	v.WriteFile(context.Background(), "z.txt", []byte("pc1"))
	raw, _ := newCVID()
	key, _ := newCVKey()
	r, _ := v.writeRec(context.Background(), raw, cvMeta{Path: "z.txt", Size: 3, Key: key}, bytes.NewReader([]byte("pc2")), nil)
	v.put(r)
	n := 0
	for _, x := range v.Entries() {
		if x.Path == "z.txt" && x.Conflict {
			n++
		}
	}
	if n != 1 {
		t.Fatal("duplicate path not marked", v.Entries())
	}
	// renaming a conflict copy re-encrypts it under a new id; exporting marks it
	if _, err := v.Move(context.Background(), "", list[1].File, "doc από PC2.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(list[1].File))); !os.IsNotExist(err) {
		t.Fatal("conflict copy not removed")
	}
	moved := cvByPath(t, v, "doc από PC2.txt")
	if d, _, err := v.ReadAll(context.Background(), moved.File, 100); err != nil || string(d) != "one" {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := v.Export(context.Background(), []string{list[2].File}, "", out, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "doc (διένεξη).txt")); err != nil {
		t.Fatal(err)
	}
}

func TestCVaultLargeStreaming(t *testing.T) {
	v, dir, _ := newTestCV(t)
	defer v.Lock()
	src := filepath.Join(t.TempDir(), "big.bin")
	big := make([]byte, 3*ChunkSize+12345)
	rand.Read(big)
	os.WriteFile(src, big, 0o644)
	var last int64
	added, _, err := v.AddPaths(context.Background(), []string{src}, "", func(d, tot int64) { last = d })
	if err != nil || last != int64(len(big)) {
		t.Fatal(err, last)
	}
	st, _ := os.Stat(filepath.Join(dir, filepath.FromSlash(added[0].File)))
	r, _ := v.rec(added[0].File)
	if st.Size() != cvHeadLen+r.metaLen+cvStreamLen(cvPad(int64(len(big)))) || cvPad(int64(len(big)))%4096 != 0 {
		t.Fatal("size", st.Size())
	}
	d, _, err := v.ReadAll(context.Background(), added[0].File, 1<<30)
	if err != nil || !bytes.Equal(d, big) {
		t.Fatal(err)
	}
	out := t.TempDir()
	w, err := v.Export(context.Background(), []string{added[0].File}, "", out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(w[0]); !bytes.Equal(b, big) {
		t.Fatal("export differs")
	}
	// shred the original only after the vault copy was verified
	res, err := v.ShredOriginals(context.Background(), []string{src}, added, nil)
	if err != nil || len(res.Shredded)+len(res.DeletedOnly) != 1 {
		t.Fatal(res, err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("original still there")
	}
}

func TestCVaultShredRefusesMismatch(t *testing.T) {
	v, _, _ := newTestCV(t)
	defer v.Lock()
	src := filepath.Join(t.TempDir(), "a.txt")
	os.WriteFile(src, []byte("original"), 0o644)
	added, _, err := v.AddPaths(context.Background(), []string{src}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(src, []byte("changed!"), 0o644)
	if _, err := v.ShredOriginals(context.Background(), []string{src}, added, nil); !errors.Is(err, ErrNotVerified) {
		t.Fatal(err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatal("deleted despite mismatch")
	}
}

func TestCVaultReplaceMoveDelete(t *testing.T) {
	v, dir, _ := newTestCV(t)
	defer v.Lock()
	ctx := context.Background()
	e, _ := v.WriteFile(ctx, "Φ/a.txt", []byte("v1"))
	v.WriteFile(ctx, "Φ/sub/b.txt", []byte("b"))
	_, got, err := v.ReadAll(ctx, e.File, 100)
	if err != nil {
		t.Fatal(err)
	}
	ne, err := v.Replace(ctx, e.File, got.Ver, []byte("version two"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(e.File))); !os.IsNotExist(err) {
		t.Fatal("old .zzc kept")
	}
	if _, err := v.Replace(ctx, ne.File, got.Ver, []byte("stale")); !errors.Is(err, ErrCVChanged) {
		t.Fatal("stale version accepted:", err)
	}
	if _, err := v.WriteFile(ctx, "φ/A.TXT", []byte("x")); !errors.Is(err, ErrCVExists) {
		t.Fatal("case-insensitive duplicate accepted", err)
	}
	if _, err := v.Move(ctx, "Φ", "", "Φ/sub/x"); err == nil {
		t.Fatal("moved into itself")
	}
	n, err := v.Move(ctx, "Φ", "", "Νέο/Φ2")
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if d, _, err := v.ReadAll(ctx, cvByPath(t, v, "Νέο/Φ2/a.txt").File, 100); err != nil || string(d) != "version two" {
		t.Fatal(err)
	}
	if _, err := v.Move(ctx, "../x", "", "y"); err == nil {
		t.Fatal("bad path accepted")
	}
	if err := v.MkDir("Κενός"); err != nil {
		t.Fatal(err)
	}
	if err := v.MkDir("κενός"); !errors.Is(err, ErrCVExists) {
		t.Fatal(err)
	}
	n, err = v.Delete("Νέο", "")
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if err := v.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if l := v.Entries(); len(l) != 1 || l[0].Path != "Κενός" || !l[0].IsDir {
		t.Fatalf("%+v", l)
	}
	if len(cvFiles(t, dir)) != 1 {
		t.Fatal("files left on disk", cvFiles(t, dir))
	}
}

func TestCVaultLockZeroesKeys(t *testing.T) {
	v, _, _ := newTestCV(t)
	v.WriteFile(context.Background(), "a.txt", []byte("x"))
	mk, mkey := v.mk, v.metaKey
	if bytes.Count(mk, []byte{0}) == len(mk) {
		t.Fatal("key already zero")
	}
	v.Lock()
	if !bytes.Equal(mk, make([]byte, len(mk))) || !bytes.Equal(mkey, make([]byte, len(mkey))) {
		t.Fatal("keys not zeroed")
	}
	if v.mk != nil || v.meta != nil || v.recs != nil || !v.Locked() {
		t.Fatal("state kept")
	}
	if len(v.Entries()) != 0 {
		t.Fatal("index kept")
	}
	if _, err := v.WriteFile(context.Background(), "b.txt", []byte("x")); !errors.Is(err, ErrCVLocked) {
		t.Fatal(err)
	}
	if err := v.Refresh(context.Background()); !errors.Is(err, ErrCVLocked) {
		t.Fatal(err)
	}
}

func TestCVaultCreateRules(t *testing.T) {
	dir := t.TempDir()
	if _, err := CreateCVault(filepath.Join(dir, "a"), "short", cvFast); !errors.Is(err, ErrShortPassword) {
		t.Fatal(err)
	}
	if _, err := CreateCVault(filepath.Join(dir, "a"), "passwordpasswordpassword", cvFast); !errors.Is(err, ErrCVWeak) {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "x"), nil, 0o600)
	if _, err := CreateCVault(dir, cvPw(t), cvFast); !errors.Is(err, ErrCVNotEmpty) {
		t.Fatal(err)
	}
	if _, err := OpenCVault(context.Background(), dir, "whatever"); !errors.Is(err, ErrCVNotVault) {
		t.Fatal(err)
	}
	if IsCVault(dir) {
		t.Fatal("plain folder seen as vault")
	}
	_, vdir, _ := newTestCV(t)
	if !IsCVault(vdir) {
		t.Fatal("vault not recognised")
	}
}

func TestCVParseName(t *testing.T) {
	raw := bytes.Repeat([]byte{0xAB}, 16)
	id := cvB32.EncodeToString(raw)
	for name, want := range map[string][2]bool{ // ok, conflict
		id + ".zzc":                        {true, false},
		id + " (1).zzc":                    {true, true},
		id + "-DESKTOP-1.zzc":              {true, true},
		id + " (conflicted copy 2026).zzc": {true, true},
		strings.ToLower(id) + ".zzc":       {false, false},
		id[:25] + ".zzc":                   {false, false},
		id + ".txt":                        {false, false},
		"notes.zzc":                        {false, false},
	} {
		_, c, ok := cvParseName(name)
		if ok != want[0] || c != want[1] {
			t.Errorf("%q: ok=%v conflict=%v", name, ok, c)
		}
	}
}
