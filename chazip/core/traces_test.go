package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
)

type traceFixture struct {
	base, outside, temp, explorer, recent, prot string
}

func setupTraces(t *testing.T) traceFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses symlinks freely")
	}
	b := t.TempDir()
	fx := traceFixture{
		base:     b,
		outside:  filepath.Join(b, "outside"),
		temp:     filepath.Join(b, "Local", "Temp"),
		explorer: filepath.Join(b, "Local", "Explorer"),
		recent:   filepath.Join(b, "Roaming", "Recent"),
		prot:     filepath.Join(b, "Local", "Zzip"),
	}
	w := func(p, s string) {
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w(filepath.Join(fx.outside, "secret.txt"), "MY THESIS")
	w(filepath.Join(fx.outside, "f2"), "OUTSIDE F2")
	w(filepath.Join(fx.prot, "passwords.zzip"), "vault")
	w(filepath.Join(fx.prot, "inbox", "x"), "inbox")
	w(filepath.Join(fx.explorer, "thumbcache_32.db"), "thumbs")
	w(filepath.Join(fx.explorer, "iconcache_16.db"), "icons")
	w(filepath.Join(fx.explorer, "ExplorerStartupLog.etl"), "keep")
	w(filepath.Join(fx.recent, "a.lnk"), "lnk")
	w(filepath.Join(fx.recent, "desktop.ini"), "keep")
	w(filepath.Join(fx.recent, "AutomaticDestinations", "1.automaticDestinations-ms"), "jump")
	w(filepath.Join(fx.temp, "f1"), "temp one")
	w(filepath.Join(fx.temp, "sub", "f2"), "temp two")
	w(filepath.Join(fx.temp, "sub", "deep", "f3"), "temp three")
	w(filepath.Join(fx.temp, "busy"), "open in Word")
	w(filepath.Join(fx.temp, "Zzip", "identity.zzid"), "id")
	w(filepath.Join(fx.temp, "doc.zzip"), "archive")
	w(filepath.Join(fx.temp, "key.ZZID"), "id")
	os.WriteFile(filepath.Join(fx.temp, "ro"), []byte("read-only"), 0o444)
	// escape attempts: links to the outside, to a file and to a folder
	os.Symlink(fx.outside, filepath.Join(fx.temp, "junction"))
	os.Symlink(filepath.Join(fx.outside, "secret.txt"), filepath.Join(fx.temp, "link.txt"))
	os.Symlink(fx.prot, filepath.Join(fx.temp, "tozzip"))

	traceRoots = map[string][]string{
		"thumbs":  {filepath.Join(fx.explorer, "thumbcache_*.db"), filepath.Join(fx.explorer, "iconcache_*.db")},
		"recent":  {filepath.Join(fx.recent, "*.lnk"), filepath.Join(fx.recent, "AutomaticDestinations", "*")},
		"temp":    {filepath.Join(fx.temp, "*")},
		"office":  {filepath.Join(fx.prot, "*")},                                 // a source inside Zzip's folder: ignored
		"recycle": {"/*", "relative/*", filepath.Join(fx.temp, "junction", "*")}, // drive root, relative, via a link
	}
	traceProtected = []string{fx.prot}
	docs := filepath.Join(b, "Documents")
	w(filepath.Join(docs, "thesis.docx"), "MY THESIS")
	traceGuard = []string{docs}
	// a category folder that is (or contains) a known folder is skipped whole
	traceRoots["office"] = append(traceRoots["office"], filepath.Join(docs, "*"), filepath.Join(b, "*"))
	traceInUse = func(p string) bool { return filepath.Base(p) == "busy" }
	t.Cleanup(func() { traceRoots, traceProtected, traceGuard, traceInUse = nil, nil, nil, fileInUse })
	return fx
}

func catByID(cs []TraceCategory, id string) TraceCategory {
	for _, c := range cs {
		if c.ID == id {
			return c
		}
	}
	return TraceCategory{}
}

func TestScanTraces(t *testing.T) {
	fx := setupTraces(t)
	cs, err := ScanTraces(context.Background())
	if err != nil || len(cs) != len(traceCats) {
		t.Fatal(len(cs), err)
	}
	names := func(c TraceCategory) []string {
		var out []string
		for _, f := range c.Files {
			r, _ := filepath.Rel(fx.base, f)
			out = append(out, r)
		}
		sort.Strings(out)
		return out
	}
	check := func(id string, want ...string) {
		t.Helper()
		sort.Strings(want)
		if got := names(catByID(cs, id)); !equalStrings(got, want) {
			t.Fatalf("%s: got %v want %v", id, got, want)
		}
	}
	check("thumbs", "Local/Explorer/iconcache_16.db", "Local/Explorer/thumbcache_32.db")
	check("recent", "Roaming/Recent/a.lnk", "Roaming/Recent/AutomaticDestinations/1.automaticDestinations-ms")
	check("temp", "Local/Temp/f1", "Local/Temp/sub/f2", "Local/Temp/sub/deep/f3", "Local/Temp/busy", "Local/Temp/ro")
	check("office")
	check("recycle")
	tc := catByID(cs, "temp")
	if tc.InUse != 1 || tc.Bytes != int64(len("temp one")+len("temp two")+len("temp three")+len("open in Word")+len("read-only")) {
		t.Fatal(tc.InUse, tc.Bytes)
	}
	if catByID(cs, "pagefile").Note == "" || catByID(cs, "thumbs").Name == "" {
		t.Fatal("names/notes")
	}
	// scanning deletes nothing
	if _, err := os.Stat(filepath.Join(fx.temp, "sub", "deep", "f3")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ScanTraces(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel ignored", err)
	}
}

func TestCleanTraces(t *testing.T) {
	fx := setupTraces(t)
	var last, total int64
	// a hard link elsewhere: the name is deleted, the shared data cannot be overwritten
	os.Link(filepath.Join(fx.temp, "f1"), filepath.Join(fx.outside, "f1-link"))
	res, err := CleanTraces(context.Background(), []string{"temp", "thumbs", "office", "recycle"}, func(d, tt int64) { last, total = d, tt })
	if err != nil {
		t.Fatal(err)
	}
	if res.Cleaned != 6 || res.DeletedOnly != 1 || len(res.Skipped) != 1 || filepath.Base(res.Skipped[0]) != "busy" || last != total || total == 0 {
		t.Fatal(res, last, total)
	}
	if b, _ := os.ReadFile(filepath.Join(fx.outside, "f1-link")); string(b) != "temp one" {
		t.Fatal("hard-linked data outside destroyed")
	}
	if b, _ := os.ReadFile(filepath.Join(fx.base, "Documents", "thesis.docx")); string(b) != "MY THESIS" {
		t.Fatal("known folder touched")
	}
	gone := []string{"Local/Temp/f1", "Local/Temp/sub", "Local/Temp/ro", "Local/Explorer/thumbcache_32.db", "Local/Explorer/iconcache_16.db"}
	for _, g := range gone {
		if _, err := os.Lstat(filepath.Join(fx.base, g)); !os.IsNotExist(err) {
			t.Fatal("not deleted:", g)
		}
	}
	kept := map[string]string{
		"outside/secret.txt":                    "MY THESIS",
		"outside/f2":                            "OUTSIDE F2",
		"Local/Zzip/passwords.zzip":             "vault",
		"Local/Zzip/inbox/x":                    "inbox",
		"Local/Temp/busy":                       "open in Word",
		"Local/Temp/Zzip/identity.zzid":         "id",
		"Local/Temp/doc.zzip":                   "archive",
		"Local/Temp/key.ZZID":                   "id",
		"Local/Explorer/ExplorerStartupLog.etl": "keep",
		"Roaming/Recent/a.lnk":                  "lnk", // not selected
	}
	for p, want := range kept {
		if b, err := os.ReadFile(filepath.Join(fx.base, p)); err != nil || string(b) != want {
			t.Fatalf("%s touched: %q %v", p, b, err)
		}
	}
	for _, l := range []string{"junction", "link.txt", "tozzip"} {
		if fi, err := os.Lstat(filepath.Join(fx.temp, l)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatal("link followed or removed:", l)
		}
	}
	// cancelled in the middle: partial counts are returned with the error
	for i := 0; i < 5; i++ {
		os.WriteFile(filepath.Join(fx.temp, fmt.Sprint("new", i)), []byte("x"), 0o644)
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	res, err = CleanTraces(ctx, []string{"temp"}, func(d, tt int64) {
		if calls++; calls == 2 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || res.Cleaned+len(res.Skipped) != 2 || res.Cleaned == 0 {
		t.Fatal(res, err)
	}
}

// Files that vanish between the scan and the deletion count as nothing.
func TestCleanTracesVanished(t *testing.T) {
	fx := setupTraces(t)
	found, _ := scanTrace(context.Background(), "temp", protectedDirs())
	os.Remove(filepath.Join(fx.temp, "f1"))
	for _, it := range found.items {
		if filepath.Base(it.path) == "f1" {
			if _, err := shredTrace(it, protectedDirs()); err != errTraceGone {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("f1 not scanned")
}

func TestTempRootOK(t *testing.T) {
	local := "/u/me/AppData/Local"
	known := []string{"/u/me", "/u/me/Documents", "/u/me/AppData/Roaming"}
	for _, c := range []struct {
		temp string
		ok   bool
	}{
		{"/u/me/AppData/Local/Temp", true},
		{"/u/me/AppData/Local/tmp", true},
		{"/u/me/AppData/Local/Temp/2", false}, // last element must be Temp/Tmp
		{"/u/me/AppData/Local", false},        // LOCALAPPDATA itself
		{"/u/me", false},                      // the profile
		{"/u/me/Temp", false},                 // outside LOCALAPPDATA
		{"/Windows/Temp", false},              // %WINDIR%\Temp
		{"/u/me/AppData/Local/Documents/Temp", true},
		{"/", false},
		{"Temp", false},
	} {
		if got := tempRootOK(c.temp, local, "/Windows", known); got != c.ok {
			t.Fatal(c.temp, got)
		}
	}
	// a known folder inside TEMP (redirected Documents): refused
	if tempRootOK("/u/me/AppData/Local/Temp", local, "/Windows", []string{"/u/me/AppData/Local/Temp/Docs"}) {
		t.Fatal("contains a known folder")
	}
}

// A folder swapped for a link to somewhere else between the scan and the deletion:
// the file behind it must not be touched.
func TestCleanTracesSwapRace(t *testing.T) {
	fx := setupTraces(t)
	found, _ := scanTrace(context.Background(), "temp", protectedDirs())
	var item traceItem
	for _, it := range found.items {
		if filepath.Base(it.path) == "f2" {
			item = it
		}
	}
	if item.path == "" {
		t.Fatal("f2 not found")
	}
	sub := filepath.Join(fx.temp, "sub")
	if err := os.Rename(sub, sub+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fx.outside, sub); err != nil {
		t.Fatal(err)
	}
	if _, err := shredTrace(item, protectedDirs()); err == nil {
		t.Fatal("followed a swapped link")
	}
	if b, _ := os.ReadFile(filepath.Join(fx.outside, "f2")); string(b) != "OUTSIDE F2" {
		t.Fatal("outside file destroyed")
	}
	// a file swapped for a link
	os.Remove(sub)
	os.Rename(sub+".old", sub)
	f1 := traceItem{path: filepath.Join(fx.temp, "f1"), root: item.root}
	os.Remove(f1.path)
	os.Symlink(filepath.Join(fx.outside, "secret.txt"), f1.path)
	if _, err := shredTrace(f1, protectedDirs()); err == nil {
		t.Fatal("followed a file link")
	}
	if b, _ := os.ReadFile(filepath.Join(fx.outside, "secret.txt")); string(b) != "MY THESIS" {
		t.Fatal("outside file destroyed")
	}
}

func TestTracePathHelpers(t *testing.T) {
	if !under("/a/b", "/a/b/c") || under("/a/b", "/a/bc") || under("/a/b", "/a/b") || under("/a/b", "/a") {
		t.Fatal("under")
	}
	if safeRoot("/") || safeRoot("rel/dir") || !safeRoot("/tmp/x") {
		t.Fatal("safeRoot")
	}
	for _, p := range []string{"/t/Zzip/x", "/t/a.zzip", "/t/b.ZZID", "/t/ZzipWipe-12/f", "/t/ZzipFreeSpaceWipe-1/f", "/t/.zzip-open/f", "/p/q"} {
		if !traceExcluded(p, []string{"/p"}) {
			t.Fatal("not excluded:", p)
		}
	}
	if traceExcluded("/t/zzipper.txt", nil) || traceExcluded("/t/a.zip", nil) {
		t.Fatal("over-excluded")
	}
}

func TestDefaultTraces(t *testing.T) {
	ids := map[string]bool{}
	for _, c := range DefaultTraces() {
		ids[c.ID] = true
	}
	for _, off := range []string{"notepad", "officecache", "recycle", "pagefile"} {
		if ids[off] {
			t.Error("deep clean would take", off)
		}
	}
	for _, on := range []string{"temp", "recent", "thumbs"} {
		if !ids[on] {
			t.Error("missing", on)
		}
	}
	for _, c := range traceCats {
		if c.id == "notepad" && (!c.off || len(c.note) < len("ΠΡΟΣΟΧΗ") || c.note[:len("ΠΡΟΣΟΧΗ")] != "ΠΡΟΣΟΧΗ") {
			t.Error("notepad must be unticked, with a warning")
		}
	}
}
