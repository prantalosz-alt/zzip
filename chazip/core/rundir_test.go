//go:build unix

package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatusBytes(t *testing.T) {
	long := statusBytes(WipeDiskStatus{Run: "r", State: "error", Error: strings.Repeat("x", 100)}, 0)
	short := statusBytes(WipeDiskStatus{Run: "r", State: "done"}, len(long))
	if len(short) != len(long) {
		t.Fatal(len(short), len(long))
	}
	var st WipeDiskStatus
	if err := json.Unmarshal(short, &st); err != nil || st.State != "done" || st.Error != "" {
		t.Fatal(st, err)
	}
}

func TestRunDirInPlace(t *testing.T) {
	setupRuns(t)
	dir, id, err := NewWipeRun()
	if err != nil {
		t.Fatal(err)
	}
	rd, ok := openRunDir(dir, id)
	if !ok {
		t.Fatal("run folder refused")
	}
	defer rd.Close()
	if err := rd.writeStatus(WipeDiskStatus{Run: id, State: "error", Error: strings.Repeat("long ", 40)}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(filepath.Join(dir, "status.json"))
	if err := rd.writeStatus(WipeDiskStatus{Run: id, State: "done", Done: 5, Total: 5}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(filepath.Join(dir, "status.json"))
	if !os.SameFile(before, after) {
		t.Fatal("status.json replaced instead of written in place")
	}
	if st, ok := ReadWipeStatus(dir, id); !ok || st.State != "done" || st.Error != "" || st.Done != 5 {
		t.Fatal(st, ok)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatal("extra files", ents)
	}
	// the stop file is looked up in the open folder, and a link counts without being followed
	if rd.stopRequested() {
		t.Fatal("stop without a stop file")
	}
	os.Symlink(filepath.Join(t.TempDir(), "nowhere"), filepath.Join(dir, "stop"))
	if !rd.stopRequested() {
		t.Fatal("stop link not seen")
	}
}

func TestRunDirLinks(t *testing.T) {
	setupRuns(t)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("precious"), 0o600)

	// status.json planted as a symbolic link: refused, the target untouched
	dir, id, _ := NewWipeRun()
	os.Symlink(victim, filepath.Join(dir, "status.json"))
	rd, ok := openRunDir(dir, id)
	if !ok {
		t.Fatal("run folder refused")
	}
	if err := rd.writeStatus(WipeDiskStatus{Run: id, State: "running"}); err == nil {
		t.Fatal("wrote through a link")
	}
	rd.Close()

	// status.json planted as a hard link: refused, never truncated
	dir2, id2, _ := NewWipeRun()
	if err := os.Link(victim, filepath.Join(dir2, "status.json")); err != nil {
		t.Skip("no hard links here:", err)
	}
	rd2, ok := openRunDir(dir2, id2)
	if !ok {
		t.Fatal("run folder refused")
	}
	if err := rd2.writeStatus(WipeDiskStatus{Run: id2, State: "running"}); err == nil {
		t.Fatal("wrote into a hard link")
	}
	rd2.Close()
	if b, _ := os.ReadFile(victim); string(b) != "precious" {
		t.Fatalf("victim changed: %q", b)
	}

	// the run folder swapped for a link after it was made: the helper does not run
	dir3, id3, _ := NewWipeRun()
	os.Remove(dir3)
	os.Symlink(t.TempDir(), dir3)
	if _, ok := openRunDir(dir3, id3); ok {
		t.Fatal("linked run folder accepted")
	}
	if c := RunWipeDiskHelper([]string{"1", "s", "5", "dod7", "m", "MBR:1", dir3, id3}); c != wipeExitRunDir {
		t.Fatal("exit", c)
	}
	if _, err := openRunDirHandle(dir3); err == nil {
		t.Fatal("handle opened through a link")
	}
}
