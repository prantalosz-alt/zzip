package core

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckWipeTarget(t *testing.T) {
	usb := Disk{Number: 2, Serial: "USB9", Model: "SanDisk Ultra", Size: 64 << 30, Bus: "USB", ID: "MBR:1A2B3C4D"}
	disks := []Disk{
		{Number: 0, Serial: "SYS1", Size: 512 << 30, Bus: "NVMe", System: true, Reason: reasonWindows, ID: "GPT:{X}"},
		usb,
		{Number: 3, Serial: "", Model: "Generic", Size: 8 << 30, Bus: "USB", ID: "MBR:00000001"},
	}
	if _, err := checkWipeTarget(disks, disks[0]); err == nil || !strings.Contains(err.Error(), reasonWindows) {
		t.Fatal("system disk accepted", err)
	}
	if _, err := checkWipeTarget(disks, usb); err != nil {
		t.Fatal(err)
	}
	if _, err := checkWipeTarget(disks, disks[2]); err != nil {
		t.Fatal(err)
	}
	bad := []func(d *Disk){
		func(d *Disk) { d.Serial = "USB8" },
		func(d *Disk) { d.Size = 32 << 30 },
		func(d *Disk) { d.Number = 7 },
		func(d *Disk) { d.Model = "Other" },
		func(d *Disk) { d.ID = "MBR:1A2B3C4E" },
		func(d *Disk) { d.ID = "" },
	}
	for i, f := range bad {
		d := usb
		f(&d)
		if _, err := checkWipeTarget(disks, d); err == nil {
			t.Fatal("accepted", i)
		}
	}
	// an empty-serial disk replaced by another empty-serial disk of the same size
	other := disks[2]
	other.ID = "MBR:00000002"
	if _, err := checkWipeTarget(disks, other); err == nil {
		t.Fatal("different partition table accepted")
	}
}

// mkLayout builds IOCTL_DISK_GET_DRIVE_LAYOUT_EX output.
func mkLayout(style uint32, id []byte, parts ...partInfo) []byte {
	b := make([]byte, layoutHeader+len(parts)*layoutEntry)
	binary.LittleEndian.PutUint32(b, style)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(parts)))
	copy(b[8:], id)
	for i, p := range parts {
		e := b[layoutHeader+i*layoutEntry:]
		binary.LittleEndian.PutUint32(e, style)
		binary.LittleEndian.PutUint64(e[8:], uint64(p.start))
		binary.LittleEndian.PutUint64(e[16:], uint64(p.length))
		if style == 1 {
			copy(e[32:], guidBytes(p.gptType))
		} else {
			e[32] = p.mbrType
		}
	}
	return b
}

// guidBytes is the inverse of guidString.
func guidBytes(s string) []byte {
	var h [16]byte
	s = strings.NewReplacer("{", "", "}", "", "-", "").Replace(s)
	for i := 0; i < 16; i++ {
		var v byte
		for _, c := range s[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			default:
				v |= byte(c-'A') + 10
			}
		}
		h[i] = v
	}
	// Data1-3 are little-endian in memory
	h[0], h[1], h[2], h[3] = h[3], h[2], h[1], h[0]
	h[4], h[5] = h[5], h[4]
	h[6], h[7] = h[7], h[6]
	return h[:]
}

func TestParseDriveLayout(t *testing.T) {
	disk := "{11223344-5566-7788-99AA-BBCCDDEEFF00}"
	if g := guidString(guidBytes(disk)); g != disk {
		t.Fatal(g)
	}
	l, err := parseDriveLayout(mkLayout(1, guidBytes(disk),
		partInfo{start: 1 << 20, length: 100 << 20, gptType: gptMSR},
		partInfo{start: 101 << 20, length: 1 << 30, gptType: "{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}"}))
	if err != nil || l.id != "GPT:"+disk || len(l.parts) != 2 || !l.parts[1].gpt || l.parts[1].start != 101<<20 || l.parts[0].gptType != gptMSR {
		t.Fatal(l, err)
	}
	sig := []byte{0x4D, 0x3C, 0x2B, 0x1A}
	l, err = parseDriveLayout(mkLayout(0, sig, partInfo{start: 1 << 20, length: 1 << 30, mbrType: 0x07}, partInfo{}, partInfo{}, partInfo{}))
	if err != nil || l.id != "MBR:1A2B3C4D" || l.parts[0].mbrType != 7 || l.parts[1].needsVolume() {
		t.Fatal(l, err)
	}
	if l, err := parseDriveLayout(mkLayout(2, nil)); err != nil || l.id != "RAW" {
		t.Fatal(l, err)
	}
	b := mkLayout(0, sig, partInfo{start: 1, length: 1})
	if _, err := parseDriveLayout(b[:len(b)-1]); err == nil {
		t.Fatal("short buffer accepted")
	}
}

func TestClassifyDisk(t *testing.T) {
	ntfs := "{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}"
	ok := func() diskFacts {
		return diskFacts{number: 2, descOK: true, layoutOK: true, external: true, volsOK: true,
			layout: driveLayout{id: "GPT:{A}", parts: []partInfo{
				{gpt: true, start: 1 << 20, length: 16 << 20, gptType: gptMSR},
				{gpt: true, start: 17 << 20, length: 1 << 30, gptType: ntfs},
			}},
			vols: []volFacts{
				{reason: reasonWindows, extents: []volExtent{{disk: 0, start: 1 << 20}}},
				{extents: []volExtent{{disk: 2, start: 17 << 20}}},
			}}
	}
	if r := classifyDisk(ok()); r != "" {
		t.Fatal(r)
	}
	cases := map[string]func(f *diskFacts){
		reasonNoSystem: func(f *diskFacts) { f.volsOK = false },
		reasonUnknown:  func(f *diskFacts) { f.descOK = false },
		reasonInternal: func(f *diskFacts) { f.external = false },
		reasonNoLayout: func(f *diskFacts) { f.layoutOK = false },
		reasonPagefile: func(f *diskFacts) { f.vols[1].reason = reasonPagefile },
		reasonExe:      func(f *diskFacts) { f.vols[1].reason = reasonExe },
		reasonSpans:    func(f *diskFacts) { f.vols[1].extents = append(f.vols[1].extents, volExtent{disk: 5}) },
		reasonDynamic:  func(f *diskFacts) { f.layout.parts[1].gptType = gptLDMData },
		reasonSpaces:   func(f *diskFacts) { f.layout.parts[1].gptType = gptStorageSpaces },
		reasonUnmapped: func(f *diskFacts) { f.vols = f.vols[:1] }, // the volume's extents were unreadable
		"unmapped2":    func(f *diskFacts) { f.vols[1].extents[0].start = 18 << 20 },
		"ldm-meta":     func(f *diskFacts) { f.layout.parts[0].gptType = gptLDMMetadata },
		"mbr-ldm": func(f *diskFacts) {
			f.layout.parts = []partInfo{{start: 1 << 20, length: 1 << 30, mbrType: mbrLDM}}
		},
	}
	for want, mut := range cases {
		f := ok()
		mut(&f)
		r := classifyDisk(f)
		switch want {
		case "unmapped2":
			want = reasonUnmapped
		case "ldm-meta", "mbr-ldm":
			want = reasonDynamic
		}
		if r != want {
			t.Fatalf("want %q got %q", want, r)
		}
	}
	// removable but on an internal bus (card reader): allowed; MBR with an extended
	// container and empty slots needs volumes only for the real partitions
	f := ok()
	f.external, f.removable = false, true
	f.layout = driveLayout{id: "MBR:1", parts: []partInfo{
		{start: 1 << 20, length: 1 << 30, mbrType: 0x0C},
		{start: 2 << 30, length: 1 << 30, mbrType: 0x0F},
		{}, {},
		{start: 2<<30 + 1<<20, length: 512 << 20, mbrType: 0x83},
	}}
	f.vols = []volFacts{{extents: []volExtent{{disk: 2, start: 1 << 20}}}, {extents: []volExtent{{disk: 2, start: 2<<30 + 1<<20}}}}
	if r := classifyDisk(f); r != "" {
		t.Fatal(r)
	}
	f.vols = f.vols[:1] // the Linux partition has no volume Windows can place
	if r := classifyDisk(f); r != reasonUnmapped {
		t.Fatal(r)
	}
}

func setupRuns(t *testing.T) string {
	root := filepath.Join(t.TempDir(), "Local", "Zzip", "wipedisk")
	old, oldFn, oldTick, oldConfirm, oldDisk := wipeRunsDir, wipeDiskFn, wipeDiskTick, ElevatedConfirm, helperDiskFn
	wipeRunsDir = func() string { return root }
	wipeDiskTick = 10 * time.Millisecond
	ElevatedConfirm = func(string) bool { return true } // the user says Yes in the helper
	helperDiskFn = func(want Disk) (Disk, error) { return want, nil }
	t.Cleanup(func() {
		wipeRunsDir, wipeDiskFn, wipeDiskTick, ElevatedConfirm, helperDiskFn = old, oldFn, oldTick, oldConfirm, oldDisk
	})
	return root
}

// MEDIUM-1: the elevated helpers ask the user themselves before anything is changed,
// naming the disk as they read it (or the exact steps and drives); No, or no way to
// ask, changes nothing.
func TestElevatedHelpersConfirm(t *testing.T) {
	setupRuns(t)
	dir, id, err := NewWipeRun()
	if err != nil {
		t.Fatal(err)
	}
	real := Disk{Number: 3, Serial: "SER-777", Model: "Real Model X", Size: 64_000_000_000, ID: "MBR:1", Bus: "USB", Letters: []string{`E:\`}}
	helperDiskFn = func(want Disk) (Disk, error) { return real, nil }
	called := false
	wipeDiskFn = func(context.Context, Disk, WipeMethod, Progress) error { called = true; return nil }
	args := WipeHelperArgs(Disk{Number: 3, Serial: "SER-777", Model: "Real Model X", Size: 64_000_000_000, ID: "MBR:1"}, WipeDoD7, dir, id)[1:]
	var asked string
	for _, confirm := range []func(string) bool{nil, func(q string) bool { asked = q; return false }} {
		ElevatedConfirm = confirm
		if c := RunWipeDiskHelper(args); c != wipeExitStopped || called {
			t.Fatal("wiped without a Yes", c)
		}
		if st, _ := ReadWipeStatus(dir, id); st.State != "stopped" || st.Error != errNotConfirmed {
			t.Fatal(st)
		}
	}
	for _, want := range []string{"Real Model X", "64,0 GB", "64000000000 bytes", "SER-777", "Αριθμός δίσκου στα Windows: 3", `E:\`, "7 περάσματα"} {
		if !strings.Contains(asked, want) {
			t.Fatalf("question lacks %q:\n%s", want, asked)
		}
	}
	// a disk that is not the one in the arguments: refused before anything is asked
	asked = ""
	helperDiskFn = func(want Disk) (Disk, error) { return Disk{}, errors.New(errDiskChanged) }
	if c := RunWipeDiskHelper(args); c != wipeExitError || called || asked != "" {
		t.Fatal(c, called, asked)
	}

	var calls []string
	oldT := deepTool
	defer func() { deepTool = oldT }()
	deepTool = func(ctx context.Context, exe string, a ...string) error { calls = append(calls, exe); return nil }
	o := DeepCleanAdmin{Volumes: []string{"C:", "D:"}, DeleteShadows: true, HibernateOff: true}
	ElevatedConfirm = func(q string) bool { asked = q; return false }
	if c := RunDeepCleanHelper(DeepCleanArgs(o, dir, id)[1:]); c != wipeExitStopped || len(calls) != 0 {
		t.Fatal("deep clean ran without a Yes", c, calls)
	}
	for _, want := range []string{"σκιωδών αντιγράφων του C:", "σκιωδών αντιγράφων του D:", "αδρανοποίησης", "Μονάδες: C: D:"} {
		if !strings.Contains(asked, want) {
			t.Fatalf("question lacks %q:\n%s", want, asked)
		}
	}
	ElevatedConfirm = func(string) bool { return true }
	if c := RunDeepCleanHelper(DeepCleanArgs(o, dir, id)[1:]); c != wipeExitDone || len(calls) != 3 {
		t.Fatal(c, calls)
	}
}

func TestRunWipeDiskHelper(t *testing.T) {
	setupRuns(t)
	d := Disk{Number: 3, Serial: "AB 12", Model: "Kingston DT", Size: 1000, ID: "MBR:00C0FFEE"}
	dir, id, err := NewWipeRun()
	if err != nil || !checkRunDir(dir, id) {
		t.Fatal(dir, id, err)
	}
	args := WipeHelperArgs(d, WipeGutmann35, dir, id)
	if args[0] != "--wipe-disk" {
		t.Fatal(args)
	}
	args = args[1:]
	for _, bad := range [][]string{nil, args[:7], {"x", "s", "1", "dod7", "m", "MBR:1", dir, id}, {"1", "s", "0", "dod7", "m", "MBR:1", dir, id}, {"1", "s", "5", "dod7", "m", "", dir, id}} {
		if c := RunWipeDiskHelper(bad); c != wipeExitArgs {
			t.Fatal("bad args accepted", bad, c)
		}
	}

	// success: arguments reach the wipe, progress is written, final state done
	var got Disk
	var gotM WipeMethod
	wipeDiskFn = func(ctx context.Context, want Disk, m WipeMethod, prog Progress) error {
		got, gotM = want, m
		if st, ok := ReadWipeStatus(dir, id); !ok || st.State != "starting" || st.Total != 1000*35 {
			t.Error("no starting state", st)
		}
		prog(1000, 1000*35)
		time.Sleep(60 * time.Millisecond)
		if st, ok := ReadWipeStatus(dir, id); !ok || st.State != "running" || st.Done != 1000 {
			t.Error("no running state", st)
		}
		if _, ok := ReadWipeStatus(dir, strings.Repeat("0", 32)); ok {
			t.Error("status of another run accepted")
		}
		return nil
	}
	if c := RunWipeDiskHelper(args); c != wipeExitDone {
		t.Fatal("exit", c)
	}
	if got.Number != 3 || got.Serial != "AB 12" || got.Model != "Kingston DT" || got.Size != 1000 || got.ID != "MBR:00C0FFEE" || gotM != WipeGutmann35 {
		t.Fatal(got, gotM)
	}
	if st, ok := ReadWipeStatus(dir, id); !ok || st.State != "done" || st.Done != 1000 {
		t.Fatal(st)
	}

	// stop: the stop file cancels the context
	wipeDiskFn = func(ctx context.Context, want Disk, m WipeMethod, prog Progress) error {
		StopWipe(dir)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
			return errors.New("not stopped")
		}
	}
	if c := RunWipeDiskHelper(args); c != wipeExitStopped {
		t.Fatal("exit", c)
	}
	if st, _ := ReadWipeStatus(dir, id); st.State != "stopped" {
		t.Fatal(st)
	}

	// error: reported with its message
	wipeDiskFn = func(context.Context, Disk, WipeMethod, Progress) error {
		return errors.New("ο δίσκος προστατεύεται")
	}
	if c := RunWipeDiskHelper(args); c != wipeExitError {
		t.Fatal("exit", c)
	}
	if st, _ := ReadWipeStatus(dir, id); st.State != "error" || !strings.Contains(st.Error, "προστατεύεται") {
		t.Fatal(st)
	}
}

func TestRunDirChecks(t *testing.T) {
	root := setupRuns(t)
	dir, id, err := NewWipeRun()
	if err != nil {
		t.Fatal(err)
	}
	called := false
	wipeDiskFn = func(context.Context, Disk, WipeMethod, Progress) error { called = true; return nil }
	run := func(dir, id string) int {
		return RunWipeDiskHelper([]string{"1", "S", "1000", "dod7", "M", "MBR:1", dir, id})
	}
	other := strings.Repeat("ab", 16)
	os.Mkdir(filepath.Join(root, other), 0o700)
	outside := filepath.Join(t.TempDir(), other)
	os.Mkdir(outside, 0o700)
	link := filepath.Join(root, strings.Repeat("cd", 16))
	os.Symlink(outside, link)
	for name, c := range map[string][2]string{
		"wrong id":       {dir, other},
		"bad id":         {filepath.Join(root, "x"), "x"},
		"uppercase id":   {filepath.Join(root, strings.ToUpper(id)), strings.ToUpper(id)},
		"relative":       {filepath.Join("Zzip", "wipedisk", id), id},
		"not under Zzip": {outside, other},
		"link":           {link, strings.Repeat("cd", 16)},
		"missing":        {filepath.Join(root, strings.Repeat("ef", 16)), strings.Repeat("ef", 16)},
		"unclean":        {dir + string(filepath.Separator), id},
	} {
		if code := run(c[0], c[1]); code != wipeExitRunDir {
			t.Fatal(name, code)
		}
	}
	if called {
		t.Fatal("wiped despite a bad run folder")
	}
	// a link planted where the helper writes its temporary status: not followed
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	os.Symlink(victim, filepath.Join(dir, "status.json.tmp"))
	if code := run(dir, id); code != wipeExitDone || !called {
		t.Fatal(code)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("wrote through a planted link")
	}
	// old run folders are cleaned up when a new run starts
	old := filepath.Join(root, strings.Repeat("12", 16))
	os.Mkdir(old, 0o700)
	os.Chtimes(old, time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour))
	if _, _, err := NewWipeRun(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old run folder kept")
	}
}

func TestFinishWipeStatus(t *testing.T) {
	st := WipeDiskStatus{Run: "r", Done: 10, Total: 70, State: "running"}
	if f := FinishWipeStatus(st, true, wipeExitDone); f.State != "done" || f.Done != 70 {
		t.Fatal(f)
	}
	if f := FinishWipeStatus(st, true, wipeExitStopped); f.State != "stopped" || f.Done != 10 {
		t.Fatal(f)
	}
	if f := FinishWipeStatus(WipeDiskStatus{State: "error", Error: "x"}, true, wipeExitError); f.State != "error" || f.Error != "x" {
		t.Fatal(f)
	}
	for _, code := range []uint32{wipeExitArgs, wipeExitRunDir, 0xC0000005} {
		if f := FinishWipeStatus(WipeDiskStatus{}, false, code); f.State != "error" || f.Error == "" {
			t.Fatal(code, f)
		}
	}
}
