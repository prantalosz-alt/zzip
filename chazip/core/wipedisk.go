package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Disk is one physical disk as listed for whole-disk wiping.
type Disk struct {
	Number        int // \\.\PhysicalDriveN
	Model, Serial string
	Size          int64
	Removable     bool
	Bus           string   // "USB", "SD", "SATA", "NVMe"…
	Letters       []string // "E:\"
	ID            string   // partition table identity: "MBR:1A2B3C4D", "GPT:{…}", "RAW"
	System        bool     // never wiped (see Reason)
	Reason        string   // why it is protected, for the screen ("" when not System)
}

// Reasons a disk is protected (Disk.Reason).
const (
	reasonWindows   = "είναι ο δίσκος των Windows"
	reasonExe       = "από εδώ τρέχει το Zzip"
	reasonPagefile  = "έχει αρχείο σελιδοποίησης ή αδρανοποίησης"
	reasonInternal  = "εσωτερικός δίσκος"
	reasonUnknown   = "δεν διαβάστηκαν τα στοιχεία του δίσκου"
	reasonNoLayout  = "δεν διαβάστηκε ο πίνακας διαμερισμάτων"
	reasonNoSystem  = "δεν εντοπίστηκε με βεβαιότητα ο δίσκος των Windows"
	reasonDynamic   = "δυναμικός δίσκος (LDM)"
	reasonSpaces    = "ανήκει στους Χώρους αποθήκευσης (Storage Spaces)"
	reasonSpans     = "έχει τόμο που απλώνεται και σε άλλον δίσκο"
	reasonUnmapped  = "έχει διαμέρισμα με τόμο που δεν αναγνωρίζεται"
	errDiskChanged  = "ο δίσκος άλλαξε από τη στιγμή που τον επέλεξες: δεν σβήστηκε τίποτα"
	errDiskNotFound = "ο δίσκος δεν βρέθηκε (αποσυνδέθηκε;)"
)

// GPT partition types that make a disk untouchable, and those that never have a volume.
const (
	gptLDMMetadata   = "{5808C8AA-7E8F-42E0-85D2-E1E90434CFB3}"
	gptLDMData       = "{AF9B60A0-1431-4F62-BC68-3311714A69AD}"
	gptStorageSpaces = "{E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D}"
	gptMSR           = "{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}"
	gptUnused        = "{00000000-0000-0000-0000-000000000000}"
	mbrLDM           = 0x42
)

// guidString formats a Windows GUID as stored in memory (Data1-3 little-endian).
func guidString(b []byte) string {
	return fmt.Sprintf("{%08X-%04X-%04X-%X-%X}", binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint16(b[4:]),
		binary.LittleEndian.Uint16(b[6:]), b[8:10], b[10:16])
}

type partInfo struct {
	start, length int64
	gpt           bool
	mbrType       byte
	gptType       string
}

type driveLayout struct {
	id    string
	parts []partInfo
}

// DRIVE_LAYOUT_INFORMATION_EX: 48-byte header, then 144-byte PARTITION_INFORMATION_EX.
const (
	layoutHeader = 48
	layoutEntry  = 144
)

// parseDriveLayout reads IOCTL_DISK_GET_DRIVE_LAYOUT_EX output.
func parseDriveLayout(b []byte) (driveLayout, error) {
	var l driveLayout
	if len(b) < layoutHeader {
		return l, errors.New("short layout")
	}
	style, count := binary.LittleEndian.Uint32(b), int(binary.LittleEndian.Uint32(b[4:]))
	switch style {
	case 0:
		l.id = fmt.Sprintf("MBR:%08X", binary.LittleEndian.Uint32(b[8:]))
	case 1:
		l.id = "GPT:" + guidString(b[8:24])
	case 2:
		l.id = "RAW"
	default:
		return l, errors.New("unknown partition style")
	}
	if count < 0 || layoutHeader+count*layoutEntry > len(b) {
		return l, errors.New("short layout")
	}
	for i := 0; i < count; i++ {
		e := b[layoutHeader+i*layoutEntry:]
		p := partInfo{
			start:  int64(binary.LittleEndian.Uint64(e[8:])),
			length: int64(binary.LittleEndian.Uint64(e[16:])),
			gpt:    binary.LittleEndian.Uint32(e) == 1,
		}
		if p.gpt {
			p.gptType = guidString(e[32:48])
		} else {
			p.mbrType = e[32]
		}
		l.parts = append(l.parts, p)
	}
	return l, nil
}

// layoutReason: dynamic (LDM) and Storage Spaces disks are never wiped.
func layoutReason(l driveLayout) string {
	for _, p := range l.parts {
		switch {
		case !p.gpt && p.mbrType == mbrLDM, p.gpt && (p.gptType == gptLDMMetadata || p.gptType == gptLDMData):
			return reasonDynamic
		case p.gpt && p.gptType == gptStorageSpaces:
			return reasonSpaces
		}
	}
	return ""
}

// needsVolume: partitions that must have a volume Windows can place (the others are
// empty slots, MBR extended containers and the Microsoft Reserved Partition).
func (p partInfo) needsVolume() bool {
	if p.length <= 0 {
		return false
	}
	if p.gpt {
		return p.gptType != gptMSR && p.gptType != gptUnused
	}
	switch p.mbrType {
	case 0x00, 0x05, 0x0F, 0x85:
		return false
	}
	return true
}

type volExtent struct {
	disk          int
	start, length int64
}

type volFacts struct {
	reason  string // system volume: why ("" = an ordinary volume)
	extents []volExtent
}

// diskFacts is everything known about one disk; classifyDisk decides from it alone.
type diskFacts struct {
	number              int
	descOK, layoutOK    bool
	external, removable bool
	layout              driveLayout
	volsOK              bool       // the Windows volume and every system volume were placed
	vols                []volFacts // every volume whose extents could be read
}

// classifyDisk returns why the disk must never be wiped ("" = it may be).
func classifyDisk(f diskFacts) string {
	switch {
	case !f.volsOK:
		return reasonNoSystem
	case !f.descOK:
		return reasonUnknown
	case !f.external && !f.removable:
		return reasonInternal
	case !f.layoutOK:
		return reasonNoLayout
	}
	var mine []volFacts
	for _, v := range f.vols {
		on, other := false, false
		for _, e := range v.extents {
			if e.disk == f.number {
				on = true
			} else {
				other = true
			}
		}
		if !on {
			continue
		}
		if v.reason != "" {
			return v.reason
		}
		if other {
			return reasonSpans
		}
		mine = append(mine, v)
	}
	if r := layoutReason(f.layout); r != "" {
		return r
	}
	for _, p := range f.layout.parts {
		if !p.needsVolume() {
			continue
		}
		found := false
		for _, v := range mine {
			for _, e := range v.extents {
				found = found || (e.disk == f.number && e.start == p.start)
			}
		}
		if !found {
			return reasonUnmapped
		}
	}
	return ""
}

// checkWipeTarget finds the disk in disks and refuses it unless it is exactly the disk
// the user confirmed (same serial, model, size and partition table) and not protected.
func checkWipeTarget(disks []Disk, want Disk) (Disk, error) {
	for _, d := range disks {
		if d.Number != want.Number {
			continue
		}
		switch {
		case d.System:
			return d, errors.New(msgf("ο δίσκος προστατεύεται και δεν σβήνεται: %s", msg(d.Reason)))
		case d.Size <= 0 || d.Size != want.Size || d.Serial != want.Serial || d.Model != want.Model || d.ID == "" || d.ID != want.ID:
			return d, errors.New(errDiskChanged)
		}
		return d, nil
	}
	return Disk{}, errors.New(errDiskNotFound)
}

// ---- the elevated helper and its progress folder ----

// WipeDiskStatus is the helper's status file.
type WipeDiskStatus struct {
	Run   string `json:"run"`
	Done  int64  `json:"done"`
	Total int64  `json:"total"`
	State string `json:"state"` // starting, running, done, stopped, error
	Error string `json:"error"`
	Step  string `json:"step,omitempty"` // the deep-clean helper's current step
}

// Helper exit codes.
const (
	wipeExitDone    = 0
	wipeExitError   = 1
	wipeExitArgs    = 2
	wipeExitStopped = 3
	wipeExitRunDir  = 4
)

// wipeRunsDir is %LOCALAPPDATA%\Zzip\wipedisk (tests replace it).
var wipeRunsDir = func() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "wipedisk")
}

var (
	wipeDiskFn   = WipeDisk // tests replace it
	wipeDiskTick = time.Second
	// helperDiskFn is the disk as the elevated helper itself reads it, checked to be
	// the one in its arguments (tests replace it).
	helperDiskFn = func(want Disk) (Disk, error) {
		disks, err := ListDisks()
		if err != nil {
			return Disk{}, err
		}
		return checkWipeTarget(disks, want)
	}
)

// ElevatedConfirm is set by the app (a system-modal Yes/No box, No by default). The
// elevated helpers can be started by any program of this user with arguments of its
// choosing, so each asks the user itself, after UAC and before anything is changed,
// naming exactly what it is about to do; they go on only on Yes (nil: never).
var ElevatedConfirm func(text string) bool

// errNotConfirmed: the user said No in the helper's own confirmation.
const errNotConfirmed = "δεν επιβεβαιώθηκε: δεν άλλαξε τίποτα"

// elevatedConfirmed asks through ElevatedConfirm (no answer is a No).
func elevatedConfirmed(text string) bool {
	return ElevatedConfirm != nil && ElevatedConfirm(text)
}

// diskSizeGR is a disk's size the way disks are sold (1 GB = 10^9 bytes), Greek comma.
func diskSizeGR(n int64) string {
	v, unit := float64(n)/1e9, "GB"
	if n >= 1e12 {
		v, unit = float64(n)/1e12, "TB"
	}
	return strings.Replace(fmt.Sprintf("%.1f %s", v, unit), ".", ",", 1)
}

// wipeDiskQuestion names the disk exactly as the helper read it.
func wipeDiskQuestion(d Disk, m WipeMethod) string {
	model := strings.TrimSpace(d.Model)
	if model == "" {
		model = msg("(χωρίς όνομα)")
	}
	serial := strings.TrimSpace(d.Serial)
	if serial == "" {
		serial = msg("(δεν δίνεται)")
	}
	var b strings.Builder
	b.WriteString(msg("Το Zzip πήρε δικαιώματα διαχειριστή για να ΣΒΗΣΕΙ ΟΛΟΚΛΗΡΟ ΑΥΤΟΝ ΤΟΝ ΔΙΣΚΟ:\n\n"))
	b.WriteString(msgf("Μοντέλο: %s\n", model))
	b.WriteString(msgf("Μέγεθος: %s (%d bytes)\n", diskSizeGR(d.Size), d.Size))
	b.WriteString(msgf("Σειριακός αριθμός: %s\n", serial))
	b.WriteString(msgf("Αριθμός δίσκου στα Windows: %d", d.Number))
	if d.Bus != "" {
		fmt.Fprintf(&b, " (%s)", d.Bus)
	}
	b.WriteString("\n")
	if len(d.Letters) > 0 {
		b.WriteString(msgf("Μονάδες σε αυτόν: %s\n", strings.Join(d.Letters, " ")))
	}
	b.WriteString(msgf("Μέθοδος: %s, %d περάσματα\n\n", m.Name(), len(m.Passes())))
	b.WriteString(msg("Όλα τα δεδομένα του δίσκου θα χαθούν οριστικά και δεν θα επανέρχονται με κανέναν τρόπο.\n\n"))
	b.WriteString(msg("Αν δεν το ζήτησες εσύ μόλις τώρα από το Zzip, πάτησε «Όχι».\n\nΝα σβηστεί ολόκληρος ο δίσκος;"))
	return b.String()
}

func validRunID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

// NewWipeRun creates a fresh folder for one wipe, %LOCALAPPDATA%\Zzip\wipedisk\<id>, in
// the app's own profile (run folders older than a day are removed).
func NewWipeRun() (dir, id string, err error) {
	root := wipeRunsDir()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", "", err
	}
	if ents, err := os.ReadDir(root); err == nil {
		for _, e := range ents {
			if fi, err := e.Info(); err == nil && validRunID(e.Name()) && time.Since(fi.ModTime()) > 24*time.Hour {
				os.RemoveAll(filepath.Join(root, e.Name()))
			}
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	id = hex.EncodeToString(b)
	dir = filepath.Join(root, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", "", err
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return dir, id, nil
}

// WipeHelperArgs is the command line of the elevated helper for disk d.
func WipeHelperArgs(d Disk, m WipeMethod, dir, id string) []string {
	v := "sample"
	if VerifyFull {
		v = "full"
	}
	return []string{"--wipe-disk", strconv.Itoa(d.Number), d.Serial, strconv.FormatInt(d.Size, 10), m.Key(), d.Model, d.ID, dir, id, v}
}

// ReadWipeStatus reads the status the helper wrote for run id (ok=false: none yet, or
// it belongs to another run).
func ReadWipeStatus(dir, id string) (WipeDiskStatus, bool) {
	var st WipeDiskStatus
	b, err := os.ReadFile(filepath.Join(dir, "status.json"))
	if err != nil || json.Unmarshal(b, &st) != nil || st.State == "" || st.Run != id {
		return WipeDiskStatus{}, false
	}
	return st, true
}

// StopWipe asks the helper of this run to stop (it checks every second).
func StopWipe(dir string) { os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600) }

// FinishWipeStatus merges the last status (have=false: none) with the helper's exit code.
func FinishWipeStatus(st WipeDiskStatus, have bool, code uint32) WipeDiskStatus {
	switch code {
	case wipeExitDone:
		st.State, st.Error = "done", ""
		if st.Total > 0 {
			st.Done = st.Total
		}
	case wipeExitStopped:
		st.State = "stopped"
	default:
		st.State = "error"
		switch {
		case have && st.Error != "":
		case code == wipeExitArgs:
			st.Error = msg("ο βοηθός σβησίματος πήρε λάθος παραμέτρους")
		case code == wipeExitRunDir:
			st.Error = msg("ο φάκελος προόδου δεν είναι έγκυρος (άλλος λογαριασμός διαχειριστή;): δεν σβήστηκε τίποτα")
		default:
			st.Error = msgf("ο βοηθός σβησίματος σταμάτησε απροσδόκητα (κωδικός %d)", code)
		}
	}
	return st
}

// checkRunDir: the folder must be an existing, absolute ...\Zzip\wipedisk\<id> folder
// created by this user, with no link anywhere in its last three elements.
func checkRunDir(dir, id string) bool {
	if !validRunID(id) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return false
	}
	p := dir
	for i, want := range []string{id, "wipedisk", "zzip"} {
		if !strings.EqualFold(filepath.Base(p), want) || (i == 0 && filepath.Base(p) != id) {
			return false
		}
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || linkLike(fi) {
			return false
		}
		p = filepath.Dir(p)
	}
	return ownedByMe(dir)
}

// RunWipeDiskHelper is the elevated process
//
//	Zzip.exe --wipe-disk N serial size method model id run-folder run-id [full|sample]
//
// It wipes the disk (WipeDisk checks everything again itself), writes its status to
// <run-folder>\status.json every second and stops when <run-folder>\stop appears; both
// only relative to the run folder opened once (openRunDir), never by path.
// Exit code: 0 done, 1 error, 2 bad arguments, 3 stopped, 4 bad run folder.
func RunWipeDiskHelper(args []string) int {
	if len(args) == 9 { // read-back: "full" or "sample"
		VerifyFull = args[8] == "full"
		args = args[:8]
	}
	if len(args) != 8 {
		return wipeExitArgs
	}
	n, err1 := strconv.Atoi(args[0])
	size, err2 := strconv.ParseInt(args[2], 10, 64)
	if err1 != nil || err2 != nil || n < 0 || n > 1023 || size <= 0 {
		return wipeExitArgs
	}
	want := Disk{Number: n, Serial: args[1], Size: size, Model: args[4], ID: args[5]}
	m, dir, id := ParseWipeMethod(args[3]), args[6], args[7]
	if want.ID == "" {
		return wipeExitArgs
	}
	hardenHelper()
	rd, ok := openRunDir(dir, id)
	if !ok {
		return wipeExitRunDir
	}
	defer rd.Close()
	var done, total atomic.Int64
	total.Store(size * verifyWork(len(m.Passes())))
	rd.writeStatus(WipeDiskStatus{Run: id, Total: total.Load(), State: "starting"})
	// the user confirms here, inside the elevated process, the disk as read here
	d, err := helperDiskFn(want)
	if err != nil {
		rd.writeStatus(WipeDiskStatus{Run: id, Total: total.Load(), State: "error", Error: err.Error()})
		return wipeExitError
	}
	if !elevatedConfirmed(wipeDiskQuestion(d, m)) {
		rd.writeStatus(WipeDiskStatus{Run: id, Total: total.Load(), State: "stopped", Error: errNotConfirmed})
		return wipeExitStopped
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan struct{})
	ticked := make(chan struct{})
	go func() {
		defer close(ticked)
		t := time.NewTicker(wipeDiskTick)
		defer t.Stop()
		for {
			select {
			case <-finished:
				return
			case <-t.C:
				if rd.stopRequested() {
					cancel()
				}
				rd.writeStatus(WipeDiskStatus{Run: id, Done: done.Load(), Total: total.Load(), State: "running"})
			}
		}
	}()
	err = wipeDiskFn(ctx, want, m, func(d, t int64) {
		done.Store(d)
		total.Store(t)
	})
	close(finished)
	<-ticked
	st := WipeDiskStatus{Run: id, Done: done.Load(), Total: total.Load(), State: "done"}
	code := wipeExitDone
	switch {
	case err != nil && errors.Is(err, context.Canceled):
		st.State, code = "stopped", wipeExitStopped
	case err != nil:
		st.State, st.Error, code = "error", err.Error(), wipeExitError
	}
	rd.writeStatus(st)
	return code
}
