//go:build windows

package core

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	user32t            = windows.NewLazySystemDLL("user32.dll")
	procOpenClipboard  = user32t.NewProc("OpenClipboard")
	procEmptyClipboard = user32t.NewProc("EmptyClipboard")
	procCloseClipboard = user32t.NewProc("CloseClipboard")
)

// envDir returns an absolute folder from an environment variable, or "".
func envDir(name string) string {
	d := os.Getenv(name)
	if d == "" || !filepath.IsAbs(d) {
		return ""
	}
	return filepath.Clean(d)
}

// guardFolders: the known folders, also resolved through links.
func guardFolders() []string {
	var out []string
	for _, k := range knownFolders() {
		if k == "" {
			continue
		}
		out = append(out, k)
		if r, err := realPath(k); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func defaultTraceGuard() []string { return guardFolders() }

// knownFolders: the profile and the user's and system's known folders (TEMP must not
// be or contain any of them).
func knownFolders() []string {
	out := []string{envDir("USERPROFILE"), envDir("APPDATA"), envDir("LOCALAPPDATA"), envDir("PUBLIC"),
		envDir("ProgramData"), envDir("ProgramFiles"), envDir("ProgramFiles(x86)"), envDir("SystemRoot"),
		envDir("OneDrive")}
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Profile, windows.FOLDERID_Desktop,
		windows.FOLDERID_Documents, windows.FOLDERID_Downloads, windows.FOLDERID_Pictures,
		windows.FOLDERID_Music, windows.FOLDERID_Videos, windows.FOLDERID_RoamingAppData,
		windows.FOLDERID_LocalAppData, windows.FOLDERID_Public, windows.FOLDERID_ProgramData,
		windows.FOLDERID_ProgramFiles, windows.FOLDERID_Windows, windows.FOLDERID_SkyDrive} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && filepath.IsAbs(p) {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

// userSID of the current process (for its own folder in each Recycle Bin).
func userSID() string {
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return ""
	}
	return u.User.Sid.String()
}

// localDrives: fixed and removable drives ("C:\").
func localDrives() []string {
	buf := make([]uint16, 512)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil || int(n) > len(buf) {
		return nil
	}
	var out []string
	for _, s := range strings.Split(windows.UTF16ToString(buf[:n:n]), "\x00") {
		if s == "" {
			continue
		}
		p, _ := windows.UTF16PtrFromString(s)
		if t := windows.GetDriveType(p); t == windows.DRIVE_FIXED || t == windows.DRIVE_REMOVABLE {
			out = append(out, s)
		}
	}
	return out
}

// splitMulti splits a double-NUL-terminated UTF-16 list.
func splitMulti(b []uint16) []string {
	var out []string
	for len(b) > 0 && b[0] != 0 {
		i := 0
		for i < len(b) && b[i] != 0 {
			i++
		}
		out = append(out, windows.UTF16ToString(b[:i]))
		if i == len(b) {
			break
		}
		b = b[i+1:]
	}
	return out
}

func defaultTraceRoots() map[string][]string {
	local, app := envDir("LOCALAPPDATA"), envDir("APPDATA")
	temp := envDir("TEMP")
	if temp == "" {
		temp = envDir("TMP")
	}
	m := map[string][]string{}
	add := func(id, base string, rel ...string) {
		if base != "" {
			m[id] = append(m[id], filepath.Join(append([]string{base}, rel...)...))
		}
	}
	add("thumbs", local, `Microsoft\Windows\Explorer`, "thumbcache_*.db")
	add("thumbs", local, `Microsoft\Windows\Explorer`, "iconcache_*.db")
	add("recent", app, `Microsoft\Windows\Recent`, "*.lnk")
	add("recent", app, `Microsoft\Windows\Recent\AutomaticDestinations`, "*")
	add("recent", app, `Microsoft\Windows\Recent\CustomDestinations`, "*")
	if temp != "" && local != "" {
		// checked as written and as it really is (TEMP or a parent could be a junction)
		rt, err1 := realPath(temp)
		rl, err2 := realPath(local)
		known := guardFolders()
		if err1 == nil && err2 == nil && tempRootOK(temp, local, envDir("SystemRoot"), known) &&
			tempRootOK(rt, rl, envDir("SystemRoot"), known) {
			add("temp", temp, "*")
		}
	}
	add("office", local, `Microsoft\Office\UnsavedFiles`, "*")
	add("office", app, `Microsoft\Word`, "*.asd")
	add("office", app, `Microsoft\Word`, "*.wbk")
	add("office", app, `Microsoft\Excel`, "*.xar")
	add("office", app, `Microsoft\PowerPoint`, "AutoRecovery save of *")
	add("office", local, `Microsoft\Windows\INetCache\Content.Word`, "*")
	add("office", local, `Microsoft\Windows\INetCache\Content.MSO`, "*")
	if app != "" { // Excel's AutoRecover keeps each workbook in a subfolder (never XLSTART)
		ents, _ := os.ReadDir(filepath.Join(app, `Microsoft\Excel`))
		for _, e := range ents {
			if !e.IsDir() || strings.EqualFold(e.Name(), "XLSTART") {
				continue
			}
			if xs, _ := filepath.Glob(filepath.Join(app, `Microsoft\Excel`, e.Name(), "*.xar")); len(xs) > 0 {
				add("office", app, `Microsoft\Excel`, e.Name(), "*.xar")
			}
		}
	}
	add("officecache", local, `Microsoft\Office\16.0\OfficeFileCache`, "*")
	if local != "" && !processRunning("notepad.exe") {
		pk, _ := filepath.Glob(filepath.Join(local, "Packages", "Microsoft.WindowsNotepad_*"))
		for _, d := range pk {
			add("notepad", d, `LocalState\TabState`, "*")
		}
	}
	add("crash", local, "CrashDumps", "*")
	add("crash", local, `Microsoft\Windows\WER\ReportArchive`, "*")
	add("crash", local, `Microsoft\Windows\WER\ReportQueue`, "*")
	if sid := userSID(); strings.HasPrefix(sid, "S-1-") {
		for _, d := range localDrives() {
			add("recycle", d, "$Recycle.Bin", sid, "$R*")
			add("recycle", d, "$Recycle.Bin", sid, "$I*")
		}
	}
	return m
}

func defaultTraceProtected() []string {
	out := []string{}
	if local := envDir("LOCALAPPDATA"); local != "" {
		out = append(out, filepath.Join(local, "Zzip"))
	}
	if exe, err := os.Executable(); err == nil {
		out = append(out, filepath.Dir(exe)) // Zzip run from a folder in Temp
	}
	return out
}

// fileInUse: another program has the file open (it cannot be opened without sharing).
func fileInUse(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
	}
	windows.CloseHandle(h)
	return false
}

func isReparse(fi fs.FileInfo) bool {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return true // unknown: treat as a link, never follow
}

// finalPath is the real path of an open handle ("C:\…", links and short names resolved).
func finalPath(h windows.Handle) (string, error) { return finalPathAs(h, volumeNameDOS) }

// realPath resolves p through every link (for checking where it really is).
func realPath(p string) (string, error) {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(u, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	return finalPath(h)
}

func handlePath(f *os.File) (string, error) { return finalPath(windows.Handle(f.Fd())) }

const explorerKey = `Software\Microsoft\Windows\CurrentVersion\Explorer`

// registryValues lists the values of an HKCU key ("" = the key does not exist).
func registryValues(path string) []string {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	return names
}

// regItem is a registry place a category cleans: a whole key (tree) or the values of a key.
type regItem struct {
	path string
	tree bool
}

func regExists(path string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err == nil {
		k.Close()
	}
	return err == nil
}

func subKeys(path string) []string {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	n, _ := k.ReadSubKeyNames(-1)
	return n
}

// officeVersions: "16.0", "15.0"… under HKCU\Software\Microsoft\Office.
func officeVersions() []string {
	var out []string
	for _, v := range subKeys(`Software\Microsoft\Office`) {
		if a, b, ok := strings.Cut(v, "."); ok && a != "" && b != "" && strings.Trim(a+b, "0123456789") == "" {
			out = append(out, v)
		}
	}
	return out
}

// officeRegItems: Office's MRU lists, reading locations, trusted documents, recovery.
func officeRegItems() []regItem {
	var out []regItem
	for _, ver := range officeVersions() {
		base := `Software\Microsoft\Office\` + ver
		for _, app := range []string{"Word", "Excel", "PowerPoint"} {
			a := base + `\` + app
			for _, id := range subKeys(a + `\User MRU`) {
				out = append(out, regItem{a + `\User MRU\` + id + `\File MRU`, false}, regItem{a + `\User MRU\` + id + `\Place MRU`, false})
			}
			out = append(out, regItem{a + `\File MRU`, false}, regItem{a + `\Place MRU`, false},
				regItem{a + `\Security\Trusted Documents\TrustRecords`, false}, regItem{a + `\Resiliency`, true})
		}
		out = append(out, regItem{base + `\Word\Reading Locations`, true})
	}
	return out
}

func registryItems(id string) []regItem {
	var items []regItem
	switch id {
	case "recent":
		items = []regItem{
			{explorerKey + `\RecentDocs`, true}, {explorerKey + `\RunMRU`, false}, {explorerKey + `\TypedPaths`, false},
			{explorerKey + `\ComDlg32\OpenSavePidlMRU`, true}, {explorerKey + `\ComDlg32\LastVisitedPidlMRU`, true},
			{explorerKey + `\ComDlg32\CIDSizeMRU`, true}, {explorerKey + `\WordWheelQuery`, true},
		}
	case "officemru":
		items = officeRegItems()
	}
	var out []regItem
	for _, it := range items {
		if regExists(it.path) {
			out = append(out, it)
		}
	}
	return out
}

// keepValue: settings that live next to MRU entries and are not history.
func keepValue(name string) bool { return name == "" || strings.EqualFold(name, "Max Display") }

func scanRegistry(id string) []string {
	var out []string
	for _, it := range registryItems(id) {
		if it.tree {
			out = append(out, `HKCU\`+it.path)
			continue
		}
		for _, v := range registryValues(it.path) {
			if !keepValue(v) {
				out = append(out, `HKCU\`+it.path+`\`+v)
			}
		}
	}
	return out
}

// deleteKeyTree deletes an HKCU key with everything under it.
func deleteKeyTree(path string, depth int) error {
	if depth > 32 {
		return errors.New("too deep")
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return err
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, s := range subs {
		deleteKeyTree(path+`\`+s, depth+1)
	}
	return registry.DeleteKey(registry.CURRENT_USER, path)
}

func cleanRegistry(id string) (cleaned int, skipped []string) {
	for _, it := range registryItems(id) {
		if it.tree {
			if deleteKeyTree(it.path, 0) == nil {
				cleaned++
			} else {
				skipped = append(skipped, `HKCU\`+it.path)
			}
			continue
		}
		k, err := registry.OpenKey(registry.CURRENT_USER, it.path, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, v := range names {
			if keepValue(v) {
				continue
			}
			if k.DeleteValue(v) == nil {
				cleaned++
			} else {
				skipped = append(skipped, `HKCU\`+it.path+`\`+v)
			}
		}
		k.Close()
	}
	return cleaned, skipped
}

func clearClipboard() bool {
	hist := clearClipboardHistory()
	if r, _, _ := procOpenClipboard.Call(0); r == 0 {
		return hist
	}
	r, _, _ := procEmptyClipboard.Call()
	procCloseClipboard.Call()
	return r != 0 || hist
}

var (
	combase                    = windows.NewLazySystemDLL("combase.dll")
	procRoInitialize           = combase.NewProc("RoInitialize")
	procRoGetActivationFactory = combase.NewProc("RoGetActivationFactory")
	procWindowsCreateString    = combase.NewProc("WindowsCreateString")
	procWindowsDeleteString    = combase.NewProc("WindowsDeleteString")
	procSHAddToRecentDocs      = windows.NewLazySystemDLL("shell32.dll").NewProc("SHAddToRecentDocs")
	rstrtmgr                   = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStartSession         = rstrtmgr.NewProc("RmStartSession")
	procRmRegisterResources    = rstrtmgr.NewProc("RmRegisterResources")
	procRmShutdown             = rstrtmgr.NewProc("RmShutdown")
	procRmRestart              = rstrtmgr.NewProc("RmRestart")
	procRmEndSession           = rstrtmgr.NewProc("RmEndSession")
)

// clearClipboardHistory empties the clipboard history (Win+V) through WinRT:
// Windows.ApplicationModel.DataTransfer.Clipboard.ClearHistory (IClipboardStatics2).
// Best effort: false if unavailable (older Windows, history off, policy).
func clearClipboardHistory() bool {
	if procRoGetActivationFactory.Find() != nil || procWindowsCreateString.Find() != nil {
		return false
	}
	done := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		procRoInitialize.Call(1) // multithreaded; "already initialised" is fine
		name, _ := windows.UTF16FromString("Windows.ApplicationModel.DataTransfer.Clipboard")
		var hs uintptr
		if r, _, _ := procWindowsCreateString.Call(uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)-1), uintptr(unsafe.Pointer(&hs))); r != 0 {
			done <- false
			return
		}
		defer procWindowsDeleteString.Call(hs)
		iid := windows.GUID{Data1: 0xD2AC1B6A, Data2: 0xD29F, Data3: 0x554B, Data4: [8]byte{0xB3, 0x03, 0xF0, 0x45, 0x23, 0x45, 0xFE, 0x02}}
		var f unsafe.Pointer
		if r, _, _ := procRoGetActivationFactory.Call(hs, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&f))); r != 0 || f == nil {
			done <- false
			return
		}
		vt := *(**[16]uintptr)(f) // IInspectable (6) + GetHistoryItemsAsync (6), ClearHistory (7)
		var ok byte
		r, _, _ := syscall.SyscallN(vt[7], uintptr(f), uintptr(unsafe.Pointer(&ok)))
		syscall.SyscallN(vt[2], uintptr(f)) // Release
		done <- r == 0 && ok != 0
	}()
	select {
	case r := <-done:
		return r
	case <-time.After(5 * time.Second):
		return false
	}
}

// processRunning: a process with this executable name runs (any user session visible).
func processRunning(exe string) bool {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return true // unknown: assume it runs (its files are then left alone)
	}
	defer windows.CloseHandle(h)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err := windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		if strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), exe) {
			return true
		}
	}
	return false
}

func categoryNote(id string) string {
	if id == "notepad" && processRunning("notepad.exe") {
		return msg("Το Σημειωματάριο είναι ανοιχτό: κλείσ' το και ξαναψάξε για να καθαριστούν οι καρτέλες του.")
	}
	return ""
}

// preCleanTrace runs before a category's files are destroyed.
func preCleanTrace(id string) {
	if id == "recent" {
		procSHAddToRecentDocs.Call(1, 0) // SHARD_PIDL, NULL: Explorer forgets its recent items
	}
}

// withFilesReleased closes the programs holding paths (Restart Manager), runs fn, and
// starts them again.
func withFilesReleased(paths []string, fn func()) error {
	if procRmStartSession.Find() != nil {
		return errors.New("δεν υπάρχει Restart Manager")
	}
	var h uint32
	key := make([]uint16, 33)
	if r, _, _ := procRmStartSession.Call(uintptr(unsafe.Pointer(&h)), 0, uintptr(unsafe.Pointer(&key[0]))); r != 0 {
		return syscall.Errno(r)
	}
	defer procRmEndSession.Call(uintptr(h))
	ptrs := make([]*uint16, 0, len(paths))
	for _, p := range paths {
		if u, err := windows.UTF16PtrFromString(p); err == nil {
			ptrs = append(ptrs, u)
		}
	}
	if len(ptrs) == 0 {
		return nil
	}
	if r, _, _ := procRmRegisterResources.Call(uintptr(h), uintptr(len(ptrs)), uintptr(unsafe.Pointer(&ptrs[0])), 0, 0, 0, 0); r != 0 {
		return syscall.Errno(r)
	}
	if r, _, _ := procRmShutdown.Call(uintptr(h), 1, 0); r != 0 { // RmForceShutdown
		procRmRestart.Call(uintptr(h), 0, 0)
		return syscall.Errno(r)
	}
	fn()
	procRmRestart.Call(uintptr(h), 0, 0)
	return nil
}

func pagefileNote() string {
	const how = " Χρειάζεται δικαιώματα διαχειριστή, γι' αυτό το Zzip δεν το αλλάζει: Τοπική πολιτική ασφαλείας (secpol.msc) → Τοπικές πολιτικές → Επιλογές ασφαλείας → «Τερματισμός λειτουργίας: Απαλοιφή αρχείου σελιδοποίησης εικονικής μνήμης» → Ενεργοποίηση."
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management`, registry.QUERY_VALUE)
	if err == nil {
		v, _, err := k.GetIntegerValue("ClearPageFileAtShutdown")
		k.Close()
		if err == nil && v == 1 {
			return msg("Είναι ήδη ενεργό: τα Windows σβήνουν το αρχείο σελιδοποίησης σε κάθε τερματισμό.")
		}
	}
	return msg("Τα Windows δεν σβήνουν το αρχείο σελιδοποίησης στον τερματισμό, οπότε μπορεί να κρατά κομμάτια από ό,τι άνοιξες.") + msg(how)
}
