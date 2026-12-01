package main

// Browser autofill (Chrome, Edge, Brave), see docs/autofill-design.md.
//
//   [extension] --native messaging (stdio)--> [Zzip.exe as host] --named pipe--> [running Zzip]
//
// The browser starts Zzip.exe with "chrome-extension://<id>/" as the first argument: that
// copy is the native host. It never opens a window and never sees the master password;
// it only forwards one request at a time to the running Zzip over a named pipe that only
// this user can open, after checking that the pipe really belongs to our own Zzip.exe.
// The running Zzip in turn only talks to clients that are our own Zzip.exe, answers only
// while the vault is unlocked and the «Autofill» setting is on, and re-checks the page
// address for every password it hands out.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"chazip/core"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// extensionID is our extension (fixed by the "key" in extension/manifest.json).
const extensionID = "heeohnemmnpemfpkhfnielnppiimhmgd"

// allowedExtensionIDs may talk to the native host (add the Web Store id here later).
var allowedExtensionIDs = []string{extensionID}

const (
	afSetting      = "Autofill"
	afInstances    = 4
	afGetsPerMin   = 10
	afIdleTimeout  = 10 * time.Second // a pipe client that sends nothing is dropped
	afIOTimeout    = 5 * time.Second
	afGUITimeout   = 5 * time.Second                   // the window thread must answer within this
	afHostTimeout  = afApproveTimeout + 20*time.Second // "get" may wait for the user (afapproveui_windows.go)
	afPipeBufBytes = 64 << 10
)

// browser registry keys for the native host (HKCU only: no administrator rights)
var afRegKeys = []string{
	`Software\Google\Chrome\NativeMessagingHosts\` + core.NativeHostName,
	`Software\Microsoft\Edge\NativeMessagingHosts\` + core.NativeHostName,
	`Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\` + core.NativeHostName,
}

func autofillEnabled() bool { return settingOn(afSetting, false) }

func nativeHostDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "native")
}

func nativeHostJSON() string { return filepath.Join(nativeHostDir(), core.NativeHostName+".json") }

// registerNativeHost writes the host manifest and points the three browsers at it.
func registerNativeHost() error {
	exe := exePath()
	if exe == "" {
		return errors.New(T("δεν βρέθηκε η θέση του Zzip.exe"))
	}
	m, err := core.NativeHostManifest(exe, allowedExtensionIDs)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(nativeHostDir(), 0o700); err != nil {
		return err
	}
	tmp := nativeHostJSON() + ".tmp"
	if err := os.WriteFile(tmp, m, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, nativeHostJSON()); err != nil {
		os.Remove(tmp)
		return err
	}
	for _, key := range afRegKeys {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, key, registry.SET_VALUE)
		if err != nil {
			return err
		}
		err = k.SetStringValue("", nativeHostJSON())
		k.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// unregisterNativeHost removes the registry keys and the manifest.
func unregisterNativeHost() error {
	var first error
	for _, key := range afRegKeys {
		if err := registry.DeleteKey(registry.CURRENT_USER, key); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && first == nil {
			first = err
		}
	}
	if err := os.Remove(nativeHostJSON()); err != nil && !os.IsNotExist(err) && first == nil {
		first = err
	}
	os.Remove(nativeHostDir()) // only if empty
	return first
}

// setAutofill turns browser autofill on or off (called by the «Κωδικοί» page).
func (a *app) setAutofill(on bool) error {
	if !on {
		boolSetting(afSetting, false)
		stopAutofillServer()
		return unregisterNativeHost()
	}
	if !mayRegister(a.mw, T("συμπλήρωση κωδικών στον browser")) {
		return errors.New(T("δεν ενεργοποιήθηκε: δεν είναι το εγκατεστημένο Zzip"))
	}
	if err := registerNativeHost(); err != nil {
		unregisterNativeHost()
		return err
	}
	if err := a.startAutofillServer(); err != nil {
		unregisterNativeHost()
		return err
	}
	boolSetting(afSetting, true)
	return nil
}

// startAutofill runs at start-up: re-registers the host (the exe may have moved) and
// starts the pipe server if the setting is on.
func (a *app) startAutofill() {
	if !autofillEnabled() {
		return
	}
	if mayRegister(nil, "") { // never re-pointed at a portable copy unasked
		registerNativeHost()
	}
	if err := a.startAutofillServer(); err != nil {
		a.setStatus(Tf("Η συμπλήρωση κωδικών στον browser δεν ξεκίνησε: %s", errText(err)))
	}
}

// autofillDropConns closes every open pipe connection at once (the vault locks).
// Requests in flight then answer "locked".
func (a *app) autofillDropConns() {
	afDropGen.Add(1)
	afMu.Lock()
	defer afMu.Unlock()
	if afSrv != nil {
		for _, d := range afSrv.drops {
			windows.SetEvent(d)
		}
	}
}

// ---------- shared helpers ----------

// afPipeName is per user and per install: a random part kept in this user's
// registry (other users cannot read it) stops another account from taking the
// name first. create=false (the host) never makes a new one.
func afPipeName(create bool) (string, error) {
	tok := getSetting("AutofillPipe")
	if len(tok) != 32 {
		if !create {
			return "", errAfNotRunning
		}
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		tok = hex.EncodeToString(b)
		setSetting("AutofillPipe", tok)
		if getSetting("AutofillPipe") != tok {
			return "", errors.New("cannot save the autofill pipe name")
		}
	}
	return `\\.\pipe\zzip-autofill-` + tok, nil
}

// fileID identifies a file by volume and file index (not by its path text, which
// can differ by case folding, 8.3 names or \\?\ prefixes).
type fileID struct{ vol, hi, lo uint32 }

func fileIdentity(path string) (fileID, bool) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fileID{}, false
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fileID{}, false
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return fileID{}, false
	}
	return fileID{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow}, true
}

// processImage returns the full image path of process pid ("" if not allowed).
func processImage(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// sameUser reports whether process pid runs as the current user.
func sameUser(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var t windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &t) != nil {
		return false
	}
	defer t.Close()
	theirs, err := t.GetTokenUser()
	if err != nil {
		return false
	}
	ours, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	return windows.EqualSid(theirs.User.Sid, ours.User.Sid)
}

// isOurExe reports whether process pid runs as this user and from the very same
// Zzip.exe file as this process.
func isOurExe(pid uint32) bool {
	own := exePath()
	if own == "" || pid == 0 || !sameUser(pid) {
		return false
	}
	p := processImage(pid)
	if p == "" {
		return false
	}
	a, ok1 := fileIdentity(p)
	b, ok2 := fileIdentity(own)
	return ok1 && ok2 && a == b
}

// parentOf returns the parent process id of pid, checking that the parent started
// before the child (so a reused process id is not taken for the parent).
func parentOf(pid uint32) (uint32, bool) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == pid {
			pp := e.ParentProcessID
			if pp == 0 || startTime(pp) == 0 || startTime(pp) > startTime(pid) {
				return 0, false
			}
			return pp, true
		}
	}
	return 0, false
}

func startTime(pid uint32) int64 {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var c, x, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &x, &k, &u) != nil {
		return 0
	}
	return c.Nanoseconds()
}

// launchedByBrowser reports whether the host process pid was started by a genuine,
// signed Chrome, Edge or Brave (directly or through cmd.exe, which is how they start
// native hosts on Windows). It only keeps a careless program from simply running
// "Zzip.exe chrome-extension://…" to ask for passwords. It is NOT a defence against
// malware running as this user: such a program can start the signed browser itself
// (with an extension, switches or a debugging port of its choosing), inject into it,
// or start the host with a parent process of its choosing (PROC_THREAD_ATTRIBUTE_
// PARENT_PROCESS), and it can read this user's memory and files anyway. What protects
// the passwords is the vault being locked; this check is a speed bump, not a boundary.
func launchedByBrowser(pid uint32) bool {
	exes := map[string]string{"chrome.exe": "chrome", "msedge.exe": "edge", "brave.exe": "brave"}
	cur := pid
	for depth := 0; depth < 3; depth++ {
		pp, ok := parentOf(cur)
		if !ok || !sameUser(pp) {
			return false
		}
		img := processImage(pp)
		base := strings.ToLower(filepath.Base(img))
		if id, ok := exes[base]; ok {
			return verifyPublisher(img, browserPublishers[id]) == nil
		}
		if base != "cmd.exe" {
			return false
		}
		cur = pp
	}
	return false
}

// ---------- pipe server (the running Zzip) ----------

type afServer struct {
	stop   windows.Handle // manual-reset: the server shuts down
	stopCh chan struct{}
	drops  []windows.Handle // one per instance, manual-reset: drop the current client
}

var (
	afMu      sync.Mutex
	afSrv     *afServer
	afDropGen atomic.Uint64
	afGetsMu  sync.Mutex
	afGets    []time.Time
)

func afCreateInstance(name string, first bool) (windows.Handle, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return 0, err
	}
	sid := tu.User.Sid.String()
	// owner and the only one allowed in: this user (not Everyone, not other users,
	// not sandboxed app containers)
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		return 0, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	mode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS)
	return windows.CreateNamedPipe(p, flags, mode, afInstances, afPipeBufBytes, afPipeBufBytes, 0, sa)
}

func (a *app) startAutofillServer() error {
	afMu.Lock()
	defer afMu.Unlock()
	if afSrv != nil {
		return nil
	}
	name, err := afPipeName(true)
	if err != nil {
		return err
	}
	// a just stopped server may still be closing its instances: wait a moment
	var first windows.Handle
	for i := 0; ; i++ {
		first, err = afCreateInstance(name, true)
		if err == nil || i >= 10 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		// someone else holds the name: never serve (or talk) behind them
		return errors.New(T("το κανάλι επικοινωνίας με τον browser χρησιμοποιείται ήδη"))
	}
	s := &afServer{stopCh: make(chan struct{})}
	if s.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		windows.CloseHandle(first)
		return err
	}
	for i := 0; i < afInstances; i++ {
		d, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			for _, d := range s.drops {
				windows.CloseHandle(d)
			}
			windows.CloseHandle(s.stop)
			windows.CloseHandle(first)
			return err
		}
		s.drops = append(s.drops, d)
	}
	afSrv = s
	var wg sync.WaitGroup
	for i := 0; i < afInstances; i++ {
		h := windows.Handle(0)
		if i == 0 {
			h = first
		}
		wg.Add(1)
		i, h := i, h
		safeGo("autofill", func() {
			defer wg.Done()
			a.afWorker(s, name, h, s.drops[i])
		})
	}
	safeGoRecover("autofill-close", nil, func() { // the events are closed once every worker is gone
		wg.Wait()
		for _, d := range s.drops {
			windows.CloseHandle(d)
		}
		windows.CloseHandle(s.stop)
	})
	return nil
}

func stopAutofillServer() {
	afMu.Lock()
	s := afSrv
	afSrv = nil
	afMu.Unlock()
	if s != nil {
		close(s.stopCh)
		windows.SetEvent(s.stop)
	}
}

var (
	errAfDropped = errors.New("dropped")
	errAfTimeout = errors.New("timeout")
)

// afConn is one pipe instance with overlapped I/O that a lock (drop) or the server
// stopping interrupts at once.
type afConn struct {
	h, ev, drop, stop windows.Handle
	ov                windows.Overlapped
	timeout           time.Duration
}

func (c *afConn) wait(start func(*windows.Overlapped) error) (uint32, error) {
	c.ov = windows.Overlapped{HEvent: c.ev}
	windows.ResetEvent(c.ev)
	if err := start(&c.ov); err != nil && err != windows.ERROR_IO_PENDING {
		return 0, err
	}
	r, err := windows.WaitForMultipleObjects([]windows.Handle{c.ev, c.drop, c.stop}, false, uint32(c.timeout/time.Millisecond))
	var n uint32
	if err != nil || r != windows.WAIT_OBJECT_0 {
		windows.CancelIoEx(c.h, &c.ov)
		windows.GetOverlappedResult(c.h, &c.ov, &n, true) // the buffers stay ours until it ends
		if r == uint32(windows.WAIT_TIMEOUT) {
			return 0, errAfTimeout
		}
		return 0, errAfDropped
	}
	err = windows.GetOverlappedResult(c.h, &c.ov, &n, true)
	return n, err
}

func (c *afConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.wait(func(ov *windows.Overlapped) error { return windows.ReadFile(c.h, p, nil, ov) })
	if err == windows.ERROR_BROKEN_PIPE || err == windows.ERROR_PIPE_NOT_CONNECTED || (err == nil && n == 0) {
		return int(n), io.EOF
	}
	return int(n), err
}

func (c *afConn) Write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		n, err := c.wait(func(ov *windows.Overlapped) error { return windows.WriteFile(c.h, p[done:], nil, ov) })
		done += int(n)
		if err != nil {
			return done, err
		}
		if n == 0 {
			return done, io.EOF
		}
	}
	return done, nil
}

func (a *app) afWorker(s *afServer, name string, h windows.Handle, drop windows.Handle) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return
	}
	defer windows.CloseHandle(ev)
	for {
		select {
		case <-s.stopCh:
			if h != 0 {
				windows.CloseHandle(h)
			}
			return
		default:
		}
		if h == 0 {
			if h, err = afCreateInstance(name, false); err != nil {
				// e.g. the name vanished: try again a little later
				if r, _ := windows.WaitForSingleObject(s.stop, 1000); r == windows.WAIT_OBJECT_0 {
					return
				}
				h = 0
				continue
			}
		}
		windows.ResetEvent(drop)
		c := &afConn{h: h, ev: ev, drop: drop, stop: s.stop, timeout: 24 * time.Hour}
		_, err := c.wait(func(ov *windows.Overlapped) error {
			err := windows.ConnectNamedPipe(h, ov)
			if err == windows.ERROR_PIPE_CONNECTED {
				windows.SetEvent(ev) // the client came first
				return nil
			}
			return err
		})
		if err == nil {
			var pid uint32
			if windows.GetNamedPipeClientProcessId(h, &pid) == nil && isOurExe(pid) && launchedByBrowser(pid) {
				c.timeout = afIdleTimeout
				a.afServe(c, s)
			}
		}
		windows.DisconnectNamedPipe(h)
		if err != nil && err != errAfDropped && err != errAfTimeout {
			// broken instance: make a new one
			windows.CloseHandle(h)
			h = 0
			if r, _ := windows.WaitForSingleObject(s.stop, 200); r == windows.WAIT_OBJECT_0 {
				return
			}
		}
	}
}

// afServe answers requests until the client closes, goes quiet or is dropped.
func (a *app) afServe(c *afConn, s *afServer) {
	for {
		c.timeout = afIdleTimeout
		b, err := core.ReadMsg(c, core.MaxAutofillIn)
		if err != nil {
			return
		}
		req, perr := core.ParseAutofillRequest(b)
		clear(b)
		var resp core.AutofillResponse
		if perr != nil {
			resp = core.AfError(core.AfErrBad)
		} else {
			resp = a.afHandle(req, s)
		}
		c.timeout = afIOTimeout
		err = core.WriteMsg(c, resp)
		wipeResp(&resp)
		if err != nil {
			return
		}
	}
}

func wipeResp(r *core.AutofillResponse) {
	r.Password, r.TOTP, r.User = nil, nil, nil
}

// onGUI runs f on the window thread and waits for it. false: the window thread did not
// get to it in time (f then never runs) or the server is stopping.
func (a *app) onGUI(s *afServer, f func()) bool {
	var state atomic.Int32 // 0 waiting, 1 running, 2 given up
	done := make(chan struct{})
	a.mw.Synchronize(func() {
		if !state.CompareAndSwap(0, 1) {
			return
		}
		defer close(done)
		f()
	})
	t := time.NewTimer(afGUITimeout)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
	case <-s.stopCh:
	}
	if state.CompareAndSwap(0, 2) {
		return false
	}
	<-done // already running: let it finish
	return true
}

// afVault is the unlocked vault as seen by the browser connection. It is set and
// cleared on the window thread together with a.vaultPw, and read here without
// waiting for the window thread (which is blocked while a dialog is open).
var afVault atomic.Pointer[core.PwVault]

// afAllowGet is the rate limit: at most afGetsPerMin passwords per minute.
func afAllowGet() bool {
	afGetsMu.Lock()
	defer afGetsMu.Unlock()
	now := time.Now()
	keep := afGets[:0]
	for _, t := range afGets {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	afGets = keep
	if len(afGets) >= afGetsPerMin {
		return false
	}
	afGets = append(afGets, now)
	return true
}

var (
	afListsMu sync.Mutex
	afLists   []time.Time
)

// afAllowList limits look-ups to 60 a minute (a popup needs one).
func afAllowList() bool {
	afListsMu.Lock()
	defer afListsMu.Unlock()
	now := time.Now()
	keep := afLists[:0]
	for _, t := range afLists {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	afLists = keep
	if len(afLists) >= 60 {
		return false
	}
	afLists = append(afLists, now)
	return true
}

func (a *app) afHandle(req core.AutofillRequest, s *afServer) core.AutofillResponse {
	if !autofillEnabled() {
		return core.AfError(core.AfErrDisabled)
	}
	gen := afDropGen.Load()
	switch req.Op {
	case "status":
		r := core.AfStatus(true, afVault.Load() != nil, appVersion)
		if settingOn(msgSettingMail, false) {
			on := true
			r.Compose = &on // the Gmail/Outlook button may show (securemsgui_windows.go)
		}
		return r
	case "compose", "composeResult":
		return a.msgHandleCompose(req, s)
	case "show":
		if !a.onGUI(s, func() {
			a.restoreFromTray()
			a.showPage(pagePasswords)
			if a.vaultPw == nil && a.pw.unlockPw != nil && a.pw.unlockPw.Visible() {
				a.pw.unlockPw.SetFocus()
			}
		}) {
			return core.AfError(core.AfErrBusy)
		}
		return core.AutofillResponse{OK: true}
	case "list":
		if !afAllowList() {
			return core.AfError(core.AfErrBusy)
		}
		v := afVault.Load()
		if v == nil || afDropGen.Load() != gen {
			return core.AfError(core.AfErrLocked)
		}
		items := core.Lookup(v, req.URL)
		if afVault.Load() != v || afDropGen.Load() != gen {
			return core.AfError(core.AfErrLocked)
		}
		return core.AfList(items)
	case "get":
		v := afVault.Load()
		if v == nil || afDropGen.Load() != gen {
			return core.AfError(core.AfErrLocked)
		}
		// The first fill of an entry on a host is confirmed in Zzip's own window: the
		// extension's identity (its manifest key) is public and can be copied.
		busy := false
		still := func() bool { return afVault.Load() == v && afDropGen.Load() == gen && autofillEnabled() }
		user, pass, totp, added, err := core.GetApproved(v, req.ID, req.URL, func(title, host string) core.FillAnswer {
			ans, b := a.afAskFill(s, title, host, still)
			busy = b
			return ans
		})
		if added {
			a.mw.Synchronize(func() { a.afApprovalSaved(v) })
		}
		if !still() {
			return core.AfError(core.AfErrLocked)
		}
		switch {
		case busy:
			return core.AfError(core.AfErrBusy)
		case errors.Is(err, core.ErrFillDenied):
			return core.AfError(core.AfErrDenied)
		case err != nil:
			return core.AfError(core.AfErrNoMatch)
		}
		if !afAllowGet() { // counts only passwords actually given out
			return core.AfError(core.AfErrRate)
		}
		host := core.PageHost(req.URL)
		a.mw.Synchronize(func() { // not waited for: a dialog may be open
			if a.tray != nil {
				a.tray.ShowInfo(appName, Tf("Συμπληρώθηκε κωδικός για %s", host))
			}
		})
		return core.AfFill(user, pass, totp)
	}
	return core.AfError(core.AfErrBad)
}

// ---------- native messaging host (Zzip.exe started by the browser) ----------

// isNativeHostCall: the browser starts the host with its extension origin first.
func isNativeHostCall() bool {
	return len(os.Args) >= 2 && strings.HasPrefix(os.Args[1], "chrome-extension://")
}

// runNativeHost serves the browser on stdin/stdout until it closes stdin. It keeps no
// secrets: a reply from Zzip is passed on as it is and wiped.
func runNativeHost() {
	if !core.ValidOrigin(os.Args[1], allowedExtensionIDs) {
		return
	}
	in, out := os.Stdin, os.Stdout
	if in == nil || out == nil {
		return
	}
	for {
		b, err := core.ReadMsg(in, core.MaxAutofillIn)
		if err != nil {
			if err != io.EOF {
				core.WriteMsg(out, core.AfError(core.AfErrBad)) // the stream is out of step: stop
			}
			return
		}
		req, perr := core.ParseAutofillRequest(b)
		if perr != nil {
			clear(b)
			if core.WriteMsg(out, core.AfError(core.AfErrBad)) != nil {
				return
			}
			continue
		}
		reply, fatal := hostForward(req, b)
		clear(b)
		err = core.WriteFrame(out, reply)
		clear(reply)
		if err != nil || fatal {
			return
		}
	}
}

func afJSON(r core.AutofillResponse) []byte {
	b, err := json.Marshal(r)
	if err != nil {
		return []byte(`{"ok":false,"error":"bad"}`)
	}
	return b
}

// hostForward sends one request to the running Zzip and returns its reply (JSON).
// fatal: the host should exit after answering (the GUI hung).
func hostForward(req core.AutofillRequest, raw []byte) (reply []byte, fatal bool) {
	if !autofillEnabled() && req.Op != "show" {
		return afJSON(core.AfError(core.AfErrDisabled)), false
	}
	h, pid, err := hostDial()
	if err != nil {
		switch req.Op {
		case "status":
			return afJSON(core.AfStatus(false, false, appVersion)), false
		case "show":
			if errors.Is(err, errAfNotRunning) {
				// start Zzip normally (no arguments): the user unlocks there
				if exe := exePath(); exe != "" && startZzip(exe) == nil {
					return afJSON(core.AutofillResponse{OK: true}), false
				}
			}
		}
		if errors.Is(err, errAfBusyPipe) {
			return afJSON(core.AfError(core.AfErrBusy)), false
		}
		return afJSON(core.AfError(core.AfErrNotRunning)), false
	}
	if req.Op == "show" || req.Op == "get" {
		// let Zzip bring its window to the front ("get" may ask the user there)
		windows.NewLazySystemDLL("user32.dll").NewProc("AllowSetForegroundWindow").Call(uintptr(pid))
	}
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	safeGoRecover("autofill-host", func() { ch <- result{nil, errors.New("panic")} }, func() {
		f := hostPipe{h}
		if err := core.WriteFrame(f, raw); err != nil {
			ch <- result{nil, err}
			return
		}
		b, err := core.ReadMsg(f, core.MaxAutofillOut)
		ch <- result{b, err}
	})
	t := time.NewTimer(afHostTimeout)
	defer t.Stop()
	select {
	case r := <-ch:
		windows.CloseHandle(h)
		if r.err != nil {
			clear(r.b)
			return afJSON(core.AfError(core.AfErrNotRunning)), false
		}
		if !jsonObject(r.b) {
			clear(r.b)
			return afJSON(core.AfError(core.AfErrBad)), false
		}
		return r.b, false
	case <-t.C:
		return afJSON(core.AfError(core.AfErrBusy)), true // the blocked read ends with the process
	}
}

// jsonObject checks a reply without copying it (it may hold a password).
func jsonObject(b []byte) bool {
	t := bytes.TrimSpace(b)
	return len(t) >= 2 && t[0] == '{' && t[len(t)-1] == '}' && json.Valid(t)
}

// startZzip starts the normal Zzip window, outside the browser's job object if allowed
// (the browser may end the host's job when the extension disconnects).
func startZzip(exe string) error {
	const createBreakawayFromJob = 0x01000000
	cmd := exec.Command(exe, "--passwords")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createBreakawayFromJob}
	// If breakaway is refused, do not start Zzip inside the browser's job (it could
	// be killed with unsaved changes): the user opens Zzip instead.
	return cmd.Start()
}

var (
	errAfNotRunning = errors.New("not running")
	errAfBusyPipe   = errors.New("pipe busy")
	errAfImpostor   = errors.New("pipe server is not Zzip")
)

// hostDial connects to the running Zzip and checks that the pipe is really served by
// our own Zzip.exe.
func hostDial() (windows.Handle, uint32, error) {
	name, err := afPipeName(false)
	if err != nil {
		return 0, 0, err
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, 0, err
	}
	var h windows.Handle
	for i := 0; ; i++ {
		// SECURITY_IDENTIFICATION: a fake server could not act as us with our token
		h, err = windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			break
		}
		if errors.Is(err, windows.ERROR_PIPE_BUSY) && i < 30 {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return 0, 0, errAfBusyPipe
		}
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return 0, 0, errAfNotRunning
		}
		return 0, 0, err
	}
	var pid uint32
	if windows.GetNamedPipeServerProcessId(h, &pid) != nil || !isOurExe(pid) {
		windows.CloseHandle(h)
		return 0, 0, errAfImpostor
	}
	return h, pid, nil
}

// hostPipe is the client end of the pipe (synchronous I/O).
type hostPipe struct{ h windows.Handle }

func (p hostPipe) Read(b []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(p.h, b, &n, nil)
	if err == windows.ERROR_BROKEN_PIPE || (err == nil && n == 0 && len(b) > 0) {
		return int(n), io.EOF
	}
	return int(n), err
}

func (p hostPipe) Write(b []byte) (int, error) {
	var n uint32
	err := windows.WriteFile(p.h, b, &n, nil)
	return int(n), err
}
