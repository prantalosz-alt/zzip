package main

// Reading Windows shortcuts (.lnk, [MS-SHLLINK]) to find the user's own browser
// shortcuts, and planning their replacement by «<browser> (κλειδωμένο)». Only the parts
// we need: target path (LinkInfo, environment block or relative path) and arguments.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// msgNotLnk: the text of errNotLnk. Internal — it says that a file is not a .lnk, which
// only the code reads; nothing shows it to a user, so it is not in the catalogue.
const msgNotLnk = "δεν είναι συντόμευση"

var errNotLnk = errors.New(msgNotLnk)

type lnkInfo struct {
	Target, Args, WorkDir, Icon, RelPath string
}

const (
	lnkHasIDList   = 0x1
	lnkHasLinkInfo = 0x2
	lnkHasName     = 0x4
	lnkHasRelPath  = 0x8
	lnkHasWorkDir  = 0x10
	lnkHasArgs     = 0x20
	lnkHasIcon     = 0x40
	lnkIsUnicode   = 0x80
)

var lnkCLSID = []byte{0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}

func cString(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(b) // browser paths are ASCII; other code pages are not decoded
}

func utf16String(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// parseLnk reads a shell link.
func parseLnk(b []byte) (lnkInfo, error) {
	var li lnkInfo
	if len(b) < 0x4C || binary.LittleEndian.Uint32(b) != 0x4C || string(b[4:20]) != string(lnkCLSID) {
		return li, errNotLnk
	}
	flags := binary.LittleEndian.Uint32(b[0x14:])
	off := 0x4C
	need := func(n int) bool { return off >= 0 && n >= 0 && off+n <= len(b) }
	if flags&lnkHasIDList != 0 {
		if !need(2) {
			return li, errNotLnk
		}
		off += 2 + int(binary.LittleEndian.Uint16(b[off:]))
	}
	if flags&lnkHasLinkInfo != 0 {
		if !need(4) {
			return li, errNotLnk
		}
		size := int(binary.LittleEndian.Uint32(b[off:]))
		if size < 0x1C || !need(size) {
			return li, errNotLnk
		}
		inf := b[off : off+size]
		hdr := int(binary.LittleEndian.Uint32(inf[4:]))
		liFlags := binary.LittleEndian.Uint32(inf[8:])
		at := func(o int) (string, bool) {
			if o <= 0 || o >= len(inf) {
				return "", false
			}
			return cString(inf[o:]), true
		}
		if liFlags&1 != 0 { // VolumeIDAndLocalBasePath
			base, _ := at(int(binary.LittleEndian.Uint32(inf[0x10:])))
			suffix, _ := at(int(binary.LittleEndian.Uint32(inf[0x18:])))
			if hdr >= 0x24 && len(inf) >= 0x24 {
				if o := int(binary.LittleEndian.Uint32(inf[0x1C:])); o > 0 && o < len(inf) {
					base = utf16String(inf[o:])
				}
				if o := int(binary.LittleEndian.Uint32(inf[0x20:])); o > 0 && o < len(inf) {
					suffix = utf16String(inf[o:])
				}
			}
			li.Target = base + suffix
		}
		off += size
	}
	str := func() (string, error) {
		if !need(2) {
			return "", errNotLnk
		}
		n := int(binary.LittleEndian.Uint16(b[off:]))
		off += 2
		if flags&lnkIsUnicode != 0 {
			if !need(2 * n) {
				return "", errNotLnk
			}
			s := utf16String(append(append([]byte{}, b[off:off+2*n]...), 0, 0))
			off += 2 * n
			return s, nil
		}
		if !need(n) {
			return "", errNotLnk
		}
		s := string(b[off : off+n])
		off += n
		return s, nil
	}
	var err error
	for _, f := range []struct {
		bit uint32
		dst *string
	}{{lnkHasName, nil}, {lnkHasRelPath, &li.RelPath}, {lnkHasWorkDir, &li.WorkDir}, {lnkHasArgs, &li.Args}, {lnkHasIcon, &li.Icon}} {
		if flags&f.bit == 0 {
			continue
		}
		s, e := str()
		if e != nil {
			err = e
			break
		}
		if f.dst != nil {
			*f.dst = s
		}
	}
	if err != nil {
		return li, err
	}
	// ExtraData: EnvironmentVariableDataBlock (target with %VARS%), when there is no LinkInfo
	for li.Target == "" && need(8) {
		size := int(binary.LittleEndian.Uint32(b[off:]))
		if size < 8 || !need(size) {
			break
		}
		if binary.LittleEndian.Uint32(b[off+4:]) == 0xA0000001 && size >= 0x314 {
			li.Target = utf16String(b[off+8+260 : off+0x314])
			if li.Target == "" {
				li.Target = cString(b[off+8 : off+8+260])
			}
		}
		off += size
	}
	return li, nil
}

// winBase is the file name of a Windows path (on any OS, for tests).
func winBase(p string) string { return p[strings.LastIndexAny(p, `\/`)+1:] }

// isBrowserShortcut: a plain shortcut to the browser's exe. Shortcuts of installed web
// apps (--app-id, --app=) and of special modes are not ours to replace.
func isBrowserShortcut(li lnkInfo, exe string) bool {
	t := li.Target
	if t == "" {
		t = li.RelPath
	}
	if !strings.EqualFold(winBase(t), exe) {
		return false
	}
	a := strings.ToLower(li.Args)
	for _, s := range []string{"--app", "--incognito", "--inprivate", "--guest", "--kiosk", "--user-data-dir"} {
		if strings.Contains(a, s) {
			return false
		}
	}
	return true
}

// shortcutPlan: where the replacement goes. A taskbar pin is rewritten in place (same
// file, so the pin stays); elsewhere the link is renamed «<browser> (κλειδωμένο)».
type shortcutPlan struct {
	Path    string // the user's shortcut
	NewPath string // ours
	InPlace bool
}

// lockedSuffix marks our replacement of a browser shortcut. It is part of a file name on
// disk and of the registered-application name in the registry (chromemigrate.go builds
// the same text), so it must stay the same in every language and is never translated:
// where it appears inside a sentence, lockedName gives it to Tf as an argument.
const lockedSuffix = " (κλειδωμένο)"

// lockedName is how the locked browser is named to the user: «Chrome (κλειδωμένο)».
func lockedName(browserName string) string { return browserName + lockedSuffix }

func planShortcut(path string, taskbar bool, browserName string) shortcutPlan {
	if taskbar {
		return shortcutPlan{Path: path, NewPath: path, InPlace: true}
	}
	return shortcutPlan{Path: path, NewPath: filepath.Join(filepath.Dir(path), lockedName(browserName)+".lnk")}
}

// shortcutBackup: one replaced shortcut (vault folder, shortcuts\manifest.json).
type shortcutBackup struct {
	Orig, Backup, New string
}

// The manifest of replaced shortcuts is sealed with an HMAC (key: random, kept with
// DPAPI for this Windows user), so a manifest written by someone else is refused.
type sealedShortcuts struct {
	Entries []shortcutBackup `json:"entries"`
	MAC     string           `json:"mac"`
}

// msgShortcutsMAC is the text of errShortcutsMAC, which is shown to the user (the
// «Επαναφορά» of the shortcuts refuses a manifest that is not ours). A package-level
// error cannot call T, so the Greek is the error's text and its catalogue entry, and
// errText translates it where it is shown.
const msgShortcutsMAC = "ο κατάλογος των συντομεύσεων δεν είναι γραμμένος από το Zzip: δεν τον χρησιμοποιώ"

var errShortcutsMAC = errors.New(msgShortcutsMAC)

func shortcutsMAC(key []byte, entries []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("zzip-shortcuts-v1\n"))
	h.Write(entries)
	return hex.EncodeToString(h.Sum(nil))
}

func sealShortcuts(key []byte, l []shortcutBackup) ([]byte, error) {
	if len(key) < 32 {
		return nil, errShortcutsMAC
	}
	if l == nil {
		l = []shortcutBackup{}
	}
	e, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(struct {
		Entries json.RawMessage `json:"entries"`
		MAC     string          `json:"mac"`
	}{e, shortcutsMAC(key, e)}, "", " ")
}

func openShortcuts(key, b []byte) ([]shortcutBackup, error) {
	var raw struct {
		Entries json.RawMessage `json:"entries"`
		MAC     string          `json:"mac"`
	}
	if len(key) < 32 || json.Unmarshal(b, &raw) != nil {
		return nil, errShortcutsMAC
	}
	// the MAC is over the exact bytes stored (re-marshalled the same way when sealing)
	var l []shortcutBackup
	if json.Unmarshal(raw.Entries, &l) != nil {
		return nil, errShortcutsMAC
	}
	canon, _ := json.Marshal(l)
	if l == nil {
		canon = []byte("[]")
	}
	if !hmac.Equal([]byte(raw.MAC), []byte(shortcutsMAC(key, canon))) {
		return nil, errShortcutsMAC
	}
	return l, nil
}

// shortcutRoot: a user-level folder where Zzip may replace (and restore) shortcuts.
type shortcutRoot struct {
	Dir           string
	Deep, Taskbar bool // Deep: subfolders too (Start menu)
}

// shortcutPathAllowed: p is a .lnk directly in one of the roots (or, for a Deep root,
// in a subfolder), reached without links or junctions. Restore writes ONLY there.
func shortcutPathAllowed(p string, roots []shortcutRoot) bool {
	p = filepath.Clean(p)
	if !strings.EqualFold(filepath.Ext(p), ".lnk") || strings.ContainsAny(filepath.Base(p), "\x00") {
		return false
	}
	parent := filepath.Dir(p)
	for _, r := range roots {
		if r.Dir == "" {
			continue
		}
		root := filepath.Clean(r.Dir)
		if strings.EqualFold(parent, root) {
			if st, err := lstatDir(root); err == nil && st {
				return true
			}
			continue
		}
		if r.Deep && insideNoLinks(root, parent) && isDir(parent) {
			return true
		}
	}
	return false
}

func lstatDir(p string) (bool, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return false, err
	}
	return st.IsDir() && !linkOrJunction(st.Mode()), nil
}
