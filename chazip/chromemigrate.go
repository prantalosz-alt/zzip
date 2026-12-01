package main

// «Κλείδωσε το Chrome μου»: the pure (cross-platform, tested) parts of moving the user's
// normal browser profile into the locked one, wiping the normal one, the URL handler
// registration plan and the session-end lock decision. See docs/chrome-design.md.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"chazip/core"
)

// chromeProfile is one profile folder of a browser's user data ("Default", "Profile 1"…).
type chromeProfile struct{ Dir, Name string }

// notMigratable: Chromium's own special profiles, never offered for migration.
func notMigratable(dir string) bool {
	return strings.EqualFold(dir, "Guest Profile") || strings.EqualFold(dir, "System Profile")
}

// validProfileDir: a plain folder name, never a path.
func validProfileDir(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\:*?"<>|`) && len(s) < 100
}

// listChromeProfiles reads the profiles from Local State (their display names), and
// falls back to the usual folder names.
func listChromeProfiles(userData string) []chromeProfile {
	var out []chromeProfile
	seen := map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(userData, "Local State")); err == nil {
		var ls struct {
			Profile struct {
				InfoCache map[string]struct {
					Name string `json:"name"`
				} `json:"info_cache"`
			} `json:"profile"`
		}
		if json.Unmarshal(b, &ls) == nil {
			for dir, p := range ls.Profile.InfoCache {
				if validProfileDir(dir) && !notMigratable(dir) && isDir(filepath.Join(userData, dir)) {
					name := p.Name
					if name == "" {
						name = dir
					}
					out = append(out, chromeProfile{dir, name})
					seen[dir] = true
				}
			}
		}
	}
	ents, _ := os.ReadDir(userData)
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() && !seen[n] && (n == "Default" || strings.HasPrefix(n, "Profile ")) && validProfileDir(n) {
			out = append(out, chromeProfile{n, n})
		}
	}
	sort.Slice(out, func(i, j int) bool { return profileOrder(out[i].Dir) < profileOrder(out[j].Dir) })
	return out
}

func profileOrder(d string) string {
	if d == "Default" {
		return ""
	}
	var n int
	if _, err := fmt.Sscanf(d, "Profile %d", &n); err == nil {
		return fmt.Sprintf("1%08d", n)
	}
	return "2" + d
}

// profileCounts: what a profile holds. -1 = could not be counted.
type profileCounts struct {
	Bookmarks    int               `json:"bookmarks"`
	History      int               `json:"history"`
	Passwords    int               `json:"passwords"`
	PasswordsV20 int               `json:"passwords_v20"` // App-Bound: unreadable in the locked profile
	Cookies      int               `json:"cookies"`
	CookiesV20   int               `json:"cookies_v20"`
	Autofill     int               `json:"autofill"`
	Digests      map[string]string `json:"-"` // SHA-256 of the key files (verification only)
}

// files whose exact bytes must survive the move (compared by SHA-256)
var chromeKeyFiles = []string{"Bookmarks", "History", "Login Data", "Login Data For Account", "Cookies",
	"Network/Cookies", "Web Data", "Preferences", "Secure Preferences"}

// countBookmarks counts the links (url nodes) in a Bookmarks JSON file.
func countBookmarks(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var doc struct {
		Roots map[string]json.RawMessage `json:"roots"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return 0, err
	}
	type node struct {
		Type     string `json:"type"`
		Children []node `json:"children"`
	}
	var count func(n node) int
	count = func(n node) int {
		c := 0
		if n.Type == "url" {
			c++
		}
		for _, ch := range n.Children {
			c += count(ch)
		}
		return c
	}
	total := 0
	for _, raw := range doc.Roots {
		var n node
		if json.Unmarshal(raw, &n) == nil { // "sync_transaction_version" etc. are not nodes
			total += count(n)
		}
	}
	return total, nil
}

func chromeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// countProfile scans a profile read-only. Missing files count as 0, unreadable as -1.
func countProfile(dir string) profileCounts {
	c := profileCounts{Digests: map[string]string{}}
	exists := func(rel string) bool {
		st, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(rel)))
		return err == nil && st.Mode().IsRegular()
	}
	num := func(n int, err error) int {
		if err != nil {
			return -1
		}
		return n
	}
	if exists("Bookmarks") {
		c.Bookmarks = num(countBookmarks(filepath.Join(dir, "Bookmarks")))
	}
	if exists("History") {
		c.History = num(sqliteCount(filepath.Join(dir, "History"), "urls"))
	}
	for _, f := range []string{"Login Data", "Login Data For Account"} {
		if !exists(f) || c.Passwords < 0 {
			continue
		}
		m, err := sqlitePrefixes(filepath.Join(dir, f), "logins", "password_value")
		if err != nil {
			c.Passwords, c.PasswordsV20 = -1, -1
			continue
		}
		for _, n := range m {
			c.Passwords += n
		}
		c.PasswordsV20 += m["v20"]
	}
	for _, f := range []string{"Network/Cookies", "Cookies"} {
		if !exists(f) {
			continue
		}
		m, err := sqlitePrefixes(filepath.Join(dir, filepath.FromSlash(f)), "cookies", "encrypted_value")
		if err != nil {
			c.Cookies, c.CookiesV20 = -1, -1
		} else {
			for _, n := range m {
				c.Cookies += n
			}
			c.CookiesV20 = m["v20"]
		}
		break // Network/Cookies is the live one in current builds
	}
	if exists("Web Data") {
		c.Autofill = num(sqliteCount(filepath.Join(dir, "Web Data"), "autofill"))
	}
	for _, f := range chromeKeyFiles {
		if exists(f) {
			if h, err := chromeFileSHA256(filepath.Join(dir, filepath.FromSlash(f))); err == nil {
				c.Digests[f] = h
			}
		}
	}
	return c
}

// verifyCounts compares the scan of the normal profile with the scan of the copy that
// came back out of the encrypted archive. Nothing may be missing or unreadable.
func verifyCounts(src, got profileCounts) []string {
	var bad []string
	cmp := func(what string, a, b int) {
		if a != b {
			bad = append(bad, Tf("%s: %d αντί για %d", what, b, a))
		}
	}
	cmp(T("σελιδοδείκτες"), src.Bookmarks, got.Bookmarks)
	cmp(T("ιστορικό"), src.History, got.History)
	cmp(T("κωδικοί"), src.Passwords, got.Passwords)
	cmp("cookies", src.Cookies, got.Cookies)
	cmp(T("αυτόματη συμπλήρωση"), src.Autofill, got.Autofill)
	for _, f := range chromeKeyFiles {
		if h, ok := src.Digests[f]; ok && got.Digests[f] != h {
			bad = append(bad, Tf("%s: διαφορετικό περιεχόμενο", f))
		}
	}
	return bad
}

// pruneLocalState keeps only the chosen profiles in Local State's profile list. Everything
// else (the os_crypt keys, big numbers such as 9007199254740993) is kept as raw JSON, so
// it comes out with the same value, never through float64.
func pruneLocalState(b []byte, keep []string) ([]byte, error) {
	var m map[string]json.RawMessage
	var err error
	if err = json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New(T("το Local State δεν είναι αντικείμενο JSON"))
	}
	in := map[string]bool{}
	for _, k := range keep {
		in[k] = true
	}
	var prof map[string]json.RawMessage
	if raw, ok := m["profile"]; ok && len(keep) > 0 && json.Unmarshal(raw, &prof) == nil && prof != nil {
		if raw, ok := prof["info_cache"]; ok {
			var ic map[string]json.RawMessage
			if json.Unmarshal(raw, &ic) == nil && ic != nil {
				for k := range ic {
					if !in[k] {
						delete(ic, k)
					}
				}
				if prof["info_cache"], err = rawJSON(ic); err != nil {
					return nil, err
				}
			}
		}
		for _, list := range []string{"profiles_order", "last_active_profiles"} {
			var arr []json.RawMessage
			if raw, ok := prof[list]; ok && json.Unmarshal(raw, &arr) == nil {
				out := []json.RawMessage{}
				for _, v := range arr {
					var s string
					if json.Unmarshal(v, &s) == nil && in[s] {
						out = append(out, v)
					}
				}
				if prof[list], err = rawJSON(out); err != nil {
					return nil, err
				}
			}
		}
		var lu string
		if raw, ok := prof["last_used"]; !ok || json.Unmarshal(raw, &lu) != nil || !in[lu] {
			if prof["last_used"], err = rawJSON(keep[0]); err != nil {
				return nil, err
			}
		}
		if m["profile"], err = rawJSON(prof); err != nil {
			return nil, err
		}
	}
	return rawJSON(m)
}

// rawJSON marshals without HTML escaping, so untouched raw values keep their exact text.
func rawJSON(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// linkOrJunction: never follow these anywhere in a profile tree.
func linkOrJunction(m fs.FileMode) bool { return m&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

// copyUserData copies Local State and the chosen profile folders of a browser's user data
// into dst (a new folder), skipping caches and lock files (chromeExclude) and any link.
func copyUserData(src, dst string, profiles []string) (files int, bytes int64, err error) {
	if _, err := os.Lstat(dst); err == nil {
		return 0, 0, errors.New(Tf("υπάρχει ήδη: %s", dst))
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return 0, 0, err
	}
	ls, err := os.ReadFile(filepath.Join(src, "Local State"))
	if err != nil {
		return 0, 0, fmt.Errorf(T("δεν διαβάζεται το Local State (εκεί είναι το κλειδί των κωδικών): %w"), err)
	}
	if ls, err = pruneLocalState(ls, profiles); err != nil {
		return 0, 0, fmt.Errorf("Local State: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "Local State"), ls, 0o600); err != nil {
		return 0, 0, err
	}
	files++
	for _, p := range profiles {
		if !validProfileDir(p) || notMigratable(p) {
			return files, bytes, errors.New(Tf("άκυρο προφίλ %q", p))
		}
		root := filepath.Join(src, p)
		if st, err := os.Lstat(root); err != nil || !st.IsDir() || linkOrJunction(st.Mode()) {
			return files, bytes, errors.New(Tf("δεν βρέθηκε το προφίλ %s", p))
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(src, path)
			name := filepath.ToSlash(rel)
			if linkOrJunction(d.Type()) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if path != root && chromeExclude(name, d.IsDir()) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			out := filepath.Join(dst, rel)
			if d.IsDir() {
				return os.MkdirAll(out, 0o700)
			}
			if !d.Type().IsRegular() {
				return nil
			}
			n, err := copyFileTimes(path, out)
			files++
			bytes += n
			return err
		})
		if err != nil {
			return files, bytes, err
		}
	}
	return files, bytes, nil
}

func copyFileTimes(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return 0, err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		os.Chtimes(dst, st.ModTime(), st.ModTime())
	}
	return n, err
}

// What is wiped from a NORMAL profile once its copy in Zzip is verified. Relative to the
// profile folder. The folder itself (and the user data's Local State) stays, so the
// browser still starts, with an empty profile.
var chromeWipeFiles = func() []string {
	db := []string{"History", "Login Data", "Login Data For Account", "Cookies", "Network/Cookies", "Web Data",
		"Account Web Data", "Top Sites", "Favicons", "Shortcuts", "Network Action Predictor", "Extension Cookies",
		"Network/Trust Tokens", "Network/Reporting and NEL", "DIPS", "Media History", "Affiliation Database",
		"heavy_ad_intervention_opt_out.db", "History Provider Cache"}
	var out []string
	for _, f := range db {
		out = append(out, f, f+"-journal", f+"-wal", f+"-shm")
	}
	return append(out, "Bookmarks", "Bookmarks.bak", "Bookmarks.msbak", "Visited Links", "Current Session", "Current Tabs",
		"Last Session", "Last Tabs", "Network/Network Persistent State", "Network/TransportSecurity",
		"Preferences", "Secure Preferences", "Login Data For Account.bak")
}()

var chromeWipeDirs = []string{"Sessions", "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
	"Extensions", "Local Extension Settings", "Sync Extension Settings", "Managed Extension Settings",
	"Extension State", "Extension Rules", "Extension Scripts", "IndexedDB", "Local Storage", "Session Storage",
	"Service Worker", "File System", "WebStorage", "Storage", "databases", "shared_proto_db", "Sync Data",
	"Platform Notifications", "Download Service", "blob_storage", "Collections", "Web Applications"}

// wipeItem: one entry of the wipe list that exists in the profile.
type wipeItem struct {
	Rel     string
	Dir     bool
	Files   []string           // every regular file to shred (for a folder: all inside it)
	Targets []core.ShredTarget // the same files, identified as they were found (Root: the profile)
	Bytes   int64
}

// insideNoLinks reports whether p is strictly inside root and no component on the way
// (root included) is a symbolic link or junction.
func insideNoLinks(root, p string) bool {
	root, p = filepath.Clean(root), filepath.Clean(p)
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	cur := root
	if st, err := os.Lstat(cur); err != nil || !st.IsDir() || linkOrJunction(st.Mode()) {
		return false
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil || linkOrJunction(st.Mode()) {
			return false
		}
	}
	return true
}

// chromeWipeTargets resolves the full wipe list (after a verified move) inside one
// profile folder. Entries that do not exist, point outside, or pass through a link or
// junction are left out (and never touched).
func chromeWipeTargets(profile string) []wipeItem {
	return wipeTargetsIn(profile, chromeWipeFiles, chromeWipeDirs)
}

// wipeTargetsIn resolves relative files and folders (slash-separated) inside profile,
// link-safe: nothing outside it is ever listed, and links inside are never followed.
func wipeTargetsIn(profile string, files, dirs []string) []wipeItem {
	var out []wipeItem
	// each file is identified as it is found, against the profile's real path (taken
	// once): a profile reached through a junction higher up (C:\Users\X or AppData moved
	// to another disk) is fine, a folder inside it swapped for a link later is not
	sr := core.NewShredRoot(profile)
	add := func(rel string, dir bool) {
		p := filepath.Join(profile, filepath.FromSlash(rel))
		if !insideNoLinks(profile, p) {
			return
		}
		st, err := os.Lstat(p)
		if err != nil || st.IsDir() != dir {
			return
		}
		it := wipeItem{Rel: rel, Dir: dir}
		if !dir {
			if !st.Mode().IsRegular() {
				return
			}
			it.Files, it.Targets, it.Bytes = []string{p}, []core.ShredTarget{sr.Record(p)}, st.Size()
		} else {
			filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if linkOrJunction(d.Type()) {
					if d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if d.Type().IsRegular() {
					if fi, err := d.Info(); err == nil {
						it.Bytes += fi.Size()
					}
					it.Files = append(it.Files, q)
					it.Targets = append(it.Targets, sr.Record(q))
				}
				return nil
			})
		}
		out = append(out, it)
	}
	for _, f := range files {
		add(f, false)
	}
	for _, d := range dirs {
		add(d, true)
	}
	return out
}

// normalProfileDirs: the profile folders of a normal user data folder that are safe to
// work in (real folders, not links or junctions to somewhere else).
func normalProfileDirs(ud string) []string {
	var out []string
	ents, _ := os.ReadDir(ud)
	for _, e := range ents {
		n := e.Name()
		if !validProfileDir(n) || !(n == "Default" || strings.HasPrefix(n, "Profile ") || n == "Guest Profile") {
			continue
		}
		if p := filepath.Join(ud, n); insideNoLinks(ud, p) && isDir(p) {
			out = append(out, p)
		}
	}
	return out
}

// isPasswordCSV: the file names browsers give a password export ("Chrome Passwords.csv",
// "Microsoft Edge Passwords.csv", "Brave Passwords (1).csv", localized «Κωδικοί…»).
func isPasswordCSV(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".csv") && (strings.Contains(n, "password") || strings.Contains(n, csvPasswordWord))
}

// newPasswordCSVs: password exports in dirs written at or after since (top level only,
// regular files only).
func newPasswordCSVs(dirs []string, since time.Time) []string {
	var out []string
	for _, d := range dirs {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if !e.Type().IsRegular() || !isPasswordCSV(e.Name()) {
				continue
			}
			if fi, err := e.Info(); err == nil && !fi.ModTime().Before(since) {
				out = append(out, filepath.Join(d, e.Name()))
			}
		}
	}
	sort.Strings(out)
	return out
}

// cloudRootOf: the synced folder (OneDrive, Google Drive, Dropbox…) path is in, or "".
func cloudRootOf(path string, roots []string) string {
	p := strings.ToLower(filepath.Clean(path))
	for _, r := range roots {
		if r == "" {
			continue
		}
		rr := strings.ToLower(filepath.Clean(r))
		if strings.HasPrefix(p, rr+string(filepath.Separator)) {
			return r
		}
	}
	return ""
}

// chromeMigration is the record of a VERIFIED move (vault folder, migrated.json): the
// wipe of the normal profile is offered only with it. Counts only, never URLs or names.
type chromeMigration struct {
	Browser  string                   `json:"browser"`
	Profiles []string                 `json:"profiles"`
	When     time.Time                `json:"when"`
	Counts   map[string]profileCounts `json:"counts"`
	CSVDone  bool                     `json:"csv_done"`            // the user said the App-Bound passwords went in by CSV
	CSVPaths []string                 `json:"csv_paths,omitempty"` // the export found/picked, shredded after the import
}

func (m chromeMigration) v20Passwords() int {
	n := 0
	for _, c := range m.Counts {
		if c.PasswordsV20 > 0 {
			n += c.PasswordsV20
		}
	}
	return n
}

func (v chromeVault) migrationFile() string { return filepath.Join(v.dir, "migrated.json") }

func (v chromeVault) migration() (chromeMigration, bool) {
	var m chromeMigration
	b, err := os.ReadFile(v.migrationFile())
	if err != nil || json.Unmarshal(b, &m) != nil || len(m.Profiles) == 0 {
		return m, false
	}
	known := false
	for _, id := range []string{"chrome", "edge", "brave"} {
		known = known || m.Browser == id
	}
	if !known {
		return m, false
	}
	for _, p := range m.Profiles {
		if !validProfileDir(p) {
			return m, false
		}
	}
	return m, true
}

func (v chromeVault) saveMigration(m chromeMigration) error {
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	tmp := v.migrationFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.migrationFile())
}

// ---- links: «Άνοιγμα συνδέσμων στο κλειδωμένο Chrome» ----

// chromeURLArg accepts only what a browser should get from Windows: an http(s) URL or an
// existing local .htm/.html file (turned into a file:/// URL). Anything else (other
// schemes, switches such as "--load-extension", control characters) is refused.
func chromeURLArg(s string, exists func(string) bool) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 16384 || strings.ContainsAny(s, "\x00\r\n\t") {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	if u, err := url.Parse(s); err == nil && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
		if u.Host == "" || u.User != nil && strings.ContainsAny(u.User.String(), " ") {
			return "", false
		}
		return u.String(), true
	}
	p := s
	if u, err := url.Parse(s); err == nil && strings.EqualFold(u.Scheme, "file") {
		p = strings.TrimPrefix(u.Path, "/")
	}
	winAbs := len(p) >= 3 && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z') && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
	ext := strings.ToLower(p[strings.LastIndexAny(p, `.\/`)+1:])
	if !winAbs || strings.Contains(p, "..") || (ext != "htm" && ext != "html") || exists == nil || !exists(p) {
		return "", false
	}
	return (&url.URL{Scheme: "file", Path: "/" + strings.ReplaceAll(p, `\`, "/")}).String(), true
}

// chromeArgs: never keep running in the background after the last window closes (Zzip
// re-locks only when the browser has really exited). URLs go after "--", so no URL can
// ever be read as a browser switch.
func chromeArgs(live string, urls []string) []string {
	args := []string{"--user-data-dir=" + live, "--no-first-run", "--no-default-browser-check",
		"--disable-background-mode", "--no-service-autorun"}
	if len(urls) > 0 {
		args = append(append(args, "--"), urls...)
	}
	return args
}

const chromeURLRequest = "::chrome-url:" // inbox message: id + "\t" + url

// chromeURLMessage is what a second Zzip passes to the running one through the inbox.
// Control characters (\r, \n, \t, the C1 ones…) are stripped from both parts: a link
// from outside could otherwise end the message early and add one of its own.
func chromeURLMessage(id, u string) string {
	return chromeURLRequest + stripControl(id) + "\t" + stripControl(u)
}

func parseChromeURLMessage(s string) (id, u string, ok bool) {
	if !strings.HasPrefix(s, chromeURLRequest) {
		return "", "", false
	}
	id, u, ok = strings.Cut(strings.TrimPrefix(s, chromeURLRequest), "\t")
	id, u = stripControl(id), stripControl(u)
	return id, u, ok && id != "" && u != ""
}

// stripControl drops every control character (C0, DEL, C1) and invalid UTF-8.
func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
}

// csvPasswordWord is matched against a file name on disk ("κωδικοί.csv"), never shown.
const csvPasswordWord = "κωδικ"

// regValue: one string value under HKEY_CURRENT_USER.
type regValue struct{ Key, Name, Value string }

// chromeHandlerNames: the ProgID, the StartMenuInternet client key and the
// RegisteredApplications value name for one browser ("chrome" → ZzipChromeURL…).
func chromeHandlerNames(id, name string) (progID, client, regApp string) {
	t := strings.ToUpper(id[:1]) + id[1:]
	return "Zzip" + t + "URL", `Software\Clients\StartMenuInternet\Zzip` + t, "Zzip " + name + lockedSuffix
}

// urlHandlerPlan: every registry value «Άνοιγμα συνδέσμων στο κλειδωμένο …» writes. All
// user-level (HKCU): no administrator, nothing for other users. Windows then lists the
// locked browser in Settings → Default apps, where only the user can pick it.
func urlHandlerPlan(id, name, exe, icon string) []regValue {
	progID, client, regApp := chromeHandlerNames(id, name)
	title := lockedName(name)
	cls := `Software\Classes\` + progID
	open := chromeURLCommand(exe, id) // the link after --single-argument: one URL, never switches
	return []regValue{
		{cls, "", Tf("%s: σύνδεσμος", title)},
		{cls, "FriendlyTypeName", Tf("%s: σύνδεσμος", title)},
		{cls + `\DefaultIcon`, "", icon + ",0"},
		{cls + `\shell\open\command`, "", open},
		{cls + `\Application`, "ApplicationName", title},
		{cls + `\Application`, "ApplicationIcon", icon + ",0"},
		{client, "", title},
		{client + `\DefaultIcon`, "", icon + ",0"},
		{client + `\shell\open\command`, "", `"` + exe + `" --chrome ` + id},
		{client + `\Capabilities`, "ApplicationName", title},
		{client + `\Capabilities`, "ApplicationDescription", Tf("Το %s με προφίλ κλειδωμένο από το Zzip: ζητά κωδικό πριν ανοίξει.", name)},
		{client + `\Capabilities`, "ApplicationIcon", icon + ",0"},
		{client + `\Capabilities\URLAssociations`, "http", progID},
		{client + `\Capabilities\URLAssociations`, "https", progID},
		{client + `\Capabilities\FileAssociations`, ".htm", progID},
		{client + `\Capabilities\FileAssociations`, ".html", progID},
		{client + `\Capabilities\StartMenu`, "StartMenuInternet", strings.TrimPrefix(client, `Software\Clients\StartMenuInternet\`)},
		{`Software\RegisteredApplications`, regApp, client + `\Capabilities`},
	}
}

// urlHandlerUndo: the key trees to delete and the RegisteredApplications value to remove.
func urlHandlerUndo(id, name string) (trees []string, regApp string) {
	progID, client, regApp := chromeHandlerNames(id, name)
	return []string{`Software\Classes\` + progID, client}, regApp
}

// ---- lock on session end ----

type chromeLockAction int

const (
	lockWait      chromeLockAction = iota // let the browser close
	lockSendClose                         // WM_CLOSE to the top-level windows of OUR browser processes
	lockTerminate                         // end OUR browser processes (job object + PID tree)
	lockRelock                            // encrypt the profile again and wipe the plaintext
)

const (
	chromeGrace    = 5 * time.Second // after the first WM_CLOSE
	chromeGrace2   = 3 * time.Second // after the second (e.g. a «Leave site?» question)
	chromeKillWait = 3 * time.Second // for terminated processes to release their files
)

// chromeLockStep decides the next step of chromeLockNow. force (Panic): terminate at once.
// Otherwise ask politely twice, then terminate: the session has ended and a plaintext
// profile must not stay behind. terminatedAt < 0 means not terminated yet.
func chromeLockStep(force, alive bool, elapsed time.Duration, closes int, terminatedAt time.Duration) chromeLockAction {
	switch {
	case !alive:
		return lockRelock
	case terminatedAt >= 0:
		if elapsed-terminatedAt < chromeKillWait {
			return lockWait
		}
		return lockRelock // try anyway; a file still held makes the lock fail and say so
	case force:
		return lockTerminate
	case closes == 0:
		return lockSendClose
	case closes == 1 && elapsed < chromeGrace:
		return lockWait
	case closes == 1:
		return lockSendClose
	case elapsed < chromeGrace+chromeGrace2:
		return lockWait
	}
	return lockTerminate
}

// procEntry: one running process (from a Toolhelp snapshot).
type procEntry struct {
	PID, PPID uint32
	Exe       string // base name
	Created   int64  // creation time (100 ns units), 0 if unknown
}

// chromeTree: the processes of OUR browser instance: those in our job object plus every
// descendant of the process we started (or of a job member), matched by parent PID and
// created after its parent (a recycled PID never counts), with the browser's exe name.
// Any other Chrome on the PC, even the same exe, is never in this list.
func chromeTree(procs []procEntry, rootPID uint32, rootCreated int64, inJob map[uint32]bool, exe string) []uint32 {
	byPID := map[uint32]procEntry{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	ours := map[uint32]bool{}
	for pid := range inJob {
		if _, ok := byPID[pid]; ok {
			ours[pid] = true
		}
	}
	if r, ok := byPID[rootPID]; ok && (rootCreated == 0 || r.Created == rootCreated) {
		ours[rootPID] = true
	}
	for changed := true; changed; {
		changed = false
		for _, p := range procs {
			if ours[p.PID] || !ours[p.PPID] || !strings.EqualFold(p.Exe, exe) {
				continue
			}
			if parent := byPID[p.PPID]; p.Created != 0 && parent.Created != 0 && p.Created < parent.Created {
				continue
			}
			ours[p.PID] = true
			changed = true
		}
	}
	out := make([]uint32, 0, len(ours))
	for pid := range ours {
		out = append(out, pid)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// shredTally sorts what core.ShredTargets did with a list: overwritten in place, only
// deleted (cloud/OneDrive, compressed or hard-linked files: the data was not written
// over, see ShredInfo.Overwritten), left alone because a folder on the way changed, open
// in another program, or failed otherwise. Each list holds "name: reason" lines.
type shredTally struct {
	Overwritten, Gone    int
	DeletedOnly, Swapped []string
	Busy, Failed         []string
}

// tallyShred: busy tells a file held open by another program.
func tallyShred(outs []core.ShredOutcome, busy func(error) bool) shredTally {
	var t shredTally
	for _, o := range outs {
		name := filepath.Base(o.Path)
		switch {
		case o.Err == nil && o.Overwritten:
			t.Overwritten++
			t.Gone++
		case o.Err == nil:
			t.Gone++
			why := o.Reason
			if why == "" {
				why = T("διαγράφηκε χωρίς αντικατάσταση")
			}
			t.DeletedOnly = append(t.DeletedOnly, name+": "+why)
		case errors.Is(o.Err, core.ErrShredSwapped):
			t.Swapped = append(t.Swapped, name)
		case busy != nil && busy(o.Err):
			t.Busy = append(t.Busy, name)
		case errors.Is(o.Err, core.ErrShredNoIdentity):
			t.Failed = append(t.Failed, name+": "+errText(core.ErrShredNoIdentity))
		case errors.Is(o.Err, core.ErrShredNameKept):
			t.Failed = append(t.Failed, name+": "+errText(core.ErrShredNameKept))
		default:
			t.Failed = append(t.Failed, name+": "+errText(o.Err))
		}
	}
	return t
}

// failed: something was not destroyed.
func (t shredTally) failed() bool { return len(t.Swapped)+len(t.Busy)+len(t.Failed) > 0 }

// message: what happened, in Greek; what says what the files are ("αρχεία",
// "αρχεία CSV με κωδικούς"). Only files overwritten in place are called «οριστικά».
func (t shredTally) message(what string) string {
	var b strings.Builder
	list := func(head string, l []string) {
		if len(l) == 0 {
			return
		}
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		n := min(len(l), 6)
		fmt.Fprintf(&b, "%s (%d):\n%s", head, len(l), strings.Join(l[:n], "\n"))
		if len(l) > n {
			b.WriteString(Tf("\n… και άλλα %d", len(l)-n))
		}
	}
	if t.Overwritten > 0 || (len(t.DeletedOnly) == 0 && !t.failed()) {
		b.WriteString(Tf("Σβήστηκαν οριστικά %d %s (γράφτηκαν από πάνω πριν σβηστούν).", t.Overwritten, what))
	}
	list(T("Μόνο διαγράφηκαν, χωρίς να γραφτούν από πάνω (αρχεία cloud/OneDrive, συμπιεσμένα ή με κι άλλα ονόματα): τα δεδομένα τους ίσως μένουν στον δίσκο ή στο cloud"), t.DeletedOnly)
	list(T("Δεν πειράχτηκαν, γιατί ένας φάκελος στη διαδρομή τους άλλαξε μετά τον έλεγχο (έγινε σύνδεσμος ή junction)"), t.Swapped)
	list(T("Δεν σβήστηκαν, γιατί είναι ανοιχτά σε άλλο πρόγραμμα"), t.Busy)
	list(T("Δεν σβήστηκαν"), t.Failed)
	return b.String()
}
