package core

// Browser autofill: which saved logins belong to the page in the browser, and the small
// protocol spoken between the browser extension, the native host (Zzip.exe started by
// the browser) and the running Zzip.
//
// Matching rule (kept deliberately strict, a wrong match hands a password to another site):
//   - the page must be https: (http: only for localhost / 127.0.0.1); anything else
//     (file:, data:, javascript:, chrome: …) matches nothing;
//   - the entry's address goes through SafeURL; entries without an address never match;
//   - scheme, host AND port must match (default ports 443/80); the only exception is an
//     http:// entry without a port on the https:// page (port 443) of the same host.
//     localhost and IPs therefore never match across ports;
//   - "exact": same host name, ignoring case, a trailing dot and a leading "www." (dropped
//     only when what is left is still a registrable site: never "www.co.uk" → "co.uk");
//   - "domain": the page is below the entry's host AS WRITTEN (a saved bank.gr matches
//     login.bank.gr; a saved www.bank.gr does not), with the same registrable domain
//     (eTLD+1 of the public suffix list), only for ICANN suffixes, so a.github.io never
//     matches b.github.io;
//     An entry with ExactHost (every new entry) never matches "domain". An older entry
//     (no ExactHost) fills by itself only on its own host or its "www."; a "domain"
//     match is listed but never filled without a fresh approval for that very host
//     (approvedFor: a «Πάντα» kept for an exact match, or by an older version, does
//     not count there, and one subdomain's approval never holds on another);
//   - IP addresses only match exactly;
//   - an https entry never matches an http page;
//   - host names are normalised with IDNA (punycode); any error means no match.
//
// Approval (the extension's identity can be copied: its "key" is public, and malware
// running as the user can edit an installed copy): the first time an entry is to be
// filled on a host, Zzip asks in its own window («Πάντα σε αυτό το site» / «Μόνο τώρα» /
// «Όχι», default «Όχι», no answer = «Όχι»). «Πάντα» is kept in the encrypted vault
// (PwEntry.FillOK: entry + exact host). "list" gives only ids and titles (and the user
// name only of entries already approved for that host): never a secret.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	MaxAutofillItems  = 50
	MaxAutofillIn     = 64 << 10  // largest message read from the browser or the pipe
	MaxAutofillOut    = 256 << 10 // largest message written to the browser
	maxAutofillURL    = 16 << 10
	maxAutofillID     = 64
	maxAutofillString = 300 // title / user names in a list are cut to this many characters
	NativeHostName    = "com.zzip.autofill"
)

// Autofill error codes (the "error" field of a reply).
const (
	AfErrLocked     = "locked"
	AfErrNotRunning = "notrunning"
	AfErrDisabled   = "disabled"
	AfErrNoMatch    = "nomatch"
	AfErrBad        = "bad"
	AfErrBusy       = "busy"
	AfErrRate       = "rate"   // too many passwords in a minute
	AfErrDenied     = "denied" // the user answered «Όχι» in Zzip (or did not answer)
)

// AutofillRequest is one request of the extension (forwarded unchanged over the pipe).
type AutofillRequest struct {
	Op  string `json:"op"`
	URL string `json:"url,omitempty"`
	ID  string `json:"id,omitempty"`
	// «Ασφαλές μήνυμα» from Gmail/Outlook (docs/securemsg-design.md): "compose" brings
	// the draft's text; "composeResult" polls the Ticket it got back.
	Text   string `json:"text,omitempty"`
	Ticket string `json:"ticket,omitempty"`
}

// AutofillItem is one matching login in a "list" reply. It never holds a password, and
// the user name only for an entry the user already approved on this host (whoever can
// ask for the list could already fill that entry there).
type AutofillItem struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	User  string `json:"user"`
	Match string `json:"match"` // "exact" or "domain"
}

// AutofillResponse is a reply. Optional fields are pointers so that a false / empty
// value is still sent when the reply kind needs it ("running":false, "totp":"").
type AutofillResponse struct {
	OK       bool           `json:"ok"`
	Error    string         `json:"error,omitempty"`
	Running  *bool          `json:"running,omitempty"`
	Unlocked *bool          `json:"unlocked,omitempty"`
	Version  string         `json:"version,omitempty"`
	Items    []AutofillItem `json:"items,omitzero"` // an empty, non-nil list is sent as []
	User     *string        `json:"user,omitempty"`
	Password *string        `json:"password,omitempty"`
	TOTP     *string        `json:"totp,omitempty"`
	Compose  *bool          `json:"compose,omitempty"` // status: the Gmail/Outlook button is on
	Ticket   string         `json:"ticket,omitempty"`
	State    string         `json:"state,omitempty"` // composeResult: pending, done, cancel, gone
	Text     *string        `json:"text,omitempty"`
	Link     string         `json:"link,omitempty"`
}

// AfError is a {"ok":false,"error":code} reply.
func AfError(code string) AutofillResponse { return AutofillResponse{Error: code} }

// AfStatus is the reply to "status".
func AfStatus(running, unlocked bool, version string) AutofillResponse {
	return AutofillResponse{OK: true, Running: &running, Unlocked: &unlocked, Version: version}
}

// AfList is the reply to "list".
func AfList(items []AutofillItem) AutofillResponse {
	if items == nil {
		items = []AutofillItem{}
	}
	return AutofillResponse{OK: true, Items: items}
}

// AfFill is the reply to "get".
func AfFill(user, password, totp string) AutofillResponse {
	return AutofillResponse{OK: true, User: &user, Password: &password, TOTP: &totp}
}

// ParseAutofillRequest decodes and checks a request: known op, the fields that op
// needs and nothing absurdly long.
func ParseAutofillRequest(b []byte) (AutofillRequest, error) {
	var r AutofillRequest
	if err := json.Unmarshal(b, &r); err != nil {
		return r, errors.New("bad json")
	}
	if len(r.URL) > maxAutofillURL || len(r.ID) > maxAutofillID || len(r.Text) > MaxComposeText || len(r.Ticket) > 64 {
		return r, errors.New("too long")
	}
	if r.Op != "compose" {
		r.Text = ""
	}
	if r.Op != "composeResult" {
		r.Ticket = ""
	}
	switch r.Op {
	case "compose":
		if !MailComposeURL(r.URL) || !utf8.ValidString(r.Text) {
			return r, errors.New("not a mail page")
		}
		r.ID = ""
	case "composeResult":
		if !composeTicketRe.MatchString(r.Ticket) {
			return r, errors.New("bad ticket")
		}
		r.URL, r.ID = "", ""
	case "status", "show":
		r.URL, r.ID = "", ""
	case "list":
		if r.URL == "" {
			return r, errors.New("no url")
		}
		r.ID = ""
	case "get":
		if r.URL == "" || r.ID == "" {
			return r, errors.New("no url or id")
		}
		for _, c := range r.ID {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
				return r, errors.New("bad id")
			}
		}
	default:
		return r, errors.New("unknown op")
	}
	return r, nil
}

// MaxComposeText: the largest draft the Gmail/Outlook button may bring (bytes).
const MaxComposeText = 48 << 10

var composeTicketRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// MailComposeURL reports whether u is a page the «🔒 Zzip» button runs on: https
// Gmail or Outlook on the web, nothing else (no look-alike hosts, no ports, no user info).
func MailComposeURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.User != nil || p.Port() != "" {
		return false
	}
	switch p.Host {
	case "mail.google.com", "outlook.live.com", "outlook.office.com":
		return true
	}
	return false
}

// ---------- framing: 4-byte little-endian length, then UTF-8 JSON ----------

// ReadMsg reads one framed message of at most max bytes. io.EOF means the other side
// closed cleanly before a new message.
func ReadMsg(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errors.New("truncated message length")
		}
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || uint64(n) > uint64(max) {
		return nil, fmt.Errorf("message size %d out of range", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		clear(b)
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// WriteFrame writes b (already JSON) as one framed message, in a single Write call.
func WriteFrame(w io.Writer, b []byte) error {
	if len(b) == 0 || len(b) > MaxAutofillOut {
		return fmt.Errorf("message size %d out of range", len(b))
	}
	buf := make([]byte, 4+len(b))
	defer clear(buf) // may hold a password
	binary.LittleEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err := w.Write(buf)
	return err
}

// WriteMsg encodes v as JSON and writes it as one framed message. The encoded bytes are
// wiped afterwards (a reply to "get" holds a password).
func WriteMsg(w io.Writer, v any) error {
	var bb bytes.Buffer
	enc := json.NewEncoder(&bb)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	b := bb.Bytes()
	defer clear(b[:cap(b)])
	if err != nil {
		return err
	}
	return WriteFrame(w, bytes.TrimRight(b, "\n"))
}

// ---------- native host origin and manifest ----------

// ValidOrigin reports whether arg (the first argument the browser gives the native host)
// is exactly "chrome-extension://<id>/" for one of the allowed ids.
func ValidOrigin(arg string, ids []string) bool {
	for _, id := range ids {
		if id != "" && arg == "chrome-extension://"+id+"/" {
			return true
		}
	}
	return false
}

// NativeHostManifest is the JSON file that tells the browser where the host is.
func NativeHostManifest(exe string, ids []string) ([]byte, error) {
	origins := make([]string, 0, len(ids))
	for _, id := range ids {
		origins = append(origins, "chrome-extension://"+id+"/")
	}
	return json.MarshalIndent(struct {
		Name           string   `json:"name"`
		Description    string   `json:"description"`
		Path           string   `json:"path"`
		Type           string   `json:"type"`
		AllowedOrigins []string `json:"allowed_origins"`
	}{NativeHostName, "Zzip password autofill", exe, "stdio", origins}, "", "  ")
}

// ---------- matching ----------

// siteHost is a normalised origin of a page or an entry.
type siteHost struct {
	scheme   string // "https" or "http"
	host     string // lower-case ASCII, no trailing dot (as written: "www." kept)
	bare     string // host without a leading "www." (only if what is left is still a site)
	port     string // effective port: the explicit one, else 443 / 80 by scheme
	explicit bool   // the port was written in the address
	ip       bool
	reg      string // registrable domain (ICANN eTLD+1), "" if none / IP / private suffix
}

func normHost(h string) (string, bool, bool) {
	h = strings.ToLower(h)
	if strings.HasSuffix(h, ".") {
		h = h[:len(h)-1]
	}
	if h == "" || strings.HasSuffix(h, ".") || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return "", false, false
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), true, true
	}
	if strings.ContainsAny(h, ":%[]") {
		return "", false, false // IPv6 with zone, or junk
	}
	a, err := idna.Lookup.ToASCII(h)
	if err != nil || a == "" {
		return "", false, false
	}
	a = strings.ToLower(a)
	// a dotted all-numeric name that is not a valid IP (e.g. "1.2.3") is never a site
	last := a[strings.LastIndexByte(a, '.')+1:]
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return "", false, false
	}
	return a, false, true
}

// stripWWW drops a leading "www." only when what is left is still a registrable site
// (eTLD+1 or below, by the ICANN list): "www.co.uk" and "www.github.io" stay as they are.
func stripWWW(h string) string {
	rest, ok := strings.CutPrefix(h, "www.")
	if !ok || rest == "" {
		return h
	}
	if _, icann := publicsuffix.PublicSuffix(rest); !icann {
		return h
	}
	if reg, err := publicsuffix.EffectiveTLDPlusOne(rest); err != nil || !(rest == reg || strings.HasSuffix(rest, "."+reg)) {
		return h
	}
	return rest
}

func parseSite(raw string) (siteHost, bool) {
	var s siteHost
	if len(raw) > maxAutofillURL {
		return s, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil {
		return s, false
	}
	s.scheme = strings.ToLower(u.Scheme)
	switch s.scheme {
	case "https":
		s.port = "443"
	case "http":
		s.port = "80"
	default:
		return s, false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return s, false
		}
		s.port, s.explicit = strconv.Itoa(n), true
	} else if strings.HasSuffix(u.Host, ":") {
		return s, false // "host:" with an empty port
	}
	h, ip, ok := normHost(u.Hostname())
	if !ok {
		return s, false
	}
	s.ip, s.host, s.bare = ip, h, h
	if !ip {
		s.bare = stripWWW(h)
		if _, icann := publicsuffix.PublicSuffix(h); icann {
			if reg, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
				s.reg = reg
			}
		}
	}
	return s, true
}

// pageSite checks the page address: https, or http only on this computer.
func pageSite(pageURL string) (siteHost, bool) {
	s, ok := parseSite(strings.TrimSpace(pageURL))
	if !ok {
		return s, false
	}
	if s.scheme == "http" && s.host != "localhost" && s.host != "127.0.0.1" {
		return s, false
	}
	return s, true
}

// PageHost returns the normalised host of a page address that autofill accepts, or "".
func PageHost(pageURL string) string {
	if s, ok := pageSite(pageURL); ok {
		return s.bare
	}
	return ""
}

// sameOrigin: the scheme and the port match. The one exception is an upgrade: an entry
// saved as http:// with no port fills the https:// page of the same host on port 443
// (never the other way, never with an explicit port, never across ports).
func sameOrigin(e, page siteHost) bool {
	if e.scheme == page.scheme {
		return e.port == page.port
	}
	return e.scheme == "http" && !e.explicit && page.scheme == "https" && page.port == "443"
}

// matchEntry compares an entry address with an already checked page: "exact",
// "domain" or "" (no match). Scheme, host and port are all compared (localhost and IPs
// in particular never match across ports: every port can be another program).
// exactOnly (PwEntry.ExactHost): "domain" is never given.
func matchEntry(page siteHost, entryURL string, exactOnly bool) string {
	m := matchAny(page, entryURL)
	if exactOnly && m != "exact" {
		return ""
	}
	return m
}

func matchAny(page siteHost, entryURL string) string {
	su, ok := SafeURL(entryURL)
	if !ok {
		return ""
	}
	e, ok := parseSite(su)
	if !ok {
		return ""
	}
	if e.ip != page.ip || !sameOrigin(e, page) {
		return ""
	}
	if e.bare == page.bare { // "www.x" and "x" are the same site
		return "exact"
	}
	// "domain": the page is a subdomain of the saved host as WRITTEN (login.bank.gr for a
	// saved bank.gr; a saved www.bank.gr matches only below www.bank.gr). Sibling
	// subdomains never match: on SaaS hosts such as zendesk.com or atlassian.net every
	// customer has a subdomain of their own.
	if !e.ip && e.reg != "" && e.reg == page.reg && strings.HasSuffix(page.host, "."+e.host) {
		return "domain"
	}
	return ""
}

// MatchURL is the matching rule for one entry address and one page address (an entry
// without ExactHost; MatchEntryURL for a given entry).
func MatchURL(entryURL, pageURL string) string {
	return MatchEntryURL(PwEntry{URL: entryURL}, pageURL)
}

// MatchEntryURL is the matching rule for entry e on a page.
func MatchEntryURL(e PwEntry, pageURL string) string {
	p, ok := pageSite(pageURL)
	if !ok {
		return ""
	}
	return matchEntry(p, e.URL, e.ExactHost)
}

// fillHostKey is what an approval is kept for: the page's scheme and host exactly
// (lower-case ASCII, "www." kept: www.bank.gr and bank.gr are asked about separately)
// and its port when it is not the scheme's default: "https://bank.gr",
// "http://localhost:8080". An approval on https never holds for http, nor the reverse.
func fillHostKey(page siteHost) string {
	return page.scheme + "://" + fillHostPort(page)
}

// fillHostPort is the host part of fillHostKey. Approvals kept before the scheme was
// part of the key are just this; they are honoured on https pages only (legacyFillKey).
func fillHostPort(page siteHost) string {
	h := page.host
	if page.ip && strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if page.explicit && page.port != map[string]string{"https": "443", "http": "80"}[page.scheme] {
		h += ":" + page.port
	}
	return h
}

// approved: the user answered «Πάντα» for e on this page's exact scheme and host. An
// approval from an older version (no scheme: legacyFillKey) counts for https only.
// For a "domain" match (a subdomain of an older entry without ExactHost) only an
// approval given for that subdomain as such counts (subFillKey).
func approved(e *PwEntry, page siteHost) bool {
	return approvedFor(e, page, matchEntry(page, e.URL, e.ExactHost))
}

func approvedFor(e *PwEntry, page siteHost, match string) bool {
	switch match {
	case "exact":
		key := fillHostKey(page)
		for _, h := range e.FillOK {
			if h == key || page.scheme == "https" && legacyFillKey(h) && h == fillHostPort(page) {
				return true
			}
		}
	case "domain":
		return slices.Contains(e.FillOK, subFillKey(page))
	}
	return false
}

// subFillPrefix marks an approval given on a subdomain of an entry's host ("domain"
// match): "sub:https://help.zendesk.com". It is bound to that exact scheme and host
// (and port); approvals kept before it existed never count on a subdomain.
const subFillPrefix = "sub:"

func subFillKey(page siteHost) string { return subFillPrefix + fillHostKey(page) }

// approvalKey is what FillAlways keeps for e on the page ("" when e does not match).
func approvalKey(page siteHost, match string) string {
	switch match {
	case "exact":
		return fillHostKey(page)
	case "domain":
		return subFillKey(page)
	}
	return ""
}

// legacyFillKey: an approval kept without its scheme by an older version (https only).
func legacyFillKey(h string) bool {
	return !strings.Contains(h, "://") && !strings.HasPrefix(h, subFillPrefix)
}

func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// Lookup lists the logins for a page: exact matches first, then by title; at most
// MaxAutofillItems; never a password, and the user name only of the entries approved
// for this host. A locked vault gives nothing.
func Lookup(v *PwVault, pageURL string) []AutofillItem {
	page, ok := pageSite(pageURL)
	if !ok || v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return nil
	}
	var out []AutofillItem
	for i := range v.Entries {
		e := &v.Entries[i]
		if m := matchEntry(page, e.URL, e.ExactHost); m != "" && e.ID != "" && len(e.ID) <= 64 {
			it := AutofillItem{ID: e.ID, Title: cut(e.Title, maxAutofillString), Match: m}
			if approvedFor(e, page, m) {
				it.User = cut(e.Username, maxAutofillString)
			}
			out = append(out, it)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Match == "exact") != (out[j].Match == "exact") {
			return out[i].Match == "exact"
		}
		ti, tj := strings.ToLower(out[i].Title), strings.ToLower(out[j].Title)
		if ti != tj {
			return ti < tj
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > MaxAutofillItems {
		out = out[:MaxAutofillItems]
	}
	return out
}

// getForFill returns what to fill for entry id on the page, re-checking right now that
// the entry still matches the page. ok is false if it does not (or the vault is locked).
// totp is "" when the entry has no (valid) two-factor secret. It does not ask: the
// browser connection uses GetApproved.
func getForFill(v *PwVault, id, pageURL string) (user, password, totp string, ok bool) {
	page, pok := pageSite(pageURL)
	if !pok || v == nil || id == "" {
		return "", "", "", false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	e := v.fillEntryLocked(page, id)
	if e == nil {
		return "", "", "", false
	}
	if e.TOTP != "" {
		if c, _, err := TOTPCode(e.TOTP, time.Now()); err == nil {
			totp = c
		}
	}
	return e.Username, e.Password, totp, true
}

// fillEntryLocked is entry id if the vault is open and it matches the page now.
func (v *PwVault) fillEntryLocked(page siteHost, id string) *PwEntry {
	if v.key == nil {
		return nil
	}
	for i := range v.Entries {
		if e := &v.Entries[i]; e.ID == id {
			if matchEntry(page, e.URL, e.ExactHost) == "" {
				return nil
			}
			return e
		}
	}
	return nil
}

// FillAnswer is the user's answer to «Να συμπληρωθεί ο κωδικός …;».
type FillAnswer int

const (
	FillNo     FillAnswer = iota // «Όχι», the default, and what no answer (timeout) means
	FillOnce                     // «Μόνο τώρα»
	FillAlways                   // «Πάντα σε αυτό το site»: kept in the vault
)

var (
	ErrFillNoMatch = errors.New("autofill: the entry does not match the page (or the vault is locked)")
	ErrFillDenied  = errors.New("autofill: not approved")
)

// FillQuestion is what the approval question shows for entry id on the page: its title
// and the exact host. ok is false when the entry does not match the page.
func FillQuestion(v *PwVault, id, pageURL string) (title, host string, ok bool) {
	page, pok := pageSite(pageURL)
	if !pok || v == nil || id == "" {
		return "", "", false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	e := v.fillEntryLocked(page, id)
	if e == nil {
		return "", "", false
	}
	return e.Title, fillHostKey(page), true
}

// GetApproved returns what to fill for entry id on the page. If the user has not
// approved this entry on this exact host, ask is called (without holding the vault, it
// may wait for the user) with the entry's title and the host; anything but FillOnce or
// FillAlways is ErrFillDenied. FillAlways keeps the approval in the vault (in memory:
// added is true and the caller saves the vault). The match is checked again after the
// answer, so an entry changed or a vault locked meanwhile gives ErrFillNoMatch.
func GetApproved(v *PwVault, id, pageURL string, ask func(title, host string) FillAnswer) (user, password, totp string, added bool, err error) {
	page, pok := pageSite(pageURL)
	if !pok || v == nil || id == "" {
		return "", "", "", false, ErrFillNoMatch
	}
	v.mu.Lock()
	e := v.fillEntryLocked(page, id)
	if e == nil {
		v.mu.Unlock()
		return "", "", "", false, ErrFillNoMatch
	}
	match := matchEntry(page, e.URL, e.ExactHost)
	ok, title, url, exact := approvedFor(e, page, match), e.Title, e.URL, e.ExactHost
	v.mu.Unlock()
	ans := FillAlways
	if !ok {
		ans = FillNo
		if ask != nil {
			ans = ask(title, fillHostKey(page))
		}
		if ans != FillOnce && ans != FillAlways {
			return "", "", "", false, ErrFillDenied
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	e = v.fillEntryLocked(page, id)
	if e == nil || e.URL != url || e.ExactHost != exact || matchEntry(page, e.URL, e.ExactHost) != match {
		return "", "", "", false, ErrFillNoMatch // locked, deleted or moved while asking
	}
	if key := approvalKey(page, match); ans == FillAlways && key != "" && !approvedFor(e, page, match) {
		e.FillOK = append(e.FillOK, key)
		added = true
	}
	if e.TOTP != "" {
		if c, _, err := TOTPCode(e.TOTP, time.Now()); err == nil {
			totp = c
		}
	}
	return e.Username, e.Password, totp, added, nil
}

// FillApprovals lists the addresses (scheme and host) where entry id may be filled
// without asking. An approval kept by an older version, without its scheme, holds for
// https only and is listed so; one given on a subdomain is listed with "(υποτομέας)".
func (v *PwVault) FillApprovals(id string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, e := range v.Entries {
		if e.ID == id {
			out := make([]string, 0, len(e.FillOK))
			for _, h := range e.FillOK {
				if rest, ok := strings.CutPrefix(h, subFillPrefix); ok {
					h = rest + " (υποτομέας)"
				} else if legacyFillKey(h) {
					h = "https://" + h
				}
				if !slices.Contains(out, h) {
					out = append(out, h)
				}
			}
			return out
		}
	}
	return nil
}

// ForgetFillApprovals drops the approvals of entry id ("" = of every entry): the next
// fill asks again. It returns how many were dropped (the caller saves the vault).
func (v *PwVault) ForgetFillApprovals(id string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for i := range v.Entries {
		if e := &v.Entries[i]; id == "" || e.ID == id {
			n += len(e.FillOK)
			e.FillOK = nil
		}
	}
	return n
}
