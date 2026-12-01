package core

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Automatic updates.
//
// The update server only hosts two public files per release: latest.json and the new
// Zzip-<version>.exe. Nothing is sent to it but a plain download request. Security does
// not depend on the server: latest.json is signed with a private Ed25519 key that never
// leaves the developer, and it carries the SHA-256 of the exe. A hacked server, a fake
// Wi-Fi or a forged file can at most withhold an update, never install anything.
// Older versions are never installed (no downgrade).

// UpdatePublicKeys: the developer's update-signing keys (base64 Ed25519). The first is
// used for releases; the second is a backup kept offline, so a lost or leaked first key
// can be replaced by an update signed with the backup.
var UpdatePublicKeys = []string{
	"8YfUk6GyreXSyo0b35v9vG0O9fFqXEA4JsqGiYARCEo=",
	"qp/BY543JnL5rBehfBblizcf85WEQVuKDqkqcBJIyvY=",
}

// UpdateKeys decodes UpdatePublicKeys.
func UpdateKeys() []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, k := range UpdatePublicKeys {
		if b, err := base64.StdEncoding.DecodeString(k); err == nil && len(b) == ed25519.PublicKeySize {
			out = append(out, ed25519.PublicKey(b))
		}
	}
	return out
}

// VersionMarker is embedded in every Zzip.exe as plain text, so the release tool can
// check that it signs exactly the build it claims to (see tools/release).
func VersionMarker(v string) string { return "ZZIP-VERSION:" + v + ";" }

// UpdateManifest is the signed description of the newest release.
type UpdateManifest struct {
	Version string `json:"version"` // e.g. "1.2.0"
	File    string `json:"file"`    // e.g. "Zzip-1.2.0.exe", relative to the update folder
	SHA256  string `json:"sha256"`  // hex
	Size    int64  `json:"size"`
	Notes   string `json:"notes"`             // what changed, shown to the user
	Date    string `json:"date"`              // YYYY-MM-DD, required: older than one seen = rollback
	Expires string `json:"expires,omitempty"` // YYYY-MM-DD, required: after that day the manifest is "stale"
}

// ErrStaleUpdate: the server keeps serving an old, expired manifest (maybe on purpose,
// to keep users on an old version). Nothing is installed; the user is told.
var ErrStaleUpdate = errors.New("ο διακομιστής ενημερώσεων δίνει ληγμένη πληροφορία· ίσως κάποιος εμποδίζει τις ενημερώσεις. " + checkClockHint + ". Έλεγξε για νέα έκδοση χειροκίνητα")

// checkClockHint: a wrong date on this computer (or on the one that signed the
// manifest) makes good manifests look expired or older than one already seen.
const checkClockHint = "Έλεγξε ότι η ημερομηνία και ώρα του υπολογιστή είναι σωστές"

type signedManifest struct {
	Manifest string `json:"manifest"` // base64 of the manifest JSON
	Sig      string `json:"sig"`      // base64 Ed25519 signature
}

const updateSigContext = "zzip-update-v1\n"

// maxUpdateSize: a Zzip.exe is ~11 MB; anything far bigger is refused.
const maxUpdateSize = 60 << 20

var ErrBadUpdate = errors.New("η ενημέρωση δεν έχει έγκυρη υπογραφή του δημιουργού και αγνοήθηκε")

// SignManifest is used by the release tool (with the private key) to make latest.json.
func SignManifest(m UpdateManifest, seed []byte) ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), append([]byte(updateSigContext), raw...))
	return json.MarshalIndent(signedManifest{
		Manifest: base64.StdEncoding.EncodeToString(raw),
		Sig:      base64.StdEncoding.EncodeToString(sig),
	}, "", "  ")
}

// VerifyManifest checks latest.json against the developer's public keys (any of them),
// and that it has a valid "date" and "expires" (it does NOT check the expiry: see
// CheckManifestFresh).
func VerifyManifest(data []byte, pubs ...ed25519.PublicKey) (UpdateManifest, error) {
	m, err := VerifyManifestSignature(data, pubs...)
	if err != nil {
		return m, err
	}
	if _, _, err := manifestDates(m); err != nil { // "date" and "expires" are required
		return m, ErrBadUpdate
	}
	return m, nil
}

// VerifyManifestSignature is VerifyManifest without the date rules: for the release tool
// reading manifests published by older versions of it (clients never use it).
func VerifyManifestSignature(data []byte, pubs ...ed25519.PublicKey) (UpdateManifest, error) {
	var sm signedManifest
	var m UpdateManifest
	if json.Unmarshal(data, &sm) != nil {
		return m, ErrBadUpdate
	}
	raw, err1 := base64.StdEncoding.DecodeString(sm.Manifest)
	sig, err2 := base64.StdEncoding.DecodeString(sm.Sig)
	if err1 != nil || err2 != nil {
		return m, ErrBadUpdate
	}
	good := false
	for _, pub := range pubs {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, append([]byte(updateSigContext), raw...), sig) {
			good = true
		}
	}
	if !good {
		return m, ErrBadUpdate
	}
	if json.Unmarshal(raw, &m) != nil || parseVersion(m.Version) == nil || m.Size <= 0 || m.Size > maxUpdateSize ||
		len(m.SHA256) != 64 || m.File == "" || strings.ContainsAny(m.File, `/\:?#%`) || strings.Contains(m.File, "..") {
		return m, ErrBadUpdate
	}
	return m, nil
}

var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)

// parseVersion accepts only canonical "x.y.z" (no sign, spaces, "v" or leading zeros).
func parseVersion(v string) []int {
	if !versionRE.MatchString(v) {
		return nil
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 9999 {
			return nil
		}
		out[i] = n
	}
	return out
}

// NewerVersion reports whether candidate is a higher version than current.
func NewerVersion(candidate, current string) bool {
	a, b := parseVersion(candidate), parseVersion(current)
	if a == nil || b == nil {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// Only HTTPS, also after redirects (plain http only to this PC, for testing).
func secureURL(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"))
}

func newUpdateClient(total time.Duration) *http.Client {
	return &http.Client{
		Timeout: total,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSHandshakeTimeout:   20 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 || !secureURL(req.URL) {
				return errors.New("ανασφαλής ανακατεύθυνση")
			}
			return nil
		},
	}
}

var (
	manifestClient = newUpdateClient(60 * time.Second)
	updateClient   = newUpdateClient(15 * time.Minute)
)

func httpGet(ctx context.Context, c *http.Client, rawURL string, limit int64, w io.Writer) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	if !secureURL(req.URL) {
		return 0, errors.New("οι ενημερώσεις κατεβαίνουν μόνο με HTTPS")
	}
	req.Header.Set("User-Agent", "Zzip-updater") // nothing else is sent
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New(msgf("ο διακομιστής ενημερώσεων απάντησε %s", resp.Status))
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err == nil && n > limit {
		err = errors.New("υπερβολικά μεγάλο αρχείο ενημέρωσης")
	}
	return n, err
}

// UpdateWindow: tools/release signs a manifest for this long. Releases (or a bare
// re-signature with tools/release -resign) must be published at least this often, or
// every client reports stale updates.
const UpdateWindow = 60 * 24 * time.Hour

// ErrUpdateRollback: the server gave a manifest older than one already seen here (an old,
// genuinely signed latest.json put back, to keep users on an old version).
var ErrUpdateRollback = errors.New("ο διακομιστής ενημερώσεων δίνει παλαιότερη πληροφορία από όση έχει ήδη δει αυτός ο υπολογιστής· ίσως κάποιος εμποδίζει τις ενημερώσεις. " + checkClockHint + ". Έλεγξε για νέα έκδοση χειροκίνητα")

// MaxExpirySlack: a manifest may expire at most UpdateWindow + this after its date
// (tools/release signs exactly UpdateWindow; a longer one is refused, so that a
// manifest signed with a wrong clock, or a leaked one, cannot stay valid for years).
const MaxExpirySlack = 2 * 24 * time.Hour

// maxSeenAhead: a manifest date further ahead of this computer's clock is never
// remembered (NewestManifestDate): a manifest signed on a PC whose clock ran ahead
// would otherwise make every correct manifest a "rollback" until that date.
const maxSeenAhead = 2 * 24 * time.Hour

const manifestDay = "2006-01-02"

// manifestDates checks the manifest's date and expiry (both required, YYYY-MM-DD,
// expiry after the date) and returns them.
func manifestDates(m UpdateManifest) (date, exp time.Time, err error) {
	date, err1 := time.Parse(manifestDay, m.Date)
	exp, err2 := time.Parse(manifestDay, m.Expires)
	if err1 != nil || err2 != nil || !exp.After(date) || exp.After(date.Add(UpdateWindow+MaxExpirySlack)) {
		return date, exp, ErrBadUpdate // missing, inverted, or valid for longer than any release is signed
	}
	return date, exp, nil
}

// UpdateCheck is one manifest check.
type UpdateCheck struct {
	// LastSeen is the newest manifest date this computer accepted before ("" if none):
	// an older manifest is refused (ErrUpdateRollback). Store Manifest.Date after a check
	// without error (see NewestManifestDate).
	LastSeen string
	Now      time.Time // zero: time.Now()
}

// CheckUpdate downloads and verifies latest.json. ok is false when there is nothing newer.
// Expired manifests (past the end of their "expires" day, UTC) are refused in every case
// (ErrStaleUpdate), as are manifests without "date"/"expires" (ErrBadUpdate).
func CheckUpdate(ctx context.Context, baseURL, current string, pubs ...ed25519.PublicKey) (m UpdateManifest, ok bool, err error) {
	return CheckUpdateWith(ctx, baseURL, current, UpdateCheck{}, pubs...)
}

// CheckUpdateWith is CheckUpdate with rollback protection (c.LastSeen).
func CheckUpdateWith(ctx context.Context, baseURL, current string, c UpdateCheck, pubs ...ed25519.PublicKey) (m UpdateManifest, ok bool, err error) {
	var buf strings.Builder
	if _, err = httpGet(ctx, manifestClient, baseURL+"latest.json", 64<<10, &buf); err != nil {
		return m, false, err
	}
	if m, err = VerifyManifest([]byte(buf.String()), pubs...); err != nil {
		return m, false, err
	}
	if err = CheckManifestFresh(m, c); err != nil {
		return m, false, err
	}
	return m, NewerVersion(m.Version, current), nil
}

// CheckManifestFresh applies the date rules of CheckUpdateWith to a verified manifest.
func CheckManifestFresh(m UpdateManifest, c UpdateCheck) error {
	date, exp, err := manifestDates(m)
	if err != nil {
		return err
	}
	now := c.Now
	if now.IsZero() {
		now = time.Now()
	}
	if !now.UTC().Before(exp.Add(24 * time.Hour)) { // valid through the whole "expires" day
		return ErrStaleUpdate
	}
	// a remembered date too far ahead of the clock (stored by an older version from a
	// manifest signed with a wrong clock) is ignored, never a reason to refuse
	if seen, err := time.Parse(manifestDay, c.LastSeen); err == nil && date.Before(seen) && !seen.After(now.UTC().Add(maxSeenAhead)) {
		return ErrUpdateRollback
	}
	return nil
}

// NewestManifestDate is the date to remember after an accepted manifest m: the newer
// of m.Date and lastSeen, but never one later than now + 2 days (maxSeenAhead): such a
// date (a signing PC or this PC with a wrong clock) is not kept, and one stored before
// is dropped.
func NewestManifestDate(lastSeen string, m UpdateManifest, now time.Time) string {
	limit := now.UTC().Add(maxSeenAhead)
	ok := func(s string) (time.Time, bool) {
		t, err := time.Parse(manifestDay, s)
		return t, err == nil && !t.After(limit)
	}
	a, okA := ok(lastSeen)
	b, okB := ok(m.Date)
	switch {
	case okA && okB && b.After(a), !okA && okB:
		return m.Date
	case okA:
		return lastSeen
	}
	return ""
}

// UpdateHealth is what the tray and the dashboard show about updates.
type UpdateHealth int

const (
	UpdateHealthUnknown UpdateHealth = iota // never checked (or automatic updates off)
	UpdateHealthOK                          // a fresh, signed manifest was seen recently
	UpdateHealthStale                       // updates are stale: see UpdateStatus
)

// StaleUpdateAfter: with no fresh, signed manifest for this long (while checks run every
// few hours) updates are reported stale even if every check "only" failed to connect.
const StaleUpdateAfter = 14 * 24 * time.Hour

// UpdateStatus tells whether updates are stale. lastFresh: when a check last accepted a
// manifest (zero: never); lastErr: the error of the last check (nil: it succeeded).
// An expired or rolled-back manifest is stale at once; anything else after
// StaleUpdateAfter without a fresh manifest. msg is the Greek text to show ("" when OK).
func UpdateStatus(lastFresh time.Time, lastErr error, now time.Time) (UpdateHealth, string) {
	switch {
	case errors.Is(lastErr, ErrStaleUpdate) || errors.Is(lastErr, ErrUpdateRollback):
		return UpdateHealthStale, msgf("Οι ενημερώσεις έχουν «παγώσει»: %s.", msg(lastErr.Error()))
	case errors.Is(lastErr, ErrBadUpdate):
		return UpdateHealthStale, msg("Ο διακομιστής ενημερώσεων δίνει πληροφορία χωρίς έγκυρη υπογραφή. Έλεγξε για νέα έκδοση χειροκίνητα.")
	case lastFresh.IsZero():
		return UpdateHealthUnknown, ""
	case now.Sub(lastFresh) > StaleUpdateAfter:
		return UpdateHealthStale, msgf("Δεν έχει γίνει επιτυχημένος έλεγχος για ενημερώσεις εδώ και %d ημέρες. Έλεγξε τη σύνδεση ή κατέβασε τη νέα έκδοση χειροκίνητα.", int(now.Sub(lastFresh).Hours()/24))
	}
	return UpdateHealthOK, ""
}

// DownloadUpdate fetches the new exe to dest, keeping it only if its size and SHA-256
// match the signed manifest exactly.
func DownloadUpdate(ctx context.Context, baseURL string, m UpdateManifest, dest string) error {
	f, err := os.CreateTemp(filepath.Dir(dest), ".download-*.part") // new random name, never a planted link
	if err != nil {
		return err
	}
	tmp := f.Name()
	h := sha256.New()
	n, err := httpGet(ctx, updateClient, baseURL+m.File, m.Size, io.MultiWriter(f, h))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && (n != m.Size || hex.EncodeToString(h.Sum(nil)) != strings.ToLower(m.SHA256)) {
		err = ErrBadUpdate
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	os.Remove(dest)
	return os.Rename(tmp, dest)
}

// FileSHA256 is used to re-check a downloaded update right before installing it.
func FileSHA256(path string) (string, error) {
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
