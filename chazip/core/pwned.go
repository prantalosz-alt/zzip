package core

// Leaked-password check with the «Pwned Passwords» range API of Have I Been Pwned
// (k-anonymity). For every password only the first 5 hex digits of its SHA-1 are sent;
// the service answers with every known suffix of that prefix (and, with Add-Padding,
// random fake ones with count 0) and the comparison is done here. The password, its
// full hash and the suffix never leave this computer.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// pwnedBaseURL is the range endpoint (tests point it at an httptest TLS server).
var pwnedBaseURL = "https://api.pwnedpasswords.com/range/"

// pwnedGap is the least time between two requests (politeness, no burst).
var pwnedGap = 120 * time.Millisecond

// pwnedRetries is how many times a 429/5xx/network error is retried, with backoff.
var pwnedRetries = 4

// pwnedBackoff is the first retry delay (doubled on each retry, capped by pwnedMaxWait).
var pwnedBackoff = time.Second

const (
	pwnedMaxWait  = 30 * time.Second
	pwnedMaxBody  = 2 << 20 // a padded answer is ~30–40 KB
	pwnedUA       = "Zzip-password-check"
	pwnedPrefixSz = 5
)

// NewPwnedClient is the HTTP client for CheckPwned: the update client's TLS, proxy and
// redirect rules (HTTPS only), with a timeout for each request.
func NewPwnedClient() *http.Client { return newUpdateClient(30 * time.Second) }

// ErrPwnedHTTPS: the check refuses any address that is not HTTPS.
var ErrPwnedHTTPS = errors.New("ο έλεγχος διαρροής γίνεται μόνο με HTTPS")

type pwnedWant struct {
	index  int
	suffix [40 - pwnedPrefixSz]byte // upper-case hex
}

// CheckPwned looks up every non-empty password and returns, for each index of
// passwords that was checked, how many times it appears in known leaks (0: not found).
// Passwords with the same hash prefix share one request. On error the results so far
// are returned with it. c may be nil (NewPwnedClient is used).
func CheckPwned(ctx context.Context, c *http.Client, passwords []string) (map[int]int, error) {
	if c == nil {
		c = NewPwnedClient()
	}
	byPrefix := map[string][]pwnedWant{}
	var order []string
	for i, pw := range passwords {
		if pw == "" {
			continue
		}
		b := []byte(pw)
		sum := sha1.Sum(b)
		clear(b)
		var hx [40]byte
		hex.Encode(hx[:], sum[:])
		clear(sum[:])
		upperHex(hx[:])
		prefix := string(hx[:pwnedPrefixSz])
		var w pwnedWant
		w.index = i
		copy(w.suffix[:], hx[pwnedPrefixSz:])
		clear(hx[:])
		if _, ok := byPrefix[prefix]; !ok {
			order = append(order, prefix)
		}
		byPrefix[prefix] = append(byPrefix[prefix], w)
	}
	defer func() { // the suffixes are not needed any more
		for _, ws := range byPrefix {
			for i := range ws {
				clear(ws[i].suffix[:])
			}
		}
	}()
	out := make(map[int]int, len(passwords))
	var last time.Time
	for _, prefix := range order {
		if wait := pwnedGap - time.Since(last); !last.IsZero() && wait > 0 {
			if err := sleepCtx(ctx, wait); err != nil {
				return out, err
			}
		}
		last = time.Now()
		body, err := pwnedRange(ctx, c, prefix)
		if err != nil {
			return out, err
		}
		ws := byPrefix[prefix]
		for _, w := range ws {
			out[w.index] = 0
		}
		err = parsePwned(body, ws, out)
		clear(body)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// upperHex turns lower-case hex digits into upper case in place.
func upperHex(b []byte) {
	for i, c := range b {
		if c >= 'a' && c <= 'f' {
			b[i] = c - 'a' + 'A'
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// pwnedRange fetches one prefix, retrying 429, 5xx and network errors with backoff
// (Retry-After is honoured, up to pwnedMaxWait).
func pwnedRange(ctx context.Context, c *http.Client, prefix string) ([]byte, error) {
	if len(prefix) != pwnedPrefixSz {
		return nil, errors.New("μη έγκυρο πρόθεμα") // never more than 5 digits
	}
	u, err := url.Parse(pwnedBaseURL + prefix)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, ErrPwnedHTTPS
	}
	delay := pwnedBackoff
	for attempt := 0; ; attempt++ {
		body, retryAfter, err := pwnedOnce(ctx, c, u.String())
		if err == nil {
			return body, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var perm *pwnedPermanent
		if errors.As(err, &perm) || attempt >= pwnedRetries {
			return nil, err
		}
		wait := delay
		if retryAfter > 0 {
			wait = retryAfter
		}
		if wait > pwnedMaxWait {
			wait = pwnedMaxWait
		}
		if err := sleepCtx(ctx, wait); err != nil {
			return nil, err
		}
		delay *= 2
	}
}

// pwnedPermanent is an answer that retrying will not fix.
type pwnedPermanent struct{ msg string }

func (e *pwnedPermanent) Error() string { return e.msg }

func pwnedOnce(ctx context.Context, c *http.Client, rawURL string) ([]byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, &pwnedPermanent{err.Error()}
	}
	req.Header.Set("User-Agent", pwnedUA)
	req.Header.Set("Add-Padding", "true")
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		var ue *url.Error
		if errors.As(err, &ue) && strings.Contains(ue.Err.Error(), "ανασφαλής") {
			return nil, 0, &pwnedPermanent{ErrPwnedHTTPS.Error()}
		}
		return nil, 0, fmt.Errorf("%s: %w", msg("η υπηρεσία ελέγχου δεν απάντησε"), err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, retryAfter(resp.Header.Get("Retry-After")), errors.New(msgf("η υπηρεσία ελέγχου απάντησε %s", resp.Status))
	default:
		return nil, 0, &pwnedPermanent{msgf("η υπηρεσία ελέγχου απάντησε %s", resp.Status)}
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(resp.Body, pwnedMaxBody+1))
	if err != nil {
		clear(buf.Bytes())
		return nil, 0, fmt.Errorf("%s: %w", msg("η απάντηση της υπηρεσίας ελέγχου κόπηκε"), err)
	}
	if n > pwnedMaxBody {
		clear(buf.Bytes())
		return nil, 0, &pwnedPermanent{msg("υπερβολικά μεγάλη απάντηση από την υπηρεσία ελέγχου")}
	}
	return buf.Bytes(), 0, nil
}

// retryAfter reads a Retry-After header given in seconds (0 when missing or a date).
func retryAfter(h string) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	return 0
}

// parsePwned reads "SUFFIX:COUNT" lines and sets out[index] for every wanted suffix
// found with a count above 0 (padding lines have count 0 and are ignored).
func parsePwned(body []byte, ws []pwnedWant, out map[int]int) error {
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 256), 4096)
	lines := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		suf, cnt, ok := bytes.Cut(line, []byte{':'})
		if !ok || len(suf) != 40-pwnedPrefixSz {
			return errors.New("άγνωστη μορφή απάντησης από την υπηρεσία ελέγχου")
		}
		lines++
		n, err := strconv.Atoi(string(bytes.TrimSpace(cnt)))
		if err != nil || n < 0 {
			return errors.New("άγνωστη μορφή απάντησης από την υπηρεσία ελέγχου")
		}
		if n == 0 { // padding
			continue
		}
		upperHex(suf)
		for _, w := range ws {
			if subtle.ConstantTimeCompare(suf, w.suffix[:]) == 1 {
				out[w.index] = n
			}
		}
	}
	if err := sc.Err(); err != nil {
		return errors.New("άγνωστη μορφή απάντησης από την υπηρεσία ελέγχου")
	}
	if lines == 0 {
		return errors.New("κενή απάντηση από την υπηρεσία ελέγχου")
	}
	return nil
}
