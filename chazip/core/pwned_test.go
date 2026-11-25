package core

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func sha1Upper(s string) string {
	h := sha1.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

type pwnedServer struct {
	mu       sync.Mutex
	paths    []string
	headers  []http.Header
	data     map[string]string // prefix → body
	fail429  int               // answer 429 this many times first
	requests int
}

func (s *pwnedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	s.paths = append(s.paths, r.URL.RawPath+r.URL.Path+"?"+r.URL.RawQuery)
	s.headers = append(s.headers, r.Header.Clone())
	if s.fail429 > 0 {
		s.fail429--
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	prefix := strings.TrimPrefix(r.URL.Path, "/range/")
	fmt.Fprint(w, s.data[prefix])
}

func withPwnedServer(t *testing.T, s *pwnedServer) *http.Client {
	t.Helper()
	srv := httptest.NewTLSServer(s)
	t.Cleanup(srv.Close)
	oldURL, oldGap, oldBack := pwnedBaseURL, pwnedGap, pwnedBackoff
	pwnedBaseURL, pwnedGap, pwnedBackoff = srv.URL+"/range/", time.Millisecond, time.Millisecond
	t.Cleanup(func() { pwnedBaseURL, pwnedGap, pwnedBackoff = oldURL, oldGap, oldBack })
	return srv.Client()
}

func TestCheckPwned(t *testing.T) {
	leaked, clean, padded := "password123", "a-very-unlikely-zzip-password-#42", "letmein"
	hl, hc, hp := sha1Upper(leaked), sha1Upper(clean), sha1Upper(padded)
	s := &pwnedServer{data: map[string]string{}}
	// the leaked one, among other suffixes; lower case must also match
	s.data[hl[:5]] += "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n" + strings.ToLower(hl[5:]) + ":2254650\r\n"
	// the clean one: its prefix exists, its suffix does not
	s.data[hc[:5]] += "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n"
	// a padding line with the real suffix and count 0 must be ignored
	s.data[hp[:5]] += hp[5:] + ":0\r\n" + "1111111111111111111111111111111111A:0\r\n"
	c := withPwnedServer(t, s)

	pws := []string{leaked, "", clean, padded, leaked} // index 4 shares index 0's prefix
	got, err := CheckPwned(context.Background(), c, pws)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]int{0: 2254650, 2: 0, 3: 0, 4: 2254650}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// one request per distinct prefix, only 5 hex digits in each, nothing else sent
	if s.requests != 3 {
		t.Fatalf("%d requests, want 3 (dedup by prefix)", s.requests)
	}
	for i, p := range s.paths {
		seg := strings.TrimSuffix(strings.TrimPrefix(p, "/range/"), "?")
		if len(seg) != 5 || strings.Trim(seg, "0123456789ABCDEF") != "" {
			t.Fatalf("request %d sent %q: must be exactly 5 hex digits", i, p)
		}
		h := s.headers[i]
		if h.Get("Add-Padding") != "true" || h.Get("User-Agent") != "Zzip-password-check" {
			t.Fatalf("headers: %v", h)
		}
		for k, vs := range h {
			for _, v := range vs {
				for _, secret := range []string{leaked, clean, padded, hl, hc, hp, hl[5:], hc[5:], hp[5:]} {
					if strings.Contains(v, secret) || strings.Contains(strings.ToUpper(v), secret) {
						t.Fatalf("header %s leaks a secret", k)
					}
				}
			}
		}
	}
}

func TestCheckPwnedRetryAndErrors(t *testing.T) {
	pw := "hunter2"
	h := sha1Upper(pw)
	s := &pwnedServer{data: map[string]string{h[:5]: h[5:] + ":17\n"}, fail429: 2}
	c := withPwnedServer(t, s)
	got, err := CheckPwned(context.Background(), c, []string{pw})
	if err != nil || got[0] != 17 {
		t.Fatalf("after 429s: %v %v", got, err)
	}
	if s.requests != 3 {
		t.Fatalf("%d requests, want 3", s.requests)
	}

	// too many 429s: an error, not a wrong «clean» answer
	s.fail429 = 100
	old := pwnedRetries
	pwnedRetries = 2
	defer func() { pwnedRetries = old }()
	got, err = CheckPwned(context.Background(), c, []string{pw})
	if err == nil {
		t.Fatal("no error after repeated 429")
	}
	if _, ok := got[0]; ok {
		t.Fatal("an unchecked password was reported")
	}

	// garbage answer
	s.fail429 = 0
	s.data[h[:5]] = "<html>hello</html>"
	if _, err := CheckPwned(context.Background(), c, []string{pw}); err == nil {
		t.Fatal("garbage accepted")
	}

	// cancelled
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CheckPwned(ctx, c, []string{pw}); err == nil {
		t.Fatal("cancelled check succeeded")
	}
}

func TestCheckPwnedHTTPSOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("plain HTTP request was sent")
	}))
	defer srv.Close()
	old := pwnedBaseURL
	pwnedBaseURL = srv.URL + "/range/"
	defer func() { pwnedBaseURL = old }()
	if _, err := CheckPwned(context.Background(), srv.Client(), []string{"x"}); err != ErrPwnedHTTPS {
		t.Fatalf("err = %v, want ErrPwnedHTTPS", err)
	}
}

func TestPwnedDefaults(t *testing.T) {
	if !strings.HasPrefix(pwnedBaseURL, "https://api.pwnedpasswords.com/range/") {
		t.Fatal(pwnedBaseURL)
	}
	if NewPwnedClient().Timeout == 0 {
		t.Fatal("no timeout")
	}
}
