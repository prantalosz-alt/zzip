package core

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type davFixture struct {
	t       *testing.T
	url     string // http://127.0.0.1:port/token/name
	base    *url.URL
	folder  string // http://127.0.0.1:port/token/
	stop    func()
	orig    []byte
	mu      sync.Mutex
	saves   [][]byte
	saveErr error
	client  *http.Client
}

func newDAV(t *testing.T, name string, content string, opt DocServerOptions) *davFixture {
	t.Helper()
	f := &davFixture{t: t, orig: []byte(content)}
	u, stop, err := ServeDocWith(context.Background(), name, f.orig, func(b []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.saveErr != nil {
			return f.saveErr
		}
		f.saves = append(f.saves, append([]byte{}, b...))
		return nil
	}, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	f.url, f.stop = u, stop
	f.base, _ = url.Parse(u)
	f.folder = u[:strings.LastIndex(u, "/")+1]
	f.client = &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	return f
}

func (f *davFixture) do(method, target string, body string, hdr map[string]string) (*http.Response, string) {
	f.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, rd)
	if err != nil {
		f.t.Fatal(err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.t.Fatalf("%s %s: %v", method, target, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (f *davFixture) savesCopy() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte{}, f.saves...)
}

// multistatus parsing for assertions
type msProp struct {
	Inner []byte `xml:",innerxml"`
}
type msPropstat struct {
	Prop   msProp `xml:"prop"`
	Status string `xml:"status"`
}
type msResponse struct {
	Href     string       `xml:"href"`
	Propstat []msPropstat `xml:"propstat"`
}
type multistatus struct {
	XMLName   xml.Name     `xml:"DAV: multistatus"`
	Responses []msResponse `xml:"response"`
}

func parseMS(t *testing.T, body string) multistatus {
	t.Helper()
	var ms multistatus
	if err := xml.Unmarshal([]byte(body), &ms); err != nil {
		t.Fatalf("multistatus: %v\n%s", err, body)
	}
	return ms
}

func TestDAVURLShape(t *testing.T) {
	f := newDAV(t, "Αναφορά 2026.docx", "doc", DocServerOptions{})
	if f.base.Scheme != "http" || !strings.HasPrefix(f.base.Host, "127.0.0.1:") {
		t.Fatalf("url %s", f.url)
	}
	parts := strings.Split(strings.TrimPrefix(f.base.Path, "/"), "/")
	if len(parts) != 2 || len(parts[0]) != 64 || parts[1] != "Αναφορά 2026.docx" {
		t.Fatalf("path %q", f.base.Path)
	}
	if !strings.Contains(f.url, "%20") || strings.Contains(f.url, " ") {
		t.Fatalf("not escaped: %s", f.url)
	}
	// two servers never share a token
	g := newDAV(t, "Αναφορά 2026.docx", "doc", DocServerOptions{})
	if strings.Split(g.base.Path, "/")[1] == parts[0] {
		t.Fatal("same token twice")
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b", strings.Repeat("x", 256)} {
		if _, _, err := ServeDoc(context.Background(), bad, nil, func([]byte) error { return nil }); err == nil {
			t.Fatalf("name %q accepted", bad)
		}
	}
	if _, _, err := ServeDoc(context.Background(), "a.docx", nil, nil); err == nil {
		t.Fatal("nil onSave accepted")
	}
}

func TestDAVOptions(t *testing.T) {
	f := newDAV(t, "a.docx", "x", DocServerOptions{})
	for _, u := range []string{f.url, f.folder} {
		resp, _ := f.do("OPTIONS", u, "", nil)
		if resp.StatusCode != 200 || resp.Header.Get("DAV") != "1, 2" {
			t.Fatalf("OPTIONS %s: %d %q", u, resp.StatusCode, resp.Header.Get("DAV"))
		}
		allow := resp.Header.Get("Allow")
		for _, m := range []string{"PUT", "LOCK", "UNLOCK", "PROPFIND", "GET"} {
			if !strings.Contains(allow, m) {
				t.Fatalf("Allow %q lacks %s", allow, m)
			}
		}
	}
}

// The sequence LibreOffice uses: OPTIONS, PROPFIND, LOCK, GET, (refresh LOCK), PUT,
// PROPFIND (new date), UNLOCK.
func TestDAVLibreOfficeSequence(t *testing.T) {
	f := newDAV(t, "Έκθεση.docx", "original content", DocServerOptions{})
	orig := f.orig

	resp, body := f.do("PROPFIND", f.url, `<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getlastmodified/><displayname/><supportedlock/><lockdiscovery/><getcontenttype/><IsReadOnly xmlns="http://ucb.openoffice.org/dav/props/"/></prop></propfind>`, map[string]string{"Depth": "0"})
	if resp.StatusCode != 207 {
		t.Fatalf("PROPFIND %d", resp.StatusCode)
	}
	ms := parseMS(t, body)
	if len(ms.Responses) != 1 || ms.Responses[0].Href != f.base.EscapedPath() {
		t.Fatalf("responses %+v (want href %s)", ms.Responses, f.base.EscapedPath())
	}
	r0 := ms.Responses[0]
	if len(r0.Propstat) != 2 || !strings.Contains(r0.Propstat[0].Status, "200") || !strings.Contains(r0.Propstat[1].Status, "404") {
		t.Fatalf("propstat %+v", r0.Propstat)
	}
	okXML := string(r0.Propstat[0].Prop.Inner)
	for _, want := range []string{"<D:getcontentlength>16</D:getcontentlength>", "<D:displayname>Έκθεση.docx</D:displayname>", "<D:resourcetype></D:resourcetype>", "exclusive", "wordprocessingml"} {
		if !strings.Contains(okXML, want) {
			t.Fatalf("props lack %q:\n%s", want, okXML)
		}
	}
	if !strings.Contains(string(r0.Propstat[1].Prop.Inner), "IsReadOnly") {
		t.Fatalf("unknown prop not 404: %s", body)
	}
	lm1 := between(okXML, "<D:getlastmodified>", "</D:getlastmodified>")
	if _, err := http.ParseTime(lm1); err != nil {
		t.Fatalf("getlastmodified %q: %v", lm1, err)
	}

	resp, body = f.do("LOCK", f.url, `<?xml version="1.0" encoding="utf-8"?><lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype><owner>LibreOffice - user</owner></lockinfo>`, map[string]string{"Timeout": "Second-180", "Depth": "0"})
	if resp.StatusCode != 200 {
		t.Fatalf("LOCK %d %s", resp.StatusCode, body)
	}
	tok := resp.Header.Get("Lock-Token")
	if !strings.HasPrefix(tok, "<opaquelocktoken:") || !strings.Contains(body, strings.Trim(tok, "<>")) || !strings.Contains(body, "Second-180") {
		t.Fatalf("lock token %q body %s", tok, body)
	}
	var lockBody struct {
		XMLName xml.Name `xml:"DAV: prop"`
	}
	if err := xml.Unmarshal([]byte(body), &lockBody); err != nil {
		t.Fatalf("LOCK body not XML: %v", err)
	}

	resp, body = f.do("GET", f.url, "", nil)
	if resp.StatusCode != 200 || body != "original content" {
		t.Fatalf("GET %d %q", resp.StatusCode, body)
	}
	resp, _ = f.do("HEAD", f.url, "", nil)
	if resp.StatusCode != 200 || resp.ContentLength != 16 {
		t.Fatalf("HEAD %d %d", resp.StatusCode, resp.ContentLength)
	}
	resp, body = f.do("GET", f.url, "", map[string]string{"Range": "bytes=0-7"})
	if resp.StatusCode != 206 || body != "original" {
		t.Fatalf("range %d %q", resp.StatusCode, body)
	}

	// refresh
	resp, body = f.do("LOCK", f.url, "", map[string]string{"If": "(" + tok + ")", "Timeout": "Second-99999"})
	if resp.StatusCode != 200 || !strings.Contains(body, strings.Trim(tok, "<>")) || !strings.Contains(body, "Second-3600") {
		t.Fatalf("refresh %d %s", resp.StatusCode, body)
	}
	resp, _ = f.do("LOCK", f.url, "", map[string]string{"If": "(<opaquelocktoken:nope>)"})
	if resp.StatusCode != 412 {
		t.Fatalf("refresh of unknown lock: %d", resp.StatusCode)
	}

	time.Sleep(10 * time.Millisecond)
	resp, _ = f.do("PUT", f.url, "edited content!", map[string]string{"If": "(" + tok + ")"})
	if resp.StatusCode != 204 {
		t.Fatalf("PUT %d", resp.StatusCode)
	}
	if s := f.savesCopy(); len(s) != 1 || string(s[0]) != "edited content!" {
		t.Fatalf("saves %q", s)
	}
	if !bytes.Equal(orig, make([]byte, len(orig))) {
		t.Fatalf("old buffer not zeroed: %q", orig)
	}
	resp, body = f.do("GET", f.url, "", nil)
	if body != "edited content!" {
		t.Fatalf("after PUT GET %q", body)
	}
	_, body = f.do("PROPFIND", f.url, "", map[string]string{"Depth": "0"})
	lm2 := between(body, "<D:getlastmodified>", "</D:getlastmodified>")
	t1, _ := http.ParseTime(lm1)
	t2, _ := http.ParseTime(lm2)
	if !t2.After(t1) {
		t.Fatalf("getlastmodified did not move: %s -> %s", lm1, lm2)
	}
	if !strings.Contains(body, "<D:getcontentlength>15</D:getcontentlength>") {
		t.Fatalf("length after PUT: %s", body)
	}

	resp, _ = f.do("UNLOCK", f.url, "", map[string]string{"Lock-Token": tok})
	if resp.StatusCode != 204 {
		t.Fatalf("UNLOCK %d", resp.StatusCode)
	}
	resp, _ = f.do("UNLOCK", f.url, "", map[string]string{"Lock-Token": tok})
	if resp.StatusCode != 409 {
		t.Fatalf("second UNLOCK %d", resp.StatusCode)
	}
	resp, _ = f.do("UNLOCK", f.url, "", nil)
	if resp.StatusCode != 400 {
		t.Fatalf("UNLOCK without token %d", resp.StatusCode)
	}
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return ""
	}
	return s[:j]
}

func TestDAVPropfindFolder(t *testing.T) {
	f := newDAV(t, "a b.xlsx", "12345", DocServerOptions{})
	resp, body := f.do("PROPFIND", f.folder, "", map[string]string{"Depth": "1"})
	if resp.StatusCode != 207 {
		t.Fatalf("%d", resp.StatusCode)
	}
	ms := parseMS(t, body)
	if len(ms.Responses) != 2 {
		t.Fatalf("want folder+doc: %s", body)
	}
	if !strings.HasSuffix(ms.Responses[0].Href, "/") || !strings.Contains(string(ms.Responses[0].Propstat[0].Prop.Inner), "<D:collection/>") {
		t.Fatalf("folder: %s", body)
	}
	if strings.Contains(string(ms.Responses[0].Propstat[0].Prop.Inner), "getcontentlength") {
		t.Fatalf("folder has a length: %s", body)
	}
	if ms.Responses[1].Href != f.base.EscapedPath() || !strings.Contains(ms.Responses[1].Href, "a%20b.xlsx") {
		t.Fatalf("doc href %q", ms.Responses[1].Href)
	}
	_, body = f.do("PROPFIND", f.folder, "", map[string]string{"Depth": "0"})
	if len(parseMS(t, body).Responses) != 1 {
		t.Fatalf("depth 0: %s", body)
	}
	// the folder URL without the trailing slash works too
	resp, _ = f.do("PROPFIND", strings.TrimSuffix(f.folder, "/"), "", map[string]string{"Depth": "0"})
	if resp.StatusCode != 207 {
		t.Fatalf("folder without slash %d", resp.StatusCode)
	}
	resp, _ = f.do("PROPFIND", f.url, "", map[string]string{"Depth": "2"})
	if resp.StatusCode != 400 {
		t.Fatalf("depth 2: %d", resp.StatusCode)
	}
	resp, _ = f.do("PROPFIND", f.url, "<notxml", map[string]string{"Depth": "0"})
	if resp.StatusCode != 400 {
		t.Fatalf("bad xml: %d", resp.StatusCode)
	}
	resp, _ = f.do("PROPFIND", f.url, `<x:propfind xmlns:x="urn:other"/>`, map[string]string{"Depth": "0"})
	if resp.StatusCode != 400 {
		t.Fatalf("wrong root: %d", resp.StatusCode)
	}
	_, body = f.do("PROPFIND", f.url, `<propfind xmlns="DAV:"><allprop/></propfind>`, map[string]string{"Depth": "0"})
	if !strings.Contains(body, "getetag") || !strings.Contains(body, "creationdate") {
		t.Fatalf("allprop: %s", body)
	}
	// hostile property names are dropped, not echoed into the XML
	_, body = f.do("PROPFIND", f.url, `<propfind xmlns="DAV:" xmlns:z="urn:a&quot;b"><prop><z:x/></prop></propfind>`, map[string]string{"Depth": "0"})
	parseMS(t, body)
	if !strings.Contains(body, `xmlns:X="urn:a&#34;b"`) {
		t.Fatalf("namespace not escaped: %s", body)
	}
}

// Some LibreOffice versions save to a temporary name and MOVE it onto the document.
func TestDAVTempPutMove(t *testing.T) {
	f := newDAV(t, "doc.odt", "v1", DocServerOptions{})
	tmp := f.folder + "lu12345.tmp"
	resp, _ := f.do("PUT", tmp, "v2 from temp", nil)
	if resp.StatusCode != 201 {
		t.Fatalf("PUT temp %d", resp.StatusCode)
	}
	if len(f.savesCopy()) != 0 {
		t.Fatal("temp PUT saved")
	}
	resp, body := f.do("GET", tmp, "", nil)
	if resp.StatusCode != 200 || body != "v2 from temp" {
		t.Fatalf("GET temp %d %q", resp.StatusCode, body)
	}
	_, body = f.do("PROPFIND", f.folder, "", map[string]string{"Depth": "1"})
	if len(parseMS(t, body).Responses) != 3 {
		t.Fatalf("listing with temp: %s", body)
	}
	resp, _ = f.do("PROPFIND", tmp, "", map[string]string{"Depth": "0"})
	if resp.StatusCode != 207 {
		t.Fatalf("PROPFIND temp %d", resp.StatusCode)
	}
	// MOVE with Overwrite: F onto the existing document fails
	resp, _ = f.do("MOVE", tmp, "", map[string]string{"Destination": f.url, "Overwrite": "F"})
	if resp.StatusCode != 412 {
		t.Fatalf("MOVE overwrite F %d", resp.StatusCode)
	}
	resp, _ = f.do("MOVE", tmp, "", map[string]string{"Destination": f.url, "Overwrite": "T"})
	if resp.StatusCode != 204 {
		t.Fatalf("MOVE %d", resp.StatusCode)
	}
	if s := f.savesCopy(); len(s) != 1 || string(s[0]) != "v2 from temp" {
		t.Fatalf("saves %q", s)
	}
	if _, body = f.do("GET", f.url, "", nil); body != "v2 from temp" {
		t.Fatalf("doc after MOVE %q", body)
	}
	if resp, _ = f.do("GET", tmp, "", nil); resp.StatusCode != 404 {
		t.Fatalf("temp still there: %d", resp.StatusCode)
	}
	// Destination as a path also works; a destination elsewhere does not
	f.do("PUT", tmp, "v3", nil)
	resp, _ = f.do("MOVE", tmp, "", map[string]string{"Destination": f.base.EscapedPath()})
	if resp.StatusCode != 204 {
		t.Fatalf("MOVE to path %d", resp.StatusCode)
	}
	f.do("PUT", tmp, "v4", nil)
	for _, d := range []string{"http://localhost:" + f.base.Port() + f.base.EscapedPath(), "http://127.0.0.1:1" + f.base.EscapedPath(), f.folder + "other.odt", "https://" + f.base.Host + f.base.EscapedPath(), "/" + strings.Repeat("0", 64) + "/doc.odt", ""} {
		resp, _ = f.do("MOVE", tmp, "", map[string]string{"Destination": d})
		if resp.StatusCode != 403 {
			t.Fatalf("MOVE to %q: %d", d, resp.StatusCode)
		}
	}
	// DELETE of a temporary upload is allowed, of the document never
	resp, _ = f.do("DELETE", tmp, "", nil)
	if resp.StatusCode != 204 {
		t.Fatalf("DELETE temp %d", resp.StatusCode)
	}
	resp, _ = f.do("DELETE", tmp, "", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("DELETE missing temp %d", resp.StatusCode)
	}
	resp, _ = f.do("MOVE", tmp, "", map[string]string{"Destination": f.url})
	if resp.StatusCode != 404 {
		t.Fatalf("MOVE missing temp %d", resp.StatusCode)
	}
}

func TestDAVForbidden(t *testing.T) {
	f := newDAV(t, "doc.docx", "data", DocServerOptions{})
	cases := []struct{ method, url string }{
		{"DELETE", f.url}, {"MOVE", f.url}, {"COPY", f.url}, {"MKCOL", f.folder + "x"},
		{"DELETE", f.folder}, {"PUT", f.folder}, {"GET", f.folder}, {"LOCK", f.folder}, {"PROPPATCH", f.folder},
	}
	for _, c := range cases {
		hdr := map[string]string{"Destination": f.folder + "copy.docx"}
		resp, _ := f.do(c.method, c.url, "", hdr)
		if resp.StatusCode != 403 {
			t.Fatalf("%s %s: %d", c.method, c.url, resp.StatusCode)
		}
	}
	resp, _ := f.do("TRACE", f.url, "", nil)
	if resp.StatusCode != 405 {
		t.Fatalf("TRACE %d", resp.StatusCode)
	}
	resp, body := f.do("PROPPATCH", f.url, `<?xml version="1.0"?><propertyupdate xmlns="DAV:"><set><prop><author xmlns="urn:x">me</author></prop></set></propertyupdate>`, nil)
	if resp.StatusCode != 207 || !strings.Contains(body, "403 Forbidden") || !strings.Contains(body, "author") {
		t.Fatalf("PROPPATCH %d %s", resp.StatusCode, body)
	}
	parseMS(t, body)
	resp, _ = f.do("PROPPATCH", f.url, "garbage", nil)
	if resp.StatusCode != 400 {
		t.Fatalf("PROPPATCH garbage %d", resp.StatusCode)
	}
	if _, body = f.do("GET", f.url, "", nil); body != "data" || len(f.savesCopy()) != 0 {
		t.Fatal("document changed")
	}
}

func TestDAVRejectsWrongTokenHostPath(t *testing.T) {
	f := newDAV(t, "doc.docx", "secret", DocServerOptions{})
	tok := strings.Split(f.base.Path, "/")[1]
	host := f.base.Host
	wrongTok := strings.Repeat("a", 64)
	if wrongTok == tok {
		wrongTok = strings.Repeat("b", 64)
	}
	bad := []string{
		"http://" + host + "/",
		"http://" + host + "/doc.docx",
		"http://" + host + "/" + wrongTok + "/doc.docx",
		"http://" + host + "/" + tok[:63] + "/doc.docx",
		"http://" + host + "/" + tok + "x/doc.docx",
		"http://" + host + "/" + strings.ToUpper(tok) + "/doc.docx",
		"http://" + host + "/" + tok + "/sub/doc.docx",
		"http://" + host + "/" + tok + "/doc.docx/",
		"http://" + host + "/" + tok + "/doc.docx?x=1",
		"http://" + host + "/x/../" + tok + "/doc.docx",
	}
	for _, u := range bad {
		for _, m := range []string{"GET", "PROPFIND", "PUT", "OPTIONS"} {
			resp, body := f.do(m, u, "evil", nil)
			if resp.StatusCode != 404 || strings.Contains(body, "secret") {
				t.Fatalf("%s %s: %d %q", m, u, resp.StatusCode, body)
			}
		}
	}
	// a raw request with ".." segments that a client would not clean
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /%s/../%s/doc.docx HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", tok, tok, host)
	raw, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(raw), " 404 ") || strings.Contains(string(raw), "secret") {
		t.Fatalf("dot-dot: %s", raw)
	}
	for _, h := range []string{"localhost:" + f.base.Port(), "127.0.0.1", "127.0.0.1:1", "evil.example", "127.0.0.1:" + f.base.Port() + ".evil"} {
		resp, body := f.do("GET", f.url, "", map[string]string{"Host": h})
		if resp.StatusCode != 403 || strings.Contains(body, "secret") {
			t.Fatalf("Host %q: %d", h, resp.StatusCode)
		}
		resp, _ = f.do("PUT", f.url, "evil", map[string]string{"Host": h})
		if resp.StatusCode != 403 {
			t.Fatalf("PUT Host %q: %d", h, resp.StatusCode)
		}
	}
	if len(f.savesCopy()) != 0 {
		t.Fatal("a rejected request saved")
	}
	// listening on the loopback only
	if ip := net.ParseIP(f.base.Hostname()); !ip.IsLoopback() {
		t.Fatalf("listening on %s", ip)
	}
}

func TestDAVSizeCap(t *testing.T) {
	f := newDAV(t, "big.docx", "small", DocServerOptions{MaxPut: 1000})
	resp, _ := f.do("PUT", f.url, strings.Repeat("x", 1001), nil)
	if resp.StatusCode != 413 {
		t.Fatalf("PUT 1001: %d", resp.StatusCode)
	}
	// without Content-Length (chunked) as well
	req, _ := http.NewRequest("PUT", f.url, io.MultiReader(strings.NewReader(strings.Repeat("y", 600)), strings.NewReader(strings.Repeat("y", 600))))
	req.ContentLength = -1
	r2, err := f.client.Do(req)
	if err == nil {
		if r2.StatusCode != 413 {
			t.Fatalf("chunked PUT: %d", r2.StatusCode)
		}
		r2.Body.Close()
	}
	if len(f.savesCopy()) != 0 {
		t.Fatal("oversized PUT saved")
	}
	resp, _ = f.do("PUT", f.url, strings.Repeat("x", 1000), nil)
	if resp.StatusCode != 204 {
		t.Fatalf("PUT 1000: %d", resp.StatusCode)
	}
	// temporary uploads count towards the cap together, and are limited in number
	resp, _ = f.do("PUT", f.folder+"t1", strings.Repeat("a", 600), nil)
	if resp.StatusCode != 201 {
		t.Fatalf("t1 %d", resp.StatusCode)
	}
	resp, _ = f.do("PUT", f.folder+"t2", strings.Repeat("a", 600), nil)
	if resp.StatusCode != 507 {
		t.Fatalf("t2 over total: %d", resp.StatusCode)
	}
	resp, _ = f.do("PUT", f.folder+"t1", strings.Repeat("b", 900), nil) // replacing itself is fine
	if resp.StatusCode != 204 {
		t.Fatalf("t1 replace %d", resp.StatusCode)
	}
	f.do("DELETE", f.folder+"t1", "", nil)
	for i := 0; i < maxDocTemps; i++ {
		if resp, _ = f.do("PUT", fmt.Sprintf("%st%d", f.folder, i), "z", nil); resp.StatusCode != 201 {
			t.Fatalf("temp %d: %d", i, resp.StatusCode)
		}
	}
	if resp, _ = f.do("PUT", f.folder+"one-too-many", "z", nil); resp.StatusCode != 507 {
		t.Fatalf("too many temps: %d", resp.StatusCode)
	}
	if resp, _ = f.do("PUT", f.url, "range", map[string]string{"Content-Range": "bytes 0-4/10"}); resp.StatusCode != 501 {
		t.Fatalf("partial PUT %d", resp.StatusCode)
	}
}

func TestReadBody(t *testing.T) {
	for _, n := range []int{0, 1, 100, 64 << 10, 64<<10 + 1, 200000} {
		src := bytes.Repeat([]byte{7}, n)
		for _, hint := range []int64{-1, 0, int64(n), int64(n) + 5} {
			var booked int64
			got, res, err := readBody(bytes.NewReader(src), 200000, hint,
				func(k int64) bool { booked += k; return true }, func(k int64) { booked -= k })
			if err != nil || !bytes.Equal(got, src) {
				t.Fatalf("n=%d hint=%d: %v %d", n, hint, err, len(got))
			}
			if res != booked || res != int64(cap(got)) {
				t.Fatalf("n=%d hint=%d: reserved %d, booked %d, cap %d", n, hint, res, booked, cap(got))
			}
		}
	}
	if _, _, err := readBody(bytes.NewReader(make([]byte, 101)), 100, 100, nil, nil); !errors.Is(err, errTooBig) {
		t.Fatalf("over max: %v", err)
	}
	if _, _, err := readBody(bytes.NewReader(make([]byte, 101)), 100, -1, nil, nil); !errors.Is(err, errTooBig) {
		t.Fatalf("over max no hint: %v", err)
	}
	// a refused reservation stops the read, and everything booked is given back
	var booked int64
	_, _, err := readBody(bytes.NewReader(make([]byte, 100000)), 200000, -1,
		func(k int64) bool {
			if booked+k > 70000 {
				return false
			}
			booked += k
			return true
		}, func(k int64) { booked -= k })
	if !errors.Is(err, errNoRoom) || booked != 0 {
		t.Fatalf("no room: %v, still booked %d", err, booked)
	}
}

func TestDAVSaveFailure(t *testing.T) {
	f := newDAV(t, "doc.docx", "keep me", DocServerOptions{})
	f.mu.Lock()
	f.saveErr = errors.New("archive swapped")
	f.mu.Unlock()
	resp, _ := f.do("PUT", f.url, "lost", nil)
	if resp.StatusCode != 500 {
		t.Fatalf("PUT %d", resp.StatusCode)
	}
	if _, body := f.do("GET", f.url, "", nil); body != "keep me" {
		t.Fatalf("doc changed after failed save: %q", body)
	}
	f.do("PUT", f.folder+"tmp", "lost too", nil)
	if resp, _ = f.do("MOVE", f.folder+"tmp", "", map[string]string{"Destination": f.url}); resp.StatusCode != 500 {
		t.Fatalf("MOVE %d", resp.StatusCode)
	}
	if _, body := f.do("GET", f.url, "", nil); body != "keep me" {
		t.Fatalf("doc changed after failed MOVE: %q", body)
	}
	// a panicking onSave is a failed save, not a crash
	u, stop, err := ServeDoc(context.Background(), "p.docx", []byte("p"), func([]byte) error { panic("boom") })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, _ = f.do("PUT", u, "x", nil)
	if resp.StatusCode != 500 {
		t.Fatalf("panicking save: %d", resp.StatusCode)
	}
}

func TestDAVSerializedSaves(t *testing.T) {
	var running, maxRunning int32
	var n atomic.Int32
	u, stop, err := ServeDoc(context.Background(), "s.docx", []byte("0"), func(b []byte) error {
		r := atomic.AddInt32(&running, 1)
		for {
			m := atomic.LoadInt32(&maxRunning)
			if r <= m || atomic.CompareAndSwapInt32(&maxRunning, m, r) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		n.Add(1)
		atomic.AddInt32(&running, -1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c := &http.Client{Transport: &http.Transport{Proxy: nil}}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("PUT", u, strings.NewReader(strings.Repeat("x", i+1)))
			if resp, err := c.Do(req); err == nil {
				resp.Body.Close()
			}
			req, _ = http.NewRequest("GET", u, nil)
			if resp, err := c.Do(req); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(i)
	}
	wg.Wait()
	if n.Load() != 8 || maxRunning != 1 {
		t.Fatalf("saves %d, at once %d", n.Load(), maxRunning)
	}
}

func TestDAVAllowConn(t *testing.T) {
	var asked atomic.Int32
	allow := atomic.Bool{}
	f := newDAV(t, "doc.docx", "secret", DocServerOptions{AllowConn: func(remote, local *net.TCPAddr) bool {
		asked.Add(1)
		if !remote.IP.IsLoopback() || local.Port == 0 {
			return false
		}
		return allow.Load()
	}})
	c := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 5 * time.Second}
	resp, err := c.Get(f.url)
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("refused peer got an answer: %d %q", resp.StatusCode, b)
	}
	allow.Store(true)
	resp, err = c.Get(f.url)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "secret" || asked.Load() < 2 {
		t.Fatalf("%q asked=%d", b, asked.Load())
	}
}

func TestDAVStopZeroes(t *testing.T) {
	data := []byte("decrypted secret")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u, stop, err := ServeDoc(ctx, "doc.docx", data, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	tu, _ := url.Parse(u)
	req, _ := http.NewRequest("PUT", tu.Scheme+"://"+tu.Host+tu.Path[:strings.LastIndex(tu.Path, "/")+1]+"tmpfile", strings.NewReader("temp data"))
	if resp, err := c.Do(req); err != nil || resp.StatusCode != 201 {
		t.Fatalf("temp: %v", err)
	}
	stop()
	stop() // idempotent
	if !bytes.Equal(data, make([]byte, len(data))) {
		t.Fatalf("not zeroed: %q", data)
	}
	if _, err := c.Get(u); err == nil {
		t.Fatal("still serving after stop")
	}
	// ctx ending stops it too
	ctx2, cancel2 := context.WithCancel(context.Background())
	d2 := []byte("other secret")
	u2, stop2, err := ServeDoc(ctx2, "d.docx", d2, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	cancel2()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := (&http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: time.Second}).Get(u2); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := (&http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: time.Second}).Get(u2); err == nil {
		t.Fatal("still serving after ctx ended")
	}
}

// a save that finishes after stop must not resurrect the data
func TestDAVSaveDuringStop(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	var saved []byte
	s, u, stop, err := serveDoc(context.Background(), "doc.docx", []byte("v1"), func(b []byte) error {
		saved = b
		close(entered)
		<-release
		return nil
	}, DocServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequest("PUT", u, strings.NewReader("new secret"))
		if resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	<-entered
	stop()
	close(release)
	<-done
	s.saveMu.Lock() // the save has fully returned
	defer s.saveMu.Unlock()
	if !bytes.Equal(saved, make([]byte, len(saved))) {
		t.Fatalf("late save kept: %q", saved)
	}
}

func TestDAVLockTempAndBadLock(t *testing.T) {
	f := newDAV(t, "doc.docx", "x", DocServerOptions{})
	resp, _ := f.do("LOCK", f.folder+"new.tmp", `<lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype></lockinfo>`, nil)
	if resp.StatusCode != 201 {
		t.Fatalf("LOCK unmapped %d", resp.StatusCode)
	}
	if resp, _ = f.do("GET", f.folder+"new.tmp", "", nil); resp.StatusCode != 200 {
		t.Fatalf("lock-created resource %d", resp.StatusCode)
	}
	if resp, _ = f.do("LOCK", f.url, "<notxml", nil); resp.StatusCode != 400 {
		t.Fatalf("bad lock body %d", resp.StatusCode)
	}
	if resp, _ = f.do("LOCK", f.url, `<propfind xmlns="DAV:"/>`, nil); resp.StatusCode != 400 {
		t.Fatalf("wrong lock root %d", resp.StatusCode)
	}
	if resp, _ = f.do("LOCK", f.url, strings.Repeat(" ", maxDAVBody+10)+"<a/>", nil); resp.StatusCode != 400 {
		t.Fatalf("huge lock body %d", resp.StatusCode)
	}
	resp, body := f.do("LOCK", f.url, `<lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype></lockinfo>`, map[string]string{"Timeout": "Infinite"})
	if resp.StatusCode != 200 || !strings.Contains(body, "Second-3600") {
		t.Fatalf("infinite lock %d %s", resp.StatusCode, body)
	}
}

// F8: a property without a namespace is answered unprefixed, never as xmlns:X="".
func TestDAVEmptyNamespaceProp(t *testing.T) {
	f := newDAV(t, "doc.docx", "x", DocServerOptions{})
	_, body := f.do("PROPFIND", f.url, `<D:propfind xmlns:D="DAV:"><D:prop><plain/><D:displayname/></D:prop></D:propfind>`, map[string]string{"Depth": "0"})
	if strings.Contains(body, `xmlns:X=""`) || !strings.Contains(body, "<plain></plain>") {
		t.Fatalf("empty namespace: %s", body)
	}
	parseMS(t, body)
	resp, body := f.do("PROPPATCH", f.url, `<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><plain>v</plain></D:prop></D:set></D:propertyupdate>`, nil)
	if resp.StatusCode != 207 || strings.Contains(body, `xmlns:X=""`) || !strings.Contains(body, "<plain></plain>") {
		t.Fatalf("PROPPATCH empty namespace: %s", body)
	}
	parseMS(t, body)
}

// F8: a client that stops reading a GET holds no lock: saves go on, the old buffer is
// zeroed once that answer is over, and the write timeout ends the stalled answer.
func TestDAVStalledGetDoesNotBlock(t *testing.T) {
	old := davWriteTimeout
	davWriteTimeout = 700 * time.Millisecond
	defer func() { davWriteTimeout = old }()
	big := bytes.Repeat([]byte("s"), 16<<20) // far more than the loopback socket buffers hold
	orig := big
	s, u, stop, err := serveDoc(context.Background(), "doc.docx", big, func([]byte) error { return nil }, DocServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	tu, _ := url.Parse(u)
	conn, err := net.Dial("tcp", tu.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", tu.EscapedPath(), tu.Host)
	head := make([]byte, 512)
	if _, err := conn.Read(head); err != nil { // the answer started; now stop reading
		t.Fatal(err)
	}
	s.mu.Lock()
	refs := s.doc.refs
	s.mu.Unlock()
	if refs != 1 {
		t.Fatalf("GET holds %d references", refs)
	}
	start := time.Now()
	req, _ := http.NewRequest("PUT", u, strings.NewReader("new"))
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(req)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("PUT during stalled GET: %v", err)
	}
	resp.Body.Close()
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("PUT waited %v for the stalled GET", d)
	}
	// still being sent: not zeroed yet
	s.mu.Lock()
	if orig[len(orig)-1] != 's' {
		s.mu.Unlock()
		t.Fatal("zeroed while still being sent")
	}
	s.mu.Unlock()
	// the write timeout ends the answer; then the old bytes are zeroed
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		zeroed := orig[0] == 0 && orig[len(orig)-1] == 0
		s.mu.Unlock()
		if zeroed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("old document never zeroed after the stalled GET")
		}
		time.Sleep(50 * time.Millisecond)
	}
	io.Copy(io.Discard, conn) // the server closed it
}

// F8: uploads are limited while they are being received, not only when stored.
func TestDAVInflightCap(t *testing.T) {
	s, u, stop, err := serveDoc(context.Background(), "doc.docx", []byte("x"), func([]byte) error { return nil }, DocServerOptions{MaxPut: 1000})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	folder := u[:strings.LastIndex(u, "/")+1]
	c := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	// A: a chunked upload that sends a little and then stalls
	pr, pw := io.Pipe()
	aDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("PUT", folder+"a.tmp", pr)
		req.ContentLength = -1
		resp, err := c.Do(req)
		if err != nil {
			aDone <- -1
			return
		}
		resp.Body.Close()
		aDone <- resp.StatusCode
	}()
	pw.Write(bytes.Repeat([]byte("a"), 10))
	waitFor(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.inflight >= 1000 })
	// B fits next to A
	req, _ := http.NewRequest("PUT", folder+"b.tmp", strings.NewReader(strings.Repeat("b", 500)))
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("B: %v %v", err, resp)
	}
	resp.Body.Close()
	// C does not: refused while A is still being received
	pr2, pw2 := io.Pipe()
	go func() { pw2.Write(bytes.Repeat([]byte("c"), 10)); pw2.Close() }()
	req, _ = http.NewRequest("PUT", folder+"c.tmp", pr2)
	req.ContentLength = -1
	resp, err = c.Do(req)
	if err != nil || resp.StatusCode != 507 {
		t.Fatalf("C: %v %v", err, resp)
	}
	resp.Body.Close()
	// A finishes; nothing stays reserved
	pw.Write(bytes.Repeat([]byte("a"), 90))
	pw.Close()
	if code := <-aDone; code != 201 {
		t.Fatalf("A: %d", code)
	}
	s.mu.Lock()
	inflight := s.inflight
	s.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("still reserved: %d", inflight)
	}
	// a refused/broken upload gives its reservation back too
	pr3, pw3 := io.Pipe()
	go func() { pw3.Write([]byte("zz")); pw3.CloseWithError(errors.New("cut")) }()
	req, _ = http.NewRequest("PUT", u, pr3)
	req.ContentLength = -1
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
	}
	waitFor(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.inflight == 0 })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDAVServerTimeoutsSet(t *testing.T) {
	s, _, stop, err := serveDoc(context.Background(), "doc.docx", []byte("x"), func([]byte) error { return nil }, DocServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if s.srv.ReadTimeout <= 0 || s.srv.WriteTimeout <= 0 || s.srv.IdleTimeout <= 0 || s.srv.ReadHeaderTimeout <= 0 {
		t.Fatalf("timeouts %v %v %v %v", s.srv.ReadTimeout, s.srv.WriteTimeout, s.srv.IdleTimeout, s.srv.ReadHeaderTimeout)
	}
}
