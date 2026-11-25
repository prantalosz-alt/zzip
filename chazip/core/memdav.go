package core

// A minimal WebDAV server that serves ONE document from memory, on the loopback only,
// so an office program (LibreOffice) can open and save a document from a .zzip without
// the decrypted bytes being written to a file by Zzip. Every save (PUT, or PUT to a
// temporary name followed by MOVE onto the document) is handed to onSave, which locks
// it back into the archive.
//
// Who may talk to it:
//   - only connections to 127.0.0.1:<random port>, with Host exactly that;
//   - only paths under /<64 hex chars of a 32-byte random token>/;
//   - optionally (DocServerOptions.AllowConn) only connections whose other end belongs
//     to a given process (on Windows: soffice.bin of the verified LibreOffice, in Zzip's
//     job object), checked when the connection is accepted.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxDocPut is the largest document a WebDAV client may save (PUT) by default.
const MaxDocPut = 300 << 20

const (
	maxDocTemps  = 4        // temporary uploads kept at once (save to temp + MOVE)
	maxDAVBody   = 64 << 10 // PROPFIND / LOCK / PROPPATCH request bodies
	maxLockTime  = 3600     // seconds
	davAllow     = "OPTIONS, PROPFIND, GET, HEAD, PUT, LOCK, UNLOCK, MOVE, DELETE"
	davNamespace = "DAV:"
)

// Network limits (variables so tests can shorten them). A stalled client never holds
// a lock: these only bound how long it keeps a connection (and a buffer) busy.
var (
	davReadTimeout  = 5 * time.Minute // whole request, body included (300 MB on loopback: seconds)
	davWriteTimeout = 5 * time.Minute // whole answer (a GET of the document)
	davIdleTimeout  = 2 * time.Minute
	davSaveWindow   = time.Hour // answering a save waits for onSave (re-encrypting the archive)
)

// DocServerOptions tunes ServeDocWith. The zero value is what ServeDoc uses.
type DocServerOptions struct {
	// MaxPut is the largest upload accepted (0: MaxDocPut).
	MaxPut int64
	// AllowConn, if set, is asked for every accepted connection: remote is the
	// client's address, local the server's. false closes the connection unanswered.
	AllowConn func(remote, local *net.TCPAddr) bool
}

// ServeDoc serves data as the document `name` (one path segment) over WebDAV on
// 127.0.0.1 until stop is called or ctx ends. It returns the document's http:// URL.
//
// The server takes ownership of data: it is zeroed when replaced by a save and when
// the server stops (as soon as no answer still being sent reads it). onSave gets the bytes of every save; when it returns nil they
// become the document (and are owned and later zeroed by the server: onSave must not
// keep or change them); when it returns an error the client gets 500 and the document
// stays as it was. Saves are serialized. Uploads being received and temporary
// uploads together never hold more than 2×MaxPut bytes (checked while receiving).
func ServeDoc(ctx context.Context, name string, data []byte, onSave func(newData []byte) error) (url string, stop func(), err error) {
	return ServeDocWith(ctx, name, data, onSave, DocServerOptions{})
}

// ServeDocWith is ServeDoc with options.
func ServeDocWith(ctx context.Context, name string, data []byte, onSave func(newData []byte) error, opt DocServerOptions) (docURL string, stop func(), err error) {
	_, docURL, stop, err = serveDoc(ctx, name, data, onSave, opt)
	return docURL, stop, err
}

func serveDoc(ctx context.Context, name string, data []byte, onSave func(newData []byte) error, opt DocServerOptions) (s *docServer, docURL string, stop func(), err error) {
	if !validDocName(name) {
		return nil, "", nil, errors.New("μη έγκυρο όνομα εγγράφου")
	}
	if onSave == nil {
		return nil, "", nil, errors.New("χωρίς onSave")
	}
	if opt.MaxPut <= 0 {
		opt.MaxPut = MaxDocPut
	}
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, "", nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", nil, err
	}
	s = &docServer{
		name:    name,
		token:   hex.EncodeToString(tok),
		host:    ln.Addr().String(),
		doc:     &docBuf{data: data},
		mod:     time.Now().UTC().Truncate(time.Second),
		created: time.Now().UTC(),
		maxPut:  opt.MaxPut,
		onSave:  onSave,
		temps:   map[string]*docTemp{},
		locks:   map[string]bool{},
		doneCh:  make(chan struct{}),
	}
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       davReadTimeout,
		WriteTimeout:      davWriteTimeout,
		IdleTimeout:       davIdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	var l net.Listener = ln
	if opt.AllowConn != nil {
		l = &checkedListener{Listener: ln, allow: opt.AllowConn}
	}
	go s.srv.Serve(l)
	var once sync.Once
	stop = func() { once.Do(s.shutdown) }
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-s.doneCh:
		}
	}()
	return s, "http://" + s.host + s.docPath(), stop, nil
}

// validDocName: one non-empty path segment of sane characters.
func validDocName(n string) bool {
	if n == "" || n == "." || n == ".." || len(n) > 255 || strings.ContainsAny(n, "/\\") {
		return false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// docBuf is decrypted bytes that answers may still be sending: it is zeroed once it
// is retired (replaced, deleted, server stopped) AND no answer reads it any more.
// refs and dead are guarded by docServer.mu.
type docBuf struct {
	data []byte
	refs int
	dead bool
}

func (b *docBuf) retire() {
	b.dead = true
	if b.refs == 0 {
		Zero(b.data)
	}
}

func (b *docBuf) release() {
	if b.refs--; b.refs == 0 && b.dead {
		Zero(b.data)
	}
}

type docTemp struct {
	buf *docBuf
	mod time.Time
}

type docServer struct {
	name, token, host string
	maxPut            int64
	onSave            func([]byte) error
	srv               *http.Server
	created           time.Time

	saveMu sync.Mutex // one save at a time (onSave runs under it, not under mu)

	mu       sync.RWMutex
	closed   bool
	doc      *docBuf
	inflight int64 // bytes reserved by uploads being received
	mod      time.Time
	version  int
	temps    map[string]*docTemp
	locks    map[string]bool
	doneCh   chan struct{}
}

func (s *docServer) shutdown() {
	s.srv.Close() // listener and every connection: running handlers fail fast
	s.mu.Lock()
	s.closed = true
	s.doc.retire()
	for k, t := range s.temps {
		t.buf.retire()
		delete(s.temps, k)
	}
	s.mu.Unlock()
	close(s.doneCh)
}

func (s *docServer) folderPath() string { return "/" + s.token + "/" }
func (s *docServer) docPath() string    { return s.folderPath() + escapeSegment(s.name) }

// escapeSegment percent-encodes a path segment (spaces as %20, never "+").
func escapeSegment(n string) string { return url.PathEscape(n) }

// checkedListener closes connections whose peer AllowConn refuses.
type checkedListener struct {
	net.Listener
	allow func(remote, local *net.TCPAddr) bool
}

func (l *checkedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		r, ok1 := c.RemoteAddr().(*net.TCPAddr)
		lo, ok2 := c.LocalAddr().(*net.TCPAddr)
		if ok1 && ok2 && l.allow(r, lo) {
			return c, nil
		}
		c.Close()
	}
}

// ---- routing ----

type target int

const (
	tNone target = iota
	tFolder
	tDoc
	tTemp
)

// resolve maps a decoded URL path to what it names (tNone: not ours).
func (s *docServer) resolve(p string) (target, string) {
	if !strings.HasPrefix(p, "/") {
		return tNone, ""
	}
	rest := p[1:]
	seg, after, hasSlash := strings.Cut(rest, "/")
	if subtle.ConstantTimeCompare([]byte(seg), []byte(s.token)) != 1 {
		return tNone, ""
	}
	if !hasSlash || after == "" {
		return tFolder, ""
	}
	if !validDocName(after) {
		return tNone, ""
	}
	if after == s.name {
		return tDoc, after
	}
	return tTemp, after
}

func (s *docServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Host != s.host {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	t, name := s.resolve(r.URL.Path)
	if t == tNone || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		http.Error(w, "gone", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case "OPTIONS":
		w.Header().Set("DAV", "1, 2")
		w.Header().Set("MS-Author-Via", "DAV")
		w.Header().Set("Allow", davAllow)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	case "PROPFIND":
		s.propfind(w, r, t, name)
	case "GET", "HEAD":
		s.get(w, r, t, name)
	case "PUT":
		s.put(w, r, t, name)
	case "LOCK":
		s.lock(w, r, t, name)
	case "UNLOCK":
		s.unlock(w, r, t)
	case "MOVE":
		s.move(w, r, t, name)
	case "DELETE":
		s.deleteTemp(w, t, name)
	case "PROPPATCH":
		s.proppatch(w, r, t)
	case "COPY", "MKCOL":
		http.Error(w, "forbidden", http.StatusForbidden)
	default:
		w.Header().Set("Allow", davAllow)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ---- GET / HEAD ----

// get sends the bytes without holding the lock (a slow or stalled reader never blocks
// a save): it only keeps a reference, so the buffer is zeroed after it is done.
func (s *docServer) get(w http.ResponseWriter, r *http.Request, t target, name string) {
	var buf *docBuf
	var mod time.Time
	s.mu.Lock()
	switch t {
	case tDoc:
		buf, mod = s.doc, s.mod
		w.Header().Set("ETag", s.etag())
	case tTemp:
		if tp := s.temps[name]; tp != nil {
			buf, mod = tp.buf, tp.mod
		}
	}
	if buf != nil {
		buf.refs++
	}
	s.mu.Unlock()
	if buf == nil {
		if t == tTemp {
			http.NotFound(w, r)
		} else {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
		return
	}
	defer func() {
		s.mu.Lock()
		buf.release()
		s.mu.Unlock()
	}()
	w.Header().Set("Content-Type", contentType(name))
	http.ServeContent(w, r, "", mod, bytes.NewReader(buf.data))
}

func (s *docServer) etag() string {
	return `"` + strconv.Itoa(s.version) + `-` + strconv.FormatInt(s.mod.Unix(), 36) + `"`
}

func contentType(name string) string {
	if ct := mime.TypeByExtension(strings.ToLower(path.Ext(name))); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

// ---- PUT ----

// readBody reads at most max bytes; buffers that are outgrown are zeroed. reserve
// (if not nil) is asked for every byte of buffer before it is allocated; on success
// the returned reserved bytes stay reserved (the caller gives them back), on error
// readBody gives them back itself.
func readBody(r io.Reader, max, hint int64, reserve func(int64) bool, unreserve func(int64)) (data []byte, reserved int64, err error) {
	if hint < 0 || hint > max {
		hint = 0
	}
	fail := func(buf []byte, err error) ([]byte, int64, error) {
		Zero(buf)
		if unreserve != nil && reserved > 0 {
			unreserve(reserved)
		}
		return nil, 0, err
	}
	grow := func(n int64) bool {
		if reserve != nil {
			if !reserve(n) {
				return false
			}
			reserved += n
		}
		return true
	}
	if !grow(hint + 1) {
		return fail(nil, errNoRoom)
	}
	buf := make([]byte, 0, hint+1) // +1: the read that sees EOF needs room
	for {
		if len(buf) == cap(buf) {
			n := int64(cap(buf)) * 2
			if n < 64<<10 {
				n = 64 << 10
			}
			if n > max+1 {
				n = max + 1
			}
			if int64(cap(buf)) >= n {
				return fail(buf, errTooBig)
			}
			if !grow(n) {
				return fail(buf, errNoRoom)
			}
			nb := make([]byte, len(buf), n)
			copy(nb, buf)
			Zero(buf)
			if reserve != nil { // the old buffer is gone
				unreserve(int64(cap(buf)))
				reserved -= int64(cap(buf))
			}
			buf = nb
		}
		k, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+k]
		if int64(len(buf)) > max {
			return fail(buf, errTooBig)
		}
		if err == io.EOF {
			return buf, reserved, nil
		}
		if err != nil {
			return fail(buf, err)
		}
	}
}

var (
	errTooBig = errors.New("too big")
	errNoRoom = errors.New("no room")
)

// reserve books n bytes for an upload being received: uploads in flight plus stored
// temporary uploads stay within 2×maxPut.
func (s *docServer) reserve(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.inflight+s.tempBytes()+n > 2*s.maxPut {
		return false
	}
	s.inflight += n
	return true
}

func (s *docServer) unreserve(n int64) {
	s.mu.Lock()
	s.inflight -= n
	s.mu.Unlock()
}

// tempBytes: bytes held by temporary uploads (mu held).
func (s *docServer) tempBytes() int64 {
	var n int64
	for _, t := range s.temps {
		n += int64(cap(t.buf.data))
	}
	return n
}

func (s *docServer) put(w http.ResponseWriter, r *http.Request, t target, name string) {
	if t == tFolder {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Header.Get("Content-Range") != "" { // partial PUT: not supported
		http.Error(w, "partial put", http.StatusNotImplemented)
		return
	}
	if r.ContentLength > s.maxPut {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	if t == tTemp {
		s.mu.RLock()
		_, exists := s.temps[name]
		full := !exists && len(s.temps) >= maxDocTemps
		s.mu.RUnlock()
		if full {
			http.Error(w, "too many", http.StatusInsufficientStorage)
			return
		}
	}
	data, reserved, err := readBody(r.Body, s.maxPut, r.ContentLength, s.reserve, s.unreserve)
	switch {
	case errors.Is(err, errTooBig):
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	case errors.Is(err, errNoRoom):
		http.Error(w, "no room", http.StatusInsufficientStorage)
		return
	case err != nil:
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if t == tTemp {
		s.putTemp(w, name, data, reserved)
		return
	}
	defer s.unreserve(reserved)
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(davSaveWindow))
	if err := s.save(data); err != nil {
		http.Error(w, "save failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// putTemp stores a temporary upload; its reservation becomes stored bytes.
func (s *docServer) putTemp(w http.ResponseWriter, name string, data []byte, reserved int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight -= reserved
	if s.closed {
		Zero(data)
		http.Error(w, "gone", http.StatusServiceUnavailable)
		return
	}
	var total int64
	for k, t := range s.temps {
		if k != name {
			total += int64(len(t.buf.data))
		}
	}
	old := s.temps[name]
	if old == nil && len(s.temps) >= maxDocTemps || total+int64(len(data)) > s.maxPut {
		Zero(data)
		http.Error(w, "too many", http.StatusInsufficientStorage)
		return
	}
	if old != nil {
		old.buf.retire()
	}
	s.temps[name] = &docTemp{buf: &docBuf{data: data}, mod: time.Now().UTC().Truncate(time.Second)}
	if old != nil {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

// save hands data to onSave and, if it succeeds, makes it the document. data is
// owned by the server from here on (zeroed on failure).
func (s *docServer) save(data []byte) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		Zero(data)
		return errors.New("closed")
	}
	return s.saveBuf(&docBuf{data: data})
}

// saveBuf is save for a buffer that may already be referenced (a temporary upload).
func (s *docServer) saveBuf(b *docBuf) error {
	if err := s.callSave(b.data); err != nil {
		s.mu.Lock()
		b.retire()
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		b.retire()
		return nil // saved; the server stopped meanwhile
	}
	old := s.doc
	s.doc = b
	now := time.Now().UTC().Truncate(time.Second)
	if !now.After(s.mod) {
		now = s.mod.Add(time.Second) // every save changes getlastmodified
	}
	s.mod = now
	s.version++
	old.retire()
	return nil
}

// callSave runs onSave; a panic in it is a failed save, never a crash.
func (s *docServer) callSave(data []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("onSave: %v", r)
		}
	}()
	return s.onSave(data)
}

// ---- MOVE (temporary upload onto the document) and DELETE (temporary uploads) ----

func (s *docServer) move(w http.ResponseWriter, r *http.Request, t target, name string) {
	if t != tTemp {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	dt, _, ok := s.destination(r)
	if !ok || dt != tDoc {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Overwrite")), "F") {
		http.Error(w, "exists", http.StatusPreconditionFailed) // the document always exists
		return
	}
	s.mu.Lock()
	tp := s.temps[name]
	if tp != nil {
		delete(s.temps, name)
	}
	s.mu.Unlock()
	if tp == nil {
		http.NotFound(w, r)
		return
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(davSaveWindow))
	s.saveMu.Lock()
	err := s.saveBuf(tp.buf) // retires the upload on failure
	s.saveMu.Unlock()
	if err != nil {
		http.Error(w, "save failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// destination resolves the Destination header (absolute URL on this host, or a path).
func (s *docServer) destination(r *http.Request) (target, string, bool) {
	d := r.Header.Get("Destination")
	if d == "" {
		return tNone, "", false
	}
	u, err := url.Parse(d)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return tNone, "", false
	}
	if u.IsAbs() || u.Host != "" {
		if u.Scheme != "http" || u.Host != s.host || u.User != nil {
			return tNone, "", false
		}
	}
	t, n := s.resolve(u.Path)
	return t, n, t != tNone
}

func (s *docServer) deleteTemp(w http.ResponseWriter, t target, name string) {
	if t != tTemp {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	tp := s.temps[name]
	if tp != nil {
		tp.buf.retire()
		delete(s.temps, name)
	}
	s.mu.Unlock()
	if tp == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- LOCK / UNLOCK: well-formed but advisory only (the client is the only user) ----

func (s *docServer) lock(w http.ResponseWriter, r *http.Request, t target, name string) {
	if t == tFolder {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	body, _, err := readBody(io.LimitReader(r.Body, maxDAVBody+1), maxDAVBody, -1, nil, nil)
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := checkXML(body, "lockinfo"); err != nil {
			http.Error(w, "bad xml", http.StatusBadRequest)
			return
		}
	}
	timeout := maxLockTime
	for _, part := range strings.Split(r.Header.Get("Timeout"), ",") {
		part = strings.TrimSpace(part)
		if n, err := strconv.Atoi(strings.TrimPrefix(part, "Second-")); err == nil && strings.HasPrefix(part, "Second-") && n > 0 {
			if n < timeout {
				timeout = n
			}
			break
		}
	}
	s.mu.Lock()
	tok := ""
	refresh := len(bytes.TrimSpace(body)) == 0
	if refresh { // refresh: If: (<opaquelocktoken:…>)
		for k := range s.locks {
			if strings.Contains(r.Header.Get("If"), "<"+k+">") {
				tok = k
			}
		}
		if tok == "" {
			s.mu.Unlock()
			http.Error(w, "no such lock", http.StatusPreconditionFailed)
			return
		}
	} else {
		if len(s.locks) >= 64 { // bounded: forget the old ones
			s.locks = map[string]bool{}
		}
		tok = newLockToken()
		s.locks[tok] = true
	}
	status := http.StatusOK
	if t == tTemp && s.temps[name] == nil && !refresh { // lock on an unmapped URL creates an empty resource
		if len(s.temps) >= maxDocTemps {
			delete(s.locks, tok)
			s.mu.Unlock()
			http.Error(w, "too many", http.StatusInsufficientStorage)
			return
		}
		s.temps[name] = &docTemp{buf: &docBuf{data: []byte{}}, mod: time.Now().UTC().Truncate(time.Second)}
		status = http.StatusCreated
	}
	s.mu.Unlock()
	root := s.folderPath() + escapeSegment(name)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	b.WriteString(`<D:prop xmlns:D="DAV:"><D:lockdiscovery>`)
	writeActiveLock(&b, tok, timeout, root)
	b.WriteString(`</D:lockdiscovery></D:prop>`)
	w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	if !refresh {
		w.Header().Set("Lock-Token", "<"+tok+">")
	}
	w.WriteHeader(status)
	io.WriteString(w, b.String())
}

func writeActiveLock(b *strings.Builder, tok string, timeout int, root string) {
	b.WriteString(`<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>`)
	fmt.Fprintf(b, `<D:timeout>Second-%d</D:timeout>`, timeout)
	b.WriteString(`<D:locktoken><D:href>` + xmlEsc(tok) + `</D:href></D:locktoken>`)
	b.WriteString(`<D:lockroot><D:href>` + xmlEsc(root) + `</D:href></D:lockroot></D:activelock>`)
}

func newLockToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return "opaquelocktoken:" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (s *docServer) unlock(w http.ResponseWriter, r *http.Request, t target) {
	if t == tFolder {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	tok := strings.TrimSpace(r.Header.Get("Lock-Token"))
	tok = strings.TrimSuffix(strings.TrimPrefix(tok, "<"), ">")
	if tok == "" {
		http.Error(w, "no lock token", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	known := s.locks[tok]
	delete(s.locks, tok)
	s.mu.Unlock()
	if !known {
		http.Error(w, "no such lock", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- PROPFIND / PROPPATCH ----

// davProp is a property name in a request.
type davProp struct{ space, local string }

// parsePropfind returns the requested properties (nil: all of them).
func parsePropfind(body []byte) ([]davProp, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil
	}
	d := xml.NewDecoder(bytes.NewReader(body))
	var props []davProp
	depth, inProp, sawRoot := 0, false, false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch e := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 1:
				if e.Name.Space != davNamespace || e.Name.Local != "propfind" {
					return nil, errors.New("not propfind")
				}
				sawRoot = true
			case depth == 2 && e.Name.Space == davNamespace && (e.Name.Local == "allprop" || e.Name.Local == "propname"):
				return nil, nil
			case depth == 2 && e.Name.Space == davNamespace && e.Name.Local == "prop":
				inProp = true
			case depth == 3 && inProp:
				if len(props) < 64 {
					props = append(props, davProp{e.Name.Space, e.Name.Local})
				}
			}
		case xml.EndElement:
			if depth == 2 {
				inProp = false
			}
			depth--
		}
	}
	if !sawRoot {
		return nil, errors.New("no propfind")
	}
	return props, nil
}

// checkXML: body is well-formed XML whose root is DAV:<root>.
func checkXML(body []byte, root string) error {
	d := xml.NewDecoder(bytes.NewReader(body))
	first := true
	for {
		tok, err := d.Token()
		if err == io.EOF {
			if first {
				return errors.New("empty")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if e, ok := tok.(xml.StartElement); ok && first {
			if e.Name.Space != davNamespace || e.Name.Local != root {
				return errors.New("unexpected root")
			}
			first = false
		}
	}
}

type resource struct {
	href   string
	name   string
	folder bool
	size   int64
	mod    time.Time
	etag   string
}

func (s *docServer) propfind(w http.ResponseWriter, r *http.Request, t target, name string) {
	body, _, err := readBody(io.LimitReader(r.Body, maxDAVBody+1), maxDAVBody, -1, nil, nil)
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	want, err := parsePropfind(body)
	if err != nil {
		http.Error(w, "bad xml", http.StatusBadRequest)
		return
	}
	depth := strings.TrimSpace(r.Header.Get("Depth"))
	if depth != "" && depth != "0" && depth != "1" && !strings.EqualFold(depth, "infinity") {
		http.Error(w, "bad depth", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	doc := resource{href: s.docPath(), name: s.name, size: int64(len(s.doc.data)), mod: s.mod, etag: s.etag()}
	folder := resource{href: s.folderPath(), name: s.token, folder: true, mod: s.mod}
	var res []resource
	switch t {
	case tDoc:
		res = []resource{doc}
	case tTemp:
		tp := s.temps[name]
		if tp == nil {
			s.mu.RUnlock()
			http.NotFound(w, r)
			return
		}
		res = []resource{{href: s.folderPath() + escapeSegment(name), name: name, size: int64(len(tp.buf.data)), mod: tp.mod}}
	case tFolder:
		res = []resource{folder}
		if depth != "0" { // 1 (and infinity, treated as 1: the folder has no subfolders)
			res = append(res, doc)
			for n, tp := range s.temps {
				res = append(res, resource{href: s.folderPath() + escapeSegment(n), name: n, size: int64(len(tp.buf.data)), mod: tp.mod})
			}
		}
	}
	s.mu.RUnlock()
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n" + `<D:multistatus xmlns:D="DAV:">`)
	for _, rs := range res {
		s.writeResponse(&b, rs, want)
	}
	b.WriteString(`</D:multistatus>`)
	w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusMultiStatus)
	io.WriteString(w, b.String())
}

// davProps are the live properties this server knows, in answer order.
var davProps = []string{"displayname", "resourcetype", "getcontentlength", "getcontenttype", "getlastmodified", "creationdate", "getetag", "supportedlock", "lockdiscovery"}

func (s *docServer) propValue(rs resource, local string) (string, bool) {
	switch local {
	case "displayname":
		return xmlEsc(rs.name), true
	case "resourcetype":
		if rs.folder {
			return `<D:collection/>`, true
		}
		return "", true
	case "getcontentlength":
		if rs.folder {
			return "", false
		}
		return strconv.FormatInt(rs.size, 10), true
	case "getcontenttype":
		if rs.folder {
			return "", false
		}
		return xmlEsc(contentType(rs.name)), true
	case "getlastmodified":
		return rs.mod.UTC().Format(http.TimeFormat), true
	case "creationdate":
		return s.created.Format(time.RFC3339), true
	case "getetag":
		if rs.etag == "" {
			return "", false
		}
		return xmlEsc(rs.etag), true
	case "supportedlock":
		if rs.folder {
			return "", true
		}
		return `<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>`, true
	case "lockdiscovery":
		return "", true // never reported: the client must not think someone else holds it
	}
	return "", false
}

func (s *docServer) writeResponse(b *strings.Builder, rs resource, want []davProp) {
	b.WriteString(`<D:response><D:href>` + xmlEsc(rs.href) + `</D:href>`)
	var ok, missing strings.Builder
	if want == nil {
		for _, p := range davProps {
			if v, found := s.propValue(rs, p); found {
				writeProp(&ok, davNamespace, p, v)
			}
		}
	} else {
		for _, p := range want {
			if p.space == davNamespace {
				if v, found := s.propValue(rs, p.local); found {
					writeProp(&ok, davNamespace, p.local, v)
					continue
				}
			}
			writeProp(&missing, p.space, p.local, "")
		}
	}
	if ok.Len() > 0 {
		b.WriteString(`<D:propstat><D:prop>` + ok.String() + `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>`)
	}
	if missing.Len() > 0 {
		b.WriteString(`<D:propstat><D:prop>` + missing.String() + `</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>`)
	}
	b.WriteString(`</D:response>`)
}

func writeProp(b *strings.Builder, space, local, value string) {
	if !validXMLName(local) {
		return
	}
	switch space {
	case davNamespace:
		b.WriteString(`<D:` + local + `>` + value + `</D:` + local + `>`)
		return
	case "": // no namespace: unprefixed (no default namespace is declared in answers)
		b.WriteString(`<` + local + `>` + value + `</` + local + `>`)
		return
	}
	b.WriteString(`<X:` + local + ` xmlns:X="` + xmlEsc(space) + `">` + value + `</X:` + local + `>`)
}

func validXMLName(n string) bool {
	if n == "" || len(n) > 128 {
		return false
	}
	for i, r := range n {
		ok := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 0x7f ||
			i > 0 && (r == '-' || r == '.' || r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func xmlEsc(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// proppatch refuses every change (403 per property, as RFC 4918 allows), so a client
// that sets properties after saving sees a normal answer.
func (s *docServer) proppatch(w http.ResponseWriter, r *http.Request, t target) {
	if t != tDoc {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	body, _, err := readBody(io.LimitReader(r.Body, maxDAVBody+1), maxDAVBody, -1, nil, nil)
	if err != nil || checkXML(body, "propertyupdate") != nil {
		http.Error(w, "bad xml", http.StatusBadRequest)
		return
	}
	var names []davProp
	d := xml.NewDecoder(bytes.NewReader(body))
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 4 && len(names) < 64 { // propertyupdate/set|remove/prop/<name>
				names = append(names, davProp{e.Name.Space, e.Name.Local})
			}
		case xml.EndElement:
			depth--
		}
	}
	var props strings.Builder
	for _, p := range names {
		writeProp(&props, p.space, p.local, "")
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n" + `<D:multistatus xmlns:D="DAV:"><D:response><D:href>` + xmlEsc(s.docPath()) + `</D:href>`)
	b.WriteString(`<D:propstat><D:prop>` + props.String() + `</D:prop><D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat></D:response></D:multistatus>`)
	w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusMultiStatus)
	io.WriteString(w, b.String())
}
