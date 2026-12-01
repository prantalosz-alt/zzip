package core

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func sendRand(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func sendEnc(t testing.TB, key []byte, meta SendMeta, plain []byte) []byte {
	var buf bytes.Buffer
	if err := SendEncrypt(&buf, key, meta, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var sendSizes = []int{0, 1, 15, SendChunk - 1, SendChunk, SendChunk + 1, 2 * SendChunk, 3*SendChunk + 5}

func TestSendRoundTrip(t *testing.T) {
	key := sendRand(t, 32)
	for _, n := range sendSizes {
		plain := sendRand(t, n)
		meta := SendMeta{Kind: "file", Name: "Έγγραφο τεστ.pdf", Size: int64(n)}
		ct := sendEnc(t, key, meta, plain)
		hl := sendFixedLen + int(ct[16])<<24 + int(ct[17])<<16 + int(ct[18])<<8 + int(ct[19])
		if want := SendCipherSize(hl, SendPaddedSize(int64(n))); int64(len(ct)) != want {
			t.Fatalf("n=%d: ciphertext %d bytes, SendCipherSize says %d", n, len(ct), want)
		}
		if (hl-sendFixedLen-sendTagSize)%sendMetaPad != 0 {
			t.Fatalf("meta not padded: %d", hl)
		}
		m, got, err := SendDecrypt(ct, key)
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(got, plain) || m.Name != meta.Name || m.Size != int64(n) || m.Kind != "file" {
			t.Fatalf("n=%d: round trip mismatch (%+v)", n, m)
		}
	}
}

func TestSendSizeMismatch(t *testing.T) {
	var buf bytes.Buffer
	err := SendEncrypt(&buf, sendRand(t, 32), SendMeta{Kind: "file", Name: "a", Size: 10}, bytes.NewReader(make([]byte, 9)))
	if err == nil {
		t.Fatal("short input accepted")
	}
}

func TestSendTamper(t *testing.T) {
	key := sendRand(t, 32)
	plain := sendRand(t, 2*SendChunk+100)
	ct := sendEnc(t, key, SendMeta{Kind: "file", Name: "x.bin", Size: int64(len(plain))}, plain)
	hl := len(ct) - int(SendCipherSize(0, SendPaddedSize(int64(len(plain)))))
	c0 := hl                           // first chunk
	c1 := hl + SendChunk + sendTagSize // second chunk
	c2 := c1 + SendChunk + sendTagSize // last chunk
	mod := func(f func([]byte) []byte) []byte { return f(bytes.Clone(ct)) }
	cases := map[string][]byte{
		"magic":      mod(func(b []byte) []byte { b[0] ^= 1; return b }),
		"chunk log":  mod(func(b []byte) []byte { b[7] = 21; return b }),
		"prefix":     mod(func(b []byte) []byte { b[9] ^= 1; return b }),
		"meta len":   mod(func(b []byte) []byte { b[19] ^= 0x10; return b }),
		"meta":       mod(func(b []byte) []byte { b[sendFixedLen+3] ^= 1; return b }),
		"chunk0":     mod(func(b []byte) []byte { b[c0+5] ^= 1; return b }),
		"chunk1 tag": mod(func(b []byte) []byte { b[c2-1] ^= 1; return b }),
		"last":       mod(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }),
		"truncated":  ct[:c2], // cut at a chunk boundary
		"cut inside": ct[:len(ct)-1],
		"appended":   append(bytes.Clone(ct), 0),
		"swap chunks": mod(func(b []byte) []byte {
			x := bytes.Clone(b[c0:c1])
			copy(b[c0:c1], b[c1:c2])
			copy(b[c1:c2], x)
			return b
		}),
		"header only": ct[:hl],
		"empty":       nil,
	}
	for name, bad := range cases {
		if _, _, err := SendDecrypt(bad, key); err == nil {
			t.Errorf("%s: tampering not detected", name)
		}
	}
	if _, _, err := SendDecrypt(ct, sendRand(t, 32)); err != ErrSendCorrupt {
		t.Errorf("wrong key: %v", err)
	}
	// The second link's header can't be glued to the first link's chunks.
	ct2 := sendEnc(t, key, SendMeta{Kind: "file", Name: "x.bin", Size: int64(len(plain))}, plain)
	mixed := append(bytes.Clone(ct2[:hl]), ct[hl:]...)
	if _, _, err := SendDecrypt(mixed, key); err == nil {
		t.Error("chunks from another link accepted")
	}
}

func TestSendLinkParse(t *testing.T) {
	key := sendRand(t, 32)
	l := SendLinkURL("https://x.github.io/send/", "abcdEFGH1234_-xy", key)
	for _, s := range []string{l, "  " + l + "\n", "abcdEFGH1234_-xy." + base64.RawURLEncoding.EncodeToString(key)} {
		id, k, err := ParseSendLink(s)
		if err != nil || id != "abcdEFGH1234_-xy" || !bytes.Equal(k, key) {
			t.Fatalf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "https://x/#", "https://x/#short.key", l[:len(l)-1], l[:strings.LastIndex(l, ".")] + l[strings.LastIndex(l, ".")+1:], "https://x/#abcdEFGH1234_-x!." + base64.RawURLEncoding.EncodeToString(key)} {
		if _, _, err := ParseSendLink(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestSendSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"../../evil.exe":                  "evil.exe",
		`C:\Windows\x.dll`:                "x.dll",
		"a:b?.txt":                        "a_b_.txt",
		"":                                "αρχείο",
		"..":                              "αρχείο",
		"name. ":                          "name",
		"Φωτογραφίες":                     "Φωτογραφίες",
		"report\x00.pdf":                  "report_.pdf",
		"photo\u202Egpj.exe":              "photo_gpj.exe", // right-to-left override
		"a\u200Bb\uFEFF.txt":              "a_b_.txt",      // zero-width space, BOM
		"x\u0085y\u2028.doc":              "x_y_.doc",      // C1 control, line separator
		"p\uE000q.txt":                    "p_q.txt",       // private use
		"\u202Dfile\u2066.pdf ":           "_file_.pdf",
		"bad\xffutf8.txt":                 "bad_utf8.txt",
		strings.Repeat("α", 300):          strings.Repeat("α", 120),
		strings.Repeat("β", 300) + ".exe": strings.Repeat("β", 116) + ".exe",
		strings.Repeat("γ", 119) + ". " + strings.Repeat("δ", 20): strings.Repeat("γ", 119),
		"CON":         "_CON",
		"con.txt":     "_con.txt",
		"aux.txt":     "_aux.txt",
		"Nul":         "_Nul",
		"COM1.tar.gz": "_COM1.tar.gz",
		"lpt9":        "_lpt9",
		"COM¹.txt":    "_COM¹.txt",
		"ｃｏｎ.txt":     "_ｃｏｎ.txt", // NFKC look-alike
		"CON .txt":    "_CON .txt",
		"CONIN$":      "_CONIN$",
		"COM10.txt":   "COM10.txt",
		"console.txt": "console.txt",
		"a．":          "a．_", // fullwidth full stop: NFKC "."
	} {
		if got := SafeSendName(in, "file"); got != want {
			t.Errorf("SafeSendName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := SafeSendName("files", "zip"); got != "files.zip" {
		t.Error(got)
	}
}

func TestSendRisky(t *testing.T) {
	for _, n := range []string{"a.exe", "A.EXE", "run.Bat", "x.ps1", "s.js", "link.lnk", "w.url", "p.jar", "SafeSendName(evil\u202Egpj.exe)"} {
		if strings.HasPrefix(n, "SafeSendName(") {
			n = SafeSendName(n[13:len(n)-1], "file")
		}
		if !SendRiskyName(n) {
			t.Errorf("%q not flagged", n)
		}
	}
	for _, n := range []string{"a.pdf", "exe", "a.exe.txt", "photo.jpg", "a.zip"} {
		if SendRiskyName(n) {
			t.Errorf("%q flagged", n)
		}
	}
	m := SendMeta{Kind: "zip", Name: "x.zip", Files: []SendFile{{Name: "ok.txt"}, {Name: "setup.msi"}, {Name: "b\u202Efdp.scr"}}}
	if got := m.Risky(); len(got) != 2 || got[0] != "setup.msi" || got[1] != "b_fdp.scr" {
		t.Errorf("Risky() = %q", got)
	}
}

func TestSendZoneIdentifier(t *testing.T) {
	z := string(SendZoneIdentifier("https://user.github.io/zzip-send/#SECRETKEY"))
	want := "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://user.github.io/\r\nHostUrl=https://user.github.io/\r\n"
	if z != want {
		t.Errorf("got %q", z)
	}
	if z := string(SendZoneIdentifier("not a url")); z != "[ZoneTransfer]\r\nZoneId=3\r\n" {
		t.Errorf("got %q", z)
	}
}

func writeSendFiles(t *testing.T) []string {
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "b"), 0o700)
	files := map[string][]byte{
		"Σημειώσεις.txt":   []byte("γεια σου κόσμε\n"),
		"b/Σημειώσεις.txt": []byte("δεύτερο αρχείο με το ίδιο όνομα"),
		"big.bin":          sendRand(t, SendChunk+12345),
		"empty.dat":        nil,
	}
	var paths []string
	for _, n := range []string{"Σημειώσεις.txt", "b/Σημειώσεις.txt", "big.bin", "empty.dat"} {
		p := filepath.Join(d, filepath.FromSlash(n))
		if err := os.WriteFile(p, files[n], 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

func TestSendPackReservedNames(t *testing.T) {
	d := t.TempDir()
	var paths []string
	for _, n := range []string{"aux.txt", "COM1.tar.gz", "ｃｏｎ.txt", "x\u202Egpj.exe", "Con.txt"} {
		os.Mkdir(filepath.Join(d, fmt.Sprint(len(paths))), 0o700)
		p := filepath.Join(d, fmt.Sprint(len(paths)), n)
		if err := os.WriteFile(p, []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	meta, plain, err := SendPack(context.Background(), paths)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"_aux.txt", "_COM1.tar.gz", "_ｃｏｎ.txt", "x_gpj.exe", "_Con.txt"}
	for i, f := range zr.File {
		if f.Name != want[i] || meta.Files[i].Name != want[i] {
			t.Errorf("entry %d: zip %q, meta %q, want %q", i, f.Name, meta.Files[i].Name, want[i])
		}
	}
	// ...and nothing in it is refused by Zzip's own extraction rules.
	for _, f := range zr.File {
		if _, err := safeJoin(d, f.Name); err != nil {
			t.Errorf("%q: %v", f.Name, err)
		}
	}
	m, _, err := SendPack(context.Background(), paths[2:3])
	if err != nil || m.Name != "_ｃｏｎ.txt" {
		t.Errorf("single file name %q (%v)", m.Name, err)
	}
}

func TestSendPackZip(t *testing.T) {
	paths := writeSendFiles(t)
	meta, plain, err := SendPack(context.Background(), paths)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Kind != "zip" || len(meta.Files) != 4 || meta.Size != int64(len(plain)) {
		t.Fatalf("meta %+v", meta)
	}
	key := sendRand(t, 32)
	m2, got, err := SendDecrypt(sendEnc(t, key, meta, plain), key)
	if err != nil || !bytes.Equal(got, plain) || !strings.HasSuffix(m2.Name, ".zip") {
		t.Fatalf("decrypt: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(got), int64(len(got)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Σημειώσεις.txt", "Σημειώσεις (2).txt", "big.bin", "empty.dat"}
	for i, f := range zr.File {
		if f.Name != want[i] {
			t.Errorf("entry %d: %q, want %q", i, f.Name, want[i])
		}
		if f.Method != zip.Store || f.Flags&0x8 != 0 {
			t.Errorf("%s: method %d flags %#x (want stored, no data descriptor)", f.Name, f.Method, f.Flags)
		}
		if f.NonUTF8 {
			t.Errorf("%s: not marked UTF-8", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc) // checks the CRC too
		rc.Close()
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		orig, _ := os.ReadFile(paths[i])
		if !bytes.Equal(b, orig) {
			t.Errorf("%s: content differs", f.Name)
		}
	}

	// A single file travels as itself.
	meta, plain, err = SendPack(context.Background(), paths[:1])
	if err != nil || meta.Kind != "file" || meta.Name != "Σημειώσεις.txt" || string(plain) != "γεια σου κόσμε\n" {
		t.Fatalf("single: %+v %v", meta, err)
	}
	if _, _, err := SendPack(context.Background(), []string{filepath.Dir(paths[0])}); err == nil {
		t.Error("folder accepted")
	}
}

// TestSendJSInterop runs the recipient page's own decrypt code (extracted from
// web/send/index.html) under node's WebCrypto against Go-made ciphertexts.
func TestSendJSInterop(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	page, err := os.ReadFile("../web/send/index.html")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)// BEGIN ZZSEND CORE.*// END ZZSEND CORE`).Find(page)
	if m == nil {
		t.Fatal("core markers not found in the page")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "core.js"), m, 0o600)

	type vec struct {
		Name, Frag, Sha string
		Size            int
		Bad             bool
	}
	var vecs []vec
	key := sendRand(t, 32)
	id := "AbCdEfGh12345_-Z"
	frag := "#" + id + "." + base64.RawURLEncoding.EncodeToString(key)
	add := func(name string, ct, plain []byte, bad bool) {
		os.WriteFile(filepath.Join(dir, name), ct, 0o600)
		s := sha256.Sum256(plain)
		vecs = append(vecs, vec{Name: name, Frag: frag, Sha: fmt.Sprintf("%x", s), Size: len(plain), Bad: bad})
	}
	for _, n := range sendSizes {
		plain := sendRand(t, n)
		add(fmt.Sprintf("f%d", n), sendEnc(t, key, SendMeta{Kind: "file", Name: "Αρχείο/../x.pdf", Size: int64(n)}, plain), plain, false)
		// links made before 2.4 (version 1, no padding) still open in the page
		add(fmt.Sprintf("f%d-v1", n), sendEncV1(t, key, SendMeta{Kind: "file", Name: "Αρχείο/../x.pdf", Size: int64(n)}, plain), plain, false)
	}
	// a v1 link claiming padding, and a v2 link whose pad does not fit: refused
	add("v1-pad", sendEncV1(t, key, SendMeta{Kind: "file", Name: "x.pdf", Size: 10, Pad: 6}, make([]byte, 16)), nil, true)
	paths := writeSendFiles(t)
	meta, zplain, err := SendPack(context.Background(), paths)
	if err != nil {
		t.Fatal(err)
	}
	zct := sendEnc(t, key, meta, zplain)
	add("zip", zct, zplain, false)
	bad := bytes.Clone(zct)
	bad[len(bad)-20] ^= 1
	add("tampered", bad, nil, true)
	add("truncated", zct[:len(zct)-SendChunk/2], nil, true)
	vj, _ := json.Marshal(vecs)
	os.WriteFile(filepath.Join(dir, "vecs.json"), vj, 0o600)
	names := []string{"../../evil.exe", `C:\\Windows\\x.dll`, "a:b?.txt", "", "..", "name. ", "Φωτογραφίες.jpg",
		"report\x00.pdf", "photo\u202Egpj.exe", "a\u200Bb\uFEFF.txt", "x\u0085y\u2028.doc", "\u202Dfile\u2066.pdf ",
		strings.Repeat("α", 300), strings.Repeat("β", 300) + ".exe", ".hidden", "run.BAT", "κείμενο.js", "a.exe.txt", "a.Url",
		"p\uE000q.txt", "bad\xffutf8.txt", strings.Repeat("γ", 119) + ". " + strings.Repeat("δ", 20), strings.Repeat("γ", 118) + ". " + strings.Repeat("δ", 10), "CON", "con.txt", "aux.txt",
		"Nul", "COM1.tar.gz", "lpt9", "COM¹.txt", "ｃｏｎ.txt", "CON .txt", "CONIN$", "conout$.log", "COM10.txt", "console.txt",
		"a．", "ﬁle.txt", "COM\u00b2", "LPT0.x", "\U0001F600.png", "x\U000E0001y.txt", "files"}
	type nameVec struct {
		In, Kind, Safe string
		Risky          bool
	}
	var nv []nameVec
	for _, n := range names {
		for _, k := range []string{"file", "zip"} {
			safe := SafeSendName(n, k)
			nv = append(nv, nameVec{n, k, safe, SendRiskyName(safe)})
		}
	}
	nj, _ := json.Marshal(nv)
	os.WriteFile(filepath.Join(dir, "names.json"), nj, 0o600)

	harness := `
const fs = require("fs"), path = require("path"), nodeCrypto = require("crypto");
if (!globalThis.crypto) globalThis.crypto = nodeCrypto.webcrypto;
const dir = process.argv[2];
const ZZ = new Function(fs.readFileSync(path.join(dir, "core.js"), "utf8") + "\n; return ZZ;")();
(async () => {
  const vecs = JSON.parse(fs.readFileSync(path.join(dir, "vecs.json"), "utf8"));
  const out = [];
  for (const v of vecs) {
    const { key } = ZZ.parseFragment(v.Frag);
    const ct = new Uint8Array(fs.readFileSync(path.join(dir, v.Name)));
    try {
      const { meta, data } = await ZZ.decrypt(ct, key);
      const sha = nodeCrypto.createHash("sha256").update(data).digest("hex");
      out.push({ name: v.Name, ok: true, sha, size: data.length, file: meta.name, kind: meta.kind, files: (meta.files || []).length });
    } catch (e) { out.push({ name: v.Name, ok: false, err: e.message }); }
  }
  const bad = [];
  for (const n of JSON.parse(fs.readFileSync(path.join(dir, "names.json"), "utf8"))) {
    // the page flags a superset of Go's extensions: it may never miss one Go flags
    const safe = ZZ.safeName(n.In, n.Kind), r = ZZ.risky(safe);
    if (safe !== n.Safe || (n.Risky && !r)) bad.push({ in: n.In, kind: n.Kind, go: n.Safe, js: safe, goRisky: n.Risky, jsRisky: r });
  }
  if (bad.length) { console.error("safeName/risky differ from Go: " + JSON.stringify(bad)); process.exit(1); }
  const ext = [];
  for (const e of [".dll", ".msc", ".scf", ".inf", ".chm", ".docm", ".xlsm", ".pptm", ".iso", ".img", ".vhd", ".vhdx", ".appref-ms",
    ".gadget", ".xll", ".sct", ".jnlp", ".cab", ".html", ".htm", ".hta", ".svg", ".lnk", ".url", ".exe"])
    for (const n of ["a" + e, "A" + e.toUpperCase(), "a.pdf" + e, "a" + e + ". ."]) if (!ZZ.risky(n)) ext.push(n);
  for (const n of ["a.pdf", "a.exe.txt", "a.docx", "a.zip", "a.xlsx", "readme"]) if (ZZ.risky(n)) ext.push("flagged " + n);
  for (const [n, d] of [["a.pdf.exe", true], ["Τιμολόγιο.PDF   .ExE", true], ["a.exe", false], ["a.b.c.reallylong.exe", false], ["a.pdf", false]])
    if (ZZ.doubleExt(n) !== d) ext.push("doubleExt " + n);
  if (ext.length) { console.error("risky extensions: " + JSON.stringify(ext)); process.exit(1); }
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
`
	hp := filepath.Join(dir, "harness.js")
	os.WriteFile(hp, []byte(harness), 0o600)
	out, err := exec.Command(node, hp, dir).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var res []struct {
		Name, Sha, File, Kind, Err string
		Ok                         bool
		Size, Files                int
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for i, r := range res {
		v := vecs[i]
		if v.Bad {
			if r.Ok || r.Err != "corrupt" {
				t.Errorf("%s: JS accepted a tampered file (%+v)", v.Name, r)
			}
			continue
		}
		if !r.Ok || r.Sha != v.Sha || r.Size != v.Size {
			t.Errorf("%s: JS result %+v", v.Name, r)
		}
		if v.Name == "zip" && (r.Kind != "zip" || r.Files != 4 || !strings.HasSuffix(r.File, ".zip")) {
			t.Errorf("zip meta from JS: %+v", r)
		}
		if strings.HasPrefix(v.Name, "f") && r.File != "x.pdf" {
			t.Errorf("JS kept an unsafe name: %q", r.File)
		}
	}
	if len(res) != len(vecs) {
		t.Fatalf("JS returned %d results for %d vectors", len(res), len(vecs))
	}
}

// TestSendPageCSP: the page's CSP hashes must match its inline script and style
// (they need recomputing after every edit of the page; ZZIP_UPDATE_CSP=1 rewrites them).
func TestSendPageCSP(t *testing.T) {
	page, err := os.ReadFile("../web/send/index.html")
	if err != nil {
		t.Fatal(err)
	}
	csp := regexp.MustCompile(`http-equiv="Content-Security-Policy" content="([^"]+)"`).FindSubmatch(page)
	if csp == nil {
		t.Fatal("no CSP")
	}
	for _, tag := range []string{"script", "style"} {
		body := regexp.MustCompile(`(?s)<` + tag + `>(.*?)</` + tag + `>`).FindSubmatch(page)
		sum := sha256.Sum256(body[1])
		want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !bytes.Contains(csp[1], []byte(tag+"-src "+want)) {
			if os.Getenv("ZZIP_UPDATE_CSP") == "1" {
				fixed := regexp.MustCompile(tag+`-src 'sha256-[A-Za-z0-9+/=]+'`).ReplaceAll(csp[1], []byte(tag+"-src "+want))
				page = bytes.Replace(page, csp[1], fixed, 1)
				csp[1] = fixed
				os.WriteFile("../web/send/index.html", page, 0o644)
				t.Logf("%s-src updated", tag)
				continue
			}
			t.Errorf("%s-src hash out of date (ZZIP_UPDATE_CSP=1 rewrites it); want %s", tag, want)
		}
	}
	for _, bad := range []string{"http://", "<script src", "<link rel=\"stylesheet\"", "unsafe-inline", "unsafe-eval", "googleapis", "cdn"} {
		if bytes.Contains(bytes.ToLower(page), []byte(strings.ToLower(bad))) {
			t.Errorf("page contains %q", bad)
		}
	}
}

// fakeSendServer imitates the zzip-send function and Storage closely enough to
// run the Go client end to end.
type fakeSendServer struct {
	mu        sync.Mutex
	objects   map[string][]byte
	left      map[string]int
	tokens    map[string]string
	srv       *httptest.Server
	sawAPIKey bool
}

func newFakeSendServer(t *testing.T) *fakeSendServer {
	f := &fakeSendServer{objects: map[string][]byte{}, left: map[string]int{}, tokens: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("apikey") == "test-key" {
			f.sawAPIKey = true
		}
		id := r.URL.Query().Get("id")
		switch {
		case r.Method == "POST" && r.URL.Path == "/functions/v1/zzip-send/create":
			var in struct{ Size, ExpiresIn, MaxDownloads int }
			json.NewDecoder(r.Body).Decode(&in)
			if in.ExpiresIn != 86400 || in.Size <= 0 {
				w.WriteHeader(400)
				return
			}
			id := "ID000000000000" + fmt.Sprintf("%02d", len(f.left))
			f.left[id] = in.MaxDownloads
			f.tokens[id] = strings.Repeat("t", 43)
			json.NewEncoder(w).Encode(map[string]string{"id": id, "deleteToken": f.tokens[id],
				"uploadUrl": f.srv.URL + "/storage/v1/object/upload/sign/zzip-send/" + id + "?token=x", "expiresAt": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)})
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/storage/v1/object/upload/sign/zzip-send/"):
			b, _ := io.ReadAll(r.Body)
			f.objects[strings.TrimPrefix(r.URL.Path, "/storage/v1/object/upload/sign/zzip-send/")] = b
		case r.URL.Path == "/functions/v1/zzip-send/download":
			if f.left[id] <= 0 || f.objects[id] == nil {
				w.WriteHeader(404)
				return
			}
			f.left[id]--
			json.NewEncoder(w).Encode(map[string]any{"url": f.srv.URL + "/storage/v1/object/sign/zzip-send/" + id + "?token=y", "size": len(f.objects[id])})
		case r.URL.Path == "/functions/v1/zzip-send/meta":
			json.NewEncoder(w).Encode(map[string]any{"size": len(f.objects[id]), "remaining": f.left[id], "ready": f.objects[id] != nil, "expiresAt": time.Now().UTC().Format(time.RFC3339)})
		case strings.HasPrefix(r.URL.Path, "/storage/v1/object/sign/zzip-send/"):
			w.Write(f.objects[strings.TrimPrefix(r.URL.Path, "/storage/v1/object/sign/zzip-send/")])
		case r.URL.Path == "/functions/v1/zzip-send/delete":
			var in struct{ ID, DeleteToken string }
			json.NewDecoder(r.Body).Decode(&in)
			if f.tokens[in.ID] != in.DeleteToken {
				w.WriteHeader(403)
				return
			}
			delete(f.objects, in.ID)
			f.left[in.ID] = 0
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func TestSendClientEndToEnd(t *testing.T) {
	f := newFakeSendServer(t)
	c := &SendClient{Base: f.srv.URL, APIKey: "test-key", HTTP: newUpdateClient(10 * time.Second)}
	ctx := context.Background()
	paths := writeSendFiles(t)
	meta, plain, err := SendPack(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewSendKey()
	ct := sendEnc(t, key, meta, plain)
	var last int64
	l, err := c.SendUpload(ctx, ct, key, 24*time.Hour, 1, func(d, _ int64) { last = d })
	if err != nil {
		t.Fatal(err)
	}
	if last != int64(len(ct)) || !f.sawAPIKey {
		t.Fatalf("progress %d / apikey %v", last, f.sawAPIKey)
	}
	link := SendLinkURL("https://page.example/send/", l.ID, l.Key)
	info, err := c.SendMetaInfo(ctx, l.ID)
	if err != nil || !info.Ready || info.Remaining != 1 || info.Size != int64(len(ct)) {
		t.Fatalf("meta %+v %v", info, err)
	}
	m, got, err := c.SendReceive(ctx, link, nil)
	if err != nil || !bytes.Equal(got, plain) || m.Kind != "zip" {
		t.Fatalf("receive: %v", err)
	}
	if _, _, err := c.SendReceive(ctx, link, nil); err == nil || err.Error() != ErrSendGone.Error() {
		t.Fatalf("second download of a 1-download link: %v", err)
	}

	// Cancel a link.
	l2, err := c.SendUpload(ctx, ct, key, 24*time.Hour, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SendDelete(ctx, SendLink{ID: l2.ID, DeleteToken: strings.Repeat("u", 43)}); err == nil {
		t.Fatal("wrong delete token accepted")
	}
	if err := c.SendDelete(ctx, l2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.SendReceive(ctx, SendLinkURL("p", l2.ID, key), nil); err == nil {
		t.Fatal("cancelled link still downloads")
	}
}

func TestSendClientRejectsForeignURLs(t *testing.T) {
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"id": "ID00000000000000", "deleteToken": "x",
			"uploadUrl": "https://elsewhere.example/storage/v1/object/upload/sign/zzip-send/ID00000000000000",
			"url":       "https://elsewhere.example/storage/v1/object/sign/zzip-send/ID00000000000000", "size": 100})
	}))
	defer evil.Close()
	c := &SendClient{Base: evil.URL, APIKey: "k", HTTP: newUpdateClient(5 * time.Second)}
	if _, err := c.SendUpload(context.Background(), make([]byte, 100), sendRand(t, 32), time.Hour, 1, nil); err == nil {
		t.Error("upload to a foreign host accepted")
	}
	if _, _, err := c.SendReceive(context.Background(), "x#ID00000000000000."+base64.RawURLEncoding.EncodeToString(sendRand(t, 32)), nil); err == nil {
		t.Error("download from a foreign host accepted")
	}
}
