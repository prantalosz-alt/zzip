package core

// The message page (web/msg/index.html) against Go: its own core code under node, both
// directions, the same Argon2 as x/crypto, the CSP, and the page itself in Playwright.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	msgPagePath   = "../web/msg/index.html"
	msgVendorPath = "../web/msg/vendor/hash-wasm-4.13.0-argon2.umd.min.js"
	// SHA-256 of dist/argon2.umd.min.js in the npm tarball hash-wasm-4.13.0.tgz
	// (whose sha512 integrity is GrWl7wsV46fK…/w+sE/kgEFQ==, as published on npm).
	msgVendorSHA = "acfe11b015852f593aaddc51116f71dc7850e4551e6b34d42c1f88cf39635f03"
)

func msgPage(t *testing.T) []byte {
	t.Helper()
	page, err := os.ReadFile(msgPagePath)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

var msgScriptRe = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
var msgCSPRe = regexp.MustCompile(`http-equiv="Content-Security-Policy" content="([^"]+)"`)

func msgHash(b []byte) string {
	sum := sha256.Sum256(b)
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// TestMsgPageCSP: the CSP hashes match the inline scripts and style; the first script
// is the vendored hash-wasm, byte for byte; nothing is loaded from elsewhere.
// ZZIP_UPDATE_CSP=1 rewrites the hashes after an edit of the page.
func TestMsgPageCSP(t *testing.T) {
	page := msgPage(t)
	scripts := msgScriptRe.FindAllSubmatch(page, -1)
	style := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindAllSubmatch(page, -1)
	if len(scripts) != 2 || len(style) != 1 {
		t.Fatalf("%d scripts, %d styles", len(scripts), len(style))
	}
	want := "default-src 'none'; script-src " + msgHash(scripts[0][1]) + " " + msgHash(scripts[1][1]) +
		" 'wasm-unsafe-eval'; style-src " + msgHash(style[0][1]) +
		"; connect-src https://jvdjxywtpztyvzovbssj.supabase.co; img-src data:; base-uri 'none'; form-action 'none'"
	csp := msgCSPRe.FindSubmatch(page)
	if csp == nil {
		t.Fatal("no CSP")
	}
	if string(csp[1]) != want {
		if os.Getenv("ZZIP_UPDATE_CSP") == "1" {
			os.WriteFile(msgPagePath, bytes.Replace(page, csp[1], []byte(want), 1), 0o644)
			t.Log("CSP updated")
		} else {
			t.Errorf("CSP out of date (ZZIP_UPDATE_CSP=1 rewrites it); want\n%s", want)
		}
	}
	vendor, err := os.ReadFile(msgVendorPath)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(vendor); hex.EncodeToString(s[:]) != msgVendorSHA {
		t.Fatalf("vendored hash-wasm changed: %x", s)
	}
	if !bytes.Equal(bytes.TrimSpace(scripts[0][1]), bytes.TrimSpace(vendor)) {
		t.Fatal("the page's first script is not the vendored hash-wasm argon2 build")
	}
	if lic, err := os.ReadFile("../web/msg/vendor/LICENSE-hash-wasm.txt"); err != nil || !bytes.Contains(lic, []byte("MIT License")) {
		t.Fatal("hash-wasm licence missing")
	}
	low := bytes.ToLower(page)
	for _, bad := range []string{"http://", "<script src", "<link rel=\"stylesheet\"", "unsafe-inline", "'unsafe-eval'", "googleapis", "jsdelivr", "unpkg", "<iframe", "<img src=\"http", "localstorage", "sessionstorage", "indexeddb", "document.cookie", "sendbeacon"} {
		if bytes.Contains(low, []byte(strings.ToLower(bad))) {
			t.Errorf("page contains %q", bad)
		}
	}
	// the fragment is cleared before anything else uses it
	app := string(scripts[1][1])
	i, j := strings.Index(app, "history.replaceState"), strings.Index(app, "ZM.parseFragment(frag)")
	if i < 0 || j < 0 || i > j {
		t.Fatal("the page must clear the fragment before parsing it")
	}
}

// msgNode returns node and a directory with the page's core (hash-wasm + ZM).
func msgNode(t *testing.T) (node, dir string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	page := msgPage(t)
	core := regexp.MustCompile(`(?s)// BEGIN ZZMSG CORE.*// END ZZMSG CORE`).Find(page)
	if core == nil {
		t.Fatal("core markers not found in the page")
	}
	vendor, err := os.ReadFile(msgVendorPath)
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, "hashwasm.js"), vendor, 0o600)
	os.WriteFile(filepath.Join(dir, "core.js"), core, 0o600)
	return node, dir
}

const msgHarnessHead = `
const fs = require("fs"), path = require("path"), nodeCrypto = require("crypto");
if (!globalThis.crypto) globalThis.crypto = nodeCrypto.webcrypto;
const dir = process.argv[2];
new Function(fs.readFileSync(path.join(dir, "hashwasm.js"), "utf8"))();
const ZM = new Function(fs.readFileSync(path.join(dir, "core.js"), "utf8") + "\n; return ZM;")();
const rd = (n) => JSON.parse(fs.readFileSync(path.join(dir, n), "utf8"));
const sha = (b) => nodeCrypto.createHash("sha256").update(b).digest("hex");
`

func runMsgNode(t *testing.T, node, dir, script string) []byte {
	t.Helper()
	hp := filepath.Join(dir, "harness.js")
	os.WriteFile(hp, []byte(msgHarnessHead+script), 0o600)
	out, err := exec.Command(node, hp, dir).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	return out
}

// TestMsgArgon2HashWasm: hash-wasm (the page) and x/crypto/argon2 (Zzip) give the same
// key, on small and on the real parameters.
func TestMsgArgon2HashWasm(t *testing.T) {
	node, dir := msgNode(t)
	type vec struct {
		PW   string `json:"pw"`
		Salt string `json:"salt"`
		M    uint32 `json:"m"`
		T    uint8  `json:"t"`
		Want string `json:"want"`
	}
	var vecs []vec
	for i, p := range []struct {
		m uint32
		t uint8
	}{{8, 1}, {64, 2}, {1024, 3}, {4096, 1}, {MsgFloorParams.MemKiB, 3}, {MsgDefaultParams.MemKiB, 3}} {
		salt := bytes.Repeat([]byte{byte(i + 1)}, 16)
		pw := []string{"password", "a", "κωδικός με τόνους ✓", "abacus-dried-zipper-ladle-oyster-guppy", "x", msgTestPW}[i]
		key := argon2.IDKey([]byte(pw), salt, uint32(p.t), p.m, 1, 32)
		vecs = append(vecs, vec{pw, hex.EncodeToString(salt), p.m, p.t, hex.EncodeToString(key)})
	}
	vj, _ := json.Marshal(vecs)
	os.WriteFile(filepath.Join(dir, "argon.json"), vj, 0o600)
	out := runMsgNode(t, node, dir, `
(async () => {
  const bad = [];
  for (const v of rd("argon.json")) {
    const k = await hashwasm.argon2id({ password: new TextEncoder().encode(v.pw), salt: Buffer.from(v.salt, "hex"), parallelism: 1, iterations: v.t, memorySize: v.m, hashLength: 32, outputType: "hex" });
    if (k !== v.want) bad.push({ m: v.m, t: v.t, js: k, go: v.want });
  }
  console.log(JSON.stringify(bad));
})().catch((e) => { console.error(e); process.exit(1); });
`)
	if s := strings.TrimSpace(string(out)); s != "[]" {
		t.Fatalf("hash-wasm differs from x/crypto/argon2: %s", s)
	}
}

// TestMsgJSInterop: Go-made messages open in the page's core; the core's replies open
// in Go; password canonicalisation and name sanitising agree.
func TestMsgJSInterop(t *testing.T) {
	node, dir := msgNode(t)
	th, _ := NewMsgThread()
	type vec struct {
		Name    string   `json:"name"`
		PW      string   `json:"pw"`
		Err     string   `json:"err,omitempty"`
		Subject string   `json:"subject"`
		Body    string   `json:"body"`
		Thread  string   `json:"thread"`
		TS      int64    `json:"ts"`
		Names   []string `json:"names"`
		Shas    []string `json:"shas"`
		Link    string   `json:"link,omitempty"`
		Flags   int      `json:"flags"`
		Frag    bool     `json:"frag"`
	}
	var vecs []vec
	add := func(name, pw string, c MsgContent, p MsgParams, flags byte, exp time.Time, mutate func([]byte) []byte, wantErr string) {
		blob, err := SealMsg(c, pw, p, flags, exp)
		if err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			blob = mutate(blob)
		}
		openPW := pw
		if wantErr == "wrongpw" && mutate == nil {
			openPW = msgTestPW // sealed with another password
		}
		v := vec{Name: name, PW: openPW, Err: wantErr, Subject: c.Subject, Body: c.Body, Thread: base64.RawURLEncoding.EncodeToString(c.Thread[:]), TS: c.Time.Unix(), Flags: int(flags)}
		for _, a := range c.Attachments {
			s := sha256.Sum256(a.Data)
			v.Names = append(v.Names, SafeSendName(a.Name, "file"))
			v.Shas = append(v.Shas, hex.EncodeToString(s[:]))
		}
		if c.Link != nil {
			v.Link = c.Link.URL
		}
		if l, err := MsgInlineLink(MsgPageURL, blob); err == nil {
			blob = []byte(l[strings.IndexByte(l, '#'):])
			v.Frag = true
		}
		os.WriteFile(filepath.Join(dir, name), blob, 0o600)
		vecs = append(vecs, v)
	}
	full := msgSample(t)
	short := MsgContent{Subject: "Γεια", Body: "Σύντομο μήνυμα 👋", Thread: th, Time: time.Unix(1763800000, 0)}
	add("inline", msgTestPW, short, MsgDefaultParams, 0, time.Time{}, nil, "")
	add("floor", " Zippy Gulp ABACUS oyster\tladle dried ", short, MsgFloorParams, 0, time.Time{}, nil, "")
	add("attachments", msgTestPW, full, MsgFloorParams, MsgFlagServer|MsgFlagOneRead, time.Unix(1763900000, 0), nil, "")
	linked := short
	linked.Link = &MsgFilesLink{URL: MsgSendPageURL + "#AbCdEfGh12345_-Z." + strings.Repeat("B", 43), Files: []SendFile{{Name: "video.mov", Size: 30 << 20}}}
	add("link", msgTestPW, linked, MsgFloorParams, MsgFlagServer, time.Unix(1763900000, 0), nil, "")
	add("wrongpw", "dried-abacus-zippy-ladle-oyster-gulp", short, MsgFloorParams, 0, time.Time{}, nil, "wrongpw")
	add("tampered", msgTestPW, full, MsgFloorParams, MsgFlagServer, time.Unix(1763900000, 0), func(b []byte) []byte { b[len(b)-30] ^= 1; return b }, "wrongpw")
	add("aad", msgTestPW, full, MsgFloorParams, MsgFlagServer, time.Unix(1763900000, 0), func(b []byte) []byte { b[17] ^= 1; return b }, "wrongpw")
	add("weak", msgTestPW, full, MsgFloorParams, MsgFlagServer, time.Unix(1763900000, 0), func(b []byte) []byte { b[12] = 2; return b }, "weakkdf")
	// OwnPw demands exactly 1 GiB/t4/p4: 1 GiB × t8 (or t5) is refused before any KDF work
	for _, tm := range []byte{8, 5} {
		add(fmt.Sprintf("own-t%d", tm), msgTestPW, short, MsgFloorParams, 0, time.Time{}, func(b []byte) []byte {
			b[8], b[9], b[10], b[11], b[12], b[13] = 0, 0x10, 0, 0, tm, 4
			b[14] |= MsgFlagOwnPw
			if _, err := ParseMsgHeader(b); !errors.Is(err, ErrMsgWeakKDF) {
				t.Fatalf("Go accepted own t%d: %v", tm, err)
			}
			return b
		}, "weakkdf")
	}
	vj, _ := json.Marshal(vecs)
	os.WriteFile(filepath.Join(dir, "vecs.json"), vj, 0o600)

	canon := []string{msgTestPW, " Abacus Dried zipper\tLADLE oyster·guppy ", "one two three", "Κωδικός με τόνους", "été x", "Correct_Horse.Battery-Staple", "p@ss word four five", " ", "ABC DEF GHI JKL MNO PQR"}
	// separators, trailing «.», the Greek keyboard (every key of the table, each in a
	// 6-word phrase, and phrases that must stay as typed)
	canon = append(canon, "abacus\u00a0dried\u00a0zipper ladle–oyster — guppy.", "Abacus dried zipper ladle oyster guppy...", "a.b.c.d.", "Hq7$wN2!pZ9#vK4@mT6&xR8*.",
		"ωελωετ-θνςινδ-σαφφρον-λαγοον-τηιψκετ-βονφιρε", " Ωελωετ θνςινδ σαφφρον λαγοον τηιψκετ βονφιρε. ", "ωελωετ θνςινδ σαφφρον λαγοον τηιψκετ",
		"Ένας-δικός-μου-κωδικός-2026!", "καλημέρα κόσμε τι κάνεις σήμερα φίλε", "ά\u0301", ";;; ;;; ;;; ;;; ;;; ;;;")
	for g := range msgGreekKeys {
		canon = append(canon, string(g)+"α βγ δε ζη θι κλ")
	}
	cj := map[string]string{}
	for _, c := range canon {
		cj[c] = CanonMsgPassword(c)
	}
	b, _ := json.Marshal(cj)
	os.WriteFile(filepath.Join(dir, "canon.json"), b, 0o600)
	names := map[string]string{}
	for _, n := range []string{"../../evil.exe", "photo‮gpj.exe", "CON", "ｃｏｎ.txt", "a:b?.txt", "name. ", strings.Repeat("α", 300), "Συμβόλαιο.pdf", ""} {
		names[n] = SafeSendName(n, "file")
	}
	b, _ = json.Marshal(names)
	os.WriteFile(filepath.Join(dir, "names.json"), b, 0o600)
	replyPW := "  Abacus DRIED zippy ladle oyster gulp " // typed differently by the recipient

	out := runMsgNode(t, node, dir, `
(async () => {
  const res = [];
  for (const v of rd("vecs.json")) {
    try {
      let blob = new Uint8Array(fs.readFileSync(path.join(dir, v.name)));
      if (v.frag) {
        const f = ZM.parseFragment(new TextDecoder().decode(blob));
        if (f.kind !== "inline") throw new Error("kind");
        blob = f.blob;
      } else ZM.parseHeader(blob);
      const { content: c, header: h } = await ZM.open(blob, v.pw);
      res.push({ name: v.name, ok: true, subject: c.subject, body: c.body, thread: c.thread, ts: c.ts, flags: h.flags,
        names: c.attachments.map((a) => a.name), shas: c.attachments.map((a) => sha(a.data)), link: c.link ? c.link.url : "" });
    } catch (e) { res.push({ name: v.name, ok: false, err: e.message }); }
  }
  // a reply, made exactly as the page makes it
  const first = rd("vecs.json")[0];
  const r = await ZM.seal({ thread: first.thread, subject: "Re: " + first.subject, body: "Απάντηση από τον browser ✓\n2η γραμμή", ts: 1763850000 },
    `+"`"+replyPW+"`"+`, { m: 131072, t: 3 }, ZM.F_REPLY);
  fs.writeFileSync(path.join(dir, "reply.txt"), "> 🔒 Σου απάντησα: " + ZM.inlineLink("https://prantalosz-alt.github.io/zzip-send/m/", r) + " (με τον ίδιο κωδικό)");
  let tooLong = "";
  try { await ZM.seal({ thread: first.thread, body: "α".repeat(2100), ts: 1 }, "x", { m: 65536, t: 3 }, ZM.F_REPLY).then((b) => ZM.inlineLink("p", b)); } catch (e) { tooLong = e.message; }
  const canonBad = [];
  for (const [k, want] of Object.entries(rd("canon.json"))) if (ZM.canonPassword(k) !== want) canonBad.push({ in: k, go: want, js: ZM.canonPassword(k) });
  const nameBad = [];
  for (const [k, want] of Object.entries(rd("names.json"))) if (ZM.safeName(k, "file") !== want) nameBad.push({ in: k, go: want, js: ZM.safeName(k, "file") });
  const frag = [];
  for (const f of ["#m1." + "A".repeat(8001), "#s1.short", "#xx", "", "#m1.!!", "#m1.WlpNU0c"]) { try { ZM.parseFragment(f); frag.push("accepted " + f.slice(0, 20)); } catch (e) { frag.push(e.message); } }
  console.log(JSON.stringify({ res, tooLong, canonBad, nameBad, frag }));
})().catch((e) => { console.error(e); process.exit(1); });
`)
	var got struct {
		Res []struct {
			Name, Err, Subject, Body, Thread, Link string
			OK                                     bool
			TS                                     int64
			Flags                                  int
			Names, Shas                            []string
		}
		TooLong  string
		CanonBad []any
		NameBad  []any
		Frag     []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(got.Res) != len(vecs) {
		t.Fatalf("%d results for %d vectors", len(got.Res), len(vecs))
	}
	for i, r := range got.Res {
		v := vecs[i]
		if v.Err != "" {
			if r.OK || r.Err != v.Err {
				t.Errorf("%s: want error %q, got %+v", v.Name, v.Err, r)
			}
			continue
		}
		if !r.OK || r.Subject != v.Subject || r.Body != v.Body || r.Thread != v.Thread || r.TS != v.TS || r.Flags != v.Flags || r.Link != v.Link ||
			strings.Join(r.Names, "|") != strings.Join(v.Names, "|") || strings.Join(r.Shas, "|") != strings.Join(v.Shas, "|") {
			t.Errorf("%s: JS gave %+v", v.Name, r)
		}
	}
	if got.TooLong != "toolong" {
		t.Errorf("a reply too long for a link: %q", got.TooLong)
	}
	if len(got.CanonBad) > 0 || len(got.NameBad) > 0 {
		t.Errorf("canon %v, names %v differ from Go", got.CanonBad, got.NameBad)
	}
	if strings.Join(got.Frag, ",") != "toolong,link,link,link,link,corrupt" {
		t.Errorf("fragments: %v", got.Frag)
	}
	// the page's reply opens in Go with the sender's password
	mail, _ := os.ReadFile(filepath.Join(dir, "reply.txt"))
	ref, err := ParseMsgLink(string(mail))
	if err != nil {
		t.Fatalf("reply link: %v", err)
	}
	c, h, err := OpenMsg(ref.Blob, msgTestPW)
	if err != nil {
		t.Fatalf("reply: %v", err)
	}
	if !h.Reply() || h.Params != MsgDefaultParams || c.Thread != short.Thread || c.Subject != "Re: Γεια" || c.Body != "Απάντηση από τον browser ✓\n2η γραμμή" || c.Time.Unix() != 1763850000 {
		t.Fatalf("reply: %+v %+v", c, h)
	}
}

// TestMsgPagePlaywright runs web/msg/test/page.spec.js (headless Chromium): Go output
// opens in the real page (inline and server, the server mocked), the page's reply opens
// in Go, wrong password / tampered / oversized links fail cleanly; mobile screenshots
// /tmp/msg-page-*.png. Skipped without node + Playwright.
func TestMsgPagePlaywright(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	pwDir := os.Getenv("ZZIP_PLAYWRIGHT")
	if pwDir == "" {
		pwDir = "/opt/npm-tools/node_modules/playwright"
	}
	if _, err := os.Stat(pwDir); err != nil {
		t.Skip("Playwright not installed (ZZIP_PLAYWRIGHT=<path to the playwright package>)")
	}
	dir := t.TempDir()
	// SealMsg now takes only a generated passphrase (or an own password with MsgFlagOwnPw)
	pw, err := GenerateMsgPassphrase()
	if err != nil {
		t.Fatal(err)
	}
	short := MsgContent{Subject: "Συμβόλαιο Ιανουαρίου", Body: "Γεια σου Μαρία,\n\nσου στέλνω τα στοιχεία που ζήτησες. Ο λογαριασμός είναι στο όνομά μου.\n\nΦιλιά,\nΓιάννης", Time: time.Unix(1763800000, 0)}
	short.Thread, _ = NewMsgThread()
	blob, err := SealMsg(short, pw, MsgDefaultParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	link, err := MsgInlineLink(MsgPageURL, blob)
	if err != nil {
		t.Fatal(err)
	}
	full := msgSample(t)
	full.Subject = "Έγγραφα για το δάνειο"
	full.Body = "Καλημέρα,\n\nστα συνημμένα η ταυτότητα και το εκκαθαριστικό.\nΤο τρίτο αρχείο είναι πρόγραμμα: μην το ανοίξεις αν δεν το περίμενες."
	full.Attachments[0].Name = "Εκκαθαριστικό 2025.pdf"
	srv, err := SealMsg(full, pw, MsgDefaultParams, MsgFlagServer|MsgFlagOneRead, time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "server.bin"), srv, 0o600)
	sum := sha256.Sum256(full.Attachments[0].Data)
	spec := map[string]any{
		"page": filepath.Join(mustAbs(t, "../web/msg"), "index.html"), "frag": link[strings.IndexByte(link, '#'):],
		"pw": pw, "serverID": "AbCdEfGh12345_-Z", "serverBlob": filepath.Join(dir, "server.bin"),
		"attName": "Εκκαθαριστικό 2025.pdf", "attSha": hex.EncodeToString(sum[:]), "out": dir,
	}
	sj, _ := json.Marshal(spec)
	os.WriteFile(filepath.Join(dir, "spec.json"), sj, 0o600)
	cmd := exec.Command(node, mustAbs(t, "../web/msg/test/page.spec.js"), filepath.Join(dir, "spec.json"))
	// LANG: without a UTF-8 locale Chromium on Linux saves Greek download names as «download»
	cmd.Env = append(os.Environ(), "ZZIP_PLAYWRIGHT="+pwDir, "LANG=C.UTF-8", "LC_ALL=C.UTF-8")
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("page test: %v", err)
	}
	mail, err := os.ReadFile(filepath.Join(dir, "reply.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ParseMsgLink(string(mail))
	if err != nil {
		t.Fatalf("reply link from the page: %v (%q)", err, mail)
	}
	c, h, err := OpenMsg(ref.Blob, pw)
	if err != nil || !h.Reply() || c.Thread != short.Thread || !strings.Contains(c.Body, "Ευχαριστώ") || c.Subject != "Re: "+short.Subject {
		t.Fatalf("reply from the page: %+v %v", c, err)
	}
}

func mustAbs(t *testing.T, p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
