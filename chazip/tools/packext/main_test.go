package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// real Zzip key (public, also in extension/KEY.txt) and the ID the design fixes
const zzipKey = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArglxjw2FK7O/C53anSx4H/WfCyavhSmHVpN0hrJcAaCAhvU6AL7YnO/sDiDbCiTllSSNUnpqDGsGWmAohQoi6srHok1Ww5ojlc3d7Ddld9slM+gKSt57MNFQckNCX/kCsH8ZOxEWwuqfUWIwkmNDiBNmXB9/oB+0q+CeklAdDD+B+pyeH+8/N2FoI5e6z0ERddqY1BRl6afm8aKY427aC2a7whoyctIM/PF3dltQI9QRKAZB9RIRqvOjwjWF2j9OeazBoFPIFWKg3TZMrm7lx28C3tiga0/6GMZEcNkG1fEEqMI/trDp1+oRzJqZEfvaxWwSUxNbIDevVn02zH5AmQIDAQAB"
const zzipID = "heeohnemmnpemfpkhfnielnppiimhmgd"

func TestExtensionIDKnown(t *testing.T) {
	id, err := extensionID(zzipKey)
	if err != nil {
		t.Fatal(err)
	}
	if id != zzipID {
		t.Fatalf("id %s, want %s", id, zzipID)
	}
}

func TestExtensionIDShape(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	id, err := extensionID(base64.StdEncoding.EncodeToString(der))
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 32 || strings.Trim(id, "abcdefghijklmnop") != "" {
		t.Fatalf("bad id %q", id)
	}
	if _, err := extensionID("not base64!"); err == nil {
		t.Fatal("bad key accepted")
	}
}

const testCSP = "script-src 'self'; object-src 'none'; base-uri 'none'"

func baseManifest(extra string) string {
	return `{
  "manifest_version": 3,
  "name": "Zzip",
  "version": "1.4.0",
  "key": "` + zzipKey + `",
  "permissions": ["nativeMessaging", "activeTab", "scripting"],
  "background": {"service_worker": "sw.js"},
  "action": {"default_popup": "popup.html", "default_icon": {"16": "icons/16.png"}},
  "icons": {"16": "icons/16.png"},
  "content_security_policy": {"extension_pages": "` + testCSP + `"}` + extra + `
}`
}

func fakeExt(t *testing.T, manifest string) string {
	t.Helper()
	d := t.TempDir()
	w := func(name, data string) {
		p := filepath.Join(d, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("manifest.json", manifest)
	w("sw.js", "// sw")
	w("popup.html", "<html></html>")
	w("popup.js", "// popup")
	w("popup.css", "body{}")
	w("fill.js", "// fill")
	w("icons/16.png", "png")
	w("KEY.txt", zzipKey)
	w("ΟΔΗΓΙΕΣ.txt", "οδηγίες")
	w(".DS_Store", "junk")
	w(".git/config", "junk")
	w("icons/.hidden", "junk")
	return d
}

func readZip(t *testing.T, p string) map[string][]byte {
	t.Helper()
	zr, err := zip.OpenReader(p)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	m := map[string][]byte{}
	var names []string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		m[f.Name] = b
		names = append(names, f.Name)
		if !f.Modified.Equal(zipTime) {
			t.Errorf("%s: time %v", f.Name, f.Modified)
		}
	}
	if !sort.StringsAreSorted(names) {
		t.Errorf("entries not sorted: %v", names)
	}
	return m
}

func keys(m map[string][]byte) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

func TestPack(t *testing.T) {
	src := fakeExt(t, baseManifest(""))
	out := t.TempDir()
	res, err := pack(src, "1.4.0", out)
	if err != nil {
		t.Fatal(err)
	}
	if res.ID != zzipID {
		t.Fatalf("id %s", res.ID)
	}

	store := readZip(t, filepath.Join(out, "Zzip-Extension-1.4.0.zip"))
	want := "fill.js icons/16.png manifest.json popup.css popup.html popup.js sw.js"
	if got := strings.Join(keys(store), " "); got != want {
		t.Fatalf("store zip: %s\nwant %s", got, want)
	}
	var sm map[string]any
	if err := json.Unmarshal(store["manifest.json"], &sm); err != nil {
		t.Fatal(err)
	}
	if _, ok := sm["key"]; ok {
		t.Fatal("store manifest still has key")
	}
	if sm["version"] != "1.4.0" || sm["name"] != "Zzip" || sm["background"] == nil {
		t.Fatalf("store manifest lost fields: %v", sm)
	}
	if bytes.Contains(store["manifest.json"], []byte(zzipKey[:40])) {
		t.Fatal("key text in store manifest")
	}
	// original order is kept: name before version before permissions
	s := string(store["manifest.json"])
	if !(strings.Index(s, `"name"`) < strings.Index(s, `"version"`) && strings.Index(s, `"version"`) < strings.Index(s, `"permissions"`)) {
		t.Fatalf("field order changed:\n%s", s)
	}

	unp := readZip(t, filepath.Join(out, "Zzip-Extension-1.4.0-unpacked.zip"))
	want = "fill.js icons/16.png manifest.json popup.css popup.html popup.js sw.js ΟΔΗΓΙΕΣ.txt"
	if got := strings.Join(keys(unp), " "); got != want {
		t.Fatalf("unpacked zip: %s\nwant %s", got, want)
	}
	orig, _ := os.ReadFile(filepath.Join(src, "manifest.json"))
	if !bytes.Equal(unp["manifest.json"], orig) {
		t.Fatal("unpacked manifest differs from source")
	}
}

func TestPackDeterministic(t *testing.T) {
	src := fakeExt(t, baseManifest(""))
	a, b := t.TempDir(), t.TempDir()
	if _, err := pack(src, "1.4.0", a); err != nil {
		t.Fatal(err)
	}
	// touch files: mod times must not matter
	os.Chtimes(filepath.Join(src, "sw.js"), zipTime.AddDate(1, 0, 0), zipTime.AddDate(1, 0, 0))
	if _, err := pack(src, "1.4.0", b); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"Zzip-Extension-1.4.0.zip", "Zzip-Extension-1.4.0-unpacked.zip"} {
		x, _ := os.ReadFile(filepath.Join(a, n))
		y, _ := os.ReadFile(filepath.Join(b, n))
		if !bytes.Equal(x, y) {
			t.Fatalf("%s not deterministic", n)
		}
	}
}

func TestPackRejects(t *testing.T) {
	cases := map[string]struct {
		manifest, version string
	}{
		"wrong version":      {baseManifest(""), "1.4.1"},
		"host_permissions":   {baseManifest(`, "host_permissions": ["https://*/*"]`), "1.4.0"},
		"optional hosts":     {baseManifest(`, "optional_host_permissions": ["<all_urls>"]`), "1.4.0"},
		"optional extra":     {baseManifest(`, "optional_host_permissions": ["https://mail.google.com/*", "https://outlook.live.com/*", "https://outlook.office.com/*", "https://evil.example/*"]`), "1.4.0"},
		"optional no script": {baseManifest(`, "optional_host_permissions": ["https://mail.google.com/*", "https://outlook.live.com/*", "https://outlook.office.com/*"]`), "1.4.0"},
		"content_scripts":    {baseManifest(`, "content_scripts": [{"matches": ["<all_urls>"], "js": ["fill.js"]}]`), "1.4.0"},
		"all_urls perm":      {strings.Replace(baseManifest(""), `"scripting"`, `"scripting", "<all_urls>"`, 1), "1.4.0"},
		"host perm":          {strings.Replace(baseManifest(""), `"scripting"`, `"scripting", "https://*/*"`, 1), "1.4.0"},
		"extra perm":         {strings.Replace(baseManifest(""), `"scripting"`, `"scripting", "storage"`, 1), "1.4.0"},
		"offscreen perm":     {strings.Replace(baseManifest(""), `"scripting"`, `"scripting", "offscreen"`, 1), "1.4.0"},
		"missing perm":       {strings.Replace(baseManifest(""), `, "scripting"`, ``, 1), "1.4.0"},
		"no perms":           {strings.Replace(baseManifest(""), `"permissions": ["nativeMessaging", "activeTab", "scripting"],`, ``, 1), "1.4.0"},
		"optional perms":     {baseManifest(`, "optional_permissions": ["tabs"]`), "1.4.0"},
		"empty optional":     {baseManifest(`, "optional_permissions": []`), "1.4.0"},
		"no csp":             {strings.Replace(baseManifest(""), `"content_security_policy"`, `"x_csp"`, 1), "1.4.0"},
		"weak csp":           {strings.Replace(baseManifest(""), testCSP, "script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'", 1), "1.4.0"},
		"csp spacing":        {strings.Replace(baseManifest(""), testCSP, "script-src 'self';  object-src 'none'; base-uri 'none'", 1), "1.4.0"},
		"csp sandbox":        {strings.Replace(baseManifest(""), `"extension_pages": "`+testCSP+`"`, `"extension_pages": "`+testCSP+`", "sandbox": "sandbox allow-scripts"`, 1), "1.4.0"},
		"invalid json":       {baseManifest("") + ",", "1.4.0"},
		"not object":         {`[1,2]`, "1.4.0"},
		"duplicate field":    {baseManifest(`, "version": "1.4.0"`), "1.4.0"},
		"no key":             {strings.Replace(baseManifest(""), `"key"`, `"nokey"`, 1), "1.4.0"},
		"missing sw":         {strings.Replace(baseManifest(""), `"sw.js"`, `"nope.js"`, 1), "1.4.0"},
		"manifest v2":        {strings.Replace(baseManifest(""), `"manifest_version": 3`, `"manifest_version": 2`, 1), "1.4.0"},
		"version not string": {strings.Replace(baseManifest(""), `"version": "1.4.0"`, `"version": 140`, 1), "1.4.0"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			src := fakeExt(t, c.manifest)
			out := t.TempDir()
			if _, err := pack(src, c.version, out); err == nil {
				t.Fatal("accepted")
			}
			if ents, _ := os.ReadDir(out); len(ents) != 0 {
				t.Fatalf("wrote output on failure: %v", ents)
			}
		})
	}
}

// TestPackRealExtension: the real extension/ folder (with the experimental Gmail/Outlook
// button's optional permissions and compose.js) passes the guard.
func TestPackRealExtension(t *testing.T) {
	raw, err := os.ReadFile("../../extension/manifest.json")
	if err != nil {
		t.Skip("no extension folder")
	}
	var m struct{ Version string }
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := pack("../../extension", m.Version, out); err != nil {
		t.Fatal(err)
	}
}
