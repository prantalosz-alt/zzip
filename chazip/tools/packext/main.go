// Command packext packages the Zzip browser extension (extension/) for release.
//
//	go run ./tools/packext -src extension -version 1.4.0 -out DIR [-expect-id ID]
//
// It writes:
//   - DIR/Zzip-Extension-<ver>.zip           for the Chrome Web Store: manifest.json
//     WITHOUT the "key" field; KEY.txt, ΟΔΗΓΙΕΣ.txt and dotfiles left out.
//   - DIR/Zzip-Extension-<ver>-unpacked.zip  for "Load unpacked": manifest.json with
//     the key (fixed extension ID); KEY.txt and dotfiles left out.
//
// Both zips are deterministic (sorted entries, fixed time). It refuses a manifest
// whose version differs from -version, or that asks for host_permissions or
// content_scripts (the design allows neither), and prints the extension ID that
// the "key" gives. The one exception (2.6, «Ασφαλές μήνυμα»): optional_host_permissions
// may be exactly the three mail origins of the experimental Gmail/Outlook button
// (asked only when the user switches it on), and then compose.js must be there.
// "permissions" must be exactly allowedPermissions, "optional_permissions" is refused,
// and the extension pages' content security policy must be exactly extensionCSP.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// fixed time for every zip entry, so the same input gives byte-identical zips
var zipTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// fields that must never appear in the manifest (security guard)
var forbiddenFields = []string{"host_permissions", "content_scripts", "externally_connectable", "web_accessible_resources"}

// allowedPermissions: the extension's permissions, exactly (docs/autofill-design.md).
var allowedPermissions = []string{"nativeMessaging", "activeTab", "scripting"}

// extensionCSP: the content security policy of the popup, exactly.
const extensionCSP = "script-src 'self'; object-src 'none'; base-uri 'none'"

// mailOrigins: the only optional_host_permissions allowed (docs/securemsg-design.md).
var mailOrigins = []string{"https://mail.google.com/*", "https://outlook.live.com/*", "https://outlook.office.com/*"}

func main() {
	src := flag.String("src", "extension", "extension folder")
	version := flag.String("version", "", "expected version, e.g. 1.4.0")
	out := flag.String("out", "", "output folder")
	expectID := flag.String("expect-id", "", "fail unless the key gives this extension ID")
	flag.Parse()
	if *version == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	res, err := pack(*src, *version, *out)
	if err != nil {
		log.Fatal("packext: ", err)
	}
	if *expectID != "" && res.ID != *expectID {
		log.Fatalf("packext: extension ID %s from the manifest key, expected %s", res.ID, *expectID)
	}
	fmt.Printf("ok: %s (%d files)\n", res.StoreZip, res.StoreFiles)
	fmt.Printf("ok: %s (%d files)\n", res.UnpackedZip, res.UnpackedFiles)
	fmt.Printf("extension ID: %s\n", res.ID)
}

type result struct {
	StoreZip, UnpackedZip     string
	StoreFiles, UnpackedFiles int
	ID                        string
}

// field is one top-level manifest member, kept in its original order.
type field struct {
	Key string
	Val json.RawMessage
}

func pack(src, version, out string) (*result, error) {
	raw, err := os.ReadFile(filepath.Join(src, "manifest.json"))
	if err != nil {
		return nil, err
	}
	fields, err := parseManifest(raw)
	if err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	m := map[string]json.RawMessage{}
	for _, f := range fields {
		m[f.Key] = f.Val
	}
	if err := checkManifest(m, version, src); err != nil {
		return nil, err
	}
	var key string
	if err := json.Unmarshal(m["key"], &key); err != nil || key == "" {
		return nil, errors.New(`manifest.json: "key" missing or not a string`)
	}
	id, err := extensionID(key)
	if err != nil {
		return nil, err
	}

	files, err := listFiles(src)
	if err != nil {
		return nil, err
	}
	storeManifest, err := writeManifest(fields, "key")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	res := &result{
		StoreZip:    filepath.Join(out, "Zzip-Extension-"+version+".zip"),
		UnpackedZip: filepath.Join(out, "Zzip-Extension-"+version+"-unpacked.zip"),
		ID:          id,
	}
	// Web Store: no key, no KEY.txt, no Greek instructions file
	res.StoreFiles, err = writeZip(res.StoreZip, src, files, storeManifest, "KEY.txt", "ΟΔΗΓΙΕΣ.txt")
	if err != nil {
		return nil, err
	}
	// Load unpacked: original manifest (with key), no KEY.txt
	res.UnpackedFiles, err = writeZip(res.UnpackedZip, src, files, raw, "KEY.txt")
	if err != nil {
		return nil, err
	}
	return res, nil
}

// parseManifest validates the JSON and returns the top-level members in order.
func parseManifest(raw []byte) ([]field, error) {
	if !json.Valid(raw) {
		return nil, errors.New("invalid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	var fields []field
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		if seen[k] {
			return nil, fmt.Errorf("duplicate field %q", k)
		}
		seen[k] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		fields = append(fields, field{k, v})
	}
	return fields, nil
}

func checkManifest(m map[string]json.RawMessage, version, src string) error {
	var mv int
	if err := json.Unmarshal(m["manifest_version"], &mv); err != nil || mv != 3 {
		return errors.New("manifest.json: manifest_version must be 3")
	}
	var v string
	if err := json.Unmarshal(m["version"], &v); err != nil {
		return errors.New(`manifest.json: "version" missing or not a string`)
	}
	if v != version {
		return fmt.Errorf("manifest.json: version %q, expected %q", v, version)
	}
	for _, f := range append(forbiddenFields, "optional_permissions") {
		if _, ok := m[f]; ok {
			return fmt.Errorf("manifest.json: %q is not allowed (security: no host access, no automatic content scripts)", f)
		}
	}
	if o, ok := m["optional_host_permissions"]; ok {
		var got []string
		if err := json.Unmarshal(o, &got); err != nil {
			return errors.New(`manifest.json: "optional_host_permissions" must be a list of strings`)
		}
		sort.Strings(got)
		want := append([]string{}, mailOrigins...)
		sort.Strings(want)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			return fmt.Errorf("manifest.json: optional_host_permissions may only be %v", mailOrigins)
		}
		if _, err := os.Stat(filepath.Join(src, "compose.js")); err != nil {
			return errors.New("manifest.json: optional_host_permissions without compose.js")
		}
	}
	var perms []string
	if p, ok := m["permissions"]; ok {
		if err := json.Unmarshal(p, &perms); err != nil {
			return errors.New(`manifest.json: "permissions" must be a list of strings`)
		}
	}
	for _, p := range perms {
		if strings.Contains(p, "://") || p == "<all_urls>" {
			return fmt.Errorf("manifest.json: host pattern %q in permissions is not allowed", p)
		}
	}
	got := append([]string{}, perms...)
	sort.Strings(got)
	want := append([]string{}, allowedPermissions...)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		return fmt.Errorf("manifest.json: permissions must be exactly %v, not %v", allowedPermissions, perms)
	}
	var csp map[string]json.RawMessage
	if c, ok := m["content_security_policy"]; !ok || json.Unmarshal(c, &csp) != nil {
		return errors.New(`manifest.json: "content_security_policy" missing or not an object`)
	}
	var pages string
	if err := json.Unmarshal(csp["extension_pages"], &pages); err != nil || pages != extensionCSP {
		return fmt.Errorf("manifest.json: content_security_policy.extension_pages must be exactly %q", extensionCSP)
	}
	for k := range csp {
		if k != "extension_pages" {
			return fmt.Errorf("manifest.json: content_security_policy.%s is not allowed", k)
		}
	}
	// files the manifest points to must exist
	var refs []string
	var bg struct {
		ServiceWorker string `json:"service_worker"`
	}
	if b, ok := m["background"]; ok && json.Unmarshal(b, &bg) == nil && bg.ServiceWorker != "" {
		refs = append(refs, bg.ServiceWorker)
	}
	var act struct {
		Popup string            `json:"default_popup"`
		Icon  map[string]string `json:"default_icon"`
	}
	if a, ok := m["action"]; ok && json.Unmarshal(a, &act) == nil {
		if act.Popup != "" {
			refs = append(refs, act.Popup)
		}
		for _, f := range act.Icon {
			refs = append(refs, f)
		}
	}
	var icons map[string]string
	if i, ok := m["icons"]; ok && json.Unmarshal(i, &icons) == nil {
		for _, f := range icons {
			refs = append(refs, f)
		}
	}
	for _, r := range refs {
		if _, err := os.Stat(filepath.Join(src, filepath.FromSlash(r))); err != nil {
			return fmt.Errorf("manifest.json refers to %q: %w", r, err)
		}
	}
	return nil
}

// writeManifest re-encodes the manifest (2-space indent, original order) without
// the given fields.
func writeManifest(fields []field, drop ...string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("{")
	n := 0
	for _, f := range fields {
		skip := false
		for _, d := range drop {
			if f.Key == d {
				skip = true
			}
		}
		if skip {
			continue
		}
		if n > 0 {
			b.WriteString(",")
		}
		n++
		k, _ := json.Marshal(f.Key)
		b.Write(k)
		b.WriteString(":")
		b.Write(f.Val)
	}
	b.WriteString("}")
	var ind bytes.Buffer
	if err := json.Indent(&ind, b.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	ind.WriteString("\n")
	return ind.Bytes(), nil
}

// extensionID is Chrome's ID for a manifest key: sha256 of the DER public key,
// first 16 bytes as hex, each hex digit 0-f mapped to a-p.
func extensionID(key string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil {
		return "", fmt.Errorf(`manifest.json: "key" is not base64: %w`, err)
	}
	sum := sha256.Sum256(der)
	h := hex.EncodeToString(sum[:16])
	id := make([]byte, len(h))
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c >= '0' && c <= '9' {
			id[i] = 'a' + (c - '0')
		} else {
			id[i] = 'a' + 10 + (c - 'a')
		}
	}
	return string(id), nil
}

// listFiles returns the regular files under src (slash paths, sorted), without
// dotfiles or anything inside dot folders.
func listFiles(src string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: not a regular file (links are not packaged)", p)
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(files)
	return files, err
}

// writeZip writes files (manifest.json replaced by manifest), leaving out the
// top-level names in exclude. It returns the number of entries.
func writeZip(dst, src string, files []string, manifest []byte, exclude ...string) (int, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	n := 0
	for _, f := range files {
		skip := false
		for _, x := range exclude {
			if f == x {
				skip = true
			}
		}
		if skip {
			continue
		}
		var data []byte
		if f == "manifest.json" {
			data = manifest
		} else {
			b, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(f)))
			if err != nil {
				return 0, err
			}
			data = b
		}
		h := &zip.FileHeader{Name: path.Clean(f), Method: zip.Deflate, Modified: zipTime}
		h.SetMode(0o644)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return 0, err
		}
		if _, err := io.Copy(w, bytes.NewReader(data)); err != nil {
			return 0, err
		}
		n++
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	return n, os.WriteFile(dst, buf.Bytes(), 0o644)
}
