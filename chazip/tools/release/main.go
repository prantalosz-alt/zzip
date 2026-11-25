// Command release prepares an automatic update: Zzip-<version>.exe plus a signed
// latest.json, to upload to the public "zzip-updates" folder (Supabase Storage).
//
//	go run ./tools/release -version 1.2.0 -exe installer/Zzip.exe -notes notes.txt -key /path/update-private-key.txt -out DIR
//
// The manifest EXPIRES after core.UpdateWindow (60 days): clients refuse an expired
// latest.json and report "stale updates", so that a server stuck on (or replaying) an
// old manifest is noticed. Between releases the current latest.json must therefore be
// re-signed at least every 60 days (in practice: every month), without rebuilding:
//
//	go run ./tools/release -resign -prev published/latest.json -key /path/update-private-key.txt -out DIR
//
// writes DIR/latest.json with the same version, file, SHA-256, size and notes, today's
// date and a new expiry; upload only that file. Clients also remember the newest
// manifest date they accepted and refuse older ones, so never publish an older
// latest.json again.
//
// The manifest is dated by this PC's clock, so the tool refuses to sign when the clock
// looks wrong (today before the published manifest's date, or more than 1 day away from
// the newest file of the release); -clock-ok signs anyway, after checking.
//
// The private key must never be uploaded, packaged or shared.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chazip/core"
)

func main() {
	version := flag.String("version", "", "new version, e.g. 1.2.0")
	exe := flag.String("exe", "", "built Zzip.exe")
	notesFile := flag.String("notes", "", "text file: what changed (shown to users)")
	keyFile := flag.String("key", "", "update-private-key.txt (base64 Ed25519 seed)")
	out := flag.String("out", "", "output folder")
	prev := flag.String("prev", "", "currently published latest.json (the new version must be newer)")
	resign := flag.Bool("resign", false, "only re-sign -prev with a new date and expiry (no new build): writes -out/latest.json")
	flag.BoolVar(&clockOK, "clock-ok", false, "sign even though this PC's clock looks wrong (after checking it!)")
	flag.Parse()
	if *resign {
		if *prev == "" || *keyFile == "" || *out == "" {
			flag.Usage()
			os.Exit(2)
		}
		resignOnly(*prev, readSeed(*keyFile), *out)
		return
	}
	if *version == "" || *exe == "" || *keyFile == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	if !core.NewerVersion(*version, "0.0.0") {
		log.Fatal("bad version")
	}
	seed := readSeed(*keyFile)
	bin, err := os.ReadFile(*exe)
	if err != nil {
		log.Fatal(err)
	}
	if len(bin) < 2 || bin[0] != 'M' || bin[1] != 'Z' {
		log.Fatal("not a Windows program (no MZ header)")
	}
	if !bytes.Contains(bin, []byte(core.VersionMarker(*version))) {
		log.Fatalf("%s is NOT version %s (marker %q missing): wrong or stale build", *exe, *version, core.VersionMarker(*version))
	}
	checkKnownKey(seed)
	prevDate := ""
	if *prev != "" {
		if old, err := os.ReadFile(*prev); err == nil {
			om, err := core.VerifyManifestSignature(old, core.UpdateKeys()...)
			if err != nil {
				log.Fatalf("published manifest %s does not verify: %v", *prev, err)
			}
			if !core.NewerVersion(*version, om.Version) {
				log.Fatalf("version %s is not newer than the published %s", *version, om.Version)
			}
			prevDate = om.Date
		}
	}
	newest := time.Time{} // the newest file of the release: the build just made
	for _, f := range []string{*exe, *notesFile} {
		if st, err := os.Stat(f); f != "" && err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	checkClock(time.Now(), prevDate, newest)
	notes := ""
	if *notesFile != "" {
		b, err := os.ReadFile(*notesFile)
		if err != nil {
			log.Fatal(err)
		}
		notes = strings.TrimSpace(string(b))
	}
	sum := sha256.Sum256(bin)
	m := core.UpdateManifest{
		Version: *version, File: "Zzip-" + *version + ".exe", SHA256: hex.EncodeToString(sum[:]),
		Size: int64(len(bin)), Notes: notes,
	}
	signed := signDated(m, seed)
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, m.File), bin, 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "latest.json"), signed, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("ok: %s + latest.json (sha256 %s)\n", m.File, m.SHA256)
}

func readSeed(keyFile string) []byte {
	k, err := os.ReadFile(keyFile)
	if err != nil {
		log.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(k)))
	if err != nil || len(seed) != 32 {
		log.Fatal("bad key file")
	}
	return seed
}

func checkKnownKey(seed []byte) {
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	for _, k := range core.UpdateKeys() {
		if k.Equal(pub) {
			return
		}
	}
	log.Fatal("this key is not one of the keys built into Zzip (core.UpdatePublicKeys): clients would reject it")
}

// signDated signs m dated today (UTC), expiring after core.UpdateWindow, and checks it
// the way clients do.
func signDated(m core.UpdateManifest, seed []byte) []byte {
	now := time.Now().UTC()
	m.Date = now.Format("2006-01-02")
	m.Expires = now.Add(core.UpdateWindow).Format("2006-01-02")
	signed, err := core.SignManifest(m, seed)
	if err != nil {
		log.Fatal(err)
	}
	vm, err := core.VerifyManifest(signed, core.UpdateKeys()...)
	if err == nil {
		err = core.CheckManifestFresh(vm, core.UpdateCheck{LastSeen: m.Date})
	}
	if err != nil {
		log.Fatal("self-check of the signed manifest failed: ", err)
	}
	return signed
}

// resignOnly re-signs the published manifest: same release, new date and expiry.
func resignOnly(prev string, seed []byte, out string) {
	checkKnownKey(seed)
	old, err := os.ReadFile(prev)
	if err != nil {
		log.Fatal(err)
	}
	m, err := core.VerifyManifestSignature(old, core.UpdateKeys()...)
	if err != nil {
		log.Fatalf("published manifest %s does not verify: %v", prev, err)
	}
	if m.Date > time.Now().UTC().Format("2006-01-02") {
		log.Fatalf("published manifest is dated %s, in the future: check the clock", m.Date)
	}
	checkClock(time.Now(), m.Date, time.Time{}) // a re-signature has no new files: only the date rule
	signed := signDated(m, seed)
	if err := os.MkdirAll(out, 0o755); err != nil {
		log.Fatal(err)
	}
	dst := filepath.Join(out, "latest.json")
	if err := os.WriteFile(dst, signed, 0o644); err != nil {
		log.Fatal(err)
	}
	vm, _ := core.VerifyManifest(signed, core.UpdateKeys()...)
	fmt.Printf("ok: %s re-signed for %s (date %s, expires %s); upload only latest.json\n", dst, vm.Version, vm.Date, vm.Expires)
}

// clockOK: -clock-ok, the person signing checked the clock and signs anyway.
var clockOK bool

// clockProblems: reasons to think the signing PC's clock is wrong. A manifest dated by a
// wrong clock is signed for good: a date in the future makes clients treat every
// correct manifest as a rollback (they now ignore dates over 2 days ahead, but older
// versions do not), a date in the past shortens its validity. Suspicious: today is
// before the previous manifest's date, or more than 1 day after the newest file of the
// release (the build just made; zero: not checked).
func clockProblems(now time.Time, prevDate string, newestFile time.Time) []string {
	var out []string
	today := now.UTC().Format("2006-01-02")
	if prevDate != "" && today < prevDate {
		out = append(out, fmt.Sprintf("today (%s) is BEFORE the date of the published manifest (%s)", today, prevDate))
	}
	if !newestFile.IsZero() && now.Sub(newestFile) > 24*time.Hour {
		out = append(out, fmt.Sprintf("now (%s) is more than 1 day after the newest file of the release (%s): a stale build, or the clock runs ahead",
			now.UTC().Format(time.RFC3339), newestFile.UTC().Format(time.RFC3339)))
	}
	if !newestFile.IsZero() && newestFile.Sub(now) > 24*time.Hour {
		out = append(out, fmt.Sprintf("the newest file of the release (%s) is more than 1 day in the future: the clock runs behind",
			newestFile.UTC().Format(time.RFC3339)))
	}
	return out
}

// checkClock refuses to sign when the clock looks wrong, unless -clock-ok.
func checkClock(now time.Time, prevDate string, newestFile time.Time) {
	p := clockProblems(now, prevDate, newestFile)
	if len(p) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr, "\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
	fmt.Fprintln(os.Stderr, "!!  WARNING: THIS PC'S CLOCK LOOKS WRONG. A manifest is signed with today's date.")
	for _, r := range p {
		fmt.Fprintln(os.Stderr, "!!  - "+r)
	}
	fmt.Fprintln(os.Stderr, "!!  Fix the date and time (and rebuild if the build is stale), or, after")
	fmt.Fprintln(os.Stderr, "!!  checking, run again with -clock-ok.")
	fmt.Fprint(os.Stderr, "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n\n")
	if !clockOK {
		log.Fatal("not signed: the clock looks wrong (-clock-ok to sign anyway)")
	}
}
