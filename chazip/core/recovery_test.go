package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

func testKey(t *testing.T) RecoveryKey {
	t.Helper()
	rk, err := NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	return rk
}

func TestRecoveryKeyRoundTrip(t *testing.T) {
	for i := 0; i < 200; i++ {
		rk := testKey(t)
		g := rk.Groups()
		if len(g) != 14 || len(strings.Join(g, "")) != 56 {
			t.Fatalf("groups: %v", g)
		}
		variants := []string{
			rk.Text(),
			strings.ToLower(rk.Text()),
			strings.Join(g, " "),
			strings.Join(g[:7], " ") + "\r\n" + strings.Join(g[7:], "-"),
			rk.QRText(),
			strings.NewReplacer("0", "o", "1", "l").Replace(strings.ToLower(rk.Text())),
		}
		for _, v := range variants {
			got, err := ParseRecoveryKey(v)
			if err != nil || got != rk {
				t.Fatalf("parse %q: %v", v, err)
			}
		}
	}
	// all-zero and all-one keys (edge values of the padding bits)
	for _, b := range []byte{0, 0xff} {
		var rk RecoveryKey
		for i := range rk {
			rk[i] = b
		}
		if got, err := ParseRecoveryKey(rk.Text()); err != nil || got != rk {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "ABCD", "U" + strings.Repeat("0", 55)} {
		if _, err := ParseRecoveryKey(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestRecoveryChecksumCatchesTypos(t *testing.T) {
	missedHint := 0
	for k := 0; k < 20; k++ {
		rk := testKey(t)
		s := []byte(strings.Join(rk.Groups(), ""))
		for i := range s {
			for _, c := range []byte(crockford) {
				if c == s[i] {
					continue
				}
				bad := append([]byte{}, s...)
				bad[i] = c
				_, err := ParseRecoveryKey(string(bad))
				var te *RecoveryTypoError
				if !errors.As(err, &te) {
					t.Fatalf("single typo at %d not caught: %v", i, err)
				}
				if te.Group != 0 && te.Group != i/4+1 {
					t.Fatalf("typo at %d: wrong group %d", i, te.Group)
				}
				if te.Group == 0 {
					missedHint++
				}
			}
			if i+1 < len(s) && s[i] != s[i+1] {
				bad := append([]byte{}, s...)
				bad[i], bad[i+1] = bad[i+1], bad[i]
				_, err := ParseRecoveryKey(string(bad))
				var te *RecoveryTypoError
				if !errors.As(err, &te) {
					t.Fatalf("swap at %d not caught: %v", i, err)
				}
				if te.Group != 0 && te.Group != i/4+1 {
					t.Fatalf("swap at %d: wrong group %d", i, te.Group)
				}
			}
		}
	}
	if missedHint > 20*56*31/100 { // the hint should almost always be there
		t.Fatalf("no group hint for %d single typos", missedHint)
	}
}

func TestRecoveryWrap(t *testing.T) {
	rk, other := testKey(t), testKey(t)
	secret := []byte("the vault master key 0123456789ab")
	blob, err := rk.Wrap("pwvault", secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapRecovery("pwvault", rk, blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal(err)
	}
	if _, err := UnwrapRecovery("identity", rk, blob); err == nil {
		t.Fatal("wrong purpose opened")
	}
	if _, err := UnwrapRecovery("pwvault", other, blob); err == nil {
		t.Fatal("wrong key opened")
	}
	blob[len(blob)-1] ^= 1
	if _, err := UnwrapRecovery("pwvault", rk, blob); err == nil {
		t.Fatal("tampered blob opened")
	}
}

func TestRecoverySlots(t *testing.T) {
	rk, other := testKey(t), testKey(t)
	pub := rk.Public()
	if rk.Fingerprint() == other.Fingerprint() || len(rk.Fingerprint()) != 8 {
		t.Fatal("fingerprint")
	}
	bind := SlotBind([]byte("x"))
	blob, err := SealRecoverySlot(pub, PurposeCloudVault, bind, []byte("master"))
	if err != nil {
		t.Fatal(err)
	}
	fp, b, err := SlotInfo(blob)
	if err != nil || fp != rk.Fingerprint() || b != bind {
		t.Fatal("slot info", err)
	}
	if got, err := OpenRecoverySlot(rk, PurposeCloudVault, blob); err != nil || string(got) != "master" {
		t.Fatal(err)
	}
	var old *RecoveryOldKitError
	if _, err := OpenRecoverySlot(other, PurposeCloudVault, blob); !errors.As(err, &old) {
		t.Fatal("other kit:", err)
	}
	if _, err := OpenRecoverySlot(rk, PurposePwVault, blob); err == nil {
		t.Fatal("wrong purpose opened")
	}
	blob[9] ^= 1 // the bind tag is authenticated
	if _, err := OpenRecoverySlot(rk, PurposeCloudVault, blob); err == nil {
		t.Fatal("altered bind opened")
	}

	// slot files and states
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "recovery.json")
	cfg := NewRecoveryConfig(rk, time.Now())
	if err := SaveRecoveryConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadRecoveryConfig(cfgPath)
	if err != nil || cfg2.FP != rk.Fingerprint() || cfg2.Public() != pub {
		t.Fatal("config", err)
	}
	slot := filepath.Join(dir, "vault"+RecoverySlotExt)
	if RecoverySlotState(slot, cfg2, nil) != SlotNone {
		t.Fatal("no slot yet")
	}
	if err := SealStoreRecovery(slot, pub, PurposeCloudVault, []byte("mk"), []byte("vault-id")); err != nil {
		t.Fatal(err)
	}
	if RecoverySlotState(slot, cfg2, StoreBind(PurposeCloudVault, []byte("vault-id"))) != SlotCurrent {
		t.Fatal("current")
	}
	if RecoverySlotState(slot, cfg2, StoreBind(PurposeCloudVault, []byte("other"))) != SlotStale {
		t.Fatal("other store")
	}
	if got, err := OpenStoreRecovery(slot, rk, PurposeCloudVault, []byte("vault-id")); err != nil || string(got) != "mk" {
		t.Fatal(err)
	}
	if _, err := OpenStoreRecovery(slot, rk, PurposeCloudVault, []byte("other")); err == nil {
		t.Fatal("other vault id")
	}
	if RecoverySlotState(slot, NewRecoveryConfig(other, time.Now()), nil) != SlotStale {
		t.Fatal("new kit: old slot must be stale")
	}
	if err := RemoveRecoverySlot(slot); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRecoverySlot(slot); err != ErrRecoveryNoSlot {
		t.Fatal(err)
	}
	// a plain JSON (e.g. written by something else, with its own public key) is refused
	plain, _ := json.Marshal(NewRecoveryConfig(testKey(t), time.Now()))
	os.WriteFile(cfgPath, plain, 0o600)
	if _, err := LoadRecoveryConfig(cfgPath); err == nil {
		t.Fatal("plain config accepted")
	}
	// a protected record whose fingerprint does not match its key is refused
	bad := *cfg
	bad.FP = "00000000"
	if err := SaveRecoveryConfig(cfgPath, &bad); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryConfig(cfgPath); err == nil {
		t.Fatal("altered config accepted")
	}
	if bytes.Contains(mustRead(t, cfgPath), bad.Pub) {
		t.Fatal("not protected")
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// combinations calls f with every subset of {0..n-1}.
func subsets(n int, f func([]int)) {
	for m := 1; m < 1<<n; m++ {
		var s []int
		for i := 0; i < n; i++ {
			if m&(1<<i) != 0 {
				s = append(s, i)
			}
		}
		f(s)
	}
}

func TestShamirAllCombinations(t *testing.T) {
	for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 3}, {3, 5}, {4, 6}, {5, 10}} {
		k, n := kn[0], kn[1]
		rk := testKey(t)
		shares, err := SplitRecoveryKey(rk, k, n)
		if err != nil {
			t.Fatal(err)
		}
		subsets(n, func(idx []int) {
			var pick []RecoveryShare
			for _, i := range idx {
				pick = append(pick, shares[i])
			}
			got, err := CombineRecoveryShares(pick)
			if len(idx) >= k {
				if err != nil || got != rk {
					t.Fatalf("%d of %d, %v: %v", k, n, idx, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("%d of %d: %d shares opened", k, n, len(idx))
			}
			if len(idx) == k-1 { // interpolating fewer points gives an unrelated value
				xs := []byte{}
				ys := [][]byte{}
				for _, s := range pick {
					xs = append(xs, s.X)
					ys = append(ys, append([]byte{}, s.Y[:]...))
				}
				if bytes.Equal(shamirCombine(xs, ys), rk[:]) {
					t.Fatal("k-1 shares gave the key")
				}
			}
		})
	}
	// shares of different splits never mix
	rk := testKey(t)
	a, _ := SplitRecoveryKey(rk, 2, 2)
	b, _ := SplitRecoveryKey(rk, 2, 2)
	if _, err := CombineRecoveryShares([]RecoveryShare{a[0], b[1]}); err == nil {
		t.Fatal("mixed splits")
	}
	if _, err := CombineRecoveryShares([]RecoveryShare{a[0], a[0]}); err == nil {
		t.Fatal("the same share twice")
	}
	a[1].Y[3] ^= 1
	if _, err := CombineRecoveryShares(a); err == nil {
		t.Fatal("altered share")
	}
	for _, kn := range [][2]int{{1, 2}, {3, 2}, {2, 11}} {
		if _, err := SplitRecoveryKey(rk, kn[0], kn[1]); err == nil {
			t.Fatalf("accepted k=%d n=%d", kn[0], kn[1])
		}
	}
}

// With k-1 shares every value of the secret is equally likely: a single share of a
// 2-of-n split is uniform whatever the secret.
func TestShamirFewerSharesRevealNothing(t *testing.T) {
	for _, secret := range []byte{0x00, 0xA5} {
		var hist [256]int
		const runs = 256 * 100
		for i := 0; i < runs; i++ {
			sh, err := shamirSplit([]byte{secret}, 2, 3)
			if err != nil {
				t.Fatal(err)
			}
			hist[sh[1][0]]++
		}
		for v, c := range hist {
			if c < 40 || c > 170 { // mean 100: far outside = biased
				t.Fatalf("secret %#x: share value %#x seen %d times", secret, v, c)
			}
		}
	}
	// and for one fixed share, every candidate secret fits a degree-1 polynomial:
	// s = y - a·x has a solution a for every s (x ≠ 0)
	x, y := byte(3), byte(0x77)
	for s := 0; s < 256; s++ {
		a := gf256Mul(y^byte(s), gf256Inv(x))
		if gf256Mul(a, x)^byte(s) != y {
			t.Fatal("GF(256)")
		}
	}
}

func TestGF256(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gf256Mul(byte(a), gf256Inv(byte(a))) != 1 {
			t.Fatalf("inverse of %d", a)
		}
	}
	if gf256Mul(0x57, 0x83) != 0xc1 { // FIPS-197 example
		t.Fatal("mul")
	}
}

func TestRecoveryShareText(t *testing.T) {
	rk := testKey(t)
	shares, _ := SplitRecoveryKey(rk, 2, 3)
	for _, s := range shares {
		if len(s.Groups()) != 18 {
			t.Fatal(len(s.Groups()))
		}
		for _, txt := range []string{s.Text(), strings.ToLower(s.QRText()), strings.Join(s.Groups(), " ")} {
			got, err := ParseRecoveryShare(txt)
			if err != nil || got != s {
				t.Fatal(err)
			}
			k, sh, err := ParseRecoveryInput(txt)
			if err != nil || k != nil || sh == nil || *sh != s {
				t.Fatal("input as share", err)
			}
		}
		bad := []byte(s.Text())
		bad[5] = map[bool]byte{true: 'A', false: 'B'}[bad[5] != 'A']
		var te *RecoveryTypoError
		if _, err := ParseRecoveryShare(string(bad)); !errors.As(err, &te) || te.Group != 2 {
			t.Fatal("share typo:", err)
		}
	}
	k, sh, err := ParseRecoveryInput(rk.Text())
	if err != nil || sh != nil || *k != rk {
		t.Fatal("input as key", err)
	}
	if k, _, err := ParseRecoveryInput(rk.QRText()); err != nil || *k != rk {
		t.Fatal("QR text as key", err)
	}
}

func TestEmergencyEnvelope(t *testing.T) {
	owner, _ := NewIdentity("Μαρία")
	ana, _ := NewIdentity("Άννα")
	nikos, _ := NewIdentity("Νίκος")
	eve, _ := NewIdentity("Εύα")
	contact := func(id *Identity) Contact {
		c, err := ParseInvite(id.Invite())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	defer SetActiveIdentity(nil)
	rk := testKey(t)
	now := time.Now()

	// the whole key for one person
	txt, err := SealEmergencyEnvelope(EmergencyEnvelope{FP: rk.Fingerprint(), Created: now, K: 1, N: 1, Secret: rk.Text()}, contact(ana), owner)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(txt, rk.Text()) || strings.Contains(txt, strings.Join(rk.Groups(), "")) {
		t.Fatal("key in the clear")
	}
	SetActiveIdentity(ana)
	env, signer, err := OpenEmergencyEnvelope(txt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signer, owner.SignPublic()) || env.Owner != "Μαρία" || env.For != "Άννα" || env.K != 1 {
		t.Fatalf("%+v", env)
	}
	if got, _, err := ParseRecoveryInput(env.Secret); err != nil || *got != rk {
		t.Fatal(err)
	}
	for _, id := range []*Identity{owner, eve} { // not even the owner opens it
		SetActiveIdentity(id)
		if _, _, err := OpenEmergencyEnvelope(txt); err == nil {
			t.Fatalf("%s opened it", id.Name)
		}
	}

	// 2 of 3: two people and a paper share
	shares, _ := SplitRecoveryKey(rk, 2, 3)
	var opened []RecoveryShare
	for i, who := range []*Identity{ana, nikos} {
		e := EmergencyEnvelope{FP: rk.Fingerprint(), Created: now, K: 2, N: 3, Secret: shares[i].Text()}
		txt, err := SealEmergencyEnvelope(e, contact(who), owner)
		if err != nil {
			t.Fatal(err)
		}
		SetActiveIdentity(who)
		env, _, err := OpenEmergencyEnvelope(txt)
		if err != nil {
			t.Fatal(err)
		}
		_, sh, err := ParseRecoveryInput(env.Secret)
		if err != nil || sh == nil {
			t.Fatal(err)
		}
		opened = append(opened, *sh)
	}
	if got, err := CombineRecoveryShares(opened); err != nil || got != rk {
		t.Fatal(err)
	}
	if got, err := CombineRecoveryShares([]RecoveryShare{opened[0], shares[2]}); err != nil || got != rk {
		t.Fatal(err)
	}

	// refusals
	if _, err := SealEmergencyEnvelope(EmergencyEnvelope{FP: "00000000", Created: now, K: 1, N: 1, Secret: rk.Text()}, contact(ana), owner); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	if _, err := SealEmergencyEnvelope(EmergencyEnvelope{FP: rk.Fingerprint(), Created: now, K: 1, N: 1, Secret: rk.Text()}, contact(owner), owner); err == nil {
		t.Fatal("envelope for oneself")
	}
}

func decodeQR(t *testing.T, bits [][]bool) string {
	t.Helper()
	const scale, quiet = 6, 4
	n := len(bits)
	img := image.NewGray(image.Rect(0, 0, (n+2*quiet)*scale, (n+2*quiet)*scale))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for y, row := range bits {
		for x, on := range row {
			if on {
				for dy := 0; dy < scale; dy++ {
					for dx := 0; dx < scale; dx++ {
						img.SetGray((x+quiet)*scale+dx, (y+quiet)*scale+dy, color.Gray{})
					}
				}
			}
		}
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		t.Fatal(err)
	}
	res, err := qrcode.NewQRCodeReader().Decode(bmp, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
	if err != nil {
		t.Fatal(err)
	}
	return res.GetText()
}

func TestRecoveryQR(t *testing.T) {
	rk := testKey(t)
	shares, _ := SplitRecoveryKey(rk, 2, 2)
	for _, txt := range []string{rk.QRText(), shares[0].QRText()} {
		bits, err := QRMatrix(txt)
		if err != nil {
			t.Fatal(err)
		}
		if len(bits) > 41 { // version ≤ 6: big modules on paper
			t.Fatalf("QR too dense: %d modules", len(bits))
		}
		if got := decodeQR(t, bits); got != txt {
			t.Fatalf("decoded %q, want %q", got, txt)
		}
	}
	// what the camera/photo path reads back parses to the same key
	bits, _ := QRMatrix(rk.QRText())
	if got, _, err := ParseRecoveryInput(decodeQR(t, bits)); err != nil || *got != rk {
		t.Fatal(err)
	}
}

func TestRecoveryKitPDF(t *testing.T) {
	rk := testKey(t)
	kit, err := NewKitInfo(rk, "ΓΡΑΦΕΙΟ-PC", []string{"Κωδικοί", "Ταυτότητα", "Φάκελος cloud"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := RecoveryKitPDF(kit)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.7")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatal("not a PDF")
	}
	shares, _ := SplitRecoveryKey(rk, 2, 3)
	skit, _ := NewShareKitInfo(shares[1], 3, "ΓΡΑΦΕΙΟ-PC", time.Now())
	spdf, err := RecoveryKitPDF(skit)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if d := os.Getenv("ZZIP_KIT_OUT"); d != "" { // for looking at it
		dir = d
	}
	p1, p2 := filepath.Join(dir, "kit.pdf"), filepath.Join(dir, "share.pdf")
	os.WriteFile(p1, pdf, 0o600)
	os.WriteFile(p2, spdf, 0o600)
	if _, err := exec.LookPath("pdftotext"); err != nil {
		t.Skip("no pdftotext")
	}
	for _, c := range []struct {
		path string
		want []string
	}{
		{p1, []string{"Κιτ ανάκτησης Zzip", "Κύριος κωδικός:", "ΓΡΑΦΕΙΟ-PC", FormatFingerprint(rk.Fingerprint()), rk.Groups()[0], rk.Groups()[13], "σφράγισέ"}},
		{p2, []string{"Μερίδιο ανάκτησης Zzip", "Μερίδιο 2 από 3", shares[1].Groups()[17]}},
	} {
		out, err := exec.Command("pdftotext", "-layout", c.path, "-").Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(string(out), w) {
				t.Fatalf("%s: %q missing in\n%s", filepath.Base(c.path), w, out)
			}
		}
	}
}

func TestRecoverPwVault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passwords.zzip")
	const pw = "Kx9#mQ2$vL7!pR4@wZ8&nB-Ψω-recover"
	v, err := CreatePwVault(path, pw, fast)
	if err != nil {
		t.Fatal(err)
	}
	v.Upsert(PwEntry{ID: NewPwID(), Title: "τράπεζα", Password: "s3cret"})
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	rk, other := testKey(t), testKey(t)
	cfg := NewRecoveryConfig(rk, time.Now())
	if _, err := RecoverPwVault(path, rk); err != ErrRecoveryNoSlot {
		t.Fatal("no slot yet:", err)
	}
	if err := SealPwVaultRecovery(v, cfg.Public()); err != nil {
		t.Fatal(err)
	}
	bind, err := PwVaultBind(path)
	if err != nil || RecoverySlotState(RecoverySlotPath(path), cfg, bind) != SlotCurrent {
		t.Fatal("state", err)
	}
	v.Lock()

	var old *RecoveryOldKitError
	if _, err := RecoverPwVault(path, other); !errors.As(err, &old) {
		t.Fatal("other kit:", err)
	}
	r, err := RecoverPwVault(path, rk)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Entries) != 1 || r.Entries[0].Password != "s3cret" {
		t.Fatalf("%+v", r.Entries)
	}
	// forced new password: the slot goes stale until it is resealed
	const pw2 = "Another-Long-Passphrase-4242"
	if err := r.ChangePassword(pw2, fast); err != nil {
		t.Fatal(err)
	}
	bind, _ = PwVaultBind(path)
	if RecoverySlotState(RecoverySlotPath(path), cfg, bind) != SlotStale {
		t.Fatal("must be stale after a password change")
	}
	if _, err := RecoverPwVault(path, rk); err == nil {
		t.Fatal("stale slot opened")
	}
	if err := SealPwVaultRecovery(r, cfg.Public()); err != nil {
		t.Fatal(err)
	}
	r.Lock()
	if _, err := OpenPwVault(path, pw); err == nil {
		t.Fatal("old password still opens")
	}
	if v2, err := OpenPwVault(path, pw2); err != nil || len(v2.Entries) != 1 {
		t.Fatal(err)
	} else {
		v2.Lock()
	}
	r2, err := RecoverPwVault(path, rk)
	if err != nil {
		t.Fatal(err)
	}
	r2.Lock()

	// a slot whose key does not open the vault is refused (e.g. swapped slot file)
	blob, _ := SealRecoverySlot(cfg.Public(), PurposePwVault, *bind, make([]byte, 64))
	WriteRecoverySlot(RecoverySlotPath(path), blob)
	if _, err := RecoverPwVault(path, rk); err == nil {
		t.Fatal("foreign key opened the vault")
	}
}

func TestRecoverIdentity(t *testing.T) {
	id, _ := NewIdentity("Μαρία")
	friend, _ := NewIdentity("Άννα")
	c, _ := ParseInvite(friend.Invite())
	id.Contacts = append(id.Contacts, c)
	rk := testKey(t)
	slot := filepath.Join(t.TempDir(), "identity.zzid"+RecoverySlotExt)
	if err := SealIdentityRecovery(id, slot, rk.Public()); err != nil {
		t.Fatal(err)
	}
	cfg := NewRecoveryConfig(rk, time.Now())
	if RecoverySlotState(slot, cfg, IdentityBind(id)) != SlotCurrent {
		t.Fatal("state")
	}
	// no record of which identity the kit protects: refused
	if _, err := RecoverIdentity(slot, rk, cfg); !errors.Is(err, ErrRecoveryNoBind) {
		t.Fatal(err)
	}
	cfg.SetIdentity(id)
	got, err := RecoverIdentity(slot, rk, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Priv, id.Priv) || !bytes.Equal(got.SignSeed, id.SignSeed) || len(got.Contacts) != 1 || got.Name != "Μαρία" {
		t.Fatal("identity differs")
	}
	if _, err := RecoverIdentity(slot, testKey(t), cfg); err == nil {
		t.Fatal("other kit")
	}
	// a slot sealed for another identity under this one's bind tag is refused
	blob, _ := SealRecoverySlot(rk.Public(), PurposeIdentity, identityBind(id), mustJSON(t, friend))
	WriteRecoverySlot(slot, blob)
	if _, err := RecoverIdentity(slot, rk, cfg); err == nil {
		t.Fatal("swapped identity accepted")
	}
	// (L2) someone seals ANOTHER identity to the kit's public key with that identity's own,
	// matching, bind tag: refused, because the bind comes from recovery.json
	blob, _ = SealRecoverySlot(rk.Public(), PurposeIdentity, identityBind(friend), mustJSON(t, friend))
	WriteRecoverySlot(slot, blob)
	if _, err := RecoverIdentity(slot, rk, cfg); err == nil {
		t.Fatal("foreign identity with its own bind accepted")
	}
	// saving a recovered identity keeps the old file
	defer func(p Params) { identityParams = p }(identityParams)
	identityParams = fast
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.zzid")
	os.WriteFile(path, []byte("the old identity file"), 0o600)
	bak, err := got.SaveRecovered(path, "a new password after recovery 2027")
	if err != nil || bak == "" {
		t.Fatal(bak, err)
	}
	if b, _ := os.ReadFile(bak); string(b) != "the old identity file" {
		t.Fatal("old identity file not kept")
	}
	if _, err := LoadIdentity(path, "a new password after recovery 2027"); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(t *testing.T, id *Identity) []byte {
	b, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
