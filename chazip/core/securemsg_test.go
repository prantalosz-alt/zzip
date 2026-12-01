package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

const msgTestPW = "abacus-dried-zippy-ladle-oyster-gulp" // a generated shape: 6 words of the EFF list

func msgSample(t *testing.T) MsgContent {
	t.Helper()
	th, err := NewMsgThread()
	if err != nil {
		t.Fatal(err)
	}
	return MsgContent{
		Subject: "Συμβόλαιο «Ιανουάριος» ✓",
		Body:    "Γεια σου Μαρία,\r\n\r\nσου στέλνω το συμβόλαιο.\n<b>όχι HTML</b> & ‮τίποτα\n",
		Thread:  th,
		Time:    time.Unix(1763800000, 0),
		Attachments: []MsgAttachment{
			{Name: "Συμβόλαιο.pdf", Data: bytes.Repeat([]byte{1, 2, 3}, 1000)},
			{Name: "../../κενό.txt", Data: nil},
			{Name: "photo‮gpj.exe", Data: []byte("MZ")},
		},
	}
}

func sameMsg(t *testing.T, got, want MsgContent) {
	t.Helper()
	if got.Subject != want.Subject || got.Body != want.Body || got.Thread != want.Thread || !got.Time.Equal(want.Time) {
		t.Fatalf("text differs: %+v", got)
	}
	if len(got.Attachments) != len(want.Attachments) {
		t.Fatalf("attachments: %d, want %d", len(got.Attachments), len(want.Attachments))
	}
	for i, a := range want.Attachments {
		g := got.Attachments[i]
		if g.Name != SafeSendName(a.Name, "file") || !bytes.Equal(g.Data, a.Data) {
			t.Fatalf("attachment %d: %q %d bytes", i, g.Name, len(g.Data))
		}
	}
}

func TestMsgRoundTrip(t *testing.T) {
	c := msgSample(t)
	blob, err := SealMsg(c, msgTestPW, MsgDefaultParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blob[:5], []byte("ZZMSG")) || binary.BigEndian.Uint32(blob[8:]) != 128<<10 || blob[12] != 3 || blob[13] != 1 {
		t.Fatalf("header: % x", blob[:16])
	}
	got, h, err := OpenMsg(blob, msgTestPW)
	if err != nil {
		t.Fatal(err)
	}
	sameMsg(t, got, c)
	if got.Attachments[1].Name != "κενό.txt" || got.Attachments[2].Name != "photo_gpj.exe" || !SendRiskyName(got.Attachments[2].Name) {
		t.Fatalf("names not sanitised: %q %q", got.Attachments[1].Name, got.Attachments[2].Name)
	}
	if h.Params != MsgDefaultParams || h.Reply() || h.Server() {
		t.Fatalf("header %+v", h)
	}
	// typed on a phone: auto-capital, spaces instead of dashes, NBSP at the end
	if _, _, err := OpenMsg(blob, " Abacus Dried zippy LADLE oyster gulp "); err != nil {
		t.Fatalf("canonical password: %v", err)
	}
	if _, _, err := OpenMsg(blob, msgTestPW+"x"); !errors.Is(err, ErrMsgOpen) {
		t.Fatalf("wrong password: %v", err)
	}
	// two seals of the same message differ everywhere after the fixed fields
	blob2, _ := SealMsg(c, msgTestPW, MsgDefaultParams, 0, time.Time{})
	if bytes.Equal(blob[20:48], blob2[20:48]) || bytes.Equal(blob[52:], blob2[52:]) {
		t.Fatal("salt/nonce/ciphertext repeated")
	}
	// a link of attachments travels inside
	c.Attachments = nil
	c.Link = &MsgFilesLink{URL: MsgSendPageURL + "#AbCdEfGh12345_-Z." + strings.Repeat("A", 43), Files: []SendFile{{Name: "big‮.mov", Size: 30 << 20}}, Expires: time.Unix(1763900000, 0)}
	blob, err = SealMsg(c, msgTestPW, MsgFloorParams, MsgFlagServer|MsgFlagOneRead, time.Unix(1763900000, 0))
	if err != nil {
		t.Fatal(err)
	}
	got, h, err = OpenMsg(blob, msgTestPW)
	if err != nil || got.Link == nil || got.Link.URL != c.Link.URL || got.Link.Files[0].Name != "big_.mov" || !got.Link.Expires.Equal(c.Link.Expires) {
		t.Fatalf("link: %+v %v", got.Link, err)
	}
	if !h.Server() || !h.OneRead() || h.Expires.Unix() != 1763900000 {
		t.Fatalf("flags: %+v", h)
	}
	bad := c
	bad.Link = &MsgFilesLink{URL: "https://evil.example/#AbCdEfGh12345_-Z." + strings.Repeat("A", 43)}
	if _, err := SealMsg(bad, msgTestPW, MsgFloorParams, 0, time.Time{}); err == nil {
		t.Fatal("foreign attachments link accepted")
	}
}

// TestMsgTamper: every header bit that changes, the ciphertext and the tag, cutting and
// extending all fail.
func TestMsgTamper(t *testing.T) {
	c := msgSample(t)
	blob, err := SealMsg(c, msgTestPW, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := ParseMsgHeader(blob)
	key := MsgKey(msgTestPW, h.Salt, h.Params)
	if _, _, err := openMsgKey(blob, h, key); err != nil {
		t.Fatal(err)
	}
	full := 0
	for i := 0; i < msgHeaderLen; i++ {
		for _, bit := range []byte{0x01, 0x80} {
			b := bytes.Clone(blob)
			b[i] ^= bit
			h2, err := ParseMsgHeader(b)
			if err != nil {
				continue // refused before any work
			}
			if i >= 8 && i < 14 || i >= 20 && i < 36 { // KDF input: the key changes
				if !bytes.Equal(h2.Salt, h.Salt) || h2.Params != h.Params {
					if full++; full > 6 {
						continue // a few full KDF runs are enough; the rest is the same AEAD check
					}
					if _, _, err := OpenMsg(b, msgTestPW); err == nil {
						t.Fatalf("byte %d bit %x: opened", i, bit)
					}
					continue
				}
			}
			if _, _, err := openMsgKey(b, h2, key); !errors.Is(err, ErrMsgOpen) {
				t.Fatalf("byte %d bit %x: %v", i, bit, err)
			}
		}
	}
	for _, i := range []int{msgHeaderLen, msgHeaderLen + 100, len(blob) - 17, len(blob) - 1} {
		b := bytes.Clone(blob)
		b[i] ^= 1
		if _, _, err := openMsgKey(b, h, key); !errors.Is(err, ErrMsgOpen) {
			t.Fatalf("ciphertext byte %d: %v", i, err)
		}
	}
	for _, b := range [][]byte{blob[:len(blob)-1], append(bytes.Clone(blob), 0), blob[:msgHeaderLen], blob[:10], nil} {
		if _, err := ParseMsgHeader(b); err == nil {
			t.Fatalf("length %d accepted", len(b))
		}
	}
	// a header that keeps a valid shape but claims another length or bucket
	b := bytes.Clone(blob)
	binary.BigEndian.PutUint32(b[48:], uint32(h.CTLen+1))
	if _, err := ParseMsgHeader(append(b, 0)); err == nil {
		t.Fatal("non-bucket length accepted")
	}
}

func TestMsgKDFFloor(t *testing.T) {
	c := msgSample(t)
	for _, p := range []MsgParams{
		{MemKiB: 64<<10 - 1024, Time: 3, Lanes: 1}, {MemKiB: 64 << 10, Time: 2, Lanes: 1}, {MemKiB: 64 << 10, Time: 3, Lanes: 2},
		{MemKiB: 64<<10 + 1, Time: 3, Lanes: 1}, {MemKiB: 257 << 10, Time: 3, Lanes: 1}, {MemKiB: 128 << 10, Time: 9, Lanes: 1},
		{MemKiB: 1 << 20, Time: 4, Lanes: 4}, // the Windows archive floor is not a message parameter
		{},
	} {
		if err := p.Check(); !errors.Is(err, ErrMsgWeakKDF) {
			t.Fatalf("%+v accepted", p)
		}
		if _, err := SealMsg(c, msgTestPW, p, 0, time.Time{}); !errors.Is(err, ErrMsgWeakKDF) {
			t.Fatalf("seal with %+v: %v", p, err)
		}
	}
	for _, p := range []MsgParams{MsgFloorParams, MsgDefaultParams, MsgCeilParams, {MemKiB: 96 << 10, Time: 4, Lanes: 1}} {
		if err := p.Check(); err != nil {
			t.Fatalf("%+v refused", p)
		}
	}
	// a blob rewritten to weak parameters is refused before the KDF (and the AAD would
	// catch it anyway)
	blob, err := SealMsg(c, msgTestPW, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []func(b []byte){
		func(b []byte) { binary.BigEndian.PutUint32(b[8:], 32<<10) },
		func(b []byte) { b[12] = 1 },
		func(b []byte) { b[13] = 4 },
		func(b []byte) { binary.BigEndian.PutUint32(b[8:], 4<<20) },
	} {
		b := bytes.Clone(blob)
		f(b)
		if _, _, err := OpenMsg(b, msgTestPW); !errors.Is(err, ErrMsgWeakKDF) {
			t.Fatalf("weak params: %v", err)
		}
	}
	if MsgDefaultParams.MemKiB < MsgFloorParams.MemKiB || MsgFloorParams.MemKiB != 64<<10 || MsgFloorParams.Time != 3 {
		t.Fatal("floor changed: update docs/securemsg-design.md")
	}
}

func TestMsgFlagsAndHeader(t *testing.T) {
	c := msgSample(t)
	exp := time.Unix(1763900000, 0)
	for _, f := range []struct {
		flags byte
		exp   time.Time
		ok    bool
	}{
		{0, time.Time{}, true}, {MsgFlagReply, time.Time{}, true}, {MsgFlagServer, exp, true}, {MsgFlagServer | MsgFlagOneRead, exp, true},
		{MsgFlagOneRead, time.Time{}, false}, {0, exp, false}, {MsgFlagServer | MsgFlagReply, exp, false}, {8, time.Time{}, false},
	} {
		_, err := SealMsg(c, msgTestPW, MsgFloorParams, f.flags, f.exp)
		if (err == nil) != f.ok {
			t.Fatalf("flags %x exp %v: %v", f.flags, f.exp, err)
		}
	}
	blob, _ := SealMsg(c, msgTestPW, MsgFloorParams, 0, time.Time{})
	for i, v := range map[int]byte{5: 2, 6: 2, 7: 2, 15: 1, 14: 0x10} {
		b := bytes.Clone(blob)
		b[i] = v
		if _, err := ParseMsgHeader(b); err == nil {
			t.Fatalf("byte %d = %d accepted", i, v)
		}
	}
	b := bytes.Clone(blob)
	b[5] = 2
	if _, err := ParseMsgHeader(b); !errors.Is(err, ErrMsgVersion) {
		t.Fatalf("version: %v", err)
	}
}

func TestMsgPadding(t *testing.T) {
	for n, want := range map[int]int{0: 512, 512: 512, 513: 1024, 4096: 4096, 4097: 8192, 1 << 20: 1 << 20, 1<<20 + 1: 2 << 20, 25<<20 + 5: 26 << 20} {
		if got := MsgPaddedSize(n); got != want {
			t.Fatalf("MsgPaddedSize(%d) = %d, want %d", n, got, want)
		}
	}
	th, _ := NewMsgThread()
	seen := map[int]bool{}
	for _, n := range []int{0, 1, 300, 400, 1000, 3000, 3900} {
		blob, err := SealMsg(MsgContent{Body: strings.Repeat("x", n), Thread: th}, msgTestPW, MsgFloorParams, 0, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		inner := len(blob) - msgHeaderLen - msgTagLen
		if MsgPaddedSize(inner) != inner {
			t.Fatalf("body %d: blob %d is not a bucket", n, len(blob))
		}
		seen[len(blob)] = true
	}
	if len(seen) > 4 {
		t.Fatalf("too many distinct sizes: %v", seen)
	}
}

// TestMsgInnerStrict: the decoder refuses payloads whose sizes do not add up.
func TestMsgInnerStrict(t *testing.T) {
	c := msgSample(t)
	inner, err := encodeMsgInner(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeMsgInner(inner); err != nil {
		t.Fatal(err)
	}
	b := bytes.Clone(inner)
	b[len(b)-1] = 1 // padding not zero
	if _, err := decodeMsgInner(b); err == nil {
		t.Fatal("non-zero padding accepted")
	}
	jl := binary.BigEndian.Uint32(inner)
	for _, v := range []uint32{0, 1, jl - 1, jl + 1, uint32(len(inner)), 1 << 31} {
		b := bytes.Clone(inner)
		binary.BigEndian.PutUint32(b, v)
		if _, err := decodeMsgInner(b); err == nil {
			t.Fatalf("json length %d accepted", v)
		}
	}
	mk := func(js string) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(len(js)))
		return append(append(b, js...), make([]byte, 64)...)
	}
	th := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	for _, js := range []string{
		`{"v":2,"th":"` + th + `","b":""}`,
		`{"v":1,"th":"short","b":""}`,
		`{"v":1,"th":"` + th + `","b":"","a":[{"n":"x","z":65}]}`,
		`{"v":1,"th":"` + th + `","b":"","a":[{"n":"x","z":-1}]}`,
		`{"v":1,"th":"` + th + `","b":"","l":{"u":"https://evil.example/#AbCdEfGh12345_-Z.` + strings.Repeat("A", 43) + `"}}`,
		`{"v":1,"th":"` + th + `","b":"","ts":-5}`,
		`[1,2]`,
	} {
		if _, err := decodeMsgInner(mk(js)); err == nil {
			t.Fatalf("accepted %s", js)
		}
	}
	if c, err := decodeMsgInner(mk(`{"v":1,"th":"` + th + `","b":"ok","future":{"x":1},"a":[{"n":"a.txt","z":64}]}`)); err != nil || len(c.Attachments[0].Data) != 64 {
		t.Fatalf("unknown field / exact fit: %v", err)
	}
	// limits on the way in
	for _, bad := range []MsgContent{
		{Subject: strings.Repeat("θ", MsgMaxSubject+1)},
		{Body: strings.Repeat("x", MsgMaxBody+1)},
		{Body: "\xff"},
		{Attachments: make([]MsgAttachment, MsgMaxAttachments+1)},
		{Attachments: []MsgAttachment{{Name: "a", Data: make([]byte, MsgMaxPacked+1)}}},
	} {
		if _, err := encodeMsgInner(bad); err == nil {
			t.Fatal("limit not enforced")
		}
	}
}

func TestMsgLinks(t *testing.T) {
	th, _ := NewMsgThread()
	page := MsgPageURL
	// the largest body that still fits the inline bucket
	fits := func(n int) []byte {
		b, err := SealMsg(MsgContent{Body: strings.Repeat("a", n), Thread: th, Time: time.Unix(1763800000, 0)}, msgTestPW, MsgFloorParams, 0, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	lo, hi := 0, MsgInlineMax
	for lo < hi { // binary search on the inner size
		mid := (lo + hi + 1) / 2
		inner, _ := encodeMsgInner(MsgContent{Body: strings.Repeat("a", mid), Thread: th, Time: time.Unix(1763800000, 0)})
		if len(inner) <= MsgInlineMax {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	big := fits(lo)
	link, err := MsgInlineLink(page, big)
	if err != nil {
		t.Fatal(err)
	}
	if len(link) > 5601 || len(link) > 6<<10 {
		t.Fatalf("largest inline link is %d characters", len(link))
	}
	t.Logf("largest inline body %d bytes → link %d characters", lo, len(link))
	if _, err := MsgInlineLink(page, fits(lo+1)); !errors.Is(err, ErrMsgTooLong) {
		t.Fatalf("over the limit: %v", err)
	}
	srv, _ := SealMsg(MsgContent{Body: "x", Thread: th}, msgTestPW, MsgFloorParams, MsgFlagServer, time.Unix(1763900000, 0))
	if _, err := MsgInlineLink(page, srv); !errors.Is(err, ErrMsgTooLong) {
		t.Fatalf("server blob as inline: %v", err)
	}
	r, err := ParseMsgLink(link)
	if err != nil || !bytes.Equal(r.Blob, big) {
		t.Fatalf("parse: %v", err)
	}
	// inside a whole e-mail, broken at 76 columns and quoted by a reply
	var wrapped strings.Builder
	mail := "Γεια!\r\n🔒 Σου έστειλα κλειδωμένο μήνυμα. Άνοιξέ το εδώ: " + link + " (θα χρειαστείς τον κωδικό)\r\n"
	for len(mail) > 76 {
		wrapped.WriteString("> " + mail[:76] + "\r\n")
		mail = mail[76:]
	}
	wrapped.WriteString("> " + mail)
	if r, err := ParseMsgLink(wrapped.String()); err != nil || !bytes.Equal(r.Blob, big) {
		t.Fatalf("wrapped: %v", err)
	}
	small, _ := MsgInlineLink(page, fits(10))
	if r, err := ParseMsgLink("δες: " + small + ".\r\nΓ."); err != nil || len(r.Blob) == 0 {
		t.Fatalf("followed by punctuation: %v", err)
	}
	if _, err := ParseMsgLink(small[:len(small)-5]); err == nil {
		t.Fatal("cut link accepted")
	}
	// server links
	if r, err := ParseMsgLink("x " + MsgServerLink(page, "AbCdEfGh12345_-Z") + " y"); err != nil || r.ID != "AbCdEfGh12345_-Z" || r.Blob != nil {
		t.Fatalf("server link: %+v %v", r, err)
	}
	for _, s := range []string{page + "#s1.AbCdEfGh12345_-Zx", page + "#s1.short", "", "no link", page + "#m1.!!!", page + "#AbCdEfGh12345_-Z." + strings.Repeat("A", 43)} {
		if _, err := ParseMsgLink(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	// a fragment claiming a huge blob is refused unread
	hdr := bytes.Clone(big[:msgHeaderLen])
	binary.BigEndian.PutUint32(hdr[48:], 1<<20)
	if _, err := ParseMsgLink(page + "#m1." + base64.RawURLEncoding.EncodeToString(hdr) + strings.Repeat("A", 9000)); !errors.Is(err, ErrMsgTooLong) {
		t.Fatalf("oversized fragment: %v", err)
	}
	// a server-held blob pasted inline
	if _, err := ParseMsgLink(page + "#m1." + base64.RawURLEncoding.EncodeToString(srv)); err == nil {
		t.Fatal("server blob accepted inline")
	}
}

func TestMsgWordlist(t *testing.T) {
	sum := sha256.Sum256([]byte(effLargeRaw))
	const pinned = "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522"
	if hex.EncodeToString(sum[:]) != pinned {
		t.Fatalf("wordlist changed: %x", sum)
	}
	if n := len(strings.Fields(effLargeRaw)); n != 7776 {
		t.Fatalf("%d words in the file", n)
	}
	words := effList()
	if len(words) != 7772 || len(effSet) != 7772 {
		t.Fatalf("%d words, %d unique", len(words), len(effSet))
	}
	for _, w := range words {
		if strings.Trim(w, "abcdefghijklmnopqrstuvwxyz") != "" || len(w) < 3 {
			t.Fatalf("word %q", w)
		}
	}
	lic, err := os.ReadFile("wordlist/LICENSE-EFF.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"CC BY 3.0 US", "Electronic Frontier Foundation", pinned} {
		if !bytes.Contains(lic, []byte(s)) {
			t.Fatalf("licence file lacks %q", s)
		}
	}
}

func TestMsgPassphrase(t *testing.T) {
	if b := MsgPassphraseBits(); b < 77 || math.Abs(b-77.54) > 0.01 {
		t.Fatalf("entropy %.3f bits", b)
	}
	index := map[string]int{}
	for i, w := range effList() {
		index[w] = i
	}
	const n = 3000
	seen := map[string]bool{}
	var bins [16]int
	for i := 0; i < n; i++ {
		p, err := GenerateMsgPassphrase()
		if err != nil {
			t.Fatal(err)
		}
		if seen[p] {
			t.Fatalf("repeated passphrase %q", p)
		}
		seen[p] = true
		parts := strings.Split(p, "-")
		if len(parts) != MsgPassphraseWords || CanonMsgPassword(p) != p {
			t.Fatalf("shape %q", p)
		}
		for _, w := range parts {
			k, ok := index[w]
			if !ok {
				t.Fatalf("word %q not in the list", w)
			}
			bins[k*16/len(index)]++
		}
		if err := MsgPasswordOK(p, false); err != nil {
			t.Fatal(err)
		}
		// typed differently it is still the same passphrase
		if CanonMsgPassword(strings.ToUpper(strings.ReplaceAll(p, "-", " "))) != p {
			t.Fatalf("canon of %q", p)
		}
	}
	// uniform over the list: chi-square with 15 degrees of freedom, p ≈ 1e-6 cut-off
	exp := float64(n*MsgPassphraseWords) / 16
	var chi float64
	for _, c := range bins {
		chi += (float64(c) - exp) * (float64(c) - exp) / exp
	}
	if chi > 50 {
		t.Fatalf("word choice not uniform: chi² = %.1f %v", chi, bins)
	}
}

func TestMsgPasswordRules(t *testing.T) {
	for _, c := range []struct {
		in, want string
	}{
		{"  Abacus Dried zipper\tLADLE oyster·guppy ", "abacus-dried-zipper-ladle-oyster-guppy"},
		{"one two three", "one two three"}, // 3 words: not a phrase, kept as typed
		{"Correct_Horse.Battery-Staple", "correct-horse-battery-staple"},
		{"Κωδικός με τόνους", "Κωδικός με τόνους"},
		{"été", "été"}, // NFC
		{"p@ss word four five", "p@ss word four five"},
		{"  ", ""},
	} {
		if got := CanonMsgPassword(c.in); got != c.want {
			t.Fatalf("CanonMsgPassword(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if err := MsgPasswordOK("a-b-c-d-e-f", false); err == nil {
		t.Fatal("non-list words accepted as generated")
	}
	if err := MsgPasswordOK("Correct horse battery staple", true); !errors.Is(err, ErrMsgWeakPass) {
		t.Fatalf("weak own password: %v", err)
	}
	if err := MsgPasswordOK("Hq7$wN2!pZ9#vK4@mT6&xR8*", true); err != nil {
		t.Fatalf("strong own password: %v", err)
	}
	if err := MsgPasswordOK("Hq7$wN2!pZ9#vK4@mT6&xR8*", false); err == nil {
		t.Fatal("own password accepted without the override")
	}
}

func TestMsgModeA(t *testing.T) {
	me, _ := NewIdentity("Γιάννης")
	ana, _ := NewIdentity("Άννα")
	c := msgSample(t)
	block, err := SealMsgTo(c, [][]byte{ana.Public()}, me)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(block, armorBegin) || !TextIsShared(block) {
		t.Fatal("not an armored shared block")
	}
	SetActiveIdentity(ana)
	defer SetActiveIdentity(nil)
	text, signer, err := DecryptTextShared("> " + strings.ReplaceAll(block, "\r\n", "\r\n> "))
	if err != nil || !bytes.Equal(signer, me.SignPublic()) {
		t.Fatalf("decrypt: %v", err)
	}
	got, ok, err := MsgFromText(text)
	if !ok || err != nil {
		t.Fatalf("not recognised: %v", err)
	}
	sameMsg(t, got, c)
	if _, ok, _ := MsgFromText("απλό κείμενο"); ok {
		t.Fatal("plain text taken for a message")
	}
	c.Attachments = []MsgAttachment{{Name: "big.bin", Data: make([]byte, MsgMaxTextInner)}}
	if _, err := SealMsgTo(c, [][]byte{ana.Public()}, me); !errors.Is(err, ErrMsgTextBig) {
		t.Fatalf("big mode A: %v", err)
	}
}
