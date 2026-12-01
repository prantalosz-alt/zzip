package core

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A typed password gets the archives' 1 GiB cost; the flag and params must agree.
func TestMsgOwnPasswordParams(t *testing.T) {
	p, f := MsgSealParams(true)
	if p != MsgOwnParams || f != MsgFlagOwnPw || p.MemKiB != MaxParams.MemKiB || uint32(p.Time) != MaxParams.Time || p.Lanes != MaxParams.Threads {
		t.Fatalf("own params %+v flag %d, MaxParams %+v", p, f, MaxParams)
	}
	if p, f := MsgSealParams(false); p != MsgDefaultParams || f != 0 {
		t.Fatalf("generated: %+v %d", p, f)
	}
	c := MsgContent{Subject: "Θέμα", Body: "κείμενο"}
	// own flag with light params, and heavy params without the flag: refused both ways.
	if _, err := SealMsg(c, "Ένας-δικός-μου-κωδικός-2026!", MsgDefaultParams, MsgFlagOwnPw, time.Time{}); !errors.Is(err, ErrMsgWeakKDF) {
		t.Fatalf("own+light: %v", err)
	}
	if _, err := SealMsg(c, msgTestPW, MsgOwnParams, 0, time.Time{}); !errors.Is(err, ErrMsgWeakKDF) {
		t.Fatalf("heavy without flag: %v", err)
	}
	pw := "Ένας-δικός-μου-κωδικός-2026!Qz7#vLm2" // strong enough (MsgPasswordOK)
	blob, err := SealMsg(c, pw, MsgOwnParams, MsgFlagOwnPw, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	// stripping the flag (to make a phone derive with other params) fails the header check
	bad := append([]byte(nil), blob...)
	bad[14] &^= MsgFlagOwnPw
	if _, err := ParseMsgHeader(bad); !errors.Is(err, ErrMsgWeakKDF) {
		t.Fatalf("stripped flag: %v", err)
	}
	got, h, err := OpenMsg(blob, pw)
	if err != nil || !h.OwnPw() || got.Body != c.Body {
		t.Fatalf("open: %v %v %q", err, h.OwnPw(), got.Body)
	}
}

// An OwnPw header must carry exactly 1 GiB/t4/p4: a crafted link cannot ask a phone or
// a desktop for 1 GiB × 8 passes (refused before any KDF work).
func TestMsgOwnPasswordExactParams(t *testing.T) {
	c := MsgContent{Subject: "Θέμα", Body: "κείμενο"}
	for _, p := range []MsgParams{{MemKiB: 1 << 20, Time: 8, Lanes: 4}, {MemKiB: 1 << 20, Time: 5, Lanes: 4}, {MemKiB: 1 << 20, Time: 3, Lanes: 4}, {MemKiB: 2 << 20, Time: 4, Lanes: 4}, {MemKiB: 1 << 20, Time: 4, Lanes: 8}} {
		if err := p.CheckFor(MsgFlagOwnPw); !errors.Is(err, ErrMsgWeakKDF) {
			t.Fatalf("%+v accepted: %v", p, err)
		}
		if _, err := SealMsg(c, "Ένας-δικός-μου-κωδικός-2026!", p, MsgFlagOwnPw, time.Time{}); !errors.Is(err, ErrMsgWeakKDF) {
			t.Fatalf("seal %+v: %v", p, err)
		}
	}
	// a light blob relabelled as OwnPw with t8 in its header
	blob, err := SealMsg(c, msgTestPW, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	set := func(tm byte) []byte {
		b := append([]byte(nil), blob...)
		b[8], b[9], b[10], b[11] = 0, 0x10, 0, 0 // 1 GiB in KiB, big endian
		b[12], b[13] = tm, 4
		b[14] |= MsgFlagOwnPw
		return b
	}
	if _, err := ParseMsgHeader(set(8)); !errors.Is(err, ErrMsgWeakKDF) {
		t.Fatalf("t8 header: %v", err)
	}
	start := time.Now()
	if _, _, err := OpenMsg(set(8), msgTestPW); !errors.Is(err, ErrMsgWeakKDF) || time.Since(start) > 2*time.Second {
		t.Fatalf("t8 open: %v after %v", err, time.Since(start))
	}
	if h, err := ParseMsgHeader(set(4)); err != nil || !h.OwnPw() || h.Params != MsgOwnParams {
		t.Fatalf("t4 header: %v %+v", err, h.Params)
	}
}

// Only exactly 6 list words look generated; 7 words, 5 words or other words do not.
func TestMsgGeneratedShape(t *testing.T) {
	for i := 0; i < 20; i++ {
		p, err := GenerateMsgPassphrase()
		if err != nil || !isGeneratedShape(p) {
			t.Fatalf("%q: %v", p, err)
		}
	}
	for _, s := range []string{msgTestPW + "-abacus", "abacus-dried-zipper-ladle-oyster", "abacus-dried-zipper-ladle-oyster-xyzzy", ""} {
		if isGeneratedShape(s) {
			t.Fatalf("%q looks generated", s)
		}
	}
}

// msgToGreekKeys types a Latin phrase with the Greek layout (the inverse of msgGreekKeys,
// lower case, plain letters).
func msgToGreekKeys(t *testing.T, s string) string {
	inv := map[rune]rune{}
	for g, l := range msgGreekKeys {
		if g == ';' || (g >= 'α' && g <= 'ω') {
			inv[l] = g
		}
	}
	if len(inv) != 26 {
		t.Fatalf("the Greek table covers %d Latin keys", len(inv))
	}
	return strings.Map(func(r rune) rune {
		if g, ok := inv[r]; ok {
			return g
		}
		return r
	}, s)
}

// A generated passphrase typed in Greek mode, with phone separators or a trailing «.»
// gives the same key input; Greek own passwords are left alone.
func TestMsgCanonGreekAndSeparators(t *testing.T) {
	if got := CanonMsgPassword("ωελωετ-θνςινδ-σαφφρον-λαγοον-τηιψκετ-βονφιρε"); got != "velvet-unwind-saffron-lagoon-thicket-bonfire" {
		t.Fatalf("Greek example: %q", got)
	}
	for i := 0; i < 200; i++ {
		pw, _ := GenerateMsgPassphrase()
		w := strings.Split(pw, "-")
		// a phone capitalises the first letter (Shift+W gives «΅», not «Σ»: left alone)
		phoneCap := func(s string) string {
			r := []rune(s)
			if r[0] != 'ς' {
				r[0] = []rune(strings.ToUpper(string(r[0])))[0]
			}
			return string(r)
		}
		gr := strings.Split(msgToGreekKeys(t, pw), "-")
		cases := []string{
			strings.Join(gr, "-"),
			" " + phoneCap(gr[0]) + " " + strings.Join(gr[1:], " ") + ". ", // phone: capital, spaces, full stop
			strings.Join(gr, " "),
			strings.Join(gr, " – "),
			strings.Join(w, " "),
			strings.Join(w, "—"),
			strings.Join(w, " ") + ".",
			strings.Join(w, "-") + "...",
		}
		for _, c := range cases {
			if got := CanonMsgPassword(c); got != pw {
				t.Fatalf("%q → %q, want %q", c, got, pw)
			}
		}
	}
	for _, own := range []string{
		"Ένας-δικός-μου-κωδικός-2026!", // not letters only
		"καλημέρα κόσμε τι κάνεις",     // 4 Greek words: not the 6-word shape
		"ωελωετ θνςινδ σαφφρον λαγοον τηιψκετ",
		"Hq7$wN2!pZ9#vK4@mT6&xR8*.", // not words: the «.» stays
	} {
		if got := CanonMsgPassword(own); got != strings.Trim(own, " ") {
			t.Fatalf("%q changed to %q", own, got)
		}
	}
	if !MsgLooksGreek("ωρονγ") || MsgLooksGreek("wrong;") {
		t.Fatal("MsgLooksGreek")
	}
}

// Pasted from Outlook (Safe Links) or a quoted-printable mail source, the link is found.
func TestMsgParseWrappedLinks(t *testing.T) {
	blob, err := SealMsg(MsgContent{Subject: "Γεια", Body: "κείμενο"}, msgTestPW, MsgFloorParams, 0, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	link, err := MsgInlineLink(MsgPageURL, blob)
	if err != nil {
		t.Fatal(err)
	}
	safe := "https://eur01.safelinks.protection.outlook.com/?url=" + url.QueryEscape(link) + "&data=05%7C02%7Cx%40y.gr&sdata=abc%3D&reserved=0"
	var qp strings.Builder // quoted-printable: <a href=3D"…"> with «=» soft breaks every 75 characters
	src := `<a href="` + link + `">Άνοιγμα</a>`
	src = strings.ReplaceAll(src, "=", "=3D")
	for len(src) > 75 {
		qp.WriteString(src[:75] + "=\r\n")
		src = src[75:]
	}
	qp.WriteString(src)
	for name, s := range map[string]string{
		"safelinks":      "Άνοιξέ το εδώ:\r\n<" + safe + ">\r\n",
		"safelinks-href": `<a href="` + safe + `" originalsrc="x">link</a>`,
		"qp":             qp.String(),
		"qp-lf":          strings.ReplaceAll(qp.String(), "=\r\n", "=\n"),
	} {
		r, err := ParseMsgLink(s)
		if err != nil || !bytes.Equal(r.Blob, blob) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	srv := MsgServerLink(MsgPageURL, "AbCdEfGh12345_-Z")
	r, err := ParseMsgLink("https://nam12.safelinks.protection.outlook.com/?url=" + url.QueryEscape(srv) + "&data=1")
	if err != nil || r.ID != "AbCdEfGh12345_-Z" {
		t.Fatalf("server link in Safe Links: %v %q", err, r.ID)
	}
}
