package main

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"chazip/core"
)

func TestMsgCFHTML(t *testing.T) {
	e := msgEmailForLink(core.MsgPageURL+"#m1.AAA<&\"", time.Date(2026, 11, 23, 18, 0, 0, 0, time.Local), true)
	if !strings.Contains(e.Plain, core.MsgPageURL+"#m1.AAA<&\"") || !strings.Contains(e.Plain, "λήγει 23/11/2026 18:00, ανοίγει μία φορά") {
		t.Fatalf("plain: %q", e.Plain)
	}
	if strings.Contains(e.HTML, `AAA<&"`) || !strings.Contains(e.HTML, `href="`+core.MsgPageURL+`#m1.AAA&lt;&amp;&#34;"`) {
		t.Fatalf("HTML not escaped: %s", e.HTML)
	}
	c := cfHTML(e.HTML)
	num := func(k string) int {
		m := regexp.MustCompile(k + `:(\d{10})`).FindStringSubmatch(c)
		if m == nil {
			t.Fatalf("no %s", k)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	sh, eh, sf, ef := num("StartHTML"), num("EndHTML"), num("StartFragment"), num("EndFragment")
	if c[sf:ef] != e.HTML || !strings.HasPrefix(c[sh:], "<html>") || eh != len(c) || !strings.HasSuffix(c[:eh], "</html>") {
		t.Fatalf("CF_HTML offsets wrong: %d %d %d %d (%d)", sh, eh, sf, ef, len(c))
	}
	b := msgEmailForBlock("-----BEGIN ZZIP MESSAGE-----\r\nA<B\r\n-----END ZZIP MESSAGE-----\r\n")
	if !strings.Contains(b.HTML, "A&lt;B") || !strings.Contains(b.Plain, "A<B") {
		t.Fatal("block e-mail")
	}
}

func TestMsgHotkeys(t *testing.T) {
	m, vk, label, ok := parseMsgHotkey("")
	if !ok || m != modCtrl|modAlt || vk != 'M' || label != "Ctrl + Alt + M" {
		t.Fatalf("default: %x %c %q", m, vk, label)
	}
	if m, _, _, ok := parseMsgHotkey("ctrl+alt+shift+m"); !ok || m != modCtrl|modAlt|modShift {
		t.Fatal("shift variant")
	}
	for _, s := range []string{"off", "ctrl+m", "garbage"} {
		if _, _, _, ok := parseMsgHotkey(s); ok {
			t.Fatalf("%q accepted", s)
		}
	}
	for _, h := range msgHotkeys {
		if m, vk, _, ok := parseMsgHotkey(h.key); ok && msgHotkeyConflict(m, vk) != "" {
			t.Fatalf("offered choice %q conflicts: %s", h.key, msgHotkeyConflict(m, vk))
		}
	}
	if msgHotkeyConflict(modCtrl|modAlt, 'Z') == "" || msgHotkeyConflict(modCtrl, 'M') == "" || msgHotkeyConflict(modCtrl|modAlt, 0x2E) == "" {
		t.Fatal("conflicts not found")
	}
	if msgHotkeyIndex("ctrl+alt+shift+m") != 1 || msgHotkeyIndex("x") != 0 {
		t.Fatal("index")
	}
}

func TestMsgThreads(t *testing.T) {
	defer msgThreads.wipe()
	msgThreads.wipe()
	ctx := context.Background()
	th, _ := core.NewMsgThread()
	pw, _ := core.GenerateMsgPassphrase()
	msgThreads.remember(th, []byte(pw), false, "Θέμα")
	// a reply made with that password opens without typing it
	reply, err := core.SealMsg(core.MsgContent{Subject: "Re: Θέμα", Body: "ok", Thread: th}, pw, core.MsgFloorParams, core.MsgFlagReply, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c, h, tried, err := openMsgReply(ctx, reply, "")
	if err != nil || !h.Reply() || c.Body != "ok" || tried != 1 {
		t.Fatalf("reply: %v tried %d", err, tried)
	}
	if s, ok := msgThreads.subject(th); !ok || s != "Θέμα" {
		t.Fatal("thread lookup")
	}
	if p, own := msgThreads.passwordFor(th); p != pw || own {
		t.Fatal("thread password")
	}
	// own passwords are never tried on a light message (nor the reverse): 0 tries
	msgThreads.wipe()
	msgThreads.remember(th, []byte(pw), true, "Θέμα")
	if _, _, tried, err := openMsgReply(ctx, reply, ""); err != core.ErrMsgOpen || tried != 0 {
		t.Fatalf("own tried on light: %v %d", err, tried)
	}
	// a cancelled dialog stops before the next try
	msgThreads.remember(th, []byte(pw), false, "Θέμα")
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, tried, err := openMsgReply(cctx, reply, ""); err != context.Canceled || tried != 0 {
		t.Fatalf("cancelled: %v %d", err, tried)
	}
	// the table is capped and the oldest passwords are wiped
	for i := 0; i < msgMaxThreads+5; i++ {
		id, _ := core.NewMsgThread()
		msgThreads.remember(id, []byte("p"+strconv.Itoa(i)), false, "")
	}
	if p, _ := msgThreads.passwordFor(th); msgThreads.len() != msgMaxThreads || p != "" {
		t.Fatal("cap")
	}
	msgThreads.mu.Lock()
	kept := msgThreads.list[0]
	msgThreads.mu.Unlock()
	msgThreads.wipe()
	if msgThreads.len() != 0 || strings.Trim(string(kept.pw), "\x00") != "" {
		t.Fatal("wipe left passwords")
	}
	if _, _, _, err := openMsgReply(ctx, reply, ""); err != core.ErrMsgOpen {
		t.Fatalf("after wipe: %v", err)
	}
	// typed password: opens, and rememberOpened keeps it with the header's own bit
	typed := "  " + strings.ToUpper(pw) + " "
	c, h, _, err = openMsgReply(ctx, reply, typed)
	if err != nil {
		t.Fatalf("typed: %v", err)
	}
	if p, _ := msgThreads.passwordFor(th); p != "" {
		t.Fatal("openMsgReply remembered by itself")
	}
	rememberOpened(c, h, typed)
	if p, own := msgThreads.passwordFor(th); p == "" || own {
		t.Fatalf("typed not remembered: %q %v", p, own)
	}
}

// A thread whose password the user typed answers with the 1 GiB cost, even when the
// typed password happens to be 6 list words; a generated one stays light.
func TestMsgReplyKeepsOwnCost(t *testing.T) {
	defer msgThreads.wipe()
	msgThreads.wipe()
	gen, _ := core.GenerateMsgPassphrase()
	a, _ := core.NewMsgThread()
	b, _ := core.NewMsgThread()
	c, _ := core.NewMsgThread()
	msgThreads.remember(a, []byte(gen), true, "δικός μου, σε σχήμα λέξεων")
	msgThreads.remember(b, []byte(gen), false, "του Zzip")
	msgThreads.remember(c, []byte("Hq7$wN2!pZ9#vK4@mT6&xR8*"), false, "παλιό μήνυμα")
	for _, tc := range []struct {
		id   [16]byte
		want core.MsgParams
	}{{a, core.MsgOwnParams}, {b, core.MsgDefaultParams}, {c, core.MsgOwnParams}} {
		_, own, ok := msgReplyPassword(tc.id)
		if p, _ := core.MsgSealParams(own); !ok || p != tc.want {
			t.Fatalf("%x: own %v → %+v, want %+v", tc.id[:2], own, p, tc.want)
		}
	}
	if _, _, ok := msgReplyPassword([16]byte{1}); ok {
		t.Fatal("unknown thread")
	}
	// opened with a typed password: the own bit comes from the header
	msgThreads.wipe()
	rememberOpened(core.MsgContent{Thread: a}, core.MsgHeader{Flags: core.MsgFlagOwnPw}, gen)
	if _, own, _ := msgReplyPassword(a); !own {
		t.Fatal("OwnPw header not kept")
	}
}

func TestMsgTickets(t *testing.T) {
	id := msgTickets.open()
	if st, _, _ := msgTickets.take(id); st != "pending" {
		t.Fatal(st)
	}
	msgTickets.finish(id, "κείμενο", "https://x/#m1.a", false)
	msgTickets.finish(id, "", "", true) // too late: already done
	if st, text, link := msgTickets.take(id); st != "done" || text != "κείμενο" || link == "" {
		t.Fatalf("%s %q %q", st, text, link)
	}
	if st, _, _ := msgTickets.take(id); st != "gone" {
		t.Fatal("handed out twice")
	}
	id = msgTickets.open()
	msgTickets.mu.Lock()
	msgTickets.m[id].created = time.Now().Add(-msgTicketTTL - time.Second)
	msgTickets.mu.Unlock()
	if st, _, _ := msgTickets.take(id); st != "gone" {
		t.Fatal("expired ticket kept")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`).MatchString(msgTickets.open()) {
		t.Fatal("ticket shape must match core's composeTicketRe")
	}
}

// TestComposeButtonFixtures runs web/msg/test/compose.spec.js: extension/compose.js on
// Gmail-like and Outlook-like fixture pages (Playwright). Skipped without them.
func TestComposeButtonFixtures(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	pw := os.Getenv("ZZIP_PLAYWRIGHT")
	if pw == "" {
		pw = "/opt/npm-tools/node_modules/playwright"
	}
	if _, err := os.Stat(pw); err != nil {
		t.Skip("Playwright not installed")
	}
	cmd := exec.Command(node, "web/msg/test/compose.spec.js", "extension/compose.js")
	cmd.Env = append(os.Environ(), "ZZIP_PLAYWRIGHT="+pw, "LANG=C.UTF-8", "LC_ALL=C.UTF-8")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The Greek-keyboard hint: only for a wrong password with Greek letters on a message
// whose password is the Latin generated phrase.
func TestMsgOpenErrText(t *testing.T) {
	light, own := &core.MsgHeader{}, &core.MsgHeader{Flags: core.MsgFlagOwnPw}
	hint := core.MsgGreekKeysHint
	if s := msgOpenErrText(core.ErrMsgOpen, "ωρονγ", light); !strings.HasSuffix(s, hint) {
		t.Fatalf("no hint: %q", s)
	}
	for _, c := range []struct {
		err   error
		typed string
		h     *core.MsgHeader
	}{{core.ErrMsgOpen, "wrong", light}, {core.ErrMsgOpen, "ωρονγ", own}, {core.ErrMsgOpen, "ωρονγ", nil}, {core.ErrMsgCorrupt, "ωρονγ", light}} {
		if s := msgOpenErrText(c.err, c.typed, c.h); strings.Contains(s, hint) {
			t.Fatalf("hint for %v %q", c.err, c.typed)
		}
	}
}

// Routing: the composer and its preview share msgPlan/msgRouteNote; sizes use «,».
func TestMsgRouting(t *testing.T) {
	if server, link, why := msgPlan(true, 1, 412<<10, 20, 200); !server || !link || !strings.Contains(msgRouteNote(true, server, link, why), "«Στείλε με link»") {
		t.Fatal("contacts + 412 KB attachment must go with a link")
	}
	if server, link, why := msgPlan(true, 0, 0, 20, 200); server || link || !strings.Contains(msgRouteNote(true, server, link, why), "κβαντικά ανθεκτικό") {
		t.Fatal("contacts, text only")
	}
	if server, link, why := msgPlan(false, 0, 0, 20, 200); server || link || !strings.Contains(msgRouteNote(false, server, link, why), "χωρίς διακομιστή") {
		t.Fatal("small inline")
	}
	if server, link, _ := msgPlan(false, 1, 30<<20, 0, 0); !server || !link {
		t.Fatal("30 MB attachment")
	}
	if !strings.Contains(msgFilesInfo(1, 412<<10), "412,0 KB") {
		t.Fatal(msgFilesInfo(1, 412<<10))
	}
}
