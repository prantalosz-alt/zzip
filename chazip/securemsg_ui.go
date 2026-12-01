package main

// «Ασφαλές μήνυμα»: the parts of the composer that are plain Go (the e-mail text and
// its CF_HTML, the hotkey choice, the thread table, the extension's tickets), shared by
// the Windows window, the previews and the tests. See docs/securemsg-design.md.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"strings"
	"sync"
	"time"

	"chazip/core"
)

const (
	msgWinTitle     = "Zzip — Ασφαλές μήνυμα"
	msgModeAText    = "Ο παραλήπτης έχει Zzip"
	msgModeBText    = "Ο παραλήπτης δεν έχει Zzip"
	msgPwHint       = "Στείλε τον κωδικό από άλλο κανάλι (SMS/τηλέφωνο), όχι στο ίδιο email."
	msgOwnPwText    = "Θα γράψω δικό μου κωδικό (δεν συνιστάται)"
	msgOwnPwPhone   = "Με δικό σου κωδικό, το μήνυμα θέλει 1 GB μνήμης για να ανοίξει: ο παραλήπτης χρειάζεται υπολογιστή ή δυνατό κινητό."
	msgOwnPwWarn    = "Ο κωδικός που φτιάχνει το Zzip (6 τυχαίες λέξεις, 77 bit) αντέχει χρόνια σε επίθεση με κάρτες γραφικών, ακόμα κι όταν το μήνυμα ανοίγει σε κινητό με ελαφρύτερο κλείδωμα.\r\n\r\nΈνας δικός σου κωδικός πρέπει να είναι εξίσου δυνατός (το Zzip ζητά τουλάχιστον 70 bit). Οι περισσότεροι κωδικοί που σκεφτόμαστε δεν είναι.\r\n\r\nΕπίσης, με δικό σου κωδικό το μήνυμα κλειδώνει πιο βαριά: για να ανοίξει θέλει 1 GB μνήμης, οπότε ο παραλήπτης θα χρειαστεί υπολογιστή ή δυνατό κινητό.\r\n\r\nΝα γράψεις δικό σου κωδικό;"
	msgCopyEmail    = "Αντιγραφή για email"
	msgToMail       = "Βάλ' το στο email"
	msgOpenReply    = "Άνοιγμα απάντησης…"
	msgCopyPw       = "Αντιγραφή κωδικού"
	msgMailButton   = "Κουμπί στο Gmail/Outlook (πειραματικό)"
	msgWordsCredit  = "Λέξεις: EFF Large Wordlist (CC BY 3.0 US)."
	msgSettingKey   = "SecureMsgHotkey"
	msgSettingMail  = "SecureMsgMailButton"
	msgMaxThreads   = 50
	msgTicketTTL    = 15 * time.Minute
	msgReplyTryNote = "Δοκιμάζω τους κωδικούς των μηνυμάτων αυτής της συνεδρίας…"
	// the only Greek label of msgHotkeys; the «Συντόμευση» combo translates it where
	// it fills the list, as it does the Ctrl+Alt ones (which need no translation)
	msgHotkeyOffLabel = "Χωρίς συντόμευση"
)

// msgExpiryNote explains when «Λήξη» and «Μία ανάγνωση» apply.
func msgExpiryNote(server bool, why string) string {
	if !server {
		return T("Μικρό μήνυμα: ταξιδεύει ολόκληρο μέσα στο link, χωρίς διακομιστή. Δεν λήγει και δεν ακυρώνεται· «Λήξη» και «Μία ανάγνωση» ισχύουν μόνο όταν περνά από τον διακομιστή.")
	}
	return Tf("Περνά από τον διακομιστή του Zzip (μόνο κρυπτογραφημένο) γιατί %s. Ισχύουν «Λήξη» και «Μία ανάγνωση».", why)
}

// msgPlan estimates where a message goes (the exact choice is made when it is locked):
// server = through the zzip-send server, linkFiles = the attachments go as a «Στείλε με
// link» link inside the message, why = the reason shown.
func msgPlan(modeA bool, nFiles int, sum int64, subjectLen, bodyLen int) (server, linkFiles bool, why string) {
	est := 160 + subjectLen + bodyLen*11/10 + int(sum)
	if modeA {
		linkFiles = nFiles > 0 && 4+est > core.MsgMaxTextInner
		return linkFiles, linkFiles, T("τα συνημμένα δεν χωρούν στο κείμενο του email")
	}
	linkFiles = sum > core.MsgMaxPacked
	switch {
	case nFiles > 0:
		return true, linkFiles, T("έχει συνημμένα")
	case est > core.MsgInlineMax:
		return true, false, T("είναι μεγάλο για να χωρέσει στο link")
	}
	return false, false, ""
}

// msgRouteNote is the line under «Αποστολή» for a msgPlan result.
func msgRouteNote(modeA, server, linkFiles bool, why string) string {
	switch {
	case modeA && linkFiles:
		return T("Το μήνυμα επικολλάται ως κλειδωμένο κείμενο· τα συνημμένα ανεβαίνουν με «Στείλε με link» και το link τους μπαίνει κλειδωμένο μέσα στο μήνυμα («Λήξη» για τα συνημμένα).")
	case modeA:
		return T("Το μήνυμα επικολλάται ως κλειδωμένο κείμενο (κβαντικά ανθεκτικό για επαφές με νέα πρόσκληση). Ο παραλήπτης το ανοίγει στο Zzip.")
	case linkFiles:
		return Tf("%s Τα συνημμένα πάνε με «Στείλε με link», κλειδωμένο μέσα στο μήνυμα.", msgExpiryNote(true, T("τα συνημμένα ξεπερνούν τα 25 MB")))
	}
	return msgExpiryNote(server, why)
}

// msgFilesInfo is the line under «Συνημμένα».
func msgFilesInfo(n int, size int64) string {
	files := Tn(n, "%d αρχείο", "%d αρχεία")
	return Tf("%s · %s. Μέχρι %d MB μπαίνουν μέσα στο μήνυμα· μεγαλύτερα (έως %d MB) στέλνονται αυτόματα με «Στείλε με link», με το link κλειδωμένο μέσα στο μήνυμα.",
		files, sizeGR(size), core.MsgMaxPacked>>20, core.SendMaxPlain>>20)
}

// msgPassInfo is the line under a generated passphrase.
func msgPassInfo() string {
	return Tf("6 τυχαίες λέξεις · %.1f bit. Κεφαλαία και κενά δεν μετράνε όταν τον γράφει ο παραλήπτης. %s", core.MsgPassphraseBits(), T(msgWordsCredit))
}

// ---------- the e-mail text ----------

// msgEmail is what «Αντιγραφή για email» puts on the clipboard.
type msgEmail struct {
	Plain, HTML string
}

func msgEmailForLink(link string, expires time.Time, oneRead bool) msgEmail {
	var extra []string
	if !expires.IsZero() {
		extra = append(extra, Tf("λήγει %s", expires.Format("02/01/2006 15:04")))
	}
	if oneRead {
		extra = append(extra, T("ανοίγει μία φορά"))
	}
	note := T("θα χρειαστείς τον κωδικό που σου έδωσα")
	if len(extra) > 0 {
		note += "· " + strings.Join(extra, ", ")
	}
	plain := Tf("🔒 Σου έστειλα κλειδωμένο μήνυμα με το Zzip. Άνοιξέ το εδώ:\r\n%s\r\n(%s)\r\n", link, note)
	h := `<p>` + T("🔒 Σου έστειλα κλειδωμένο μήνυμα με το Zzip.") + `</p>` +
		`<p><a href="` + html.EscapeString(link) + `" style="display:inline-block;padding:10px 18px;background:#1f6feb;color:#ffffff;border-radius:8px;text-decoration:none;font-weight:600;font-family:Segoe UI,Arial,sans-serif">` + T("Άνοιγμα του κλειδωμένου μηνύματος") + `</a></p>` +
		`<p style="color:#5d6470;font-size:13px">(` + html.EscapeString(note) + `)</p>`
	return msgEmail{plain, h}
}

func msgEmailForBlock(block string) msgEmail {
	intro := T("🔒 Σου έστειλα κλειδωμένο μήνυμα με το Zzip. Άνοιξέ το στο Zzip («Κείμενο / email» → «Ξεκλείδωμα μηνύματος»):")
	plain := intro + "\r\n\r\n" + block
	h := `<p>` + intro + `</p>` +
		`<pre style="font-family:Consolas,monospace;font-size:12px">` + html.EscapeString(block) + `</pre>`
	return msgEmail{plain, h}
}

// cfHTML wraps an HTML fragment in the Windows «HTML Format» clipboard header (byte
// offsets of the UTF-8 text, 10 digits each).
func cfHTML(fragment string) string {
	const head = "Version:0.9\r\nStartHTML:%010d\r\nEndHTML:%010d\r\nStartFragment:%010d\r\nEndFragment:%010d\r\n"
	pre := "<html><body>\r\n<!--StartFragment-->"
	post := "<!--EndFragment-->\r\n</body></html>"
	hl := len(fmt.Sprintf(head, 0, 0, 0, 0))
	startHTML := hl
	startFrag := hl + len(pre)
	endFrag := startFrag + len(fragment)
	endHTML := endFrag + len(post)
	return fmt.Sprintf(head, startHTML, endHTML, startFrag, endFrag) + pre + fragment + post
}

// ---------- the hotkey ----------

const (
	modAlt   = 0x1
	modCtrl  = 0x2
	modShift = 0x4
)

// msgHotkeys are the choices of «Συντόμευση».
var msgHotkeys = []struct{ key, label string }{
	{"ctrl+alt+m", "Ctrl + Alt + M"},
	{"ctrl+alt+shift+m", "Ctrl + Alt + Shift + M"},
	{"off", msgHotkeyOffLabel},
}

// parseMsgHotkey turns a setting into RegisterHotKey's modifiers and key; "" is the
// default. ok = false: off (or unknown).
func parseMsgHotkey(s string) (mods, vk uint32, label string, ok bool) {
	if s == "" {
		s = msgHotkeys[0].key
	}
	for _, h := range msgHotkeys {
		if h.key != s || h.key == "off" {
			continue
		}
		mods, vk = modCtrl|modAlt, 'M'
		if strings.Contains(s, "shift") {
			mods |= modShift
		}
		return mods, vk, h.label, true
	}
	return 0, 0, "", false
}

// msgHotkeyIndex is the «Συντόμευση» combo index of a setting.
func msgHotkeyIndex(s string) int {
	for i, h := range msgHotkeys {
		if h.key == s {
			return i
		}
	}
	return 0
}

// msgHotkeyConflict names a combination the composer must not take: Zzip's own panic
// key and the combinations Windows keeps for itself.
func msgHotkeyConflict(mods, vk uint32) string {
	switch {
	case mods == modCtrl|modAlt && vk == 'Z':
		return T("το κουμπί πανικού του Zzip")
	case mods == modCtrl|modAlt && vk == 0x2E: // Delete
		return T("τα Windows (Ctrl+Alt+Del)")
	case mods == modCtrl|modShift && vk == 0x1B: // Esc
		return T("τη Διαχείριση εργασιών")
	case mods&modCtrl != 0 && mods&modAlt == 0 && mods&modShift == 0:
		return T("τα προγράμματα (Ctrl + γράμμα)")
	}
	return ""
}

// ---------- threads (memory only) ----------

// msgThread remembers the password of a message sent or opened in this session, so
// its replies open without asking. Never written anywhere. own: the password was typed
// (MsgFlagOwnPw), so a reply must keep the 1 GiB cost (core.MsgSealParams(own)).
type msgThread struct {
	id      [16]byte
	pw      []byte
	own     bool
	subject string
	at      time.Time
}

type msgThreadTable struct {
	mu   sync.Mutex
	list []*msgThread
}

var msgThreads msgThreadTable

// remember keeps a copy of pw (the caller clears its own).
func (t *msgThreadTable) remember(id [16]byte, pw []byte, own bool, subject string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, th := range t.list {
		if th.id == id {
			clear(th.pw)
			t.list = append(t.list[:i], t.list[i+1:]...)
			break
		}
	}
	t.list = append(t.list, &msgThread{id: id, pw: append([]byte(nil), pw...), own: own, subject: subject, at: time.Now()})
	if len(t.list) > msgMaxThreads {
		clear(t.list[0].pw)
		t.list = t.list[1:]
	}
}

// passwords returns copies of the remembered passwords whose own bit is own, newest
// first. The caller clears them.
func (t *msgThreadTable) passwords(own bool) [][]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out [][]byte
	for i := len(t.list) - 1; i >= 0; i-- {
		if t.list[i].own == own {
			out = append(out, append([]byte(nil), t.list[i].pw...))
		}
	}
	return out
}

// subject is the subject of a remembered thread ("" = not one of ours).
func (t *msgThreadTable) subject(id [16]byte) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, th := range t.list {
		if th.id == id {
			return th.subject, true
		}
	}
	return "", false
}

// passwordFor is the password of a remembered thread ("" = not remembered) and its own
// bit.
func (t *msgThreadTable) passwordFor(id [16]byte) (pw string, own bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, th := range t.list {
		if th.id == id {
			return string(th.pw), th.own
		}
	}
	return "", false
}

func (t *msgThreadTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.list)
}

// wipe forgets every password (locks, panic key, exit).
func (t *msgThreadTable) wipe() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, th := range t.list {
		clear(th.pw)
	}
	t.list = nil
}

// msgReplyPassword is the password and cost of an answer in thread id. A thread kept
// as own stays own; so does a password that does not look generated (an older
// message): a reply never drops to the lighter cost.
func msgReplyPassword(id [16]byte) (pw string, own, ok bool) {
	pw, own = msgThreads.passwordFor(id)
	if pw == "" {
		return "", false, false
	}
	return pw, own || core.MsgPasswordOK(pw, false) != nil, true
}

// openMsgReply opens a pasted reply: with the given password, or else with each
// remembered one whose own bit matches the header's MsgFlagOwnPw (each try of an own
// one costs 1 GiB and seconds). It stops at the first that opens, at another error,
// or when ctx is done. tried = how many passwords were tried. It remembers nothing:
// the caller does (rememberOpened), on the UI thread.
func openMsgReply(ctx context.Context, blob []byte, typed string) (c core.MsgContent, h core.MsgHeader, tried int, err error) {
	hd, err := core.ParseMsgHeader(blob)
	if err != nil {
		return c, h, 0, err
	}
	var pws [][]byte
	if typed != "" {
		pws = [][]byte{[]byte(typed)}
	} else {
		pws = msgThreads.passwords(hd.OwnPw())
	}
	defer func() {
		for _, p := range pws {
			clear(p)
		}
	}()
	err = core.ErrMsgOpen
	for _, pw := range pws {
		if e := ctx.Err(); e != nil {
			return c, h, tried, e
		}
		tried++
		c, h, err = core.OpenMsg(blob, string(pw))
		if err == nil {
			return c, h, tried, nil
		}
		if err != core.ErrMsgOpen {
			return c, h, tried, err
		}
	}
	return c, h, tried, err
}

// rememberOpened keeps the password typed to open a message, with own = the header's
// MsgFlagOwnPw, so the answer opens and is sealed the same way.
func rememberOpened(c core.MsgContent, h core.MsgHeader, typed string) {
	if typed == "" {
		return
	}
	pw := []byte(typed)
	msgThreads.remember(c.Thread, pw, h.OwnPw(), c.Subject)
	clear(pw)
}

// msgOpenErrText is what «Άνοιγμα απάντησης» says when a typed password fails: with
// Greek letters on a message that is not own-password (so its password is the Latin
// generated phrase), it adds the Greek-keyboard hint.
func msgOpenErrText(err error, typed string, h *core.MsgHeader) string {
	if errors.Is(err, core.ErrMsgOpen) && h != nil && !h.OwnPw() && core.MsgLooksGreek(typed) {
		return errText(err) + " " + T(core.MsgGreekKeysHint)
	}
	return errText(err)
}

// ---------- the browser button's tickets ----------

// msgTicket is a composer opened from Gmail/Outlook; the extension polls it.
type msgTicket struct {
	state   string // "pending", "done", "cancel"
	text    string
	link    string
	created time.Time
}

type msgTicketTable struct {
	mu sync.Mutex
	m  map[string]*msgTicket
}

var msgTickets = msgTicketTable{m: map[string]*msgTicket{}}

func (t *msgTicketTable) open() string {
	b := make([]byte, 16)
	rand.Read(b)
	id := base64.RawURLEncoding.EncodeToString(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gc()
	t.m[id] = &msgTicket{state: "pending", created: time.Now()}
	return id
}

func (t *msgTicketTable) gc() {
	for k, v := range t.m {
		if time.Since(v.created) > msgTicketTTL {
			delete(t.m, k)
		}
	}
}

func (t *msgTicketTable) finish(id, text, link string, cancel bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tk := t.m[id]; tk != nil && tk.state == "pending" {
		tk.state, tk.text, tk.link = "done", text, link
		if cancel {
			tk.state, tk.text, tk.link = "cancel", "", ""
		}
	}
}

// take returns a ticket's state; a finished ticket is handed out once and forgotten.
func (t *msgTicketTable) take(id string) (state, text, link string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gc()
	tk := t.m[id]
	if tk == nil {
		return "gone", "", ""
	}
	if tk.state != "pending" {
		delete(t.m, id)
	}
	return tk.state, tk.text, tk.link
}
