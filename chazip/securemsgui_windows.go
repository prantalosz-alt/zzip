package main

// «Ασφαλές μήνυμα» (docs/securemsg-design.md): the composer window, «Άνοιγμα
// απάντησης», the message viewer, the global hotkey, the rich clipboard copy and the
// Gmail/Outlook button's side of the native host. The windows are in-memory viewers
// (memViewer): every lock path closes them and forgets the thread passwords.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"chazip/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// ---------- the thread passwords' keeper ----------

// msgKeeper sits among the open viewers while thread passwords are remembered, so
// every lock (panic key, Win+L, sleep, idle, «Κλείδωμα όλων») wipes them.
type msgKeeper struct{}

var theMsgKeeper = &msgKeeper{}

func (*msgKeeper) discard()                      { msgThreads.wipe() }
func (*msgKeeper) exitSave(func(err error)) bool { return false }

// ensureMsgKeeper registers the keeper (UI thread only).
func ensureMsgKeeper() {
	for _, v := range openViewers {
		if v == memViewer(theMsgKeeper) {
			return
		}
	}
	addViewer(theMsgKeeper)
}

// ---------- the composer ----------

type msgComposer struct {
	a                  *app
	mw                 *walk.MainWindow
	rbA, rbB           *walk.RadioButton
	boxA, boxB         *walk.Composite
	lbTo               *walk.ListBox
	toHint             *walk.Label
	pw                 *walk.LineEdit
	own                *walk.CheckBox
	pwInfo             *walk.Label
	subject            *walk.LineEdit
	body               *walk.TextEdit
	lbAtt              *walk.ListBox
	attInfo            *walk.Label
	cbExp              *walk.ComboBox
	oneRead            *walk.CheckBox
	route              *walk.Label
	bar                *walk.ProgressBar
	status             *walk.Label
	result             *walk.LineEdit
	btnGo, btnPw       *walk.PushButton
	contacts           []core.Contact
	files              []string
	ticket             string    // opened by the Gmail/Outlook button
	thread             *[16]byte // a reply from Zzip keeps the thread
	cancel             context.CancelFunc
	gone, busy, ownSet bool
}

var theComposer *msgComposer

// openSecureMsg opens the composer (or brings it to the front). prefill: the text of
// an e-mail draft (the browser button); ticket: that request's ticket.
func (a *app) openSecureMsg(prefill, ticket string) {
	if m := theComposer; m != nil && !m.gone {
		if ticket != "" {
			if m.ticket != "" {
				msgTickets.finish(m.ticket, "", "", true)
			}
			m.ticket = ticket
			m.btnGo.SetText(msgToMail)
			if strings.TrimSpace(prefill) != "" {
				if strings.TrimSpace(m.body.Text()) == "" || walk.MsgBox(m.mw, appName, T("Να μπει το πρόχειρο του email στη θέση του κειμένου που γράφεις;"), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
					m.body.SetText(crlf(prefill))
				}
			}
		}
		m.mw.Show()
		win.ShowWindow(m.mw.Handle(), win.SW_RESTORE)
		win.SetForegroundWindow(m.mw.Handle())
		m.body.SetFocus()
		return
	}
	m := &msgComposer{a: a, ticket: ticket}
	if err := m.create(); err != nil {
		if ticket != "" {
			msgTickets.finish(ticket, "", "", true)
		}
		a.fail(err)
		return
	}
	if prefill != "" {
		m.body.SetText(crlf(prefill))
	}
	theComposer = m
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

func (m *msgComposer) create() error {
	a := m.a
	muted := gdiColor(cMuted)
	goText := msgCopyEmail
	if m.ticket != "" {
		goText = msgToMail
	}
	err := MainWindow{
		AssignTo:   &m.mw,
		Title:      msgWinTitle,
		Size:       Size{Width: 760, Height: 860},
		MinSize:    Size{Width: 560, Height: 560},
		Font:       Font{Family: fontRegular, PointSize: 10},
		Background: bgBrush{Color: gdiColor(uiPage)},
		Layout:     VBox{Margins: Margins{Left: 14, Top: 12, Right: 14, Bottom: 12}, Spacing: 10},
		Children: []Widget{
			ScrollView{
				HorizontalFixed: true,
				Background:      bgBrush{Color: gdiColor(uiPage)},
				Layout:          VBox{Margins: Margins{Right: 2, Bottom: 2}, Spacing: 12},
				Children: []Widget{
					uiCardBox(nil,
						secLabel(T("Ο παραλήπτης")),
						Composite{Layout: HBox{MarginsZero: true, Spacing: 18}, Children: []Widget{
							RadioButton{AssignTo: &m.rbB, Text: msgModeBText, OnClicked: m.modeChanged},
							RadioButton{AssignTo: &m.rbA, Text: msgModeAText, OnClicked: m.modeChanged},
							HSpacer{},
						}},
						Composite{AssignTo: &m.boxB, Layout: VBox{MarginsZero: true, Spacing: 6}, Children: []Widget{
							Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
								LineEdit{AssignTo: &m.pw, ReadOnly: true, Font: Font{Family: "Consolas", PointSize: 11}, OnTextChanged: m.pwChanged},
								PushButton{Text: T("Νέος"), OnClicked: m.newPassphrase},
								PushButton{AssignTo: &m.btnPw, Text: msgCopyPw, OnClicked: m.copyPassword},
							}},
							Label{Text: msgPwHint, TextColor: walk.RGB(0xB4, 0x23, 0x18)},
							CheckBox{AssignTo: &m.own, Text: msgOwnPwText, OnClicked: m.ownClicked},
							TextLabel{Text: msgOwnPwPhone, TextColor: muted},
							Label{AssignTo: &m.pwInfo, TextColor: muted},
						}},
						Composite{AssignTo: &m.boxA, Visible: false, Layout: VBox{MarginsZero: true, Spacing: 6}, Children: []Widget{
							Label{Text: T("Για (μία ή περισσότερες επαφές· Ctrl+κλικ):")},
							ListBox{AssignTo: &m.lbTo, MultiSelection: true, MinSize: Size{Height: 84}, OnSelectedIndexesChanged: m.updateRoute},
							Label{AssignTo: &m.toHint, TextColor: muted},
						}},
					),
					uiCardBox(nil,
						secLabel(T("Θέμα · κλειδώνεται κι αυτό")),
						LineEdit{AssignTo: &m.subject, MaxLength: core.MsgMaxSubject},
						secLabel(T("Μήνυμα")),
						TextEdit{AssignTo: &m.body, VScroll: true, MinSize: Size{Height: 190}, OnTextChanged: m.updateRoute},
					),
					uiCardBox(nil,
						Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
							secLabel(T("Συνημμένα")),
							HSpacer{},
							PushButton{Text: T("+ Συνημμένα"), OnClicked: m.addFiles},
							PushButton{Text: T("Αφαίρεση"), OnClicked: m.removeFiles},
						}},
						ListBox{AssignTo: &m.lbAtt, MultiSelection: true, MinSize: Size{Height: 64}},
						Label{AssignTo: &m.attInfo, TextColor: muted},
					),
					uiCardBox(nil,
						secLabel(T("Αποστολή")),
						Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
							Label{Text: T("Λήξη:")},
							ComboBox{AssignTo: &m.cbExp, Model: sendExpiryLabels, CurrentIndex: 1},
							CheckBox{AssignTo: &m.oneRead, Text: T("Μία ανάγνωση")},
							HSpacer{},
						}},
						Label{AssignTo: &m.route, TextColor: muted},
						Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
							Label{Text: "Link:"},
							LineEdit{AssignTo: &m.result, ReadOnly: true, CueBanner: T("θα εμφανιστεί εδώ μετά την αντιγραφή")},
						}},
					),
				},
			},
			ProgressBar{AssignTo: &m.bar, MaxValue: 1000, MaxSize: Size{Height: 6}},
			Label{AssignTo: &m.status, TextColor: muted, EllipsisMode: EllipsisEnd},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				PushButton{Text: msgOpenReply, OnClicked: func() { a.showOpenMsgReply(m.mw) }},
				PushButton{Text: T("Ρυθμίσεις…"), OnClicked: func() { a.showSecureMsgSettings(m.mw) }},
				HSpacer{},
				primary(PushButton{AssignTo: &m.btnGo, Text: goText, OnClicked: func() { safely(m.send) }}),
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { m.mw.Close() }},
			}},
		},
	}.Create()
	if err != nil {
		return err
	}
	if icon, err := walk.NewIconFromResourceId(2); err == nil {
		m.mw.SetIcon(icon)
	}
	excludeFromCapture(m.mw)
	m.body.SetMaxLength(0x7FFFFFFE)
	m.rbB.SetChecked(true)
	m.refreshContacts()
	m.newPassphrase()
	m.refreshFiles()
	m.modeChanged()
	m.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if m.gone {
			return
		}
		if m.busy && reason == walk.CloseReasonUnknown && walk.MsgBox(m.mw, appName, T("Το μήνυμα ετοιμάζεται ακόμα. Να ακυρωθεί;"), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			*canceled = true
			return
		}
		m.cleanup()
	})
	addViewer(m)
	m.mw.Show()
	m.body.SetFocus()
	if hk := msgHotkeyStatus(); hk != "" {
		m.status.SetText(hk)
	}
	return nil
}

func (m *msgComposer) cleanup() {
	if m.gone {
		return
	}
	m.gone = true
	if m.cancel != nil {
		m.cancel()
	}
	if m.ticket != "" {
		msgTickets.finish(m.ticket, "", "", true)
	}
	m.pw.SetText("")
	m.body.SetText("")
	m.subject.SetText("")
	m.files = nil
	removeViewer(m)
	if theComposer == m {
		theComposer = nil
	}
}

func (m *msgComposer) discard() {
	if m.gone {
		return
	}
	m.cleanup()
	m.mw.Dispose()
}

func (m *msgComposer) exitSave(func(err error)) bool { return false }

func (m *msgComposer) modeA() bool { return m.rbA.Checked() }

func (m *msgComposer) modeChanged() {
	m.boxA.SetVisible(m.modeA())
	m.boxB.SetVisible(!m.modeA())
	m.updateRoute()
}

func (m *msgComposer) refreshContacts() {
	m.contacts = nil
	var items []string
	if id := m.a.identity; id != nil {
		for _, c := range id.Contacts {
			name := c.Name + " · " + core.ShortTag(c.Pub)
			if c.Verified {
				name += " · " + T("επαληθευμένη")
			}
			items = append(items, name)
			m.contacts = append(m.contacts, c)
		}
	}
	m.lbTo.SetModel(items)
	switch {
	case m.a.identity == nil:
		m.toHint.SetText(T("Ξεκλείδωσε την ταυτότητά σου στην «Κοινή χρήση» για να δεις τις επαφές σου."))
	case len(items) == 0:
		m.toHint.SetText(T("Δεν έχεις επαφές ακόμα: πρόσθεσέ τες στην «Κοινή χρήση»."))
	default:
		m.toHint.SetText(T("Το ανοίγουν μόνο αυτές οι επαφές (κι εσύ), στο Zzip, και βλέπουν ότι το έγραψες εσύ. Χωρίς κωδικό."))
	}
}

func (m *msgComposer) newPassphrase() {
	p, err := core.GenerateMsgPassphrase()
	if err != nil {
		m.a.fail(err)
		return
	}
	m.own.SetChecked(false)
	m.ownSet = false
	m.pw.SetReadOnly(true)
	m.pw.SetText(p)
}

func (m *msgComposer) pwChanged() {
	if m.pwInfo == nil {
		return
	}
	if !m.own.Checked() {
		m.pwInfo.SetText(msgPassInfo())
		return
	}
	if err := core.MsgPasswordOK(m.pw.Text(), true); err != nil {
		m.pwInfo.SetText(Tf("~%.0f bit · αδύναμος (χρειάζονται %d)", core.StrengthBits(core.CanonMsgPassword(m.pw.Text())), core.MinStrengthBits))
		return
	}
	m.pwInfo.SetText(Tf("~%.0f bit · αποδεκτός", core.StrengthBits(core.CanonMsgPassword(m.pw.Text()))))
}

func (m *msgComposer) ownClicked() {
	if !m.own.Checked() {
		m.newPassphrase()
		return
	}
	if !m.ownSet && walk.MsgBox(m.mw, appName, msgOwnPwWarn, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		m.own.SetChecked(false)
		return
	}
	m.ownSet = true
	m.pw.SetReadOnly(false)
	m.pw.SetText("")
	m.pw.SetFocus()
	m.pwChanged()
}

func (m *msgComposer) copyPassword() {
	if err := secureCopy(m.mw, m.pw.Text(), 2*time.Minute); err != nil {
		m.a.fail(err)
		return
	}
	m.status.SetText(T("Ο κωδικός αντιγράφηκε (χωρίς ιστορικό Win+V). Στείλ' τον με SMS ή πες τον στο τηλέφωνο· το πρόχειρο καθαρίζει σε 2 λεπτά."))
}

func (m *msgComposer) addFiles() {
	dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT, Title: T("Συνημμένα"), Filter: T("Όλα τα αρχεία (*.*)|*.*")}
	if ok, _ := dlg.ShowOpenMultiple(m.mw); !ok {
		return
	}
	for _, p := range dlg.FilePaths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && !contains(m.files, p) {
			m.files = append(m.files, p)
		}
	}
	m.refreshFiles()
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func (m *msgComposer) removeFiles() {
	sel := map[int]bool{}
	for _, i := range m.lbAtt.SelectedIndexes() {
		sel[i] = true
	}
	var keep []string
	for i, p := range m.files {
		if !sel[i] {
			keep = append(keep, p)
		}
	}
	m.files = keep
	m.refreshFiles()
}

func (m *msgComposer) filesSize() int64 {
	var n int64
	for _, p := range m.files {
		if st, err := os.Stat(p); err == nil {
			n += st.Size()
		}
	}
	return n
}

func (m *msgComposer) refreshFiles() {
	var items []string
	for _, p := range m.files {
		var n int64
		if st, err := os.Stat(p); err == nil {
			n = st.Size()
		}
		items = append(items, filepath.Base(p)+"   ·   "+sizeGR(n))
	}
	m.lbAtt.SetModel(items)
	m.attInfo.SetText(msgFilesInfo(len(m.files), m.filesSize()))
	m.updateRoute()
}

// plan estimates where the message goes (the exact choice is made when it is locked).
func (m *msgComposer) plan() (server, linkFiles bool, why string) {
	return msgPlan(m.modeA(), len(m.files), m.filesSize(), len(m.subject.Text()), len(m.body.Text()))
}

func (m *msgComposer) updateRoute() {
	if m.route == nil || m.cbExp == nil {
		return
	}
	server, linkFiles, why := m.plan()
	m.cbExp.SetEnabled(server)
	m.oneRead.SetEnabled(server && !m.modeA())
	m.route.SetText(msgRouteNote(m.modeA(), server, linkFiles, why))
}

// ---------- making the message ----------

func (m *msgComposer) setBusy(on bool) {
	m.busy = on
	m.btnGo.SetEnabled(!on)
}

// send locks the message and copies the e-mail text (UI thread).
func (m *msgComposer) send() {
	a := m.a
	if m.busy {
		return
	}
	if !a.requirePro() {
		return
	}
	subject, body := strings.TrimSpace(m.subject.Text()), m.body.Text()
	if strings.TrimSpace(body) == "" && len(m.files) == 0 {
		a.warn(T("Γράψε πρώτα το μήνυμα."))
		return
	}
	expIdx := max(m.cbExp.CurrentIndex(), 0)
	exp, oneRead := sendExpiryValues[expIdx], m.oneRead.Checked()
	files := append([]string{}, m.files...)
	var job func(ctx context.Context, step func(string, int64, int64)) (msgEmail, string, error)
	if m.modeA() {
		me := a.identity
		if me == nil {
			a.warn(T("Ξεκλείδωσε πρώτα την ταυτότητά σου στην «Κοινή χρήση»."))
			return
		}
		var to []core.Contact
		for _, i := range m.lbTo.SelectedIndexes() {
			if i >= 0 && i < len(m.contacts) {
				to = append(to, m.contacts[i])
			}
		}
		if len(to) == 0 {
			a.warn(T("Διάλεξε τουλάχιστον μία επαφή."))
			return
		}
		for _, c := range to {
			if !c.Verified && walk.MsgBox(m.mw, appName, Tf("Δεν έχετε συγκρίνει ακόμα τον «αριθμό ασφαλείας» με %s.\r\n\r\nΑν κάποιος είχε βάλει ψεύτικο κλειδί στη θέση του, θα διάβαζε το μήνυμα. Να κλειδωθεί παρ' όλα αυτά;", c.Name), walk.MsgBoxYesNo|walk.MsgBoxIconWarning) != walk.DlgCmdYes {
				return
			}
		}
		job = func(ctx context.Context, step func(string, int64, int64)) (msgEmail, string, error) {
			c, err := m.content(ctx, subject, body, files, false, exp, step)
			if err != nil {
				return msgEmail{}, "", err
			}
			defer c.Wipe()
			var keys [][]byte
			for _, t := range to {
				keys = append(keys, t.Pub)
			}
			step(T("Κλείδωμα για τις επαφές…"), 0, 0)
			block, err := core.SealMsgTo(c, keys, me)
			if errors.Is(err, core.ErrMsgTextBig) && len(c.Attachments) > 0 {
				c.Wipe()
				c, err = m.content(ctx, subject, body, files, true, exp, step)
				if err == nil {
					block, err = core.SealMsgTo(c, keys, me)
				}
			}
			if err != nil {
				return msgEmail{}, "", err
			}
			return msgEmailForBlock(block), "", nil
		}
	} else {
		pw, own := m.pw.Text(), m.own.Checked()
		if err := core.MsgPasswordOK(pw, own); err != nil {
			a.warn(errText(err))
			return
		}
		params, ownFlag := core.MsgSealParams(own)
		gen := a.lockGen
		job = func(ctx context.Context, step func(string, int64, int64)) (msgEmail, string, error) {
			c, err := m.content(ctx, subject, body, files, m.filesSizeOf(files) > core.MsgMaxPacked, exp, step)
			if err != nil {
				return msgEmail{}, "", err
			}
			defer c.Wipe()
			step(T("Κλείδωμα (Argon2id)…"), 0, 0)
			inline, err := core.MsgFitsInline(c)
			if err != nil {
				return msgEmail{}, "", err
			}
			if inline {
				blob, err := core.SealMsg(c, pw, params, ownFlag, time.Time{})
				if err != nil {
					return msgEmail{}, "", err
				}
				link, err := core.MsgInlineLink(core.MsgPageURL, blob)
				if err != nil {
					return msgEmail{}, "", err
				}
				m.remember(gen, c.Thread, pw, own, c.Subject)
				return msgEmailForLink(link, time.Time{}, false), link, nil
			}
			flags := core.MsgFlagServer | ownFlag
			opens := 10
			if oneRead {
				flags |= core.MsgFlagOneRead
				opens = 1
			}
			blob, err := core.SealMsg(c, pw, params, flags, time.Now().Add(exp))
			if err != nil {
				return msgEmail{}, "", err
			}
			step(T("Ανέβασμα (μόνο κρυπτογραφημένο)…"), 0, int64(len(blob)))
			l, err := core.DefaultSendClient().MsgUpload(ctx, blob, exp, opens, func(d, t int64) { step("", d, t) })
			if err != nil {
				return msgEmail{}, "", err
			}
			link := core.MsgServerLink(core.MsgPageURL, l.ID)
			m.remember(gen, c.Thread, pw, own, c.Subject)
			return msgEmailForLink(link, l.ExpiresAt, oneRead), link, nil
		}
	}
	m.run(job)
}

func (m *msgComposer) filesSizeOf(files []string) int64 {
	var n int64
	for _, p := range files {
		if st, err := os.Stat(p); err == nil {
			n += st.Size()
		}
	}
	return n
}

// remember keeps the thread's password for its replies (memory only), on the UI
// thread: not if the composer closed or a lock came while it was sealing (gen is
// a.lockGen when «Αντιγραφή» was pressed), so a password never outlives a lock.
func (m *msgComposer) remember(gen int, id [16]byte, pw string, own bool, subject string) {
	b := []byte(pw)
	m.mw.Synchronize(func() {
		defer clear(b)
		if m.gone || gen != m.a.lockGen {
			return
		}
		msgThreads.remember(id, b, own, subject)
		ensureMsgKeeper()
	})
}

// content builds the message; viaLink: the attachments go up as a «Στείλε με link»
// link that travels inside the message.
func (m *msgComposer) content(ctx context.Context, subject, body string, files []string, viaLink bool, exp time.Duration, step func(string, int64, int64)) (core.MsgContent, error) {
	c := core.MsgContent{Subject: subject, Body: body, Time: time.Now()}
	if m.thread != nil {
		c.Thread = *m.thread
	} else {
		th, err := core.NewMsgThread()
		if err != nil {
			return c, err
		}
		c.Thread = th
	}
	if len(files) == 0 {
		return c, nil
	}
	if !viaLink {
		for _, p := range files {
			data, err := os.ReadFile(p)
			if err != nil {
				c.Wipe()
				return c, err
			}
			c.Attachments = append(c.Attachments, core.MsgAttachment{Name: filepath.Base(p), Data: data})
			if core.MsgPackedSize(c) > core.MsgMaxPacked {
				c.Wipe()
				return c, core.ErrMsgTooBig
			}
		}
		return c, nil
	}
	step(T("Κρυπτογράφηση συνημμένων…"), 0, 0)
	meta, plain, err := core.SendPack(ctx, files)
	if err != nil {
		return c, err
	}
	defer clear(plain)
	key, err := core.NewSendKey()
	if err != nil {
		return c, err
	}
	var ct bytes.Buffer
	if err := core.SendEncrypt(&ct, key, meta, bytes.NewReader(plain)); err != nil {
		return c, err
	}
	step(T("Ανέβασμα συνημμένων (μόνο κρυπτογραφημένα)…"), 0, int64(ct.Len()))
	l, err := core.DefaultSendClient().SendUpload(ctx, ct.Bytes(), key, exp, 10, func(d, t int64) { step("", d, t) })
	if err != nil {
		return c, err
	}
	fl := meta.Files
	if len(fl) == 0 {
		fl = []core.SendFile{{Name: meta.Name, Size: meta.Size}}
	}
	c.Link = &core.MsgFilesLink{URL: core.SendLinkURL(core.MsgSendPageURL, l.ID, key), Files: fl, Expires: l.ExpiresAt}
	return c, nil
}

func (m *msgComposer) run(job func(ctx context.Context, step func(string, int64, int64)) (msgEmail, string, error)) {
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.setBusy(true)
	m.bar.SetValue(0)
	step := func(msg string, done, total int64) {
		m.mw.Synchronize(func() {
			if m.gone {
				return
			}
			if total > 0 {
				m.bar.SetValue(int(done * 1000 / total))
			}
			if msg != "" {
				m.status.SetText(msg)
			}
		})
	}
	safeGo("securemsg", func() {
		email, link, err := job(ctx, step)
		m.mw.Synchronize(func() {
			cancel()
			if m.gone {
				return
			}
			m.cancel = nil
			m.setBusy(false)
			if err != nil {
				m.bar.SetValue(0)
				m.status.SetText(Tf("Σφάλμα: %s", errText(err)))
				walk.MsgBox(m.mw, appName, errText(err), walk.MsgBoxIconError)
				return
			}
			m.bar.SetValue(1000)
			m.result.SetText(link)
			if m.ticket != "" {
				msgTickets.finish(m.ticket, email.Plain, link, false)
				m.ticket = ""
				m.btnGo.SetText(msgCopyEmail)
				m.status.SetText(T("Έτοιμο: γύρνα στο email και επιβεβαίωσε την αντικατάσταση του κειμένου."))
				return
			}
			if err := secureCopyRich(m.mw, email.Plain, email.HTML, 10*time.Minute); err != nil {
				m.a.fail(err)
				return
			}
			s := T("Αντιγράφηκε: επικόλλησέ το στο email (Ctrl+V). Το πρόχειρο καθαρίζει σε 10 λεπτά.")
			if !m.modeA() {
				s += " " + T("Τον κωδικό στείλ' τον από άλλο κανάλι.")
			}
			m.status.SetText(s)
		})
	})
}

// ---------- the rich clipboard ----------

// secureCopyRich puts plain text AND HTML (CF_HTML) on the clipboard, kept out of the
// Win+V history and cloud clipboard like secureCopy, cleared after ttl if unchanged.
func secureCopyRich(owner walk.Form, plain, htmlFrag string, ttl time.Duration) error {
	return secretToClipboard(owner, ttl, func() error {
		u, err := windows.UTF16FromString(plain)
		if err != nil {
			return err
		}
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
		if win.SetClipboardData(win.CF_UNICODETEXT, globalBytes(raw)) == 0 {
			return errors.New(T("Η αντιγραφή απέτυχε"))
		}
		win.SetClipboardData(clipFormat("HTML Format"), globalBytes(append([]byte(cfHTML(htmlFrag)), 0)))
		return nil
	})
}

// ---------- «Άνοιγμα απάντησης» ----------

func (a *app) showOpenMsgReply(owner walk.Form) {
	var dlg *walk.Dialog
	var te *walk.TextEdit
	var pw *walk.LineEdit
	var st *walk.Label
	var ok *walk.PushButton
	var cancel context.CancelFunc
	run := func() {
		text, typed := te.Text(), pw.Text()
		if strings.TrimSpace(text) == "" {
			st.SetText(T("Επικόλλησε πρώτα το link ή ολόκληρο το email."))
			return
		}
		ok.SetEnabled(false)
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		st.SetText(msgReplyTryNote)
		if typed != "" {
			st.SetText(T("Ξεκλείδωμα…"))
		}
		me, gen := a.identity, a.lockGen
		safeGo("securemsg-open", func() {
			if err := a.pwGate(ctx, typed != ""); err != nil { // wait earned by wrong passwords (defense.go)
				dlg.Synchronize(func() { ok.SetEnabled(true); st.SetText(errText(err)) })
				return
			}
			c, from, h, err := openPasted(ctx, text, typed, me)
			a.pwResult(typed != "", err)
			dlg.Synchronize(func() {
				ok.SetEnabled(true)
				if gen != a.lockGen { // a lock meanwhile: never show it, never keep the password
					c.Wipe()
					st.SetText(T("Το Zzip κλείδωσε στο μεταξύ: ξαναπάτα «Άνοιγμα»."))
					return
				}
				if err != nil {
					if errors.Is(err, core.ErrMsgOpen) && typed == "" {
						st.SetText(T("Δεν ταιριάζει με κανένα μήνυμα αυτής της συνεδρίας: γράψε τον κωδικό και ξαναπάτα."))
						pw.SetFocus()
						return
					}
					st.SetText(msgOpenErrText(err, typed, h))
					return
				}
				if h != nil {
					rememberOpened(c, *h, typed)
				}
				ensureMsgKeeper()
				dlg.Accept()
				a.showMsgViewer(c, from)
			})
		})
	}
	err := Dialog{
		AssignTo: &dlg, Title: T("Άνοιγμα απάντησης ή κλειδωμένου μηνύματος"),
		Font: Font{Family: fontRegular, PointSize: 10}, Background: bgBrush{Color: gdiColor(uiPage)},
		MinSize: Size{Width: 560, Height: 380}, Size: Size{Width: 640, Height: 440},
		DefaultButton: &ok,
		Layout:        VBox{Margins: Margins{Left: 14, Top: 14, Right: 14, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			Label{Text: T("Επικόλλησε το link της απάντησης (…/m/#m1.… ή …/m/#s1.…), ολόκληρο το email ή ένα κλειδωμένο μήνυμα Zzip:")},
			TextEdit{AssignTo: &te, VScroll: true, MinSize: Size{Height: 140}},
			LineEdit{AssignTo: &pw, PasswordMode: true, CueBanner: T("Κωδικός (μόνο αν δεν είναι μήνυμα αυτής της συνεδρίας)")},
			Label{AssignTo: &st, TextColor: gdiColor(cMuted)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				primary(PushButton{AssignTo: &ok, Text: T("Άνοιγμα"), OnClicked: run}),
				PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Create(owner)
	if err != nil {
		a.fail(err)
		return
	}
	excludeFromCapture(dlg)
	if n := msgThreads.len(); n > 0 {
		st.SetText(Tn(n, "Σε αυτή τη συνεδρία θυμάμαι τον κωδικό %d μηνύματος: οι απαντήσεις του ανοίγουν χωρίς κωδικό.", "Σε αυτή τη συνεδρία θυμάμαι τους κωδικούς %d μηνυμάτων: οι απαντήσεις τους ανοίγουν χωρίς κωδικό."))
	}
	dlg.Run()
	if cancel != nil {
		cancel()
	}
	pw.SetText("")
}

// openPasted opens what was pasted: a contacts block (with the identity) or a message
// link (inline, or downloaded from the server: that uses one open). h: the header of a
// password message (nil for a contacts block).
func openPasted(ctx context.Context, text, typed string, me *core.Identity) (core.MsgContent, string, *core.MsgHeader, error) {
	if strings.Contains(text, "-----BEGIN ZZIP MESSAGE-----") {
		if me == nil {
			return core.MsgContent{}, "", nil, errors.New(T("Το μήνυμα κλειδώθηκε για την ταυτότητά σου: ξεκλείδωσέ τη στην «Κοινή χρήση» και ξαναπάτα."))
		}
		out, signer, err := core.DecryptTextShared(text)
		if err != nil {
			return core.MsgContent{}, "", nil, err
		}
		c, ok, err := core.MsgFromText(out)
		if !ok {
			c = core.MsgContent{Subject: T("Κλειδωμένο κείμενο"), Body: out}
		}
		return c, msgSigner(me, signer), nil, err
	}
	ref, err := core.ParseMsgLink(text)
	if err != nil {
		return core.MsgContent{}, "", nil, err
	}
	blob := ref.Blob
	if ref.ID != "" {
		if blob, err = core.DefaultSendClient().MsgDownload(ctx, ref.ID); err != nil {
			return core.MsgContent{}, "", nil, err
		}
	}
	c, h, _, err := openMsgReply(ctx, blob, typed)
	from := T("Με κωδικό")
	if h.OneRead() {
		from += " · " + T("μία ανάγνωση: σβήστηκε από τον διακομιστή")
	}
	if h.Reply() {
		from = T("Απάντηση με κωδικό")
		if s, ok := msgThreads.subject(c.Thread); ok && s != "" {
			from += " · " + Tf("στο «%s»", s)
		}
	}
	return c, from, &h, err
}

func msgSigner(me *core.Identity, signer []byte) string {
	switch c := me.ContactFor(signer); {
	case string(signer) == string(me.SignPublic()):
		return T("Από: εσένα")
	case c != nil && c.Verified:
		return Tf("Από: %s · υπογραφή έγκυρη · επαληθευμένη", c.Name)
	case c != nil:
		return Tf("Από: %s · υπογραφή έγκυρη · μη επαληθευμένη", c.Name)
	}
	return Tf("Από: άγνωστο κλειδί (%s)", core.ShortTag(signer))
}

// ---------- the message viewer ----------

type msgViewer struct {
	mw   *walk.MainWindow
	c    core.MsgContent
	gone bool
}

func (v *msgViewer) discard() {
	if v.gone {
		return
	}
	v.cleanup()
	v.mw.Dispose()
}

func (v *msgViewer) exitSave(func(err error)) bool { return false }

func (v *msgViewer) cleanup() {
	v.gone = true
	v.c.Wipe()
	removeViewer(v)
}

// showMsgViewer shows an opened message: subject, who, text, attachments.
func (a *app) showMsgViewer(c core.MsgContent, from string) {
	v := &msgViewer{c: c}
	var lb *walk.ListBox
	var te *walk.TextEdit
	var items []string
	for _, at := range c.Attachments {
		s := at.Name + "   ·   " + sizeGR(int64(len(at.Data)))
		if core.SendRiskyName(at.Name) {
			s += "   ·   ⚠ " + T("πρόγραμμα")
		}
		items = append(items, s)
	}
	when := ""
	if !c.Time.IsZero() {
		when = " · " + c.Time.Format("02/01/2006 15:04")
	}
	subject := c.Subject
	if subject == "" {
		subject = T("(χωρίς θέμα)")
	}
	linkText := ""
	if c.Link != nil {
		var n int64
		for _, f := range c.Link.Files {
			n += f.Size
		}
		linkText = Tf("Συνημμένα με link: %s · %s", Tn(len(c.Link.Files), "%d αρχείο", "%d αρχεία"), sizeGR(n))
		if !c.Link.Expires.IsZero() {
			linkText += " · " + Tf("λήγει %s", c.Link.Expires.Format("02/01/2006 15:04"))
		}
	}
	save := func() {
		i := lb.CurrentIndex()
		if i < 0 || i >= len(v.c.Attachments) {
			return
		}
		at := v.c.Attachments[i]
		if core.SendRiskyName(at.Name) && walk.MsgBox(v.mw, appName, Tf("Το «%s» είναι πρόγραμμα ή σενάριο: μπορεί να τρέξει κώδικα στον υπολογιστή σου. Αποθήκευσέ το μόνο αν το περίμενες από αυτόν τον αποστολέα.\r\n\r\nΝα αποθηκευτεί;", at.Name), walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
		dlg := &walk.FileDialog{Flags: win.OFN_DONTADDTORECENT | win.OFN_OVERWRITEPROMPT, Title: T("Αποθήκευση συνημμένου"), FilePath: at.Name}
		if ok, _ := dlg.ShowSave(v.mw); !ok {
			return
		}
		if _, err := saveReceived(dlg.FilePath, at.Data, core.SendZoneIdentifier(core.MsgPageURL)); err != nil {
			a.fail(err)
		}
	}
	err := MainWindow{
		AssignTo: &v.mw, Title: unlockedTitle(subject),
		Size: Size{Width: 760, Height: 640}, MinSize: Size{Width: 480, Height: 360},
		Font: Font{Family: fontRegular, PointSize: 10}, Background: bgBrush{Color: gdiColor(uiPage)},
		Layout: VBox{Margins: Margins{Left: 14, Top: 12, Right: 14, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			Label{Text: subject, Font: Font{Family: fontRegular, PointSize: 13, Bold: true}},
			Label{Text: from + when, TextColor: gdiColor(cMuted)},
			TextEdit{AssignTo: &te, ReadOnly: true, VScroll: true},
			Composite{Visible: len(items) > 0, Layout: VBox{MarginsZero: true, Spacing: 6}, Children: []Widget{
				secLabel(T("Συνημμένα")),
				ListBox{AssignTo: &lb, Model: items, MinSize: Size{Height: 70}, OnItemActivated: save},
			}},
			Composite{Visible: c.Link != nil, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: linkText},
				HSpacer{},
				PushButton{Text: T("Λήψη συνημμένων (browser)"), OnClicked: func() {
					if v.c.Link != nil {
						shellOpen(v.c.Link.URL) // the send page decrypts them in the browser
					}
				}},
			}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				PushButton{Visible: len(items) > 0, Text: T("Αποθήκευση…"), OnClicked: save},
				PushButton{Text: T("Απάντηση κλειδωμένα…"), OnClicked: func() { a.replyTo(v.c) }},
				HSpacer{},
				PushButton{Text: T("Κλείσιμο"), OnClicked: func() { v.mw.Close() }},
			}},
		},
	}.Create()
	if err != nil {
		c.Wipe()
		a.fail(err)
		return
	}
	excludeFromCapture(v.mw)
	te.SetText(crlf(c.Body))
	v.mw.Closing().Attach(func(*bool, walk.CloseReason) {
		if !v.gone {
			v.cleanup()
		}
	})
	addViewer(v)
	v.mw.Show()
}

// replyTo opens the composer for an answer in the same thread, with its password if
// this session remembers it.
func (a *app) replyTo(c core.MsgContent) {
	a.openSecureMsg("", "")
	m := theComposer
	if m == nil || m.busy {
		return
	}
	th := c.Thread
	m.thread = &th
	s := c.Subject
	if s != "" && !strings.HasPrefix(strings.ToLower(s), "re:") {
		s = "Re: " + s
	}
	m.subject.SetText(s)
	pws, own, ok := msgReplyPassword(th)
	if !ok {
		return
	}
	m.rbB.SetChecked(true)
	m.rbA.SetChecked(false)
	m.modeChanged()
	if !own {
		m.pw.SetReadOnly(true)
		m.own.SetChecked(false)
	} else {
		m.ownSet = true
		m.own.SetChecked(true)
		m.pw.SetReadOnly(false)
	}
	m.pw.SetText(pws)
	m.status.SetText(T("Απάντηση στο ίδιο νήμα, με τον ίδιο κωδικό (ο παραλήπτης τον ξέρει ήδη)."))
}

// ---------- settings: hotkey and the browser button ----------

func (a *app) showSecureMsgSettings(owner walk.Form) {
	var dlg *walk.Dialog
	var cb *walk.ComboBox
	var mail *walk.CheckBox
	labels := make([]string, len(msgHotkeys))
	for i, h := range msgHotkeys {
		labels[i] = h.label
	}
	note := T("Χρειάζεται και την «Ενεργή συμπλήρωση σε Chrome, Edge και Brave» (σελίδα «Κωδικοί») και, στην επέκταση του Zzip, τον διακόπτη «Κουμπί στο Gmail/Outlook». Πειραματικό: αν το Gmail ή το Outlook αλλάξουν τη σελίδα τους, το κουμπί απλώς δεν εμφανίζεται.")
	if !autofillEnabled() {
		note = T("Η «Ενεργή συμπλήρωση σε Chrome, Edge και Brave» (σελίδα «Κωδικοί») είναι κλειστή: χωρίς αυτήν το κουμπί δεν δουλεύει. ") + note
	}
	_, err := Dialog{
		AssignTo: &dlg, Title: T("Ασφαλές μήνυμα — ρυθμίσεις"),
		Font: Font{Family: fontRegular, PointSize: 10}, Background: bgBrush{Color: gdiColor(uiPage)},
		MinSize: Size{Width: 520, Height: 280},
		Layout:  VBox{Margins: Margins{Left: 14, Top: 14, Right: 14, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			uiCardBox(nil,
				secLabel(T("Συντόμευση από οποιοδήποτε πρόγραμμα")),
				ComboBox{AssignTo: &cb, Model: labels, CurrentIndex: msgHotkeyIndex(getSetting(msgSettingKey))},
				Label{Text: msgHotkeyStatus(), TextColor: gdiColor(cMuted)},
				TextLabel{Text: T("Σε πληκτρολόγια όπου το AltGr+M γράφει χαρακτήρα, διάλεξε Ctrl+Alt+Shift+M (το Ctrl+Alt είναι το AltGr)."), TextColor: gdiColor(cMuted), MinSize: Size{Width: 460}},
			),
			uiCardBox(nil,
				CheckBox{AssignTo: &mail, Text: msgMailButton, Checked: settingOn(msgSettingMail, false)},
				TextLabel{Text: note, TextColor: gdiColor(cMuted), MinSize: Size{Width: 460}},
			),
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				primary(PushButton{Text: T("Αποθήκευση"), OnClicked: func() {
					if i := cb.CurrentIndex(); i >= 0 && i < len(msgHotkeys) {
						setSetting(msgSettingKey, msgHotkeys[i].key)
					}
					boolSetting(msgSettingMail, mail.Checked())
					dlg.Accept()
				}}),
				PushButton{Text: T("Άκυρο"), OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Run(owner)
	if err != nil {
		a.fail(err)
		return
	}
	if dlg.Result() == walk.DlgCmdOK {
		a.startSecureMsgHotkey()
	}
}

// ---------- the global hotkey ----------

var (
	procUnregisterHotKey  = user32p.NewProc("UnregisterHotKey")
	procPostThreadMessage = user32p.NewProc("PostThreadMessageW")
	msgHotkeyMu           sync.Mutex
	msgHotkeyTID          uint32
	msgHotkeyDone         chan struct{}
	msgHotkeyText         string
)

const msgHotkeyID = 2 // the panic key is 1

func msgHotkeyStatus() string {
	msgHotkeyMu.Lock()
	defer msgHotkeyMu.Unlock()
	return msgHotkeyText
}

func setMsgHotkeyStatus(s string) {
	msgHotkeyMu.Lock()
	msgHotkeyText = s
	msgHotkeyMu.Unlock()
}

// stopSecureMsgHotkey ends the hotkey thread and waits for it to unregister.
func stopSecureMsgHotkey() {
	msgHotkeyMu.Lock()
	tid, done := msgHotkeyTID, msgHotkeyDone
	msgHotkeyTID, msgHotkeyDone = 0, nil
	msgHotkeyMu.Unlock()
	if tid != 0 {
		const wmQuit = 0x0012
		procPostThreadMessage.Call(uintptr(tid), wmQuit, 0, 0)
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
}

// startSecureMsgHotkey registers the composer's hotkey (setting SecureMsgHotkey).
func (a *app) startSecureMsgHotkey() {
	stopSecureMsgHotkey()
	mods, vk, label, ok := parseMsgHotkey(getSetting(msgSettingKey))
	if !ok {
		setMsgHotkeyStatus(T("Συντόμευση: καμία (άνοιγμα από «Κείμενο / email» ή το εικονίδιο ειδοποιήσεων)."))
		return
	}
	if c := msgHotkeyConflict(mods, vk); c != "" {
		setMsgHotkeyStatus(Tf("Η συντόμευση %s ανήκει σε %s.", label, c))
		return
	}
	started := make(chan struct{})
	safeGoRecover("securemsg-hotkey", func() {
		setMsgHotkeyStatus(T("Η συντόμευση σταμάτησε· ξεκίνα ξανά το Zzip."))
	}, func() {
		runtime.LockOSThread()
		const modNoRepeat, wmHotkey = 0x4000, 0x0312
		done := make(chan struct{})
		defer close(done)
		r, _, _ := procRegisterHotKey.Call(0, msgHotkeyID, uintptr(mods|modNoRepeat), uintptr(vk))
		if r == 0 {
			setMsgHotkeyStatus(Tf("Η συντόμευση %s χρησιμοποιείται ήδη από άλλο πρόγραμμα· διάλεξε άλλη στις «Ρυθμίσεις…» του Ασφαλούς μηνύματος.", label))
			close(started)
			return
		}
		defer procUnregisterHotKey.Call(0, msgHotkeyID)
		msgHotkeyMu.Lock()
		msgHotkeyTID, msgHotkeyDone = windows.GetCurrentThreadId(), done
		msgHotkeyText = Tf("Συντόμευση: %s, από οποιοδήποτε πρόγραμμα.", label)
		msgHotkeyMu.Unlock()
		close(started)
		var msg win.MSG
		for {
			r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			if msg.Message == wmHotkey && msg.WParam == msgHotkeyID {
				a.mw.Synchronize(func() { a.openSecureMsg("", "") })
			}
		}
	})
	select {
	case <-started:
	case <-time.After(time.Second):
	}
}

// ---------- the Gmail/Outlook button (native host ops) ----------

// msgHandleCompose answers "compose" and "composeResult" (called by afHandle).
func (a *app) msgHandleCompose(req core.AutofillRequest, s *afServer) core.AutofillResponse {
	if !settingOn(msgSettingMail, false) {
		return core.AfError(core.AfErrDisabled)
	}
	if req.Op == "composeResult" {
		state, text, link := msgTickets.take(req.Ticket)
		r := core.AutofillResponse{OK: true, State: state, Link: link}
		if state == "done" {
			r.Text = &text
		}
		return r
	}
	if !afAllowList() {
		return core.AfError(core.AfErrBusy)
	}
	ticket := msgTickets.open()
	if !a.onGUI(s, func() { a.openSecureMsg(req.Text, ticket) }) {
		msgTickets.finish(ticket, "", "", true)
		return core.AfError(core.AfErrBusy)
	}
	return core.AutofillResponse{OK: true, Ticket: ticket}
}
