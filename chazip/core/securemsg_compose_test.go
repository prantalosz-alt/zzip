package core

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestComposeRequests: the Gmail/Outlook button's native messages are checked like the
// autofill ones (op, page, sizes) and carry nothing they should not.
func TestComposeRequests(t *testing.T) {
	ok := []string{
		`{"op":"compose","url":"https://mail.google.com/mail/u/0/#inbox?compose=new","text":"Γεια"}`,
		`{"op":"compose","url":"https://outlook.live.com/mail/0/deeplink/compose","text":""}`,
		`{"op":"compose","url":"https://outlook.office.com/mail/","text":"x"}`,
		`{"op":"composeResult","ticket":"AbCdEfGhIjKlMnOpQrStUv"}`,
	}
	for _, s := range ok {
		if _, err := ParseAutofillRequest([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{
		`{"op":"compose","url":"https://mail.google.com.evil.com/","text":"x"}`,
		`{"op":"compose","url":"http://mail.google.com/","text":"x"}`,
		`{"op":"compose","url":"https://mail.google.com:8443/","text":"x"}`,
		`{"op":"compose","url":"https://user@mail.google.com/","text":"x"}`,
		`{"op":"compose","url":"https://outlook.office365.com.example/","text":"x"}`,
		`{"op":"compose","text":"x"}`,
		`{"op":"compose","url":"https://mail.google.com/","text":"` + strings.Repeat("x", MaxComposeText+1) + `"}`,
		`{"op":"composeResult","ticket":"short"}`,
		`{"op":"composeResult","ticket":"AbCdEfGhIjKlMnOpQrStU/"}`,
	}
	for _, s := range bad {
		if _, err := ParseAutofillRequest([]byte(s)); err == nil {
			t.Errorf("accepted %.120s", s)
		}
	}
	// other ops drop the compose fields
	r, err := ParseAutofillRequest([]byte(`{"op":"status","text":"secret draft","ticket":"AbCdEfGhIjKlMnOpQrStUv"}`))
	if err != nil || r.Text != "" || r.Ticket != "" {
		t.Fatalf("status kept compose fields: %+v %v", r, err)
	}
}

// TestMsgServerRoundTrip: a server-held message goes up and comes back through the
// zzip-send flow (fake server) and the one open is spent.
func TestMsgServerRoundTrip(t *testing.T) {
	f := newFakeSendServer(t)
	c := &SendClient{Base: f.srv.URL, APIKey: "test-key", HTTP: newUpdateClient(10 * time.Second)}
	ctx := context.Background()
	m := msgSample(t)
	inline, _ := SealMsg(m, msgTestPW, MsgFloorParams, 0, time.Time{})
	if _, err := c.MsgUpload(ctx, inline, time.Hour, 1, nil); err == nil {
		t.Fatal("inline blob uploaded")
	}
	blob, err := SealMsg(m, msgTestPW, MsgFloorParams, MsgFlagServer|MsgFlagOneRead, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	l, err := c.MsgUpload(ctx, blob, 24*time.Hour, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ParseMsgLink("δες " + MsgServerLink(MsgPageURL, l.ID))
	if err != nil || ref.ID != l.ID {
		t.Fatalf("link: %v", err)
	}
	got, err := c.MsgDownload(ctx, ref.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mc, h, err := OpenMsg(got, msgTestPW); err != nil || !h.OneRead() {
		t.Fatalf("open: %v", err)
	} else {
		sameMsg(t, mc, m)
	}
	if _, err := c.MsgDownload(ctx, ref.ID); err == nil {
		t.Fatal("one read opened twice")
	}
}
