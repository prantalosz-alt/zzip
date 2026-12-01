package core

import (
	"bytes"
	"testing"
	"time"
)

// FuzzMsgDecode: the header parser, the inner payload decoder and the link parser never
// panic and never accept something inconsistent; whatever decodes re-encodes to the
// same content. (No KDF inside: the decoders run on what the AEAD would hand them.)
//
//	go test -run '^$' -fuzz FuzzMsgDecode -fuzztime 60s ./core
func FuzzMsgDecode(f *testing.F) {
	th := [16]byte{1, 2, 3}
	c := MsgContent{Subject: "Θέμα", Body: "κείμενο", Thread: th, Time: time.Unix(1763800000, 0),
		Attachments: []MsgAttachment{{Name: "a.txt", Data: []byte("abc")}, {Name: "b", Data: nil}}}
	inner, err := encodeMsgInner(c)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(inner)
	f.Add(inner[:40])
	blob, err := SealMsg(c, msgTestPW, MsgFloorParams, 0, time.Time{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(blob)
	link, _ := MsgInlineLink(MsgPageURL, blob)
	f.Add([]byte(link))
	f.Add([]byte("> " + link[:80] + "\r\n> " + link[80:]))
	f.Add([]byte(MsgServerLink(MsgPageURL, "AbCdEfGh12345_-Z")))
	f.Add([]byte("#m1.WlpNU0cBAQEAAQAAAwEAAA"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if h, err := ParseMsgHeader(data); err == nil {
			if h.Params.CheckFor(h.Flags) != nil || len(data) != msgHeaderLen+h.CTLen || MsgPaddedSize(h.CTLen-msgTagLen) != h.CTLen-msgTagLen {
				t.Fatalf("inconsistent header accepted: %+v", h)
			}
		}
		if c, err := decodeMsgInner(data); err == nil {
			var n int64
			for _, a := range c.Attachments {
				n += int64(len(a.Data))
				if a.Name != SafeSendName(a.Name, "file") {
					t.Fatalf("unsafe name %q", a.Name)
				}
			}
			if n > int64(len(data)) || len(c.Attachments) > MsgMaxAttachments {
				t.Fatal("attachments larger than the payload")
			}
			again, err := encodeMsgInner(c)
			if err != nil {
				t.Fatalf("decoded content does not re-encode: %v", err)
			}
			c2, err := decodeMsgInner(again)
			if err != nil || c2.Subject != c.Subject || c2.Body != c.Body || c2.Thread != c.Thread || len(c2.Attachments) != len(c.Attachments) {
				t.Fatalf("re-encode changed the content: %v", err)
			}
			for i := range c.Attachments {
				if !bytes.Equal(c.Attachments[i].Data, c2.Attachments[i].Data) {
					t.Fatal("attachment bytes changed")
				}
			}
		}
		if r, err := ParseMsgLink(string(data)); err == nil {
			if r.ID == "" {
				h, err := ParseMsgHeader(r.Blob)
				if err != nil || h.Server() || h.CTLen-msgTagLen > MsgInlineMax {
					t.Fatal("bad inline blob accepted")
				}
			} else if !sendIDRe.MatchString(r.ID) || r.Blob != nil {
				t.Fatal("bad server id accepted")
			}
		}
	})
}
