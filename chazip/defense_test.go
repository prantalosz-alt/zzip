package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

type mapStore map[string]string

func (m mapStore) get(n string) string { return m[n] }
func (m mapStore) set(n, v string)     { m[n] = v }

func TestPwDelaySchedule(t *testing.T) {
	want := []int{0, 0, 1, 2, 4, 8, 16, 30, 30, 30}
	for n, w := range want {
		if got := pwDelay(n); got != time.Duration(w)*time.Second {
			t.Errorf("pwDelay(%d) = %v, want %ds", n, got, w)
		}
	}
	if pwDelay(1000) != pwMaxDelay || pwDelay(-1) != 0 {
		t.Error("pwDelay: cap or negative")
	}
}

func TestPwFailCounter(t *testing.T) {
	s := mapStore{}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	if pwWaitLeft(s, t0) != 0 || pwSucceeded(s) != "" {
		t.Fatal("fresh store: no wait, no notice")
	}
	pwFailed(s, t0)
	if d := pwWaitLeft(s, t0); d != 0 {
		t.Fatalf("after 1 failure: wait %v", d)
	}
	pwFailed(s, t0.Add(time.Second))
	pwFailed(s, t0.Add(2*time.Second)) // 3 failures: 2 s
	if d := pwWaitLeft(s, t0.Add(2*time.Second)); d != 2*time.Second {
		t.Fatalf("after 3 failures: wait %v, want 2s", d)
	}
	if d := pwWaitLeft(s, t0.Add(3*time.Second)); d != time.Second {
		t.Fatalf("1 s later: wait %v, want 1s", d)
	}
	if d := pwWaitLeft(s, t0.Add(time.Minute)); d != 0 {
		t.Fatalf("a minute later: wait %v", d)
	}
	// clock turned back: never shorter than a full step, never longer
	if d := pwWaitLeft(s, t0.Add(-time.Hour)); d != 2*time.Second {
		t.Fatalf("clock back: wait %v, want 2s", d)
	}
	// nothing secret is stored: just the count and a time
	if v := s[pwFailSetting]; !strings.HasPrefix(v, "3,") || strings.ContainsAny(v, `\/.:`) {
		t.Fatalf("stored %q", v)
	}
	for i := 0; i < 20; i++ {
		pwFailed(s, t0.Add(3*time.Second))
	}
	if d := pwWaitLeft(s, t0.Add(3*time.Second)); d != pwMaxDelay {
		t.Fatalf("many failures: wait %v, want cap", d)
	}

	old := curLang()
	defer setLang(old)
	setLang(langEL)
	msg := pwSucceeded(s)
	if !strings.Contains(msg, "23 λάθος προσπάθειες") || !strings.Contains(msg, "10:00") {
		t.Fatalf("notice: %q", msg)
	}
	if pwSucceeded(s) != "" || pwWaitLeft(s, t0) != 0 {
		t.Fatal("success must reset: the notice is shown once")
	}
	pwFailed(s, t0)
	setLang(langEN)
	if msg := pwSucceeded(s); !strings.Contains(msg, "1 wrong password attempt,") {
		t.Fatalf("singular EN notice: %q", msg)
	}
}

func TestPwFailCorruptStore(t *testing.T) {
	for _, v := range []string{"", "x", "3", "-1,5", "a,b", "2,"} {
		s := mapStore{pwFailSetting: v}
		if pwWaitLeft(s, time.Now()) != 0 || pwSucceeded(s) != "" {
			t.Errorf("%q: should read as no failures", v)
		}
	}
}

func TestPwWaitCancel(t *testing.T) {
	s := mapStore{}
	now := time.Now()
	for i := 0; i < 8; i++ {
		pwFailed(s, now)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := pwWait(ctx, s, time.Now); err == nil || time.Since(start) > time.Second {
		t.Fatalf("cancelled wait: err %v after %v", err, time.Since(start))
	}
	if err := pwWait(context.Background(), mapStore{}, time.Now); err != nil {
		t.Fatal(err)
	}
}

func TestLicenseClockRollback(t *testing.T) {
	exp := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	l := License{Email: "a@b.gr", Expires: exp.Unix()}
	before, after := exp.AddDate(0, -1, 0), exp.AddDate(0, 1, 0)
	if !licenseValidAt(l, before, time.Time{}) || !licenseValidAt(l, before, before) {
		t.Fatal("valid before expiry")
	}
	if licenseValidAt(l, after, time.Time{}) {
		t.Fatal("expired licence valid")
	}
	// the clock turned back to before the expiry, but we have already seen «after»
	if licenseValidAt(l, before, after) {
		t.Fatal("clock rollback revived an expired licence")
	}
	if licenseValidAt(License{}, before, time.Time{}) {
		t.Fatal("zero licence valid")
	}
	if got := effectiveNow(before, after); !got.Equal(after) {
		t.Fatal("effectiveNow must be the max")
	}
	if got := effectiveNow(after, before); !got.Equal(after) {
		t.Fatal("effectiveNow must be the max")
	}
	// the trial too: rolling the clock back does not restart it
	start := exp.AddDate(0, 0, -200)
	if st := licenseStatusAt(start.AddDate(0, 0, 10), exp, start, ""); !st.Expired {
		t.Fatal("trial revived by a clock rollback")
	}
	if st := licenseStatusAt(start.AddDate(0, 0, 10), time.Time{}, start, ""); st.Expired {
		t.Fatal("trial within its days must run")
	}
}

func TestACLVerdict(t *testing.T) {
	me := "S-1-5-21-1-2-3-1001"
	other := "S-1-5-21-1-2-3-1002"
	users := "S-1-5-32-545"
	cases := []struct {
		owner    string
		writers  []string
		badOwner bool
		foreign  []string
	}{
		{me, []string{me, sidSystem, sidAdmins}, false, nil},
		{sidAdmins, []string{sidTrustedInst, sidSystem, sidAdmins, sidCreatorOwner}, false, nil},
		{sidTrustedInst, nil, false, nil},
		{sidSystem, []string{sidOwnerRights}, false, nil},
		{other, []string{me, sidSystem}, true, nil}, // the finding: an existing folder of someone else
		{me, []string{users, users, "S-1-1-0"}, false, []string{users, "S-1-1-0"}},
		{me, []string{nullDACLWriterSID}, false, []string{nullDACLWriterSID}},
		{"", []string{strings.ToLower(me)}, false, nil},
		{other, []string{other}, true, []string{other}},
	}
	for i, c := range cases {
		bo, f := aclVerdict(c.owner, c.writers, me)
		if bo != c.badOwner || strings.Join(f, ",") != strings.Join(c.foreign, ",") {
			t.Errorf("case %d: got %v %v, want %v %v", i, bo, f, c.badOwner, c.foreign)
		}
	}
	// unknown current user: only the well-known accounts are trusted
	if bo, f := aclVerdict(me, []string{me}, ""); !bo || len(f) != 1 {
		t.Error("unknown current user must not trust an arbitrary SID")
	}
}
