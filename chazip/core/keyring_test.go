package core

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

const pw2 = "Δεύτερος-κωδικός-συνεδρίας-42!Xr8@Tn4&"

// The tests write archives with cheap settings (fast): let the session use them, while
// anything cheaper than that still counts as hostile.
func init() { SessionKDFFloor = fast }

func TestKeyringRoundTripAndSealed(t *testing.T) {
	k, err := NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	i, added, err := k.Add(pw)
	if err != nil || !added || i != 0 {
		t.Fatalf("Add: %d %v %v", i, added, err)
	}
	if j, added, _ := k.Add(pw); j != 0 || added {
		t.Fatalf("same password twice must be kept once: %d %v", j, added)
	}
	if j, _, _ := k.Add(pw2); j != 1 || k.Len() != 2 {
		t.Fatalf("second password: %d len %d", j, k.Len())
	}
	if bytes.Contains(k.mem, []byte(pw)) || bytes.Contains(k.mem, []byte(pw2)) || bytes.Contains(k.mem, []byte("correct-horse")) {
		t.Fatal("a password is readable in the arena while sealed")
	}
	var got string
	if err := k.Use(0, func(p string) error { got = string([]byte(p)); return nil }); err != nil || got != pw {
		t.Fatalf("Use: %q %v", got, err)
	}
	if bytes.Contains(k.mem, []byte("correct-horse")) {
		t.Fatal("scratch slot not zeroed after Use")
	}
	if c, err := k.Copy(1); err != nil || c != pw2 {
		t.Fatalf("Copy: %q %v", c, err)
	}
	if !k.Contains(pw2) || k.Contains("κάτι-άλλο-εντελώς-διαφορετικό") {
		t.Fatal("Contains")
	}
	// NFC: the same password typed with a combining accent is the same password
	k.Add("καλημέρα-κωδικός-ά-12345")
	if !k.Contains("καλημέρα-κωδικός-α\u0301-12345") {
		t.Fatal("NFC")
	}
	if err := k.Use(5, func(string) error { return nil }); err == nil {
		t.Fatal("index out of range must fail")
	}
	for n := 0; k.Len() < MaxSessionPasswords; n++ {
		if _, _, err := k.Add(pw + string(rune('a'+n))); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := k.Add("ένας-ακόμα-κωδικός-πάνω-από-όριο"); !errors.Is(err, ErrKeyringFull) {
		t.Fatalf("9th password: %v", err)
	}
	if _, _, err := (&Keyring{}).addLong(); !errors.Is(err, ErrPasswordLong) {
		t.Fatalf("long: %v", err)
	}
}

// addLong checks the length limit on a fresh keyring (helper for the test above).
func (*Keyring) addLong() (int, bool, error) {
	k, err := NewKeyring()
	if err != nil {
		return 0, false, err
	}
	defer k.Wipe()
	return k.Add(string(bytes.Repeat([]byte("x"), pwSlotLen)))
}

func TestKeyringWipeZeroes(t *testing.T) {
	k, err := NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	k.Add(pw)
	k.putKey(normalize(pw), []byte("salt-salt-salt-salt"), 8, 1, 1, bytes.Repeat([]byte{7}, 32))
	if k.CachedKeys() != 1 {
		t.Fatal("key not cached")
	}
	mem := k.mem
	k.Wipe()
	for _, b := range mem {
		if b != 0 {
			t.Fatal("arena not zeroed by Wipe")
		}
	}
	if k.Len() != 0 || k.CachedKeys() != 0 || !k.Closed() {
		t.Fatal("state after Wipe")
	}
	if err := k.Use(0, func(string) error { return nil }); !errors.Is(err, ErrKeyringClosed) {
		t.Fatalf("Use after Wipe: %v", err)
	}
	if _, _, err := k.Add(pw); !errors.Is(err, ErrKeyringClosed) {
		t.Fatalf("Add after Wipe: %v", err)
	}
	k.Wipe() // twice is fine
}

func TestKeyringWipeWaitsForUse(t *testing.T) {
	k, _ := NewKeyring()
	k.Add(pw)
	inside, release := make(chan struct{}), make(chan struct{})
	var saw string
	go k.Use(0, func(p string) error {
		close(inside)
		<-release
		saw = string([]byte(p)) // still valid: Wipe waits for us
		return nil
	})
	<-inside
	wiped := make(chan struct{})
	go func() { k.Wipe(); close(wiped) }()
	close(release)
	<-wiped
	if saw != pw {
		t.Fatalf("password changed under a running Use: %q", saw)
	}
}

func countArgon(t *testing.T) *atomic.Int32 {
	var n atomic.Int32
	argonHook = func() { n.Add(1) }
	t.Cleanup(func() { argonHook = nil })
	return &n
}

func newArchive(t *testing.T, dir, name, password string) string {
	t.Helper()
	src := filepath.Join(dir, name+".txt")
	os.WriteFile(src, []byte("περιεχόμενο του "+name), 0o600)
	out := filepath.Join(dir, name+".zzip")
	os.Remove(out)
	if _, err := Create(context.Background(), out, []string{src}, password, fast, nil); err != nil {
		t.Fatal(err)
	}
	os.Remove(src)
	return out
}

func TestSessionKeyCache(t *testing.T) {
	dir := t.TempDir()
	a := newArchive(t, dir, "a", pw)
	b := newArchive(t, dir, "b", pw) // same password, other archive: other salt
	k, _ := NewKeyring()
	defer k.Wipe()
	k.Add(pw)
	SetSessionKeyring(k)
	defer ClearSessionKeyring(k)
	n := countArgon(t)

	if SessionKnowsArchive(a) {
		t.Fatal("nothing opened yet")
	}
	if err := CheckPassword(a, pw); err != nil {
		t.Fatal(err)
	}
	if err := CheckPassword(b, pw); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 2 || k.CachedKeys() != 2 {
		t.Fatalf("two archives with the same password need two keys: argon %d cached %d", n.Load(), k.CachedKeys())
	}
	if !SessionKnowsArchive(a) || !SessionKnowsArchive(b) {
		t.Fatal("SessionKnowsArchive after opening")
	}
	if _, err := List(a, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := List(b, pw); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 2 {
		t.Fatalf("re-opening must use the cache: argon %d", n.Load())
	}
	// a wrong password is never served from the cache, and is not cached
	if err := CheckPassword(a, pw2); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if k.CachedKeys() != 2 {
		t.Fatal("a password outside the session was cached")
	}
	// the same archive after a password change: new salt -> miss -> derived again
	k.Add(pw2)
	before := n.Load()
	a2 := newArchive(t, dir, "a", pw2)
	if a2 != a {
		t.Fatal("same path expected")
	}
	if err := CheckPassword(a, pw); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password after change: %v", err)
	}
	if err := CheckPassword(a, pw2); err != nil {
		t.Fatal(err)
	}
	// writing it cached the new key already (pw2 is in the session); the old password
	// was tried with a real derivation
	if got := n.Load() - before; got != 2 {
		t.Fatalf("after password change: %d derivations, want 2 (create + wrong old password)", got)
	}
	// after the session: no cache at all
	ClearSessionKeyring(k)
	before = n.Load()
	CheckPassword(a, pw2)
	if n.Load() != before+1 {
		t.Fatal("cache used after the session ended")
	}
	if SessionKnowsArchive(a) {
		t.Fatal("SessionKnowsArchive without a session")
	}
}

func TestSessionKeyCacheDeniable(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "x.txt")
	os.WriteFile(src, []byte("x"), 0o600)
	out := filepath.Join(dir, "d.zzip")
	p := fast
	p.Deniable = true
	k, _ := NewKeyring()
	defer k.Wipe()
	k.Add(pw)
	SetSessionKeyring(k)
	defer ClearSessionKeyring(k)
	if _, err := Create(context.Background(), out, []string{src}, pw, p, nil); err != nil {
		t.Fatal(err)
	}
	n := countArgon(t)
	if _, err := List(out, pw); err != nil {
		t.Fatal(err)
	}
	first := n.Load()
	if _, err := List(out, pw); err != nil {
		t.Fatal(err)
	}
	if n.Load() != first {
		t.Fatalf("deniable re-open derived again: %d -> %d", first, n.Load())
	}
}

// Sec23 #3: a crafted archive with the weakest settings readHeader accepts is never
// tried with a session password and no key for it is cached.
func TestSessionWeakKDFRefused(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("x"), 0o600)
	arc := filepath.Join(dir, "evil.zzip")
	weak := testKDFFloor // below SessionKDFFloor, but readable (above the test KDF floor)
	if _, err := Create(context.Background(), arc, []string{src}, pw, weak, nil); err != nil {
		t.Fatal(err)
	}
	k, _ := NewKeyring()
	defer k.Wipe()
	k.Add(pw)
	SetSessionKeyring(k)
	defer ClearSessionKeyring(k)
	n := countArgon(t)
	err := k.Use(0, func(p string) error { return CheckSessionPassword(arc, p) })
	if !errors.Is(err, ErrWeakKDF) || n.Load() != 0 {
		t.Fatalf("weak archive: err %v, %d derivations", err, n.Load())
	}
	// even opened with the typed (= session) password, its key is not cached
	if err := CheckPassword(arc, pw); err != nil {
		t.Fatal(err)
	}
	if k.CachedKeys() != 0 || SessionKnowsArchive(arc) {
		t.Fatal("a key for weak settings was cached")
	}
	if ArchiveKDFOK(newArchive(t, dir, "ok", pw)) != nil {
		t.Fatal("normal archive refused")
	}
	if !SessionKDFOK(MaxParams) {
		t.Fatal("Zzip's own settings must always pass the real floor")
	}
	real := Params{MemKiB: 256 * 1024, Time: 2, Threads: 1}
	if !SessionKDFOK(MaxParams) || real.MemKiB > MaxParams.MemKiB || real.Time > MaxParams.Time {
		t.Fatal("floor above MaxParams")
	}
}
