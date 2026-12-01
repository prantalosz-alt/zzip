package main

// Locked Chrome: a separate Chrome profile (passwords, history, cookies, bookmarks)
// that lives encrypted in profile.zzip. Unlocking extracts it to a private folder and
// starts Chrome on it; when Chrome closes, Zzip encrypts it again and wipes the copy.
//
// The profile is encrypted to the vault's own key and SIGNED with it, so a profile
// planted by someone else is refused. The key stays in memory only while Chrome is open.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"

	"chazip/core"
)

type vaultState int

const (
	vaultNotSetup vaultState = iota
	vaultLocked
	vaultOpen // decrypted profile on disk (Chrome running, or left over after a crash)
)

type chromeVault struct{ dir string }

func (v chromeVault) archive() string { return filepath.Join(v.dir, "profile.zzip") }
func (v chromeVault) keyFile() string { return filepath.Join(v.dir, "key.zzid") }
func (v chromeVault) live() string    { return filepath.Join(v.dir, "live") }

// work: the protected folder for every other plaintext step (unpacking, the migration
// copy, verification, export). The encrypted profile.zzip is never put under EFS (a
// lost EFS certificate would make it unreadable), only these temporary folders.
func (v chromeVault) work() string { return filepath.Join(v.dir, "work") }

// chromeProtectDir makes a plaintext folder private to this Windows user, never indexed
// and EFS-encrypted where Windows has EFS (set on Windows; nothing elsewhere).
var chromeProtectDir = func(dir string) { os.Chmod(dir, 0o700) }

// workDir creates (and protects) one temporary folder under work/, wiping any leftover.
func (v chromeVault) workDir(name string) (string, error) {
	if err := os.MkdirAll(v.work(), 0o700); err != nil {
		return "", err
	}
	chromeProtectDir(v.work())
	d := filepath.Join(v.work(), name)
	wipeTree(d)
	return d, nil
}

// protectLive applies the protection to the live profile folder (on every unlock).
func (v chromeVault) protectLive() {
	if isDir(v.live()) {
		chromeProtectDir(v.live())
	}
}

// leftovers: plaintext a crash may have left besides live/ (partial unpack, migration
// copy, verification…), in today's and in older (2.2) places.
func (v chromeVault) leftovers() []string {
	var out []string
	for _, d := range []string{v.work(), filepath.Join(v.dir, ".unpack"), filepath.Join(v.dir, ".migrate"),
		filepath.Join(v.dir, ".verify"), filepath.Join(v.dir, ".export")} {
		if st, err := os.Lstat(d); err == nil && st.IsDir() && !linkOrJunction(st.Mode()) {
			out = append(out, d)
		}
	}
	return out
}

// wipeLeftovers shreds those leftovers (never live/: that needs the user's decision).
func (v chromeVault) wipeLeftovers() {
	for _, d := range v.leftovers() {
		wipeTree(d)
	}
}

// discardLive shreds an unlocked profile left by a crash, WITHOUT the password: what
// changed since the last lock is lost, the encrypted profile.zzip stays as it was.
func (v chromeVault) discardLive() error {
	st, err := os.Lstat(v.live())
	if err != nil {
		return err
	}
	if !st.IsDir() || linkOrJunction(st.Mode()) {
		os.Remove(v.live()) // a link: remove the link itself, never what it points to
		return nil
	}
	wipeTree(v.live())
	v.wipeLeftovers()
	if isDir(v.live()) {
		return errors.New(T("κάποια αρχεία του ξεκλείδωτου προφίλ δεν σβήστηκαν (ανοιχτά από άλλο πρόγραμμα;)"))
	}
	return nil
}

func (v chromeVault) state() vaultState {
	if _, err := os.Stat(v.keyFile()); err != nil {
		return vaultNotSetup
	}
	if isDir(v.live()) {
		return vaultOpen
	}
	return vaultLocked
}

// setup creates the vault key, protected by password.
func (v chromeVault) setup(password string) (*core.Identity, error) {
	if err := core.CheckNewPassword(password); err != nil { // length AND strength, as every create path
		return nil, err
	}
	if err := os.MkdirAll(v.dir, 0o700); err != nil {
		return nil, err
	}
	id, err := core.NewIdentity("Zzip Chrome")
	if err != nil {
		return nil, err
	}
	if err := id.Save(v.keyFile(), password); err != nil {
		return nil, err
	}
	return id, nil
}

// key decrypts the vault key (needs the password).
func (v chromeVault) key(password string) (*core.Identity, error) {
	return core.LoadIdentity(v.keyFile(), password)
}

// unlock decrypts the profile into live/ and returns the vault key for re-locking.
func (v chromeVault) unlock(password string) (*core.Identity, error) {
	id, err := v.key(password)
	if err != nil {
		return nil, err
	}
	if isDir(v.live()) {
		v.protectLive()
		return id, nil // already open (e.g. after a crash): just use it
	}
	if _, err := os.Stat(v.archive()); os.IsNotExist(err) {
		if err := os.MkdirAll(v.live(), 0o700); err != nil { // first use: empty profile
			return nil, err
		}
		v.protectLive()
		return id, nil
	}
	tmp, err := v.workDir("unpack")
	if err != nil {
		return nil, err
	}
	if err := v.extractTo(id, tmp); err != nil {
		wipeTree(tmp)
		return nil, err
	}
	defer wipeTree(tmp)
	if err := os.Rename(filepath.Join(tmp, "live"), v.live()); err != nil {
		return nil, err
	}
	v.protectLive()
	return id, nil
}

// extractTo checks that profile.zzip is signed with the vault key and decrypts it into
// dest (a new folder; the profile is then dest\live).
func (v chromeVault) extractTo(id *core.Identity, dest string) error {
	info, err := core.Inspect(v.archive())
	if err != nil {
		return err
	}
	if !bytes.Equal(info.Signer, id.SignPublic()) {
		return errors.New(T("Το αποθηκευμένο προφίλ Chrome δεν υπογράφηκε από το δικό σου κλειδί: ίσως το αντικατέστησε κάποιος. Δεν το άνοιξα."))
	}
	core.SetExtraIdentity("chrome", id)
	defer core.SetExtraIdentity("chrome", nil)
	wipeTree(dest) // a leftover of an interrupted run (plaintext): overwrite, never just delete
	return core.Extract(context.Background(), v.archive(), core.SignerKey(id.SignPublic()), dest, nil)
}

// cache and component folders Chrome rebuilds by itself: not worth encrypting
var chromeSkip = map[string]bool{
	"cache": true, "code cache": true, "gpucache": true, "dawncache": true, "dawngraphitecache": true,
	"dawnwebgpucache": true, "grshadercache": true, "graphitedawncache": true, "shadercache": true,
	"cachestorage": true, "scriptcache": true, "crashpad": true, "browsermetrics": true,
	"component_crx_cache": true, "optimization_guide_model_store": true, "ondeviceheadsuggestmodel": true,
	"screen_ai": true, "widevinecdm": true, "soda": true, "sodalanguagepacks": true, "optimizationhints": true,
	"safe browsing": true, "segmentation_platform": true,
}

func chromeExclude(name string, isDir bool) bool {
	base := strings.ToLower(path.Base(name))
	if isDir {
		return chromeSkip[base]
	}
	// lock/temporary files of a running browser
	return base == "lockfile" || base == "singletonlock" || base == "singletoncookie" || base == "singletonsocket" ||
		strings.HasSuffix(base, "-journal") || strings.HasSuffix(base, ".tmp")
}

// lock encrypts and signs live/ into profile.zzip (atomically), then wipes live/.
func (v chromeVault) lock(ctx context.Context, id *core.Identity, prog core.Progress) error {
	if !isDir(v.live()) {
		return nil
	}
	if _, err := core.CreateSharedOpt(ctx, v.archive(), []string{v.live()}, [][]byte{id.Public()}, id, prog,
		core.Options{Fast: true, Exclude: chromeExclude}); err != nil {
		return err
	}
	wipeTree(v.live())
	return nil
}

// wipeTree overwrites and deletes every file under dir, then the folders.
func wipeTree(dir string) {
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			core.WipeAndRemove(p)
		}
		return nil
	})
	os.RemoveAll(dir)
}

// chromeShredConfirm: the second question before the unlocked leftover of a browser
// is shredded (its default answer is No).
func chromeShredConfirm(name string) string {
	return Tf("Σίγουρα να σβηστεί ΟΡΙΣΤΙΚΑ το ξεκλείδωτο υπόλοιπο του %s;\n\nΌ,τι άλλαξε από το τελευταίο κλείδωμα (νέο ιστορικό, κωδικοί, συνδέσεις) χάνεται και δεν επανέρχεται. Για να το κρατήσεις, πάτα «Όχι» και διάλεξε «Κλείδωμα ξανά».", name)
}
