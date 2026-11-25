//go:build !windows

package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func lfClassify(_ string, d fs.DirEntry) lfClass {
	if d.Type()&(fs.ModeSymlink|fs.ModeIrregular|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 {
		return lfLink
	}
	return lfPlain
}

// lfOpenRead: no share modes outside Windows (tests use LockOptions.InUse).
func lfOpenRead(p string) (*os.File, error) { return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0) }

func lfSharing(err error) bool { return errors.Is(err, syscall.EBUSY) }

func lfBackground() func() { return func() {} }

func lfHideBox(string) {}

func lfUnhide(string) {}

// LFChanges polls outside Windows.
type LFChanges struct{}

// NewLFChanges: polling only.
func NewLFChanges(string) (*LFChanges, error) { return &LFChanges{}, nil }

// Wait sleeps d.
func (c *LFChanges) Wait(d time.Duration) bool { time.Sleep(d); return false }

// Close does nothing.
func (c *LFChanges) Close() {}

func lfOpenNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// lfIdentity: device, inode and the path the kernel resolves for the open file.
func lfIdentity(f *os.File) (vol, id uint64, final string, err error) {
	st, err := f.Stat()
	if err != nil {
		return 0, 0, "", err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() {
		return 0, 0, "", errors.New("δεν είναι κανονικό αρχείο")
	}
	final, err = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		final, err = filepath.EvalSymlinks(f.Name())
	}
	return uint64(s.Dev), uint64(s.Ino), final, err
}

// scrubCreate makes an empty scrub dummy; release removes it. (No delete-on-close here:
// dummies of a killed process are removed by CleanScrubDummies.)
func scrubCreate(p string) (release func(), err error) {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	return func() { os.Remove(p) }, nil
}

// lfSyncDir makes a folder's entries (a rename into it) durable.
func lfSyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func lfMakeBoxPrivate(box string) error { return os.Chmod(box, 0o700) }

// lfOthersCanRead: group or others may list or read dir.
func lfOthersCanRead(dir string) bool {
	st, err := os.Stat(dir)
	return err == nil && st.Mode().Perm()&0o055 != 0
}

// lfForeignOwner: dir belongs to another user (root counts as trusted).
func lfForeignOwner(dir string) bool {
	st, err := os.Stat(dir)
	if err != nil {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) != os.Getuid() && s.Uid != 0
}
