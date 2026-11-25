//go:build !windows

package core

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"
)

func bkOpenSource(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func bkLockedErr(error) bool { return false }

func bkMeta(info fs.FileInfo) (uint32, int64) { return 0, 0 }

func bkApplyMeta(p string, e *BackupEntry) error {
	t := time.Unix(0, e.MTime)
	return os.Chtimes(p, t, t)
}

func bkMakeWritable(p string) {
	if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o200 == 0 {
		os.Chmod(p, info.Mode().Perm()|0o200)
	}
}

// bkRepoLock: an exclusive flock on the lock file (released by a crash). The file is
// left in place: removing it before closing would let a second holder lock a new file
// of the same name while the first still holds the old one.
func bkRepoLock(p string) (func(), error) {
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBKBusy
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}

// bkRepoLockShared: a shared flock (any number of readers; bkRepoLock waits for none).
func bkRepoLockShared(p string) (func(), error) {
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBKBusy
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}

// bkIsLink: a symlink.
func bkIsLink(_ string, info fs.FileInfo) bool { return info.Mode()&fs.ModeSymlink != 0 }

// bkRenameNoReplace: a hard link fails if target exists (then tmp goes); where the file
// system has no hard links, a check and a rename.
func bkRenameNoReplace(tmp, target string) error {
	err := os.Link(tmp, target)
	switch {
	case err == nil:
		return os.Remove(tmp)
	case errors.Is(err, fs.ErrExist):
		return errBKAppeared
	}
	if _, err := os.Lstat(target); err == nil {
		return errBKAppeared
	}
	return os.Rename(tmp, target)
}

// SealBackupKey: no DPAPI here (tests only): the key with a tag of its repo id, so the
// binding is still checked.
func SealBackupKey(repoID string, mk []byte) ([]byte, error) {
	if len(mk) == 0 || repoID == "" {
		return nil, errors.New("κενό κλειδί")
	}
	t := sha256.Sum256([]byte("zzip-backup-remembered-key-v1\x00" + strings.ToLower(repoID)))
	return append(t[:16:16], mk...), nil
}

// OpenBackupKey opens what SealBackupKey sealed for repoID.
func OpenBackupKey(repoID string, blob []byte) ([]byte, error) {
	t := sha256.Sum256([]byte("zzip-backup-remembered-key-v1\x00" + strings.ToLower(repoID)))
	if len(blob) <= 16 || subtle.ConstantTimeCompare(blob[:16], t[:16]) != 1 {
		return nil, errors.New("το κλειδί δεν είναι αυτού του αντιγράφου")
	}
	return append([]byte(nil), blob[16:]...), nil
}

// BackupDrives: only Windows has drive letters to offer.
func BackupDrives() []BackupDrive { return nil }

// BackupDriveInfo: not on this system.
func BackupDriveInfo(root string) (BackupDrive, bool) { return BackupDrive{}, false }

// EjectBackupDrive: not on this system.
func EjectBackupDrive(string) error { return errors.New("δεν υποστηρίζεται εδώ") }

// bkDiskFull: the disk (or the user's quota on it) has no room left.
func bkDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}
