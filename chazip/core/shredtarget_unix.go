//go:build unix

package core

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// statID is the identity fileIdentity gives an open file (device + inode).
func statID(st *unix.Stat_t) string {
	return fmt.Sprintf("%x:%x", uint64(st.Dev), uint64(st.Ino))
}

// identifyPath: the device + inode of path itself (a link as itself) and its real path
// (its folder with every link resolved, plus its name). The two are read apart, so the
// real path is looked at again: a folder swapped between the two reads gives an
// identity that does not match the real path, and the file is refused.
func identifyPath(path string) (id, final string, err error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return "", "", &fs.PathError{Op: "lstat", Path: path, Err: err}
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", "", err
	}
	final = filepath.Join(dir, filepath.Base(path))
	var again unix.Stat_t
	if err := unix.Lstat(final, &again); err != nil || statID(&again) != statID(&st) {
		return "", "", errShredSwapped
	}
	return statID(&st), final, nil
}

// openHolder opens the folder that holds path and checks, relative to that open folder and
// without following a link, that its name there is the file with identity id. What is
// then done through the folder (renameat, unlinkat) can only reach that folder: a link
// swapped above it after the check changes nothing elsewhere.
func openHolder(path, id string) (dfd int, name string, err error) {
	dfd, err = unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", &fs.PathError{Op: "open", Path: filepath.Dir(path), Err: err}
	}
	name = filepath.Base(path)
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		unix.Close(dfd)
		return -1, "", &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if statID(&st) != id {
		unix.Close(dfd)
		return -1, "", errShredSwapped
	}
	return dfd, name, nil
}

// renameDeleteHandle renames the open file to the name of newPath (never onto an
// existing file: a random short name could collide) and deletes it, both relative to
// its folder checked to hold exactly this file, never by path.
func renameDeleteHandle(f *os.File, newPath string) error {
	var fst unix.Stat_t
	err := unix.Fstat(int(f.Fd()), &fst)
	path := f.Name()
	f.Close()
	if err != nil {
		return err
	}
	id := statID(&fst)
	dfd, name, err := openHolder(path, id)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	tmp := filepath.Base(newPath)
	if unix.Fstatat(dfd, tmp, &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT && unix.Renameat(dfd, name, dfd, tmp) == nil {
		name = tmp
	}
	if err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || statID(&st) != id {
		return errShredSwapped // replaced in that folder meanwhile: left alone
	}
	return unix.Unlinkat(dfd, name, 0)
}

// deleteTarget deletes the recorded name (a link as itself), relative to its folder
// checked to hold exactly the recorded file.
func deleteTarget(t ShredTarget) error {
	if !t.parentsOK() {
		return errShredSwapped
	}
	dfd, name, err := openHolder(t.Path, t.ID)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	return unix.Unlinkat(dfd, name, 0)
}

// clearReadOnly gives the owner write access to the recorded file, through a
// descriptor checked to be that file (never by path).
func clearReadOnly(t ShredTarget) error {
	dfd, name, err := openHolder(t.Path, t.ID)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || statID(&st) != t.ID || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errShredSwapped
	}
	return unix.Fchmod(fd, 0o600)
}
