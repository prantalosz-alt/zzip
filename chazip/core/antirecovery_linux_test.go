package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestShredFileExDetails(t *testing.T) {
	dir := t.TempDir()
	// times are neutralised before the rename
	p := filepath.Join(dir, "t")
	os.WriteFile(p, []byte("x"), 0o600)
	f, _ := os.OpenFile(p, os.O_RDWR, 0)
	neutralTimes(f)
	f.Close()
	if st, _ := os.Stat(p); st.ModTime().Year() != 2000 {
		t.Fatal(st.ModTime())
	}
	// hard links: reported, data kept
	q := filepath.Join(dir, "q")
	os.WriteFile(q, bytes.Repeat([]byte("Q"), 9000), 0o600)
	if os.Link(q, filepath.Join(dir, "q2")) == nil {
		i, err := ShredFileEx(q)
		if err != nil || i.Overwritten || i.Reason != reasonHardLinks {
			t.Fatal(i, err)
		}
	}
	// extended attributes (named streams on ntfs-3g) are overwritten and removed
	x := filepath.Join(dir, "x")
	os.WriteFile(x, []byte("data"), 0o600)
	if err := unix.Setxattr(x, "user.zzads", bytes.Repeat([]byte("ADS"), 1000), 0); err != nil {
		t.Skip("no user xattrs here:", err)
	}
	xf, _ := openExclusive(x)
	shredStreams(xf, x)
	buf := make([]byte, 64)
	if n, _ := unix.Flistxattr(int(xf.Fd()), buf); n > 0 && strings.Contains(string(buf[:n]), "zzads") {
		t.Fatal("xattr kept")
	}
	xf.Close()
	// the whole allocation is covered
	pre := filepath.Join(dir, "pre")
	pf, _ := os.Create(pre)
	pf.Write([]byte("abc"))
	if syscall.Fallocate(int(pf.Fd()), 1, 0, 1<<20) == nil { // KEEP_SIZE: allocated beyond EOF
		st, _ := pf.Stat()
		if allocSize(pf, st) < 1<<20 {
			t.Fatal("allocation not seen", allocSize(pf, st))
		}
	}
	pf.Close()
}
