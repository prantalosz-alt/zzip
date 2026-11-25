//go:build !windows

package core

import "os"

func makePrivate(dir string) { os.Chmod(dir, 0o700) }

func MakePrivate(dir string) { makePrivate(dir) }

func mkdirTempPrivate(dir, prefix string) (string, error) { return os.MkdirTemp(dir, prefix) }
