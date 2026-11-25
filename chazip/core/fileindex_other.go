//go:build !windows

package core

import "os"

func isReparsePoint(os.FileInfo) bool { return false }
func isSystemDir(os.FileInfo) bool    { return false }
