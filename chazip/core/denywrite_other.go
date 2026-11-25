//go:build !windows

package core

import "os"

func openDenyWrite(path string) (*os.File, error) { return os.Open(path) }
