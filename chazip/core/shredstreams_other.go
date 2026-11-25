//go:build !windows && !linux

package core

import "os"

func shredStreams(*os.File, string) {}
