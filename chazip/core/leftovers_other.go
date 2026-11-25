//go:build !windows

package core

import "os"

// protectKey/unprotectKey: elsewhere the key file is only owner-readable (tests).
func protectKey(k []byte) ([]byte, error) { return append([]byte(nil), k...), nil }
func unprotectKey(b []byte) ([]byte, error) {
	if len(b) != 32 {
		return nil, errKeyUndecryptable
	}
	return append([]byte(nil), b...), nil
}

// createPrivateFile opens/creates a file only its owner can read.
func createPrivateFile(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err == nil {
		f.Chmod(0o600)
	}
	return f, err
}

func defaultLeftoverRoots() []string { return nil }

func defaultLeftoverPlaces() leftoverPlaces { return leftoverPlaces{} }

func isNTFS(string) bool { return false }

func defaultLeftoverProfile() string { return "" }

func isRemovablePath(string) bool { return false }

// defaultRecycleLocal: Recycle Bin paths are Windows paths; elsewhere none is looked at.
func defaultRecycleLocal(string) (string, bool) { return "", false }

func isSystemVolume(string) bool { return false }

func mftRecordSize(string) int { return 1024 }

func defaultFillerParents() []string { return nil }

// createTiny creates a new small filler file (WipeFreeSpace's MFT step).
func createTiny(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}
