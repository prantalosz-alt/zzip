//go:build !windows && !unix

package core

import "os"

// No file identity here (fileIdentity fails): ShredTargets refuses every file.

func identifyPath(string) (id, final string, err error) {
	return "", "", errNoIdentity
}

func renameDeleteHandle(f *os.File, newPath string) error {
	f.Close()
	return errShredSwapped
}

func deleteTarget(ShredTarget) error  { return errShredSwapped }
func clearReadOnly(ShredTarget) error { return errShredSwapped }
