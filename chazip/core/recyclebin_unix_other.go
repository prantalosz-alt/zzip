//go:build !windows && !linux

package core

// renameNoReplace moves from to to, refusing an existing target.
func renameNoReplace(from, to string) error { return renameCheckFirst(from, to) }
