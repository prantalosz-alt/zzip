//go:build !windows && !unix

package core

// runDir: no safe relative file access here, so the helpers never run.
type runDir struct{ lastLen int }

func hardenHelper() {}

func openRunDirHandle(string) (*runDir, error)   { return nil, errRunFileUnsafe }
func (r *runDir) writeFile(string, []byte) error { return errRunFileUnsafe }
func (r *runDir) exists(string) bool             { return false }
func (r *runDir) Close()                         {}
