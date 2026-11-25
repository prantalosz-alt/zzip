//go:build !windows

package core

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// The trace categories exist only on Windows: elsewhere there is nothing to scan
// unless tests set traceRoots.
func defaultTraceRoots() map[string][]string { return map[string][]string{} }

func defaultTraceProtected() []string { return []string{} }

func defaultTraceGuard() []string { return []string{} }

func fileInUse(string) bool { return false }

func isReparse(fs.FileInfo) bool { return false }

func realPath(p string) (string, error) { return filepath.EvalSymlinks(p) }

// handlePath is where the open file really is.
func handlePath(f *os.File) (string, error) {
	if p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd())); err == nil {
		return p, nil
	}
	return realPath(f.Name())
}

func scanRegistry(string) []string { return nil }

func cleanRegistry(string) (int, []string) { return 0, nil }

func clearClipboard() bool { return false }

func pagefileNote() string {
	return "Μόνο στα Windows."
}

func categoryNote(string) string { return "" }

func preCleanTrace(string) {}

// withFilesReleased: Windows only.
func withFilesReleased([]string, func()) error { return errWindowsOnly }

func defaultOpenPlaces() openPlaces { return openPlaces{} }

func scrubOpenRegistry(_, _ [][]byte, _ map[string]bool) int { return 0 }
