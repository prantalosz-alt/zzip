package dllsafe

import (
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// The init in dllsafe_windows.go runs right after package syscall only because syscall
// is its only import (see the package comment): any other import (even
// golang.org/x/sys/windows) lets other packages initialize, and load DLLs, first.
func TestOnlySyscallImport(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "dllsafe_windows.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if p != "syscall" && p != "unsafe" {
			t.Errorf("dllsafe_windows.go imports %q: only syscall is allowed, or the DLL search path is restricted later than other packages' init", p)
		}
	}
}
