// Command uicheck flags the flicker/oscillation bug class of 2.6.0 and 2.6.1: a layout
// call made, directly or through other functions, from a SizeChanged handler without a
// reentrancy guard anywhere on the way.
//
//	go run ./tools/uicheck .            # one or more package directories
//	go run ./tools/uicheck -warn ui_windows.go:relayout .
//
// Everything a size handler writes (SetLayout, SetMinMaxSizePixels, SetBounds,
// RequestLayout) asks the window for another layout, which changes sizes again and
// calls the handler straight back. Without a guard — and a decision taken with a dead
// band, which this tool cannot see — that is either the endless relayout that flickers
// or, for SetLayout on a live container, the stack overflow of 2.6.0.
//
// It is deliberately a plain AST walker over go/parser (golang.org/x/tools is not
// vendored in this tree, so a go/analysis pass would add a dependency a release build
// cannot resolve offline). It therefore resolves calls by name only and over-reports
// rather than under-reports: silence a site that is known to be safe with a comment
//
//	foo.RequestLayout() //uicheck:ok guarded by x.laying, written only when it changed
//
// on the call's line or the line above it.
//
// A function counts as a guard when it latches a boolean of its own: it assigns some
// `x = true` (or `x.y = true`) and, somewhere in the same function, tests that same
// name in an `if`. Everything it calls is then considered guarded too.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// the calls that ask the window for a new layout
var sinks = map[string]bool{
	"SetLayout":           true,
	"SetMinMaxSizePixels": true,
	"SetBounds":           true,
	"SetBoundsPixels":     true,
	"RequestLayout":       true,
}

// the size signals a handler can hang off
const sizeSignal = "SizeChanged"
const sizeField = "OnSizeChanged"

// node is one function body: a declaration or a literal.
type node struct {
	key     string // "name" for a declaration, "file:line" for a literal
	name    string // what to show
	file    string
	line    int
	body    *ast.BlockStmt
	guard   bool     // latches a boolean of its own
	calls   []string // the names of the functions it calls or passes on
	lits    []string // the keys of the function literals written inside it
	sinks   []sink
	visited bool
}

type sink struct {
	call string
	pos  token.Position
}

type prog struct {
	fset   *token.FileSet
	nodes  map[string]*node    // key -> body
	byName map[string][]string // function name -> keys of the declarations with it
	ok     map[string]bool     // "file:line" silenced by //uicheck:ok
	roots  []string            // keys of the size handlers
}

func main() {
	warn := flag.String("warn", "", "comma-separated list of sites to report without failing: file.go or file.go:funcname")
	flag.Parse()
	dirs := flag.Args()
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	var found []finding
	// one directory at a time: calls are resolved by name, and names mean different
	// functions in different packages
	for _, d := range dirs {
		p := &prog{fset: token.NewFileSet(), nodes: map[string]*node{}, byName: map[string][]string{}, ok: map[string]bool{}}
		if err := p.load(d); err != nil {
			fmt.Fprintln(os.Stderr, "uicheck:", err)
			os.Exit(2)
		}
		found = append(found, p.report(strings.Split(*warn, ","))...)
	}
	hard := 0
	for _, f := range found {
		fmt.Println(f.text)
		if !f.warn {
			hard++
		}
	}
	if hard > 0 {
		fmt.Fprintf(os.Stderr, "uicheck: %d layout call(s) reachable from a size handler without a reentrancy guard\n", hard)
		os.Exit(1)
	}
	if len(found) > 0 {
		fmt.Printf("uicheck: %d known site(s) above are allowed for now (-warn)\n", len(found))
	}
}

// load parses every .go file of one directory (its tests too: they are cheap, and a
// handler written in a test is a handler) and collects the bodies.
func (p *prog) load(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") {
			names = append(names, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(names)
	for _, n := range names {
		f, err := parser.ParseFile(p.fset, n, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		p.collectOK(f)
		for _, d := range f.Decls {
			fd, isFunc := d.(*ast.FuncDecl)
			if !isFunc || fd.Body == nil {
				continue
			}
			p.add(fd.Name.Name, fd.Name.Name, fd.Body)
		}
	}
	return nil
}

// collectOK notes the lines a //uicheck:ok comment silences: its own line and the next.
func (p *prog) collectOK(f *ast.File) {
	for _, g := range f.Comments {
		for _, c := range g.List {
			if !strings.Contains(c.Text, "uicheck:ok") {
				continue
			}
			pos := p.fset.Position(c.Pos())
			p.ok[fmt.Sprintf("%s:%d", pos.Filename, pos.Line)] = true
			p.ok[fmt.Sprintf("%s:%d", pos.Filename, pos.Line+1)] = true
		}
	}
}

func (p *prog) add(key, name string, body *ast.BlockStmt) *node {
	pos := p.fset.Position(body.Pos())
	if key == name { // a declaration: several files may hold the same method name
		key = fmt.Sprintf("%s#%s:%d", name, pos.Filename, pos.Line)
		p.byName[name] = append(p.byName[name], key)
	}
	n := &node{key: key, name: name, file: pos.Filename, line: pos.Line, body: body}
	p.nodes[key] = n
	p.walk(n)
	return n
}

// walk reads one body: its guard, the layout calls in it, what it calls, the function
// literals written inside it, and the size handlers it attaches.
func (p *prog) walk(n *node) {
	assigned := map[string]bool{} // x = true
	tested := map[string]bool{}   // if … x …
	var lits []*ast.FuncLit
	ast.Inspect(n.body, func(x ast.Node) bool {
		switch v := x.(type) {
		case *ast.FuncLit:
			if v.Body != n.body {
				lits = append(lits, v)
				return false // its own node
			}
		case *ast.AssignStmt:
			for i, lhs := range v.Lhs {
				if i < len(v.Rhs) && isTrue(v.Rhs[i]) {
					if s := exprName(lhs); s != "" {
						assigned[s] = true
					}
				}
			}
		case *ast.IfStmt:
			ast.Inspect(v.Cond, func(c ast.Node) bool {
				if s := exprName(c); s != "" {
					tested[s] = true
				}
				return true
			})
		case *ast.CallExpr:
			name := calleeName(v.Fun)
			if sinks[name] {
				n.sinks = append(n.sinks, sink{name, p.fset.Position(v.Pos())})
			}
			if name != "" {
				n.calls = append(n.calls, name)
			}
			// a function passed on as a value: Attach(f), safely(f), go f()
			for _, a := range v.Args {
				if s := calleeName(a); s != "" {
					n.calls = append(n.calls, s)
				}
			}
			// X.SizeChanged().Attach(handler)
			if name == "Attach" && len(v.Args) == 1 && isSizeSignal(v.Fun) {
				p.rootFrom(v.Args[0], n)
			}
		case *ast.KeyValueExpr:
			if id, isID := v.Key.(*ast.Ident); isID && id.Name == sizeField {
				p.rootFrom(v.Value, n)
			}
		}
		return true
	})
	for _, l := range lits {
		pos := p.fset.Position(l.Pos())
		key := fmt.Sprintf("func@%s:%d", pos.Filename, pos.Line)
		n.lits = append(n.lits, key)
		if p.nodes[key] == nil {
			p.add(key, n.name+" (func literal)", l.Body)
		}
	}
	for s := range assigned {
		if tested[s] {
			n.guard = true
		}
	}
}

// rootFrom marks what a size signal was given as a handler: a literal written on the
// spot, or every declaration with that name.
func (p *prog) rootFrom(e ast.Node, in *node) {
	if l, isLit := e.(*ast.FuncLit); isLit {
		pos := p.fset.Position(l.Pos())
		p.roots = append(p.roots, fmt.Sprintf("func@%s:%d", pos.Filename, pos.Line))
		return
	}
	if s := calleeName(e); s != "" {
		p.roots = append(p.roots, "name:"+s)
	}
	_ = in
}

type finding struct {
	text string
	warn bool
}

// report walks out from every size handler and reports the unguarded layout calls.
func (p *prog) report(warnList []string) []finding {
	seen := map[string]bool{}
	var out []finding
	var queue []string
	for _, r := range p.roots {
		queue = append(queue, r)
	}
	// breadth first, dropping any path that has met a guard
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		var keys []string
		if name, isName := strings.CutPrefix(key, "name:"); isName {
			keys = p.byName[name]
		} else {
			keys = []string{key}
		}
		for _, k := range keys {
			n := p.nodes[k]
			if n == nil || n.visited {
				continue
			}
			n.visited = true
			if n.guard {
				continue // guarded: this path is safe, and so is everything under it
			}
			for _, s := range n.sinks {
				site := fmt.Sprintf("%s:%d", s.pos.Filename, s.pos.Line)
				if p.ok[site] || seen[site] {
					continue
				}
				seen[site] = true
				base := filepath.Base(s.pos.Filename)
				out = append(out, finding{
					text: fmt.Sprintf("%s:%d:%d: %s called from a SizeChanged handler (%s) with no reentrancy guard on the way",
						s.pos.Filename, s.pos.Line, s.pos.Column, s.call, n.name),
					warn: allowed(warnList, base, n.name),
				})
			}
			for _, c := range n.calls {
				queue = append(queue, "name:"+c)
			}
			queue = append(queue, n.lits...)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].text < out[j].text })
	return out
}

func allowed(list []string, file, fn string) bool {
	for _, e := range list {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		f, name, hasName := strings.Cut(e, ":")
		if f != file {
			continue
		}
		if !hasName || name == fn || strings.HasPrefix(fn, name+" ") {
			return true
		}
	}
	return false
}

func isTrue(e ast.Expr) bool {
	id, isID := e.(*ast.Ident)
	return isID && id.Name == "true"
}

// exprName: "x" or "x.y" for an identifier or a selector of identifiers, else "".
func exprName(e ast.Node) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if base := exprName(v.X); base != "" {
			return base + "." + v.Sel.Name
		}
	}
	return ""
}

// calleeName: the bare name of what is called or passed on (the method name for a
// selector), "" for anything else.
func calleeName(e ast.Node) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return v.Sel.Name
	case *ast.IndexExpr: // a generic instantiation
		return calleeName(v.X)
	}
	return ""
}

// isSizeSignal: the Attach is on something.SizeChanged().
func isSizeSignal(fun ast.Node) bool {
	sel, isSel := fun.(*ast.SelectorExpr)
	if !isSel {
		return false
	}
	call, isCall := sel.X.(*ast.CallExpr)
	if !isCall {
		return false
	}
	return calleeName(call.Fun) == sizeSignal
}
