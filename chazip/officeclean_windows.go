package main

import (
	"os"
	"path/filepath"
	"sync"

	"chazip/core"
)

// officeLeftovers collects the tags of our temporary copies (this run) and shreds what
// Office kept of them (officeclean.go).
var officeLeftovers = &officeSet{tags: map[string]bool{}}

type officeSet struct {
	mu   sync.Mutex
	tags map[string]bool
}

func (o *officeSet) add(copyPath string) {
	if t, ok := officeTag(copyPath); ok {
		o.mu.Lock()
		o.tags[t] = true
		o.mu.Unlock()
	}
}

// officeAutosaveDirs: where Word, Excel and PowerPoint keep AutoRecover / unsaved copies
// and owner files for this user.
func officeAutosaveDirs() []string {
	var out []string
	if d := os.Getenv("APPDATA"); d != "" {
		for _, p := range []string{"Word", "Excel", "PowerPoint"} {
			out = append(out, filepath.Join(d, "Microsoft", p))
		}
	}
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		out = append(out, filepath.Join(d, "Microsoft", "Office", "UnsavedFiles"))
	}
	if d := os.TempDir(); d != "" {
		out = append(out, d)
	}
	return out
}

// shred removes, for every tag collected, matching files and folders (two levels deep,
// no links followed) in the Office places. A file still open is left for the next time.
func (o *officeSet) shred() {
	o.mu.Lock()
	var tags []string
	for t := range o.tags {
		tags = append(tags, t)
	}
	o.mu.Unlock()
	if len(tags) == 0 {
		return
	}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			p := filepath.Join(dir, e.Name())
			mine := false
			for _, t := range tags {
				mine = mine || officeLeftoverMatch(e.Name(), t)
			}
			switch {
			case e.Type()&os.ModeSymlink != 0 || e.Type()&os.ModeIrregular != 0:
			case mine && e.Type().IsRegular():
				core.WipeAndRemove(p)
			case mine && e.IsDir():
				wipeDir(p) // Excel: one folder per document
			case e.IsDir() && depth < 2:
				walk(p, depth+1)
			}
		}
	}
	for _, d := range officeAutosaveDirs() {
		walk(d, 1)
	}
}
