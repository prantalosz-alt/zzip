package core

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// openPlaces are where Windows and Office remember files opened for editing.
type openPlaces struct {
	recent    string   // %APPDATA%\Microsoft\Windows\Recent (*.lnk)
	jump      []string // Recent\AutomaticDestinations, Recent\CustomDestinations
	backstage []string // Office BackstageInAppNavCache folders
	notepad   []string // Notepad TabState folders (none while Notepad runs)
}

var openPlacesFn = defaultOpenPlaces // tests replace it

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return b
}

// lowerASCII lowers A-Z bytes (enough to match ASCII paths case-insensitively, in UTF-8
// and in UTF-16LE alike).
func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// openNeedles: what a record pointing into root contains: the path itself (UTF-16 and
// UTF-8), and, when the folder's name is Zzip's own (".zzip-open"), "\.zzip-open\".
func openNeedles(root string) (exact, lowered [][]byte) {
	exact = [][]byte{utf16le(root), []byte(root)}
	marks := []string{root}
	if b := filepath.Base(root); strings.Contains(strings.ToLower(b), "zzip") {
		marks = append(marks, `\`+b+`\`, `/`+b+`/`)
	}
	for _, m := range marks {
		lowered = append(lowered, lowerASCII(utf16le(m)), lowerASCII([]byte(m)))
	}
	return exact, lowered
}

func hasNeedle(data []byte, exact, lowered [][]byte) bool {
	for _, n := range exact {
		if bytes.Contains(data, n) {
			return true
		}
	}
	ld := lowerASCII(data)
	for _, n := range lowered {
		if bytes.Contains(ld, n) {
			return true
		}
	}
	return false
}

// ScrubOpenTraces removes the traces Windows and Office keep of files opened from
// openRoot (the private folder where Zzip unlocks files for editing): Recent shortcuts
// whose target is inside it, jump lists whose every entry is inside it (never Explorer's
// Quick Access list), Office Backstage cache files that mention it and Notepad tabs of
// files inside it (all destroyed with the passes of Method), and on Windows the
// RecentDocs entries with those files' names and the Office MRU / Place MRU / Reading
// Locations / Trusted Documents / Resiliency values that mention it. Only entries that
// point into openRoot are touched; safe to call repeatedly (and while nothing is left).
// Returns how many files and registry entries were removed.
func ScrubOpenTraces(openRoot string) (int, error) {
	root := filepath.Clean(openRoot)
	if !filepath.IsAbs(root) || !safeRoot(root) {
		return 0, errors.New("μη έγκυρος φάκελος")
	}
	pl := openPlacesFn()
	exact, lowered := openNeedles(root)
	names := map[string]bool{} // file names that were opened from root
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && len(names) < 10000 {
			names[d.Name()] = true
		}
		return nil
	})
	n := 0
	var dirs []string
	destroy := func(p string) {
		if _, err := shredNoScrub(p); err == nil {
			n++
			dirs = append(dirs, filepath.Dir(p))
		}
	}
	if pl.recent != "" {
		ents, _ := os.ReadDir(pl.recent)
		for _, e := range ents {
			if !strings.EqualFold(filepath.Ext(e.Name()), ".lnk") {
				continue
			}
			p := filepath.Join(pl.recent, e.Name())
			if size, ok := regularFile(p); !ok || size > 1<<16 {
				continue
			}
			b, _ := os.ReadFile(p)
			if t, ok := lnkTarget(b); ok && (samePath(filepath.Clean(t), root) || under(root, t)) {
				names[filepath.Base(t)] = true
				destroy(p)
			}
		}
	}
	inside := func(t string) bool { return samePath(filepath.Clean(t), root) || under(root, t) }
	// jump lists: only a list whose every entry is inside root goes, and never Explorer's
	// Quick Access list; a list mixing other files, or one in a format not read here
	// (CustomDestinations), is left as it is
	for _, d := range pl.jump {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			lname := strings.ToLower(e.Name())
			if lname == quickAccessJumpList || !strings.HasSuffix(lname, ".automaticdestinations-ms") {
				continue
			}
			p := filepath.Join(d, e.Name())
			if size, ok := regularFile(p); !ok || size > 16<<20 {
				continue
			}
			if b, err := os.ReadFile(p); err == nil && hasNeedle(b, exact, lowered) && jumpListAllInside(b, root) {
				destroy(p)
			}
		}
	}
	// Office Backstage: navigation cache files, one per place
	for _, d := range pl.backstage {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			p := filepath.Join(d, e.Name())
			if size, ok := regularFile(p); !ok || size > 16<<20 {
				continue
			}
			if b, err := os.ReadFile(p); err == nil && hasNeedle(b, exact, lowered) {
				destroy(p)
			}
		}
	}
	// Notepad: a tab goes only when the FILE it shows is inside root (never by what the
	// text says), with its "<id>.0.bin"/"<id>.1.bin" state files
	for _, d := range pl.notepad {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			p := filepath.Join(d, e.Name())
			if size, ok := regularFile(p); !ok || size > 16<<20 {
				continue
			}
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			if t, ok := notepadTabPath(b); ok && inside(t) {
				destroy(p)
				if id, ok := strings.CutSuffix(e.Name(), ".bin"); ok && !strings.Contains(id, ".") {
					for _, side := range []string{id + ".0.bin", id + ".1.bin"} {
						if _, ok := regularFile(filepath.Join(d, side)); ok {
							destroy(filepath.Join(d, side))
						}
					}
				}
			}
		}
	}
	n += scrubOpenRegistry(exact, lowered, names)
	ScrubDirNames(dirs)
	return n, nil
}
