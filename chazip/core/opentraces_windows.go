package core

import (
	"encoding/binary"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func defaultOpenPlaces() openPlaces {
	var pl openPlaces
	if app := envDir("APPDATA"); app != "" {
		pl.recent = filepath.Join(app, `Microsoft\Windows\Recent`)
		pl.jump = []string{filepath.Join(pl.recent, "AutomaticDestinations"), filepath.Join(pl.recent, "CustomDestinations")}
	}
	if local := envDir("LOCALAPPDATA"); local != "" {
		for _, ver := range []string{"16.0", "15.0"} {
			pl.backstage = append(pl.backstage, filepath.Join(local, "Microsoft", "Office", ver, "BackstageInAppNavCache"))
		}
		if !processRunning("notepad.exe") {
			pk, _ := filepath.Glob(filepath.Join(local, "Packages", "Microsoft.WindowsNotepad_*"))
			for _, d := range pk {
				pl.notepad = append(pl.notepad, filepath.Join(d, `LocalState\TabState`))
			}
		}
	}
	return pl
}

// regValueMatches: the value's name or data mentions the folder.
func regValueMatches(k registry.Key, name string, exact, lowered [][]byte) bool {
	if hasNeedle(utf16le(name), exact, lowered) || hasNeedle([]byte(name), exact, lowered) {
		return true
	}
	buf := make([]byte, 64<<10)
	n, _, err := k.GetValue(name, buf)
	if err != nil || n > len(buf) {
		return false
	}
	return hasNeedle(buf[:n], exact, lowered)
}

// scrubKeyValues deletes the values (in path and its subkeys) that mention the folder;
// with dropKeys, a subkey with such a value goes whole (Reading Locations\Document N).
func scrubKeyValues(path string, exact, lowered [][]byte, depth int, dropKeys bool) int {
	if depth > 5 {
		return 0
	}
	n := 0
	for _, sub := range subKeys(path) {
		sp := path + `\` + sub
		if dropKeys && depth == 0 && keyMentions(sp, exact, lowered) {
			if deleteKeyTree(sp, 0) == nil {
				n++
			}
			continue
		}
		n += scrubKeyValues(sp, exact, lowered, depth+1, dropKeys)
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return n
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	for _, v := range names {
		if v != "" && regValueMatches(k, v, exact, lowered) && k.DeleteValue(v) == nil {
			n++
		}
	}
	return n
}

func keyMentions(path string, exact, lowered [][]byte) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	for _, v := range names {
		if regValueMatches(k, v, exact, lowered) {
			return true
		}
	}
	return false
}

// scrubRecentDocs deletes RecentDocs entries whose name (at the start of the value) is
// exactly one of the names, and takes them
// out of the MRUListEx order lists.
func scrubRecentDocs(names map[string]bool) int {
	var want []string
	for nm := range names {
		if len([]rune(nm)) >= 3 {
			want = append(want, nm)
		}
	}
	if len(want) == 0 {
		return 0
	}
	n := 0
	base := explorerKey + `\RecentDocs`
	for _, path := range append([]string{base}, prefixAll(base+`\`, subKeys(base))...) {
		k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		vals, _ := k.ReadValueNames(-1)
		var gone []uint32
		for _, v := range vals {
			idx, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				continue // MRUListEx and others
			}
			data, _, err := k.GetBinaryValue(v)
			if err != nil {
				continue
			}
			for _, nm := range want {
				if recentDocsNameIs(data, nm) { // the name at offset 0, never inside another name
					if k.DeleteValue(v) == nil {
						n++
						gone = append(gone, uint32(idx))
					}
					break
				}
			}
		}
		if len(gone) > 0 {
			if list, _, err := k.GetBinaryValue("MRUListEx"); err == nil {
				out := make([]byte, 0, len(list))
				for i := 0; i+4 <= len(list); i += 4 {
					x := binary.LittleEndian.Uint32(list[i:])
					drop := false
					for _, g := range gone {
						drop = drop || x == g
					}
					if !drop {
						out = append(out, list[i:i+4]...)
					}
				}
				k.SetBinaryValue("MRUListEx", out)
			}
		}
		k.Close()
	}
	return n
}

func prefixAll(p string, xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = p + x
	}
	return out
}

// scrubOpenRegistry: RecentDocs by name, Office lists by the folder's path.
func scrubOpenRegistry(exact, lowered [][]byte, names map[string]bool) int {
	n := scrubRecentDocs(names)
	for _, it := range officeRegItems() {
		if regExists(it.path) {
			n += scrubKeyValues(it.path, exact, lowered, 0, strings.HasSuffix(it.path, `\Reading Locations`))
		}
	}
	return n
}
