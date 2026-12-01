package main

// Finds Word, Excel and PDF files, photos and (optionally) videos that are not locked
// in a .zzip yet.

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"chazip/core"
)

var docExts = map[string]string{
	".doc": "Word", ".docx": "Word", ".docm": "Word", ".rtf": "Word", ".odt": "Word",
	".xls": "Excel", ".xlsx": "Excel", ".xlsm": "Excel", ".csv": "Excel", ".ods": "Excel",
	".pdf": "PDF",
	".txt": kindText, ".md": kindText,
}

// The kinds a finding can have. These are stable internal values, matched against
// below and stored in finding.Kind; the Greek ones are catalogue keys that the list
// translates with T where it draws them, never here.
const (
	kindPhoto = "Φωτογραφία"
	kindVideo = "Βίντεο"
	kindText  = "Κείμενο"
	kindOther = "Αρχείο"
)

var mediaExts = map[string]string{
	".jpg": kindPhoto, ".jpeg": kindPhoto, ".png": kindPhoto, ".heic": kindPhoto, ".heif": kindPhoto,
	".webp": kindPhoto, ".gif": kindPhoto, ".bmp": kindPhoto, ".tif": kindPhoto, ".tiff": kindPhoto,
	".cr2": kindPhoto, ".cr3": kindPhoto, ".nef": kindPhoto, ".arw": kindPhoto, ".dng": kindPhoto,
	".orf": kindPhoto, ".rw2": kindPhoto, ".raf": kindPhoto, ".pef": kindPhoto, ".srw": kindPhoto,
	".nrw": kindPhoto, ".rwl": kindPhoto, ".3fr": kindPhoto, ".x3f": kindPhoto, ".jfif": kindPhoto, ".avif": kindPhoto,
	".mp4": kindVideo, ".mov": kindVideo, ".avi": kindVideo, ".mkv": kindVideo, ".3gp": kindVideo,
}

// scanOptions: the categories of «Έλεγχος & διαγραφή».
type scanOptions struct {
	Docs, Photos, Videos bool
}

const (
	mediaMinSize = 20 << 10 // smaller photos/videos are icons and app assets
	mediaMinSide = 200      // images smaller than 200×200 too (when the header says so)
)

// mediaNoiseDirs: known app/game install and cache roots, whose photos are app assets
// (checked for photos and videos only; documents there are still reported). Generic
// names (Games, Temp, Icons, Cache…) are NOT here: people keep real photos in them.
var mediaNoiseDirs = map[string]bool{
	// browser and app caches
	"cache2": true, "code cache": true, "gpucache": true, "inetcache": true, "temporary internet files": true,
	"shadercache": true, "dxcache": true, "__pycache__": true, "site-packages": true, "node_modules": true,
	// game and app install roots
	"steamapps": true, "steamlibrary": true, "epic games": true, "riot games": true, "ubisoft game launcher": true,
	"gog games": true, "gog galaxy": true, "origin games": true, "ea games": true, "battle.net": true,
	"xboxgames": true, "windowsapps": true,
	"program files": true, "program files (x86)": true, "programdata": true, "appdata": true, "windows": true,
}

// mediaNoise: p (under root) is inside a cache, game or app-asset folder.
func mediaNoise(root, p string) bool {
	rel, err := filepath.Rel(root, filepath.Dir(p))
	if err != nil || rel == "." {
		return false
	}
	for _, part := range strings.Split(strings.ToLower(rel), string(filepath.Separator)) {
		if mediaNoiseDirs[part] {
			return true
		}
	}
	return false
}

// imageTooSmall reads only the header through core.ReadImageHeader (as many bytes as
// the format needs, usually a few KB) and core.ImageHeader, the check every image
// decode in Zzip goes through. An icon is smaller than 200 px on BOTH sides, or under
// 200×200 in area (a 199×5000 strip is a real picture). False when it cannot tell
// (HEIC, RAW, damaged). Never called for cloud-only files: reading would download them.
func imageTooSmall(p string) bool {
	if !core.IsViewableImage(p) {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	in, err := core.ReadImageHeader(f, 256<<10)
	if err != nil {
		return false
	}
	w, h := int64(in.Width), int64(in.Height)
	return (w < mediaMinSide && h < mediaMinSide) || w*h < mediaMinSide*mediaMinSide
}

// scanKind is the category of a file name, "" if not one the options include.
func scanKind(name string, o scanOptions) string {
	ext := strings.ToLower(filepath.Ext(name))
	if k, ok := docExts[ext]; ok && o.Docs {
		return k
	}
	switch k := mediaExts[ext]; {
	case k == kindPhoto && o.Photos, k == kindVideo && o.Videos:
		return k
	}
	return ""
}

// folders that never hold the user's own documents, or that are too noisy
var skipDirs = map[string]bool{
	"appdata": true, "$recycle.bin": true, "node_modules": true, ".git": true, "windows": true,
	"program files": true, "program files (x86)": true, "programdata": true, ".zzip-open": true,
}

type finding struct {
	Path string
	Kind string
	Size int64
	Mod  time.Time
}

// scanRootsOpt walks roots and returns the unencrypted files of the chosen categories
// (documents, photos, videos) not in ignore. stop is checked often so a scan can be
// cancelled quickly.
func scanRootsOpt(roots []string, ignore map[string]bool, stop func() bool, o scanOptions) []finding {
	var out []finding
	seen := map[string]bool{}
	for _, root := range roots {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if stop != nil && stop() {
				return filepath.SkipAll
			}
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if p != root && (skipDirs[strings.ToLower(name)] || strings.HasPrefix(name, ".")) {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(name, "~$") || strings.HasPrefix(name, ".~lock") {
				return nil // Office/LibreOffice lock files
			}
			kind := scanKind(name, o)
			if kind == "" {
				return nil
			}
			media := kind == kindPhoto || kind == kindVideo
			key := strings.ToLower(p)
			if seen[key] || ignore[key] {
				return nil
			}
			seen[key] = true
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if media {
				_, cloudOnly := core.ClassifyEntry(p, d) // size-only rule: never hydrate it
				if info.Size() < mediaMinSize || mediaNoise(root, p) || (kind == kindPhoto && !cloudOnly && imageTooSmall(p)) {
					return nil
				}
			}
			out = append(out, finding{p, kind, info.Size(), info.ModTime()})
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mod.After(out[j].Mod) })
	return out
}

// defaultScanRoots: Documents, Desktop, Downloads, Pictures, Videos and every cloud
// folder, without nesting.
func defaultScanRoots(env func(string) string, clouds []cloudTarget) []string {
	var cand []string
	if home := env("USERPROFILE"); home != "" {
		for _, d := range []string{"Documents", "Desktop", "Downloads", "Pictures", "Videos"} {
			cand = append(cand, filepath.Join(home, d))
		}
	}
	for _, c := range clouds {
		cand = append(cand, c.Root)
	}
	var roots []string
	for _, c := range cand {
		if !isDir(c) {
			continue
		}
		nested := false
		for _, o := range cand {
			lo, lc := strings.ToLower(filepath.Clean(o)), strings.ToLower(filepath.Clean(c))
			if lo != lc && strings.HasPrefix(lc, lo+string(filepath.Separator)) && isDir(o) {
				nested = true
				break
			}
		}
		dup := false
		for _, r := range roots {
			if strings.EqualFold(r, c) {
				dup = true
			}
		}
		if !nested && !dup {
			roots = append(roots, c)
		}
	}
	return roots
}

// ignore list: one lower-case path per line in %APPDATA%\Zzip\ignore.txt
func ignorePath(env func(string) string) string {
	base := env("APPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Zzip", "ignore.txt")
}

func loadIgnore(path string) map[string]bool {
	m := map[string]bool{}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			m[strings.ToLower(l)] = true
		}
	}
	return m
}

func addIgnore(path string, files []string) error {
	os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, p := range files {
		if _, err := f.WriteString(strings.ToLower(p) + "\n"); err != nil {
			return err
		}
	}
	return nil
}

// scanFolderAll lists every file in root that is not locked yet (any type), for
// «lock everything in this folder» — e.g. a USB stick.
func scanFolderAll(root string, stop func() bool) []finding {
	var out []finding
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if stop != nil && stop() {
			return filepath.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		link, cloudOnly := false, false
		if p != root {
			link, cloudOnly = core.ClassifyEntry(p, d)
		}
		if d.IsDir() {
			l := strings.ToLower(name)
			if p != root && (l == "$recycle.bin" || l == "system volume information" || l == ".zzip-open" ||
				strings.EqualFold(name, core.LFBoxName) || link) {
				return fs.SkipDir // a locked folder's vault, junctions and links: never followed
			}
			return nil
		}
		if link || cloudOnly {
			return nil
		}
		l := strings.ToLower(name)
		if strings.HasSuffix(l, ".zzip") || strings.HasPrefix(name, "~$") || strings.HasSuffix(l, ".tmp") ||
			l == "zzip.exe" || l == "desktop.ini" || l == "thumbs.db" {
			return nil
		}
		if !d.Type().IsRegular() && d.Type()&fs.ModeIrregular == 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		kind := docExts[strings.ToLower(filepath.Ext(name))]
		if kind == "" {
			kind = mediaExts[strings.ToLower(filepath.Ext(name))]
		}
		if kind == "" {
			kind = kindOther
		}
		out = append(out, finding{p, kind, info.Size(), info.ModTime()})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
