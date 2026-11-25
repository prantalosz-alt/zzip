package core

// «Τα αρχεία μου»: find the .zzip files under chosen folders, quickly and cancellably.
// Only paths, sizes and dates are kept (in memory). Links of every kind (symlinks,
// junctions, mount points, cloud placeholders that are reparse points) are never
// followed, so a junction loop cannot trap the scan, and system folders are skipped.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ArchiveFile is one .zzip found on the disk.
type ArchiveFile struct {
	Path string
	Size int64
	Mod  time.Time
}

// skipDirs are folder names never entered (case-insensitive): Windows, programs,
// application data, the recycle bin, restore points, and developer caches.
var skipDirs = map[string]bool{
	"$recycle.bin": true, "system volume information": true, "windows": true,
	"program files": true, "program files (x86)": true, "programdata": true,
	"appdata": true, "$windows.~bt": true, "$windows.~ws": true, "$winreagent": true,
	"recovery": true, "config.msi": true, "msocache": true, "perflogs": true,
	"node_modules": true, ".git": true, ".zzip-open": true,
}

// maxScanDepth stops absurdly deep trees (and anything that still loops).
const maxScanDepth = 40

// FindArchives walks roots and calls found for every .zzip file. It stops when ctx is
// cancelled (returning ctx.Err()). Unreadable folders are skipped silently.
func FindArchives(ctx context.Context, roots []string, found func(ArchiveFile)) error {
	seen := map[string]bool{}
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := pathKey(dir)
		if seen[key] || depth > maxScanDepth {
			return nil
		}
		seen[key] = true
		f, err := os.Open(dir)
		if err != nil {
			return nil
		}
		for {
			list, rerr := f.Readdir(256)
			for _, fi := range list {
				if err := ctx.Err(); err != nil {
					f.Close()
					return err
				}
				name := fi.Name()
				p := filepath.Join(dir, name)
				switch {
				case fi.Mode()&(os.ModeSymlink|os.ModeIrregular|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0, isReparsePoint(fi):
					// never followed (junctions, mount points, links)
				case fi.IsDir():
					if skipDirs[strings.ToLower(name)] || isSystemDir(fi) {
						continue
					}
					if err := walk(p, depth+1); err != nil {
						f.Close()
						return err
					}
				case fi.Mode().IsRegular() && strings.EqualFold(filepath.Ext(name), ".zzip"):
					found(ArchiveFile{Path: p, Size: fi.Size(), Mod: fi.ModTime()})
				}
			}
			if rerr != nil {
				break
			}
		}
		f.Close()
		return nil
	}
	for _, r := range roots {
		fi, err := os.Lstat(r)
		if err != nil || !fi.IsDir() || isReparsePoint(fi) && !isDriveRoot(r) {
			continue
		}
		if err := walk(r, 0); err != nil {
			return err
		}
	}
	return nil
}

// isDriveRoot: "D:\" (a root itself may be reported oddly; it is always entered).
func isDriveRoot(p string) bool {
	v := filepath.VolumeName(p)
	return v != "" && strings.TrimRight(p[len(v):], `\/`) == ""
}
