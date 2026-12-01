package main

import (
	"io/fs"
	"os"
	"path/filepath"
)

// copyMOTW: if the .zzip came from the internet (it carries Windows' "Mark of the Web",
// the Zone.Identifier stream), the files taken out of it get the same mark. So Office
// opens them in Protected View and SmartScreen checks programs, exactly as if they had
// been downloaded directly.
func copyMOTW(archive, target string) {
	zone, err := os.ReadFile(archive + ":Zone.Identifier")
	if err != nil || len(zone) == 0 {
		return
	}
	mark := func(p string) { os.WriteFile(p+":Zone.Identifier", zone, 0o644) }
	st, err := os.Lstat(target)
	if err != nil {
		return
	}
	if !st.IsDir() {
		mark(target)
		return
	}
	filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			mark(p)
		}
		return nil
	})
}

// markTreeFromInternet gives every regular file under dir the Mark of the Web. Used
// after a full extraction of a shared archive someone else made, so the files carry it
// even when the .zzip itself had none (e.g. it synced down from OneDrive without one).
func markTreeFromInternet(dir string) {
	st, err := os.Lstat(dir)
	if err != nil {
		return
	}
	if !st.IsDir() {
		markFromInternet(dir)
		return
	}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			markFromInternet(p)
		}
		return nil
	})
}

// markFromInternet gives target the Mark of the Web (zone 3, Internet) unless it
// already has one: a file from a shared archive someone else made opens as if it had
// been downloaded (Office Protected View, SmartScreen for programs).
func markFromInternet(target string) {
	if _, err := os.Stat(target + ":Zone.Identifier"); err == nil {
		return
	}
	os.WriteFile(target+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o644)
}
