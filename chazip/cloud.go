package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// cloudTarget is a folder that a cloud app (OneDrive, Google Drive, Dropbox) syncs.
type cloudTarget struct {
	Name string // shown to the user
	Root string // synced folder root
}

// Dir is where Zzip saves archives inside the cloud folder.
func (c cloudTarget) Dir() string { return filepath.Join(c.Root, "Zzip") }

// gdriveMyDriveEL is the name Google Drive gives «My Drive» on a Greek Windows. It is
// a folder name on disk, matched against what is there, so it is never translated and
// never shown to the user.
const gdriveMyDriveEL = "Το Drive μου"

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// detectClouds finds the sync folders of the cloud apps installed for this user.
// env and drives are parameters so this can be tested on any OS.
func detectClouds(env func(string) string, drives []string) []cloudTarget {
	var out []cloudTarget
	seen := map[string]bool{}
	add := func(name, root string) {
		if root == "" || !isDir(root) {
			return
		}
		key := strings.ToLower(filepath.Clean(root))
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, cloudTarget{name, root})
	}

	// OneDrive sets these variables for the signed-in user.
	add("OneDrive", env("OneDriveConsumer"))
	add(T("OneDrive (εργασία)"), env("OneDriveCommercial"))
	add("OneDrive", env("OneDrive"))

	// Google Drive for desktop: a virtual drive (usually G:) whose root holds
	// ".shortcut-targets-by-id" and the "My Drive" folder (name depends on language).
	myDrive := []string{"My Drive", gdriveMyDriveEL, "Mi unidad", "Meine Ablage", "Mon Drive", "Il mio Drive"}
	for _, d := range drives {
		if !isDir(filepath.Join(d, ".shortcut-targets-by-id")) {
			continue
		}
		for _, n := range myDrive {
			if p := filepath.Join(d, n); isDir(p) {
				add("Google Drive", p)
				break
			}
		}
	}
	// Google Drive in "mirror" mode keeps My Drive in the user folder.
	if home := env("USERPROFILE"); home != "" {
		for _, n := range myDrive {
			add("Google Drive", filepath.Join(home, n))
		}
	}

	// Dropbox writes its folder paths to info.json.
	for _, base := range []string{env("APPDATA"), env("LOCALAPPDATA")} {
		if base == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(base, "Dropbox", "info.json"))
		if err != nil {
			continue
		}
		var info map[string]struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(b, &info) == nil {
			add("Dropbox", info["personal"].Path)
			add(T("Dropbox (εργασία)"), info["business"].Path)
		}
	}
	return out
}

// insideCloud returns the cloud whose synced folder contains p, if any.
func insideCloud(p string, clouds []cloudTarget) (cloudTarget, bool) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return cloudTarget{}, false
	}
	a := strings.ToLower(filepath.Clean(abs))
	for _, c := range clouds {
		r := strings.ToLower(filepath.Clean(c.Root))
		if a == r || strings.HasPrefix(a, r+string(filepath.Separator)) {
			return c, true
		}
	}
	return cloudTarget{}, false
}

// cloudDriveLetters: the drive letters that are a cloud app's virtual drive (Google
// Drive for desktop: G:\ with ".shortcut-targets-by-id" and «My Drive» right under it).
// They are not disks of this PC, so «Προστασία δίσκου» leaves them out. A cloud folder
// on an ordinary drive (C:\Users\…\OneDrive, D:\Dropbox) never takes its drive with it;
// neither does anything on the system drive sys ("C:").
func cloudDriveLetters(clouds []cloudTarget, sys string, isDir func(string) bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range clouds {
		r := strings.TrimRight(strings.ReplaceAll(c.Root, "/", `\`), `\`) // "G:\My Drive", "G:"
		if len(r) < 2 || r[1] != ':' || strings.EqualFold(r[:2], sys) {
			continue
		}
		letter := strings.ToUpper(r[:2])
		rest := r[2:] // "", `\My Drive`, `\Users\x\OneDrive`
		whole := rest == "" ||
			(strings.Count(rest, `\`) == 1 && isDir(letter+`\.shortcut-targets-by-id`))
		if whole && !seen[letter] {
			seen[letter] = true
			out = append(out, letter)
		}
	}
	return out
}
