package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectClouds(t *testing.T) {
	tmp := t.TempDir()
	od := filepath.Join(tmp, "OneDrive")
	gd := filepath.Join(tmp, "G")
	os.MkdirAll(od, 0o755)
	os.MkdirAll(filepath.Join(gd, ".shortcut-targets-by-id"), 0o755)
	os.MkdirAll(filepath.Join(gd, "Το Drive μου"), 0o755)
	db := filepath.Join(tmp, "Dropbox")
	os.MkdirAll(db, 0o755)
	app := filepath.Join(tmp, "AppData")
	os.MkdirAll(filepath.Join(app, "Dropbox"), 0o755)
	os.WriteFile(filepath.Join(app, "Dropbox", "info.json"), []byte(`{"personal":{"path":"`+filepath.ToSlash(db)+`"}}`), 0o644)
	env := map[string]string{"OneDrive": od, "OneDriveConsumer": od, "LOCALAPPDATA": app}
	got := detectClouds(func(k string) string { return env[k] }, []string{filepath.Join(tmp, "C"), gd})
	if len(got) != 3 || got[0].Name != "OneDrive" || got[1].Name != "Google Drive" || got[2].Name != "Dropbox" {
		t.Fatalf("%+v", got)
	}
	if c, ok := insideCloud(filepath.Join(od, "docs", "a.pdf"), got); !ok || c.Name != "OneDrive" {
		t.Fatal("inside not detected")
	}
	if _, ok := insideCloud(filepath.Join(tmp, "OneDriveX", "a"), got); ok {
		t.Fatal("prefix false positive")
	}
}
