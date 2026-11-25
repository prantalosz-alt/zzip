package main

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Tools Zzip starts are named by their full path (never looked up in the current
// folder or PATH, where a planted control.exe or explorer.exe could sit).

// sysExe: name in System32 (control.exe, schtasks.exe…).
func sysExe(name string) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil || dir == "" {
		dir = filepath.Join(winDir(), "System32")
	}
	return filepath.Join(dir, name)
}

// explorerExe: %WINDIR%\explorer.exe.
func explorerExe() string { return filepath.Join(winDir(), "explorer.exe") }

func winDir() string {
	if d, err := windows.GetSystemWindowsDirectory(); err == nil && d != "" {
		return d
	}
	return `C:\Windows`
}
