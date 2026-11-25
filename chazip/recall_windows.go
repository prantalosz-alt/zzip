package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// recallMayRun: Windows Recall (snapshots of the screen) is installed on this PC and not
// turned off by the documented policy «Turn off saving snapshots for Windows»
// (Software\Policies\Microsoft\Windows\WindowsAI, DisableAIDataAnalysis = 1, user or
// machine). Whether the user enabled it in Settings is not documented, so «may».
func recallMayRun() bool {
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		if k, err := registry.OpenKey(root, `Software\Policies\Microsoft\Windows\WindowsAI`, registry.QUERY_VALUE); err == nil {
			v, _, err := k.GetIntegerValue("DisableAIDataAnalysis")
			k.Close()
			if err == nil && v == 1 {
				return false
			}
		}
	}
	// the Recall component (Copilot+ PCs): its system app package
	sys := os.Getenv("SystemRoot")
	if sys == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(sys, "SystemApps", "MicrosoftWindows.Client.AIX_cw5n1h2txyewy"))
	return err == nil
}
