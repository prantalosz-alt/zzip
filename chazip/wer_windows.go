package main

// While the protected LibreOffice or a PDF viewer (WebView2) shows a decrypted file, a
// crash of theirs must not put the document's memory into a Windows Error Reporting
// report on the disk. WerAddExcludedApplication(…, FALSE) excludes a program from WER
// for THIS user only (HKCU\Software\Microsoft\Windows\Windows Error Reporting\
// ExcludedApplications) and is undone with WerRemoveExcludedApplication. Only the
// exclusions Zzip itself added are undone (remembered in the «WERTemp» setting, so a
// crash of Zzip is undone at the next start). LocalDumps (full dumps) can only be set
// per machine (HKLM, administrator): not touched; they are off unless an admin set them.

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	werViewerExes                    = []string{"soffice.exe", "soffice.bin", "msedgewebview2.exe"}
	procWerRemoveExcludedApplication = windows.NewLazySystemDLL("wer.dll").NewProc("WerRemoveExcludedApplication")
)

const werExcludedKey = `Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`

func werExcluded(exe string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, werExcludedKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(exe)
	return err == nil && v != 0
}

// werExcludeViewers (UI thread, before a viewer starts): excludes the viewer programs
// not already excluded, and remembers which.
func werExcludeViewers() {
	if procWerAddExcludedApplication.Find() != nil {
		return
	}
	added := strings.Split(getSetting("WERTemp"), "|")
	for _, exe := range werViewerExes {
		if werExcluded(exe) {
			continue // excluded already (by us earlier in this session, or by the user)
		}
		p, _ := windows.UTF16PtrFromString(exe)
		if r, _, _ := procWerAddExcludedApplication.Call(uintptr(unsafe.Pointer(p)), 0); r == 0 { // S_OK
			added = append(added, exe)
		}
	}
	setSetting("WERTemp", strings.Trim(strings.Join(added, "|"), "|"))
}

// werRestore undoes the exclusions werExcludeViewers added (session end, start-up).
func werRestore() {
	list := getSetting("WERTemp")
	if list == "" || procWerRemoveExcludedApplication.Find() != nil {
		return
	}
	for _, exe := range strings.Split(list, "|") {
		if exe == "" {
			continue
		}
		p, _ := windows.UTF16PtrFromString(exe)
		procWerRemoveExcludedApplication.Call(uintptr(unsafe.Pointer(p)), 0)
	}
	setSetting("WERTemp", "")
}
