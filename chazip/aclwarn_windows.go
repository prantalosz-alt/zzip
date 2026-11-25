package main

import (
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

// A Zzip.exe in a folder others may write to can be replaced by them, and the next
// start runs their program with your keys. The installer gives its folder protected
// permissions; a copy started from elsewhere (or an install made by an older setup)
// is checked at start and the user is warned once per folder.

// weakDirSetting remembers the folder already warned about.
const weakDirSetting = "WeakDirWarned"

// aclWriteMask: rights that let someone replace or add files (or change who may).
const aclWriteMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | fileDeleteChild |
	windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

const fileDeleteChild = 0x40 // FILE_DELETE_CHILD

// broadlyWritable: the DACL of path lets Everyone, Authenticated Users or Users write
// (an allow entry that applies to path itself; a NULL DACL lets everyone).
func broadlyWritable(path string) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false // no DACL information: nothing to say
	}
	if dacl == nil {
		return true // NULL DACL: full access for everyone
	}
	var broad []*windows.SID
	for _, t := range []windows.WELL_KNOWN_SID_TYPE{windows.WinWorldSid, windows.WinAuthenticatedUserSid, windows.WinBuiltinUsersSid} {
		if s, err := windows.CreateWellKnownSid(t); err == nil {
			broad = append(broad, s)
		}
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 ||
			uint32(ace.Mask)&aclWriteMask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		for _, b := range broad {
			if windows.EqualSid(sid, b) {
				return true
			}
		}
	}
	return false
}

// warnWeakExeFolder warns once (per folder) when Zzip.exe or its folder can be
// changed by every user of this PC.
func (a *app) warnWeakExeFolder() {
	exe := exePath()
	if exe == "" {
		return
	}
	dir := filepath.Dir(exe)
	if strings.EqualFold(getSetting(weakDirSetting), dir) {
		return
	}
	if !broadlyWritable(dir) && !broadlyWritable(exe) {
		return
	}
	setSetting(weakDirSetting, dir)
	walk.MsgBox(a.mw, appName, "Προσοχή: το Zzip τρέχει από φάκελο όπου μπορούν να γράψουν και άλλοι χρήστες αυτού του υπολογιστή:\n"+dir+"\n\n"+
		"Όποιος γράφει εκεί μπορεί να αντικαταστήσει το Zzip.exe με δικό του πρόγραμμα, που θα έτρεχε στο επόμενο άνοιγμα με τα κλειδιά και τους κωδικούς σου.\n\n"+
		"Εγκατάστησε το Zzip με το πρόγραμμα εγκατάστασης στον προτεινόμενο φάκελο (ή σε φάκελο μόνο δικό σου). Το μήνυμα δεν θα ξαναφανεί για αυτόν τον φάκελο.",
		walk.MsgBoxIconWarning)
}
