package main

import (
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

// A Zzip.exe in a folder others may write to (or that another account owns, and so
// may open up at will) can be replaced by them, and the next start runs their
// program with your keys. The installer gives its folder protected
// permissions; a copy started from elsewhere (or an install made by an older setup)
// is checked at start and the user is warned once per folder.

// weakDirSetting remembers the folder already warned about.
const weakDirSetting = "WeakDirWarned"

// weakDirWarning is what the user is told, once per folder; %s is the folder itself.
const weakDirWarning = `Προσοχή: το Zzip τρέχει από φάκελο όπου μπορούν να γράψουν και άλλοι χρήστες αυτού του υπολογιστή:
%s

Όποιος γράφει εκεί μπορεί να αντικαταστήσει το Zzip.exe με δικό του πρόγραμμα, που θα έτρεχε στο επόμενο άνοιγμα με τα κλειδιά και τους κωδικούς σου.

Εγκατάστησε το Zzip με το πρόγραμμα εγκατάστασης στον προτεινόμενο φάκελο (ή σε φάκελο μόνο δικό σου). Το μήνυμα δεν θα ξαναφανεί για αυτόν τον φάκελο.`

// aclWriteMask: rights that let someone replace or add files (or change who may).
const aclWriteMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | fileDeleteChild |
	windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

const fileDeleteChild = 0x40 // FILE_DELETE_CHILD

// weakOwnerWarning: the folder (or Zzip.exe) belongs to another account, which can
// give itself any right on it at any time; %s is the folder, the second %s the owner.
const weakOwnerWarning = `Προσοχή: ο φάκελος του Zzip (ή το ίδιο το Zzip.exe) ανήκει σε άλλον λογαριασμό αυτού του υπολογιστή:
%s
Ιδιοκτήτης: %s

Ο ιδιοκτήτης μπορεί οποιαδήποτε στιγμή να αλλάξει τα δικαιώματα και να αντικαταστήσει το Zzip.exe με δικό του πρόγραμμα, που θα έτρεχε στο επόμενο άνοιγμα με τα κλειδιά και τους κωδικούς σου. Συμβαίνει όταν η εγκατάσταση έγινε σε φάκελο που υπήρχε ήδη.

Απεγκατάστησε το Zzip και εγκατάστησέ το ξανά με το πρόγραμμα εγκατάστασης στον προτεινόμενο φάκελο. Το μήνυμα δεν θα ξαναφανεί για αυτόν τον φάκελο.`

// pathACL reads the owner and the SIDs that may write path (allow entries that apply
// to path itself), as strings for aclVerdict. ok is false when nothing could be read.
// A NULL DACL gives the writer nullDACLWriterSID.
func pathACL(path string) (owner string, writers []string, ok bool) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", nil, false
	}
	if o, _, err := sd.Owner(); err == nil && o != nil {
		owner = o.String()
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return owner, nil, true // no DACL information: only the owner to say
	}
	if dacl == nil {
		return owner, []string{nullDACLWriterSID}, true // NULL DACL: full access for everyone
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
		writers = append(writers, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String())
	}
	return owner, writers, true
}

// currentUserSID is the SID of the account Zzip runs as ("" if unknown).
func currentUserSID() string {
	var tok windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok) != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return ""
	}
	return u.User.Sid.String()
}

// sidName is «DOMAIN\name» for a SID string, or the SID itself.
func sidName(s string) string {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return s
	}
	acc, dom, _, err := sid.LookupAccount("")
	if err != nil || acc == "" {
		return s
	}
	if dom != "" {
		return dom + `\` + acc
	}
	return acc
}

// warnWeakExeFolder warns once (per folder) when Zzip.exe or its folder can be
// changed by an account other than you, SYSTEM, Administrators or TrustedInstaller:
// a foreign writer in the DACL, or a foreign owner (who may rewrite the DACL). Only
// reads two security descriptors: nothing heavy, nothing blocking, no refusal to run.
func (a *app) warnWeakExeFolder() {
	exe := exePath()
	if exe == "" {
		return
	}
	dir := filepath.Dir(exe)
	if strings.EqualFold(getSetting(weakDirSetting), dir) {
		return
	}
	me := currentUserSID()
	var badOwner string
	writable := false
	for _, p := range []string{dir, exe} {
		owner, writers, ok := pathACL(p)
		if !ok {
			continue
		}
		bo, foreign := aclVerdict(owner, writers, me)
		if bo && badOwner == "" {
			badOwner = owner
		}
		writable = writable || len(foreign) > 0
	}
	if badOwner == "" && !writable {
		return
	}
	setSetting(weakDirSetting, dir)
	if badOwner != "" {
		walk.MsgBox(a.mw, appName, Tf(weakOwnerWarning, dir, sidName(badOwner)), walk.MsgBoxIconWarning)
		return
	}
	walk.MsgBox(a.mw, appName, Tf(weakDirWarning, dir), walk.MsgBoxIconWarning)
}
