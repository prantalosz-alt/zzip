package core

import "strings"

// DosTargetSkip: why a drive whose letter points at target (QueryDosDevice) is not a
// disk of this PC, "" if it is. SUBST letters point at a folder (`\??\C:\Work`);
// VeraCrypt and TrueCrypt volumes at their own devices.
func DosTargetSkip(target string) string {
	t := strings.ToLower(target)
	switch {
	case strings.HasPrefix(t, `\??\`):
		return "subst"
	case strings.Contains(t, `\veracryptvolume`), strings.Contains(t, `\truecryptvolume`):
		return "veracrypt"
	}
	return ""
}
