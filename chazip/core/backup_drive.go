package core

import "strings"

// BackupDrive is a mounted volume as Windows reports it.
type BackupDrive struct {
	Root      string // "E:\" (changes from PC to PC and between plug-ins)
	GUID      string // \\?\Volume{…}\ (stable on this PC)
	Serial    uint32 // the file system's serial number (set when it was formatted)
	Label, FS string
	Size      uint64
	Free      uint64
	Removable bool
}

// BackupDest is the disk the user chose, as remembered by this PC.
type BackupDest struct {
	RepoID string `json:"repo"`
	GUID   string `json:"guid"`
	Serial uint32 `json:"serial"`
	Label  string `json:"label"`
	Size   uint64 `json:"size"`
}

// DestOf remembers drive d as the destination of repository id.
func DestOf(d BackupDrive, id string) BackupDest {
	return BackupDest{RepoID: id, GUID: d.GUID, Serial: d.Serial, Label: d.Label, Size: d.Size}
}

// How a drive was recognised.
const (
	DriveNotFound = iota
	DriveByGUID   // the same volume on this PC
	DriveBySerial // the same file system (another PC, or Windows gave it a new GUID)
	DriveByRepo   // only the repository is there (e.g. the backup was copied to a new disk)
)

// MatchBackupDrive finds the destination among the mounted drives: never by its drive
// letter (it changes), first by volume GUID, then by serial number with the same size
// or label, and in every case only if the repository folder is really on it
// (hasRepo). As a last resort a drive that holds the repository is accepted.
func MatchBackupDrive(d BackupDest, drives []BackupDrive, hasRepo func(root, repoID string) bool) (BackupDrive, int) {
	if d.RepoID == "" {
		return BackupDrive{}, DriveNotFound
	}
	ok := func(x BackupDrive) bool { return hasRepo(x.Root, d.RepoID) }
	if d.GUID != "" {
		for _, x := range drives {
			if strings.EqualFold(x.GUID, d.GUID) && ok(x) {
				return x, DriveByGUID
			}
		}
	}
	if d.Serial != 0 {
		for _, x := range drives {
			if x.Serial == d.Serial && (x.Size == d.Size || (d.Label != "" && x.Label == d.Label)) && ok(x) {
				return x, DriveBySerial
			}
		}
	}
	for _, x := range drives {
		if ok(x) {
			return x, DriveByRepo
		}
	}
	return BackupDrive{}, DriveNotFound
}

// DriveName is how the page names a disk: «WD 1TB (E:)», or «Δίσκος E:».
func DriveName(d BackupDrive) string {
	letter := strings.TrimSuffix(d.Root, `\`)
	if strings.TrimSpace(d.Label) == "" {
		return msgf("Δίσκος %s", letter)
	}
	return strings.TrimSpace(d.Label) + " (" + letter + ")"
}
