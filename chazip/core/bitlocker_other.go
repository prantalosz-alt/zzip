//go:build !windows

package core

// Outside Windows there is no BitLocker or Windows Search: everything is unknown, so
// «Προστασία δίσκου» shows no score (the previews and tests fill the inputs directly).

// FixedDriveLetters: none.
func FixedDriveLetters() []string { return nil }

// DriveSkipReason: nothing to skip.
func DriveSkipReason(string) string { return "" }

// BitLockerStatuses: unknown for every drive.
func BitLockerStatuses(drives []string) map[string]BitLockerState {
	out := map[string]BitLockerState{}
	for _, d := range drives {
		out[d] = BLUnknown
	}
	return out
}

// DriveSSD: unknown.
func DriveSSD(string) Tri { return TriUnknown }

// FileExistsTri: unknown.
func FileExistsTri(string) Tri { return TriUnknown }

// PagefileCleared: unknown.
func PagefileCleared() Tri { return TriUnknown }

// SystemRestoreOn: unknown.
func SystemRestoreOn() Tri { return TriUnknown }

// SearchIndexing: unknown.
func SearchIndexing() Tri { return TriUnknown }

// ThumbCacheBytes: unknown.
func ThumbCacheBytes() int64 { return -1 }
