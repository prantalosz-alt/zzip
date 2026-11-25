package core

import "testing"

func TestDosTargetSkip(t *testing.T) {
	for target, want := range map[string]string{
		`\??\C:\Work`:                      "subst",
		`\??\UNC\server\share`:             "subst",
		`\Device\VeraCryptVolumeV`:         "veracrypt",
		`\Device\TrueCryptVolumeT`:         "veracrypt",
		`\Device\HarddiskVolume3`:          "",
		`\Device\HarddiskVolumeShadowCopy`: "",
		``:                                 "",
	} {
		if got := DosTargetSkip(target); got != want {
			t.Errorf("%q: %q, want %q", target, got, want)
		}
	}
}

// An unencrypted disk whose BitLocker state Windows does not report must not look great.
func TestDiskScoreCappedWhileBitLockerUnknown(t *testing.T) {
	d := driveIn() // every other check fine
	d.BitLocker = BLUnknown
	cs := DiskChecks(d)
	if c := checkByID(cs, "bitlocker"); c.State != CheckUnknown || c.Sub != "BitLocker: άγνωστο — έλεγξε στις Ρυθμίσεις" {
		t.Errorf("unknown BitLocker check: %+v", c)
	}
	if s, ok := ScoreChecks(cs); !ok || s <= DiskScoreCapBitLockerUnknown {
		t.Fatalf("precondition: uncapped %d", s)
	}
	if s, ok := DriveScore(d, cs); !ok || s != DiskScoreCapBitLockerUnknown {
		t.Errorf("DriveScore: %d, want the cap %d", s, DiskScoreCapBitLockerUnknown)
	}
	if s, _ := DiskScore([]DriveInputs{d}); s > DiskScoreCapBitLockerUnknown {
		t.Errorf("DiskScore: %d > cap", s)
	}
	// a known state is not capped
	if s, _ := DiskScore([]DriveInputs{driveIn()}); s != 100 {
		t.Errorf("BitLocker on: %d", s)
	}
	// «Διόρθωσε» elsewhere cannot lift an unknown drive past the cap
	if s, _ := DiskScoreFixing([]DriveInputs{d}, "C:", "bitlocker"); s > DiskScoreCapBitLockerUnknown {
		t.Errorf("fixing: %d > cap", s)
	}
	// a drive with problems stays below the cap as it was
	bad := d
	bad.BinItems, bad.Leftovers = 40, 9
	raw, _ := ScoreChecks(DiskChecks(bad))
	if s, _ := DriveScore(bad, DiskChecks(bad)); s != min(raw, DiskScoreCapBitLockerUnknown) {
		t.Errorf("bad drive: %d (raw %d)", s, raw)
	}
}
