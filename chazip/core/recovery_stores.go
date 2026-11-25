package core

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"time"
)

// Recovery slots of the stores. Each store keeps its slot in a file next to it
// (RecoverySlotPath): "<store>.zzrk". A slot is rewritten whenever the store's secret
// changes, and always from an UNLOCKED store (sealing needs only the kit's public key).

// ---------- password vault ----------

// The vault key is Argon2id(password, salt) of the vault file itself (there is no
// separate master key), so the slot holds salt ‖ key and is bound to the salt: after
// a password change (new salt) the old slot is stale and must be resealed.

// PwVaultBind is the bind tag of the vault file as it is on disk now.
func PwVaultBind(path string) (*[8]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h, err := readHeader(bufio.NewReader(f))
	if err != nil {
		return nil, err
	}
	if h.version != Version {
		return nil, ErrNotArchive
	}
	b := SlotBind([]byte(PurposePwVault), h.salt)
	return &b, nil
}

// SealPwVaultRecovery (re)writes the vault's slot for the current kit.
// Call after CreatePwVault, after ChangePassword, and after unlocking when the slot
// is missing or stale.
func SealPwVaultRecovery(v *PwVault, pub RecoveryPublic) error {
	v.mu.Lock()
	if v.key == nil {
		v.mu.Unlock()
		return errors.New("το αρχείο κωδικών είναι κλειδωμένο")
	}
	secret := append(append([]byte{}, v.salt...), v.key...)
	bind := SlotBind([]byte(PurposePwVault), v.salt)
	path := v.Path
	v.mu.Unlock()
	defer clear(secret)
	blob, err := SealRecoverySlot(pub, PurposePwVault, bind, secret)
	if err != nil {
		return err
	}
	return WriteRecoverySlot(RecoverySlotPath(path), blob)
}

// RecoverPwVault opens the vault at path with the recovery key. The caller must then
// make the user choose a new master password: v.ChangePassword(new, MaxParams), and
// SealPwVaultRecovery(v, cfg.Public()) afterwards.
func RecoverPwVault(path string, rk RecoveryKey) (*PwVault, error) {
	blob, err := ReadRecoverySlot(RecoverySlotPath(path))
	if err != nil {
		return nil, err
	}
	secret, err := OpenRecoverySlot(rk, PurposePwVault, blob)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	if len(secret) != saltLen+32 {
		return nil, ErrRecoveryCorrupt
	}
	bind, err := PwVaultBind(path)
	if err != nil {
		return nil, err
	}
	if _, slotBind, _ := SlotInfo(blob); slotBind != *bind {
		return nil, errors.New("Η θέση ανάκτησης είναι παλιότερη από τον τωρινό κύριο κωδικό (άλλαξε μετά): δοκίμασε το αντίγραφο .bak ή τον κωδικό")
	}
	key := append([]byte{}, secret[saltLen:]...)
	return openPwVaultKey(path, func(h *header) ([]byte, error) {
		if h.version != Version {
			clear(key)
			return nil, ErrNotArchive
		}
		return key, nil
	}, ErrRecoveryWrong)
}

// ---------- identity ----------

// The slot holds the whole identity (keys and contacts) as JSON. It is resealed on
// every save, so recovered contacts are current. Bound to the public keys.

func identityBind(id *Identity) [8]byte {
	return SlotBind([]byte(PurposeIdentity), id.Public(), id.SignPublic())
}

// IdentityBind is the bind tag an identity's slot should carry.
func IdentityBind(id *Identity) *[8]byte { b := identityBind(id); return &b }

// SealIdentityRecovery writes the identity's slot (call after every Identity.Save).
func SealIdentityRecovery(id *Identity, slotPath string, pub RecoveryPublic) error {
	data, err := json.Marshal(id)
	if err != nil {
		return err
	}
	defer clear(data)
	blob, err := SealRecoverySlot(pub, PurposeIdentity, identityBind(id), data)
	if err != nil {
		return err
	}
	return WriteRecoverySlot(slotPath, blob)
}

// ErrRecoveryNoBind: this computer has no record of which identity the kit protects
// (recovery.json without it), so a slot cannot be trusted to be yours.
var ErrRecoveryNoBind = errors.New("Δεν υπάρχει σε αυτόν τον υπολογιστή η καταγραφή του κιτ για την ταυτότητα: ενεργοποίησε ξανά το κιτ")

// RecoverIdentity opens the identity's slot. The slot must carry the bind tag recorded
// in cfg when the kit was activated (RecoveryConfig.SetIdentity) — never one computed
// from what the slot itself contains, so a slot sealed to the kit's public key by someone
// else (with another identity inside) is refused. Save the result with
// Identity.SaveRecovered (it keeps the old identity file) and reseal the slot.
func RecoverIdentity(slotPath string, rk RecoveryKey, cfg *RecoveryConfig) (*Identity, error) {
	if cfg == nil || len(cfg.IdentityBind) != 8 {
		return nil, ErrRecoveryNoBind
	}
	blob, err := ReadRecoverySlot(slotPath)
	if err != nil {
		return nil, err
	}
	if _, bind, err := SlotInfo(blob); err != nil || !bytes.Equal(bind[:], cfg.IdentityBind) {
		return nil, ErrRecoveryCorrupt
	}
	data, err := OpenRecoverySlot(rk, PurposeIdentity, blob)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var id Identity
	if err := json.Unmarshal(data, &id); err != nil || len(id.Priv) != 32 || len(id.SignSeed) != ed25519.SeedSize {
		return nil, ErrRecoveryCorrupt
	}
	if b := identityBind(&id); !bytes.Equal(b[:], cfg.IdentityBind) {
		return nil, ErrRecoveryCorrupt
	}
	if len(id.KEMSeed) == 0 {
		id.KEMSeed = kemSeedFrom(id.SignSeed)
	}
	return &id, nil
}

// SaveRecovered saves a recovered identity with its new password. An existing identity
// file is NOT overwritten: it is kept as path + ".before-recovery-YYYYMMDD-HHMMSS"
// (backup is its name, "" if there was none).
func (id *Identity) SaveRecovered(path, password string) (backup string, err error) {
	if _, err := os.Lstat(path); err == nil {
		backup = path + ".before-recovery-" + time.Now().Format("20060102-150405")
		if err := os.Rename(path, backup); err != nil {
			return "", err
		}
	}
	if err := id.Save(path, password); err != nil {
		if backup != "" {
			os.Rename(backup, path)
		}
		return "", err
	}
	return backup, nil
}

// ---------- any other store (cloud vault) ----------

// SealStoreRecovery writes a slot holding secret (e.g. the cloud vault's master key)
// bound to bindParts (e.g. the vault id).
func SealStoreRecovery(slotPath string, pub RecoveryPublic, purpose string, secret []byte, bindParts ...[]byte) error {
	blob, err := SealRecoverySlot(pub, purpose, SlotBind(append([][]byte{[]byte(purpose)}, bindParts...)...), secret)
	if err != nil {
		return err
	}
	return WriteRecoverySlot(slotPath, blob)
}

// StoreBind is the bind tag SealStoreRecovery uses (for RecoverySlotState).
func StoreBind(purpose string, bindParts ...[]byte) *[8]byte {
	b := SlotBind(append([][]byte{[]byte(purpose)}, bindParts...)...)
	return &b
}

// OpenStoreRecovery opens such a slot; it fails if the slot was bound to other parts.
func OpenStoreRecovery(slotPath string, rk RecoveryKey, purpose string, bindParts ...[]byte) ([]byte, error) {
	blob, err := ReadRecoverySlot(slotPath)
	if err != nil {
		return nil, err
	}
	if _, bind, err := SlotInfo(blob); err != nil {
		return nil, err
	} else if bind != *StoreBind(purpose, bindParts...) {
		return nil, errors.New("Η θέση ανάκτησης ανήκει σε άλλον φάκελο")
	}
	return OpenRecoverySlot(rk, purpose, blob)
}
