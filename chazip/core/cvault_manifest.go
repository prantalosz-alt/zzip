package core

// Rollback protection for the cloud vault (docs/cvault-design.md, «Κατάλογος ελέγχου»).
// Each .zzc is authenticated on its own, so the cloud could serve an old version of a
// file, drop a file or bring back a deleted one. Against that:
//   - every .zzc's metadata carries a version counter (bumped on every rewrite);
//   - each device keeps an encrypted manifest m/<device>.zzm listing every file id with
//     its version, metadata hash, path and tombstones, plus its own write counter (seq)
//     and the vault epoch. Readers merge all manifests (union, per-file max version,
//     tombstone wins at equal version), so concurrent devices never conflict;
//   - each PC keeps a local high-water mark (CVState), encrypted with a key from the
//     master key, so the cloud cannot roll back files AND manifests together unnoticed.

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	cvManDir   = "m"
	cvManExt   = ".zzm"
	cvManMagic = "ZZCM"
	cvHWMMagic = "ZZCH"
	cvManMax   = 64 << 20
)

// CVStateStore keeps the local high-water mark of each vault (by vault id, hex). The
// data is already encrypted and authenticated with a key from the vault's master key.
type CVStateStore interface {
	LoadCVState(vaultID string) ([]byte, error) // (nil, nil) when there is none
	SaveCVState(vaultID string, data []byte) error
}

// CVState is where the app keeps the high-water marks (nil: manifests only, and a new
// device manifest on every unlock).
var CVState CVStateStore

type cvFileStore string

// CVFileStateStore keeps high-water marks as files <dir>/<vault id>.hwm (folder private).
func CVFileStateStore(dir string) CVStateStore { return cvFileStore(dir) }

func (d cvFileStore) LoadCVState(id string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(string(d), id+".hwm"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}

func (d cvFileStore) SaveCVState(id string, data []byte) error {
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	MakePrivate(string(d))
	return cvWriteAtomic(filepath.Join(string(d), id+".hwm"), data)
}

// Kinds of CVWarning.
const (
	CVWarnRolledBack   = iota + 1 // a file is older than the newest version Zzip knows
	CVWarnMissing                 // a file the manifest lists is not there
	CVWarnReappeared              // a deleted (or replaced) file is back
	CVWarnManifestBack            // a manifest went back, is missing or damaged
	CVWarnLocal                   // the local high-water mark: damaged, or could not be written
)

// CVWarning is a sign that the cloud served an old or incomplete state of the vault.
type CVWarning struct {
	Kind int
	Path string // the file inside the vault ("" for manifests)
	Text string // Greek, for the user
}

type cvMEnt struct {
	V uint64 `json:"v"`
	S []byte `json:"s,omitempty"` // SHA-256 of header + encrypted metadata (live only)
	P string `json:"p,omitempty"`
	D bool   `json:"d,omitempty"` // tombstone
}

// cvNewer: b supersedes a (higher version; a tombstone wins at the same version).
func cvNewer(a, b cvMEnt) bool { return b.V > a.V || (b.V == a.V && b.D && !a.D) }

func cvMergeInto(dst, src map[string]cvMEnt) bool {
	changed := false
	for k, b := range src {
		if a, ok := dst[k]; !ok || cvNewer(a, b) {
			dst[k] = b
			changed = true
		}
	}
	return changed
}

type cvManifest struct {
	Device []byte            `json:"dev"`
	Seq    uint64            `json:"seq"`   // this device's write counter
	Epoch  uint64            `json:"epoch"` // vault epoch: above every epoch the writer knew
	Seen   map[string]uint64 `json:"seen"`  // device -> seq the writer had seen
	Files  map[string]cvMEnt `json:"files"`
}

type cvHWM struct {
	Device []byte            `json:"dev"`
	Epoch  uint64            `json:"epoch"`
	Devs   map[string]uint64 `json:"devs"`
	Ok     map[string]uint64 `json:"ok,omitempty"` // seq accepted by the user even if others saw more
	Files  map[string]cvMEnt `json:"files"`
}

// cvMan is the manifest state of an unlocked vault (guarded by CVault.mu).
type cvMan struct {
	dev     []byte
	hwm     cvHWM             // as saved locally
	files   map[string]cvMEnt // merged: manifests ∪ high-water mark ∪ own changes
	devs    map[string]uint64 // device -> highest seq known
	epoch   uint64
	dirty   bool
	warns   []CVWarning
	stale   []string // .zzc (non-conflict) older than known: AcceptWarnings re-stamps them
	missing []string // ids: AcceptWarnings writes tombstones
	devBack bool
	diskSeq map[string]uint64 // seq of each device's manifest on disk (last check)
	diskEp  uint64            // highest epoch on disk (last check)
	seenOwn uint64            // highest seq of this device that other manifests saw
}

func cvSubAEAD(mk, vid []byte, info string) (cipher.AEAD, error) {
	k := make([]byte, chacha20poly1305.KeySize)
	defer clear(k)
	if _, err := io.ReadFull(hkdf.New(sha256.New, mk, vid, []byte(info)), k); err != nil {
		return nil, err
	}
	return chacha20poly1305.NewX(k)
}

func cvSeal32(aead cipher.AEAD, magic string, ad []byte, pt []byte) ([]byte, error) {
	out := make([]byte, 4+chacha20poly1305.NonceSizeX, 4+chacha20poly1305.NonceSizeX+len(pt)+chacha20poly1305.Overhead)
	copy(out, magic)
	if _, err := rand.Read(out[4:]); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[4:], pt, append([]byte(magic), ad...)), nil
}

func cvOpen32(aead cipher.AEAD, magic string, ad []byte, b []byte) ([]byte, error) {
	if len(b) < 4+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || string(b[:4]) != magic {
		return nil, ErrCorrupt
	}
	pt, err := aead.Open(nil, b[4:4+chacha20poly1305.NonceSizeX], b[4+chacha20poly1305.NonceSizeX:], append([]byte(magic), ad...))
	if err != nil {
		return nil, ErrCorrupt
	}
	return pt, nil
}

func (v *CVault) vidHex() string { return hex.EncodeToString(v.vid) }

// loadHWM reads this PC's high-water mark (once per unlock).
func (v *CVault) loadHWM() (*cvMan, []CVWarning) {
	m := &cvMan{devs: map[string]uint64{}, files: map[string]cvMEnt{}}
	var warns []CVWarning
	v.store = CVState
	if v.store != nil {
		b, err := v.store.LoadCVState(v.vidHex())
		if err == nil && b != nil {
			pt, err := cvOpen32(v.hwmKey, cvHWMMagic, v.vid, b)
			if err == nil {
				err = json.Unmarshal(pt, &m.hwm)
				clear(pt)
			}
			if err != nil || len(m.hwm.Device) != cvIDLen {
				m.hwm = cvHWM{}
				warns = append(warns, CVWarning{Kind: CVWarnLocal, Text: msg("Το τοπικό σημάδι ελέγχου αυτού του υπολογιστή για τον φάκελο ήταν αλλοιωμένο· ξαναφτιάχτηκε από την τωρινή κατάσταση.")})
			}
		}
	}
	if len(m.hwm.Device) != cvIDLen {
		m.hwm.Device, _ = newCVID()
	}
	if m.hwm.Devs == nil {
		m.hwm.Devs = map[string]uint64{}
	}
	if m.hwm.Files == nil {
		m.hwm.Files = map[string]cvMEnt{}
	}
	m.dev = m.hwm.Device
	m.epoch = m.hwm.Epoch
	for k, s := range m.hwm.Devs {
		m.devs[k] = s
	}
	cvMergeInto(m.files, m.hwm.Files)
	return m, warns
}

type cvDiskMan struct {
	dev string // b32, from the file name
	m   *cvManifest
}

// readManifests reads m/*.zzm. Damaged ones are reported and skipped.
func (v *CVault) readManifests() ([]cvDiskMan, []CVWarning, error) {
	list, err := os.ReadDir(filepath.Join(v.Dir, cvManDir))
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var out []cvDiskMan
	var warns []CVWarning
	for _, e := range list {
		name := e.Name()
		if cvIgnore(name) || e.IsDir() {
			continue
		}
		raw, _, ok := cvParseNameExt(name, cvManExt)
		bad := func() {
			warns = append(warns, CVWarning{Kind: CVWarnManifestBack, Text: msgf("Ο κατάλογος ελέγχου m/%s είναι αλλοιωμένος ή άγνωστος και αγνοήθηκε.", name)})
		}
		if !ok {
			bad()
			continue
		}
		f, err := os.Open(filepath.Join(v.Dir, cvManDir, name))
		if err != nil {
			bad()
			continue
		}
		b, err := io.ReadAll(io.LimitReader(f, cvManMax+1))
		f.Close()
		if err != nil || len(b) > cvManMax {
			bad()
			continue
		}
		pt, err := cvOpen32(v.manKey, cvManMagic, append(append([]byte{}, raw...), v.vid...), b)
		if err != nil {
			bad()
			continue
		}
		var m cvManifest
		err = json.Unmarshal(pt, &m)
		clear(pt)
		if err != nil || !bytes.Equal(m.Device, raw) {
			bad()
			continue
		}
		out = append(out, cvDiskMan{cvB32.EncodeToString(raw), &m})
	}
	return out, warns, nil
}

// cvParseNameExt is cvParseName for another extension.
func cvParseNameExt(name, ext string) (raw []byte, conflict, ok bool) {
	if len(name) <= cvIDChars || !strings.Contains(strings.ToLower(name[cvIDChars:]), ext) {
		return nil, false, false
	}
	id := name[:cvIDChars]
	raw, err := cvB32.DecodeString(id)
	if err != nil || len(raw) != cvIDLen || cvB32.EncodeToString(raw) != id {
		return nil, false, false
	}
	return raw, name[cvIDChars:] != ext, true
}

func cvShortPath(p, id string) string {
	if p != "" {
		return p
	}
	return msgf("αρχείο %s…", id[:8])
}

// checkManifest compares the files just listed with the manifests and this PC's
// high-water mark, records warnings, and merges what is on disk into the state. It runs
// at the end of Refresh, with the new recs. seen: every id that has some file on disk.
func (v *CVault) checkManifest(recs map[string]*cvRec, seen map[string]bool) error {
	v.mu.Lock()
	m := v.man
	v.mu.Unlock()
	var warns []CVWarning
	if m == nil {
		m, warns = v.loadHWM()
	}
	disk, mw, err := v.readManifests()
	if err != nil {
		return err
	}
	warns = append(warns, mw...)
	own := cvB32.EncodeToString(m.dev)

	// manifests: merged view and their write counters
	expected := map[string]cvMEnt{}
	cvMergeInto(expected, m.files)
	diskSeq := map[string]uint64{}
	seenBy := map[string]uint64{}
	var maxEpoch uint64
	for _, d := range disk {
		cvMergeInto(expected, d.m.Files)
		if d.m.Seq > diskSeq[d.dev] {
			diskSeq[d.dev] = d.m.Seq
		}
		maxEpoch = max(maxEpoch, d.m.Epoch)
		for k, s := range d.m.Seen {
			if k != d.dev && s > seenBy[k] {
				seenBy[k] = s
			}
		}
	}
	devBack := false
	for dev, known := range m.hwm.Devs {
		got, ok := diskSeq[dev]
		switch {
		case !ok:
			devBack = true
			warns = append(warns, CVWarning{Kind: CVWarnManifestBack, Text: msgf("Λείπει ο κατάλογος ελέγχου m/%s…: το cloud τον έσβησε ή επέστρεψε παλιά κατάσταση του φακέλου.", dev[:8])})
		case got < known:
			devBack = true
			warns = append(warns, CVWarning{Kind: CVWarnManifestBack, Text: msgf("Ο κατάλογος ελέγχου m/%s… γύρισε σε παλιά έκδοση (%d αντί για %d): το cloud επέστρεψε παλιά κατάσταση του φακέλου.", dev[:8], got, known)})
		}
	}
	for dev, s := range seenBy {
		if got, ok := diskSeq[dev]; ok && got < s && got >= m.hwm.Devs[dev] && m.hwm.Ok[dev] != got && dev != own {
			devBack = true
			warns = append(warns, CVWarning{Kind: CVWarnManifestBack, Text: msgf("Ο κατάλογος ελέγχου m/%s… είναι παλιότερος απ' ό,τι έχουν δει οι άλλοι υπολογιστές: το cloud επέστρεψε παλιά έκδοσή του.", dev[:8])})
		}
	}
	if len(m.hwm.Devs) > 0 && maxEpoch < m.hwm.Epoch && !devBack {
		devBack = true
		warns = append(warns, CVWarning{Kind: CVWarnManifestBack, Text: msg("Οι κατάλογοι ελέγχου του φακέλου γύρισαν σε παλιά κατάσταση: το cloud επέστρεψε παλιά έκδοσή τους.")})
	}

	// files
	live := map[string]*cvRec{}
	for _, r := range recs {
		if !r.conflict {
			live[cvB32.EncodeToString(r.raw)] = r
		}
	}
	var stale []string
	ids := make([]string, 0, len(live))
	for id := range live {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := live[id]
		e, ok := expected[id]
		if !ok || r.mver >= e.V && !(r.mver == e.V && e.D) {
			continue
		}
		stale = append(stale, r.File)
		if e.D {
			warns = append(warns, CVWarning{Kind: CVWarnReappeared, Path: r.Path, Text: msgf("Το «%s» είχε σβηστεί ή αντικατασταθεί από νεότερο, αλλά εμφανίστηκε ξανά: το cloud επέστρεψε παλιό αρχείο.", r.Path)})
		} else {
			warns = append(warns, CVWarning{Kind: CVWarnRolledBack, Path: r.Path, Text: msgf("Το cloud επέστρεψε παλιά έκδοση του «%s»: η νεότερη που ξέρει το Zzip λείπει.", cvShortPath(e.P, id))})
		}
	}
	var missing []string
	for id, e := range expected {
		if !e.D && !seen[id] {
			missing = append(missing, id)
		}
	}
	sort.Slice(missing, func(i, j int) bool { return expected[missing[i]].P < expected[missing[j]].P })
	for _, id := range missing {
		p := cvShortPath(expected[id].P, id)
		warns = append(warns, CVWarning{Kind: CVWarnMissing, Path: expected[id].P, Text: msgf("Λείπει το «%s»: το cloud δεν το έχει (σβήστηκε έξω από το Zzip, επέστρεψε παλιά κατάσταση ή δεν έχει συγχρονιστεί ακόμα).", p)})
	}

	// what is on disk now (authentic, so never lower than a version it has) joins the state
	onDisk := map[string]cvMEnt{}
	for id, r := range live {
		sum, _ := hex.DecodeString(r.Ver)
		onDisk[id] = cvMEnt{V: r.mver, S: sum, P: r.Path}
	}
	merged := map[string]cvMEnt{}
	cvMergeInto(merged, expected)
	newInfo := cvMergeInto(merged, onDisk)
	ownMissing := diskSeq[own] == 0
	// do the manifests on disk already hold everything known? (else ours is rewritten)
	union := map[string]cvMEnt{}
	for _, d := range disk {
		cvMergeInto(union, d.m.Files)
	}
	behind := cvMergeInto(union, merged)

	v.mu.Lock()
	m.files = merged
	for d, s := range diskSeq {
		m.devs[d] = max(m.devs[d], s)
	}
	m.epoch = max(m.epoch, maxEpoch)
	m.warns, m.stale, m.missing, m.devBack = warns, stale, missing, devBack
	m.diskSeq, m.diskEp, m.seenOwn = diskSeq, maxEpoch, seenBy[own]
	m.dirty = m.dirty || newInfo || ownMissing || behind
	v.man = m
	v.mu.Unlock()
	return nil
}

// commit writes this device's manifest (if anything changed) and the high-water mark.
// Failures become warnings: the files themselves were written.
func (v *CVault) commit() {
	v.manMu.Lock()
	defer v.manMu.Unlock()
	v.mu.Lock()
	m := v.man
	if m == nil || !m.dirty || v.manKey == nil {
		v.mu.Unlock()
		return
	}
	own := cvB32.EncodeToString(m.dev)
	seq := max(m.devs[own], m.hwm.Devs[own], m.seenOwn) + 1
	epoch := m.epoch + 1
	man := cvManifest{Device: m.dev, Seq: seq, Epoch: epoch, Seen: map[string]uint64{}, Files: map[string]cvMEnt{}}
	for k, s := range m.devs {
		man.Seen[k] = s
	}
	man.Seen[own] = seq
	for k, e := range m.files {
		man.Files[k] = e
	}
	m.dirty = false
	aead := v.manKey
	v.mu.Unlock()

	fail := func(err error) {
		v.mu.Lock()
		m.dirty = true
		m.warns = append(m.warns, CVWarning{Kind: CVWarnLocal, Text: msgf("Ο κατάλογος ελέγχου του φακέλου δεν γράφτηκε (%s): θα ξαναδοκιμαστεί στην επόμενη αλλαγή.", err.Error())})
		v.mu.Unlock()
	}
	pt, err := json.Marshal(man)
	if err != nil {
		fail(err)
		return
	}
	b, err := cvSeal32(aead, cvManMagic, append(append([]byte{}, m.dev...), v.vid...), pt)
	clear(pt)
	if err == nil {
		err = os.MkdirAll(filepath.Join(v.Dir, cvManDir), 0o700)
	}
	if err == nil {
		err = cvWriteAtomic(filepath.Join(v.Dir, cvManDir, own+cvManExt), b)
	}
	if err != nil {
		fail(err)
		return
	}
	v.mu.Lock()
	m.devs[own] = seq
	m.epoch = epoch
	m.hwm.Epoch = max(m.hwm.Epoch, epoch)
	for k, s := range m.devs {
		m.hwm.Devs[k] = max(m.hwm.Devs[k], s)
	}
	cvMergeInto(m.hwm.Files, m.files)
	v.mu.Unlock()
	v.saveHWM()
}

// saveHWM stores the high-water mark (the merged state this PC has seen).
func (v *CVault) saveHWM() {
	if v.store == nil {
		return
	}
	v.mu.Lock()
	m := v.man
	if m == nil || v.hwmKey == nil {
		v.mu.Unlock()
		return
	}
	pt, err := json.Marshal(m.hwm)
	aead := v.hwmKey
	v.mu.Unlock()
	if err == nil {
		var b []byte
		b, err = cvSeal32(aead, cvHWMMagic, v.vid, pt)
		clear(pt)
		if err == nil {
			err = v.store.SaveCVState(v.vidHex(), b)
		}
	}
	if err != nil {
		v.mu.Lock()
		m.warns = append(m.warns, CVWarning{Kind: CVWarnLocal, Text: msgf("Το τοπικό σημάδι ελέγχου δεν αποθηκεύτηκε: %s", err.Error())})
		v.mu.Unlock()
	}
}

// learnHWM: after a Refresh, the high-water mark takes in what this PC has now seen
// (manifests and authentic files; never lower than before).
func (v *CVault) learnHWM() {
	v.mu.Lock()
	m := v.man
	if m == nil {
		v.mu.Unlock()
		return
	}
	cvMergeInto(m.hwm.Files, m.files)
	for k, s := range m.devs {
		m.hwm.Devs[k] = max(m.hwm.Devs[k], s)
	}
	m.hwm.Epoch = max(m.hwm.Epoch, m.epoch)
	v.mu.Unlock()
	v.saveHWM()
}

// noteLive records a file just written (new, or rewritten with a higher version).
func (v *CVault) noteLive(r *cvRec) {
	if r.conflict {
		return
	}
	sum, _ := hex.DecodeString(r.Ver)
	v.mu.Lock()
	if m := v.man; m != nil {
		id := cvB32.EncodeToString(r.raw)
		e := cvMEnt{V: r.mver, S: sum, P: r.Path}
		if old, ok := m.files[id]; !ok || cvNewer(old, e) {
			m.files[id] = e
		}
		m.dirty = true
	}
	v.mu.Unlock()
}

// noteGone records the removal of a file as a tombstone (conflict copies share the id
// of their original and leave no tombstone).
func (v *CVault) noteGone(r *cvRec) {
	if r.conflict {
		return
	}
	v.mu.Lock()
	if m := v.man; m != nil {
		id := cvB32.EncodeToString(r.raw)
		m.files[id] = cvMEnt{V: max(m.files[id].V, r.mver) + 1, P: r.Path, D: true}
		m.dirty = true
	}
	v.mu.Unlock()
}

// knownVer: the highest version known for an id (for the next rewrite).
func (v *CVault) knownVer(raw []byte) uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.man == nil {
		return 0
	}
	return v.man.files[cvB32.EncodeToString(raw)].V
}

// Warnings lists the signs of an old or incomplete state found by the last Refresh (or
// by writing the manifest). Empty when everything matches.
func (v *CVault) Warnings() []CVWarning {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.man == nil {
		return nil
	}
	return append([]CVWarning(nil), v.man.warns...)
}

// AcceptWarnings takes what is in the cloud now as the correct state: files older than
// known are re-stamped as current, missing files are recorded as deleted, and manifests
// that went back are accepted as they are.
func (v *CVault) AcceptWarnings(ctx context.Context) error {
	if err := v.begin(); err != nil {
		return err
	}
	v.mu.Lock()
	m := v.man
	if m == nil {
		v.mu.Unlock()
		v.end()
		return nil
	}
	stale, missing := append([]string(nil), m.stale...), append([]string(nil), m.missing...)
	for _, id := range missing {
		e := m.files[id]
		m.files[id] = cvMEnt{V: e.V + 1, P: e.P, D: true}
	}
	if m.devBack {
		m.hwm.Devs, m.hwm.Ok, m.devs = map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
		for d, s := range m.diskSeq {
			m.hwm.Devs[d], m.hwm.Ok[d], m.devs[d] = s, s, s
		}
		m.hwm.Epoch, m.epoch = m.diskEp, m.diskEp
	}
	m.dirty = true
	v.mu.Unlock()
	var err error
	for _, f := range stale {
		r, rerr := v.rec(f)
		if rerr != nil {
			continue
		}
		if err = v.rewriteMeta(ctx, r, r.Path); err != nil {
			break
		}
	}
	v.commit()
	v.end()
	if err != nil {
		return err
	}
	return v.Refresh(ctx)
}
