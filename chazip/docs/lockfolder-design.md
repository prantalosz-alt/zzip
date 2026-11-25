# «Κλειδωμένοι φάκελοι» (locked folders), Zzip 2.3.0

Goal (user): «Φωτογραφίες» and «Λήψεις» locked together with the work session: type the
password once; everything locks again on exit / Panic / Win+L / idle.

## Pieces

| Piece | Where | Notes |
|---|---|---|
| Engine | `core/lockfolder.go` | `LockedFolder` = a `CVault` (core/cvault.go, unchanged) stored in `<folder>\.zzipvault\vault`. Create/Open/Close, `Lock` (the job), `Restore`, `Export`, `ReplaceFromFile`, `ImportFiles`, `SurveyFolder`. |
| Platform | `core/lockfolder_windows.go`, `_other.go` | attribute/reparse-tag classification, share-deny-write open, background I/O priority, hidden+system+pinned box, change notifications. |
| Images | `core/lockfolder_image.go` | sniffed (never by extension) JPEG/PNG/GIF/BMP/WEBP/TIFF decoders (`x/image` has bmp, webp, tiff), EXIF orientation + embedded EXIF thumbnail parser, `MakeThumb`, encrypted thumbnail cache. |
| Watcher, exports | `core/lockfolder_watch.go` | `LockedFolder.Watch` (auto-lock N minutes after a file stops changing), `LFExports` (DPAPI journal of exported files). |
| Page | `lockfolderui_windows.go` | thumbnail grid (custom-drawn, virtualised paint), list, search, sort by date/name/size, open/open-with/export, add folder (Known Folders), lock, restore, session hooks. |
| Viewer | `imageview_windows.go` | in-memory viewer: next/prev, zoom (wheel, +/−, fit, 1:1), pan, rotate, fullscreen. A `memViewer`, so `closeViewers` (Panic/lock) closes it. |
| Scan | `scan.go` | «Έλεγχος & διαγραφή» also finds photos (and, optionally, videos). |

## Decisions

### Vault location: inside the folder (`<folder>\.zzipvault`)

Chosen over `%LOCALAPPDATA%\Zzip\folders\<id>`:

* **Same volume, always.** Pictures/Downloads are often redirected (D:, OneDrive). A vault
  under LOCALAPPDATA would be on C: — locking 50 GB of photos from D: would need 50 GB free
  on C:, and run at copy speed across disks. Inside the folder the extra space is one file
  at a time plus 64 MB reserve (checked before every file).
* **Travels with the folder** (moved, restored from backup, other Windows install) and is
  found again by path alone (the list of folders is just paths in the settings).
* Costs: the box is visible to anyone who shows hidden+system files and can be deleted by
  the user (only ciphertext is lost — which is everything; documented as «never delete
  .zzipvault»). Inside OneDrive it is synced: the cloud sees ciphertext, sizes rounded to
  4 KB and file counts (as with «Φάκελος cloud»), and it is marked *always keep on this
  device* (FILE_ATTRIBUTE_PINNED) so OneDrive never dehydrates the vault itself.
* The layout `vault\` (an unmodified cloud vault), `journal.zzj`, `thumbs.zzt` keeps
  `cvault.go` untouched (no new names in its folder, so `Refresh` reports no problems).

### Lock job (resumable, cancellable, crash-safe)

Per batch (≤ 32 files, ≤ 256 MB):

1. ids for every file are drawn and the **journal is written first** (encrypted with an
   HKDF sub-key of the vault master key; atomic rename).
2. each file is opened share-deny-write (a writer that still holds it → postponed; a file
   that grows while read → `errCVShort` → postponed) and encrypted into its `.zzc`.
3. each `.zzc` is decrypted in full and compared byte by byte with the original
   (`verifyLocked`, same check as `ShredOriginals`); a copy that does not verify is
   removed, the original is untouched.
4. the journal marks the verified entries.
5. each original is reopened **exclusively**, checked to be the same file with the same
   SHA-256 and only then overwritten with `Method` (DoD 7 passes by default, as
   ShredVerified/ShredOriginals: `shredOpenEx`) and deleted; folder names are scrubbed,
   emptied sub-folders removed (their names tell what was in them).
6. the manifest is committed and the journal removed.

Resume (next unlock): an entry without a `.zzc` → nothing to do; `.zzc` but original gone
→ was shredded; both → verify then shred; a copy that does not verify is removed **only if
the journal never marked it verified** (a verified copy is kept even if the original no
longer matches: it may be half-overwritten). Stale `.~zz*.tmp` are removed.

Cancel / out of space / vault locked: every copy of the current batch whose original is
still intact is removed, so each file is in exactly one place (tested).

Shred failure halfway → the verified copy is kept, reported «Failed».

Skipped: reparse points except hydrated cloud files (reparse tag `IO_REPARSE_TAG_CLOUD*`),
cloud placeholders (RECALL_ON_DATA_ACCESS / RECALL_ON_OPEN / OFFLINE: reported, hydrated
only after asking — `LockOptions.Hydrate`), system files, `desktop.ini`/`thumbs.db`,
partial downloads (`.crdownload .part .partial .download .opdownload .!ut .tmp`, `~$`),
`.zzip`, other vaults. Not forced: files in use (`isLocked`, Office owner files).

Background priority: the job thread runs in `THREAD_MODE_BACKGROUND_BEGIN` (CPU + I/O)
unless `Force` (Panic).

### Thumbnails

Made only in memory (EXIF thumbnail if ≥ 144 px, else full decode, ≤ 120 MP), upright, 192
px JPEG; cached in `thumbs.zzt`: append-only records `[u32 len][XChaCha20-Poly1305(sub-key,
AD = vault id)(file id ‖ 0 ‖ jpeg)]`; a torn tail is ignored; `CompactThumbs` drops stale
ones. Windows never sees an image file, so nothing reaches thumbcache_*.db.

### Session

* Unlock: with an active session the page (and a 10 s ticker) opens every folder with
  `sessionPassword()`. A folder the session password does not open is not retried in that
  session (each try costs a 1 GB Argon2); the page then shows a password box. Without a
  session the user can type the password.
* `onSessionEnd(force)` → `lfSessionEnd`: on the UI thread, at once: thumbnails disposed,
  list cleared, UI forgets the handles (image viewers are closed by `closeViewers`). In a
  goroutine: temp copies closed (`closeHolders`) and locked back, exported files relocked,
  new plaintext locked (`LFAutoLock`, default on; Panic: `Force`, ≤ 10 min, else ≤ 30 min),
  then `Close()` wipes the keys. **Trade-off:** locking needs the vault keys, so the job's
  own handle keeps them until it finishes (seconds for a few new downloads); browsing and
  viewing are gone immediately. Whatever is not finished stays in the journal and is
  completed at the next unlock.
* Exports: `LFExports` (DPAPI, `%LOCALAPPDATA%\Zzip\lockfolder-exports.journal`). At the
  session end: unchanged → shredded; changed → imported back next to the original
  («name (2)»), verified, shredded; in use → kept for next time. The session tracker
  (`extractTracker`) is not used because its write-back targets a .zzip archive.

## Honest limits (UI + ΔΙΑΒΑΣΕ_ΜΕ)

Other programs (Photos app, Explorer) cannot see locked files until «Επαναφορά φακέλου».
Existing backups (OneDrive, Google Photos, iCloud, Windows Photos, phone) are not touched.
SSD spare blocks may keep fragments of the originals (recommend BitLocker). The first lock
of a big library takes hours. New downloads are plaintext until locked. Decoded images live
in Go memory (zeroed after use where the type allows) and in GDI bitmaps (freed, not
zeroed). Videos/HEIC/RAW open only through a temporary plaintext copy.

## 2.3 security review (fixed; regression tests in `core/lockfolder_sec23_test.go`, `scan_test.go`)

* **Image decoding** has one entry point, `decodeImage`, used by the viewer (`DecodeImage`), the thumbnails (both the main image and the EXIF thumbnail) and, header only, by the scan (`ImageHeader`). The header gives the size and an estimate of what the decoder will allocate: bytes per pixel by colour model and bit depth (16-bit PNG/TIFF = 8), PNG Adam7 ×2, WEBP ×2, and for JPEG the padded planes from the sampling factors, the K plane plus CMYK result, and 256 B per block per component for progressive files. Limits: ≤ 64 MP, ≤ 256 MiB for the decoder, ≤ 512 MiB with the viewer's upright NRGBA copy, ≤ 64 JPEG scans, EXIF thumbnail side ≤ 2048. The input is read through a deadline reader (8 s), and the decoded bounds must match the header. GIF: `gif.Decode` stops at the first frame, and Go refuses frames larger than the logical screen. Each fuzzer (DecodeImage, MakeThumb, ExifOrientation) ran for 60 s with no stall; the corpora replay within 2 s / 300 MiB per input.
* **Vault detection**: a folder is skipped only if its `vault.json` parses as a real vault (`readCVConfig`), and it is then listed under Skipped. `.zzip`, `*.~zzr`, `.~zz*` files are listed, never silently ignored. Restore temp files carry part of the vault id, so the cleanup after a crash cannot match the user's own files. `$Recycle.Bin`/`System Volume Information` are skipped only at the volume root. Only this folder's own box is skipped by name.
* **Exports**: the volume serial + file ID and the final path are recorded at export. At relock the file is opened once (no link followed), then checked: same ID and the same final path (a junction anywhere on the way changes it). It is hashed, imported back if changed, and shredded, all through that one handle. Otherwise it is left alone (`LFReasonMoved`).
* **Session password**: used only through `Keyring.Use` from the background goroutine (no Go-string copy). It is tried only for folders still locked and not yet tried in this session, and only if `LockedFolderKDFOK` (CVaultKDFOK) accepts the vault's Argon2 settings. Otherwise the page shows the password box. The Argon2 cache itself refuses weak settings (`argonKey`). Creating a folder no longer runs Argon2 on the UI thread.
* **Scan**: cloud-only files are never read for the 200×200 rule (size rule only). `scanFolderAll` skips `.zzipvault`, links/junctions and cloud-only files.

## QA round 2.3.0 (fixed; tests in `core/lockfolder_qa_test.go`, `scan_test.go`)

* **Scrub dummies** (`core/scrub.go`): every dummy name ends in the reserved marker `~z.tmp`, after a first character (`!`, `~$` or a letter/digit) and hex only (`IsScrubDummy`). A suffix, not a prefix: the first character must vary to spread the dummies over the sorted index. On Windows dummies are created `FILE_FLAG_DELETE_ON_CLOSE` and held open until the scrub ends, so a killed process leaves none. Elsewhere they are removed, only when empty, by `LFCleanDummies` at startup, on resume and in `cleanTmp`. The lock scan never counts them as user files.
* **Half-shredded originals**: the "verified" journal record, written before any overwrite pass, carries the original's volume + file ID and size. Resume recognises a half-overwritten original by that identity, also under the random name an interrupted shred gives it, and finishes the shred instead of locking the garbage. A failed overwrite in a running job is retried at once and otherwise kept in the journal (never rescanned). Restore first finishes an interrupted lock job; the bug where the garbage kept the real name and the photo became «(2)» came from a Restore that ran after a crash mid-shred.
* **Out of space**: a file that does not fit is postponed («δεν χωράει»); the others go on.
* **Moved folder**: journal paths are relative to the folder.
* **Restore after a kill**: an incomplete restore temp file (with this vault's id) is shredded by the next Lock. A restored file whose copy was not yet removed is detected (same path, size and content) and only shredded; the existing copy is reused.
* **Speed** (2,000 small photos, Linux tmpfs): Lock 2m15s → 42s (each folder scrubbed once per job, not once per batch), Restore 38s → 2.5s (fingerprints computed while decrypting; tombstones written in batches of 512 instead of rereading the index for every file).
* **Images**: besides the absolute caps, an image may not make the decoder allocate more than 64 MiB + 64 × its file size (a few bytes of progressive JPEG or zero-filled 16-bit PNG claiming a huge picture are refused before allocating).
* **Scan**: more RAW/photo formats (.pef .srw .nrw .rwl .3fr .x3f .jfif .avif). Only known app/game install and cache roots are skipped (not Games/Temp/Icons). An icon is smaller than 200 px on both sides or under 200×200 in area. The header is read as far as needed (`core.ReadImageHeader`: 4 KB, then 16, 64…), and never for cloud-only files.
