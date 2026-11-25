# «Αντίγραφα ασφαλείας» (2.6.0): design

Encrypted, deduplicated, incremental backups to an external disk, with snapshots by date,
restore (all / selected / to the original place / elsewhere / in-memory view) and a check.
Files: `core/backup.go` (repo, keys, chunks), `core/backup_snap.go` (snapshot index codec),
`core/backup_run.go` (walk, backup), `core/backup_restore.go`, `core/backup_prune.go`
(retention, two-phase prune, check), `core/backup_drive.go` (drive identity, pure),
`core/backup_windows.go` / `_other.go` (shared-read open, attributes, lock file, volume info,
eject), `backup.go` (page data, dashboard inputs, pure), `backupui_windows.go` (page, dialogs,
triggers, `--backup-run`).

## Why a new repository format (and not the cloud-vault engine)

`cvault` is one encrypted file per source file: no content dedup, no history (a changed file
replaces the old one), and a per-file manifest built for several PCs syncing. A backup needs
the opposite: many dated versions of the same tree, sharing unchanged data. So the repository
is new, but built from the same primitives and rules: Argon2id with the KDF floor
(`checkParams`, = MaxParams), XChaCha20-Poly1305, HKDF-SHA256, atomic temp + fsync + rename,
the recovery-slot format (`SealStoreRecovery`), strict decoders with limits.

## On the disk

```
X:\ZzipBackup\<repo-id: 32 hex>\
  repo.json                    config: format, version, repo_id, argon2id params, salt, nonce,
                               key = AEAD(KEK, master key), kcv. AD = every other field,
                               length-prefixed. Unknown fields: refused (new version needed).
  recovery.zzrk                recovery slot (purpose "backup", bound to repo_id)
  snapshots/<26 base32>.zzs    one encrypted index per run
  data/<2 hex>/<64 hex>.zzb    one encrypted chunk per file, named by its keyed hash
  prune.zzp                    the prune plan while a prune runs (encrypted)
  lock                         held while a backup / prune / check runs (left in place:
                               Windows deletes it on close; elsewhere a flock, never
                               removed, so two holders cannot lock two files of one name)
  readers                      held shared by a restore / view, exclusively by a prune
```

- No plaintext names anywhere: folders and files of the source exist only inside the
  encrypted snapshots; chunk names are HMACs. «ZzipBackup» says it is a Zzip backup (so the
  user and Zzip can find it), nothing more.
- Keys: master key (32 random bytes) wrapped by Argon2id(password). From it, HKDF(salt =
  repo_id): `id` (HMAC key for chunk ids and file hashes, and the chunker's gear table),
  `data` (chunk AEAD), `snap` (snapshot and plan AEAD), `kcv` (16-byte key check value).
  Changing the password re-wraps the master key only (seconds, no data rewritten). It is
  NOT a key rotation: whoever kept a copy of the old repo.json (or of the whole disk) and
  knows the old password still gets the master key, which opens every snapshot, also the
  ones written later. The dialog and the page say so: if the old password leaked, start a
  new backup on another (or an emptied) disk. A real «Νέο κλειδί» (a new master key) would
  mean re-encrypting every chunk and snapshot, i.e. a new repository plus handling two
  repositories on one disk in the setup; not done in 2.6.
- **Chunking**: content-defined (gear hash, FastCDC-style normalisation), min 512 KiB,
  average 1 MiB, max 4 MiB, gear table derived from the `id` key so boundaries do not
  fingerprint content across repos. Files below 512 KiB are one chunk.
- **Chunk id** = HMAC-SHA256(id key, plaintext). Identical data in any file or snapshot is
  stored once, and the name says nothing about the content without the key.
- **Chunk file**: `ZZB1 | ver | nonce 24 | AEAD(data key, AD = magic‖ver‖repo_id‖id)` over
  `flag (raw/zstd) | len | data | zero padding`. zstd is kept only when it saves ≥ 3 %
  (already-encrypted .zzip, JPEG, video are stored raw). The id is re-computed on read, so a
  valid chunk renamed to another id is refused too.
- **Padding**: every chunk and snapshot is padded to Padmé buckets (≤ 12 % overhead,
  leaks O(log log n) bits of the size); small chunks to 4 KiB.
- **Snapshot** (`.zzs`, same envelope, AD binds repo_id and the snapshot id = file name):
  zstd of a compact binary index: time, sequence number, parent, partial flag, host, the
  sources (label + original path), counts, and per entry: source, path, kind, size, mtime,
  creation time, attributes, file hash (HMAC of the whole content) and chunk ids. Decoder:
  versioned, every count and length bounded, decompression capped (fuzzed).

Why one file per chunk (and not packs like restic/borg): crash safety and prune become
trivial (a chunk is there or not; prune deletes files, never rewrites), the dedup check is a
directory listing, and a check can name the exact damaged chunk. Cost: many files for many
small sources, and on exFAT with large clusters a small file takes a whole cluster. The page
says when the disk is exFAT; NTFS is recommended.

## Backup run

1. Lock, open the newest snapshot (complete or partial) as the parent, list `data/`.
2. Walk the sources. Not followed: junctions, symlinks, mount points. Skipped with a count:
   OneDrive/cloud placeholders that are not on the PC (reading them would download them),
   files locked exclusively by another program (sharing violation; there is no VSS: it needs
   administrator rights and is not implemented, the page says so), unreadable ones.
   Excluded: temp/tmp/cache/caches/node_modules/`__pycache__`, `$Recycle.Bin`, `System Volume
   Information`, `.zzip-open`, Zzip's own working folder (`%LOCALAPPDATA%\Zzip`), wipe fillers,
   `*.tmp`, `~$*` (Office), `Thumbs.db`, the backup disk itself, plus the user's patterns.
   `.zzip` files and locked-folder vaults are ordinary files: copied as they are (already
   encrypted). Long paths: Go's `os` adds `\\?\` itself.
3. Unchanged file (same size, mtime and attributes as in the parent): its chunk list is reused,
   the file is not read. Otherwise it is read with share-read/write/delete (open files are
   readable), chunked, hashed; only chunks not on the disk are written (temp, fsync, rename).
   A file that changed while it was read (size/mtime before ≠ after) is read once more; if it
   changed again it is stored as read, with a note, and marked stale, so the next run reads
   it again even when its size and time then look unchanged. A file deleted between the
   scan and its reading counts as «διαγράφηκε στο μεταξύ», not as unreadable. A path longer
   than the index holds (32 KiB of UTF-8) is skipped with a note; the snapshot writer drops
   such an entry too, so writer and reader limits agree.
   **The backup disk failing is not a source failing**: a write error on the backup disk
   (full: «Ο δίσκος αντιγράφων γέμισε…», or any other) stops the run with that error; no
   complete snapshot, no «Τελευταίο αντίγραφο», no prune. Checkpoints written before stay
   and the next run resumes from them. A source that cannot be read is skipped as before.
4. Every 5 minutes / 2 GiB a **partial** snapshot is written (checkpoint). A crash or «Διακοπή»
   leaves the repo consistent (only whole chunks and whole snapshots exist) and the next run
   resumes from the checkpoint without re-reading what it covered. The run ends with the
   complete snapshot written atomically; older partial snapshots are then deleted.
5. Progress: bytes read / total (from the walk), speed, ETA, files, new data stored.

## Retention and prune (two-phase, crash-safe)

- Keep: the newest snapshot, the newest one in each calendar day of the last 7 days, each
  ISO week (Monday-Sunday) of the last 4 weeks and each month of the last 12 months
  (defaults; set on the page), counted back from the newest complete snapshot, not from the
  clock (a disk left in a drawer for a month keeps its history). Days without a snapshot
  count too: «7 ημερήσια» is the last 7 days, not the last 7 days that had a backup.
  Partial («ημιτελές») snapshots older than the newest complete one go.
- Prune, under the lock: (1) delete forgotten snapshots; (2) **mark**: every chunk on the disk
  not referenced by any remaining snapshot is written to `prune.zzp`; (3) **sweep**: the
  references are computed again from the snapshots on the disk *now* and only listed chunks
  still unreferenced are deleted; (4) the plan is deleted. A crash between mark and sweep
  leaves the plan; anything a later backup re-used from it is referenced again and survives
  step 3. Temp files of a killed run are removed.
- Prune also takes `readers` exclusively. A restore or a viewer holds it shared, so a prune
  never deletes chunks under them: while one reads, the prune does nothing
  (`ErrBKReading`; the automatic one after a backup is simply skipped, the next run does
  it). Backups and checks do not take `readers`: viewing while a backup runs still works.

## Check («Έλεγχος αντιγράφου»)

- Quick: every snapshot decrypts and decodes, every referenced chunk exists, and a random
  sample (5 %, at least 64 chunks) is read and verified (AEAD, then the id).
- Full: every chunk is read and verified.
- Report: damaged / missing chunks with the affected files («snapshot of 12/11 18:04 ·
  Έγγραφα/…»), damaged snapshots, chunks nobody uses (prune removes them).
- A chunk that fails its check (AEAD or id) is moved aside (`.~zzbad-<name>`, removed by
  the next prune). The next backup no longer finds it, so every file that still has that
  content is read again and the chunk written anew: the advice «Κάνε τώρα νέο αντίγραφο»
  really heals what the PC still has; versions that are gone from the PC stay lost (the
  report says so).
- Damaged snapshots: names Zzip never writes in `snapshots/` are ignored (not damage). A
  snapshot that does not decrypt or decode stops the prune (its chunks cannot be told from
  garbage); after the check the page offers «Να αφαιρεθούν;» (confirmation, default No).
  `RemoveDamagedSnapshots` re-reads each one under the lock and deletes only those still
  failing as damaged (not on a read error of the disk). The automatic prune's error is shown.
- Rollback: each snapshot has a sequence number; this PC remembers the highest it wrote
  (`LastSeq`) and the id of its newest complete snapshot (`LastSnap`, random, says
  nothing). `BackupRolledBack`: the disk's highest number is lower, or that snapshot is gone
  and nothing newer replaced it (the disk was replaced by an older copy, or snapshots were
  deleted). Newer snapshots (another PC) are not a rollback. It is reported by the check,
  the snapshot list and **by every backup** (`BackupReport.RolledBack`: the result window,
  the notification of an automatic run). A new snapshot is numbered
  max(highest on the disk, `LastSeq`) + 1, so it always sorts above an old copy's.

## Restore

- Browse snapshots by date, the tree inside one, or search by name.
- Restore everything, a folder or files, to the original place or to a chosen folder (then
  `<folder>\<source label>\…`; two sources with the same label, e.g. two «Projects», get
  «Projects» and «Projects (2)», never one merged folder). An existing file is never overwritten silently: the choice
  is «Παράλειψη / Αντικατάσταση / Κράτα και τα δύο (2)» (`Name (2).ext`, `(3)`, …).
- Each file is written to a temp file next to it, its HMAC is checked against the snapshot,
  then it is renamed into place; mtime, creation time (Windows) and attributes are set.
  A mismatch or missing chunk leaves the target untouched and is reported.
- **No writing through links.** Below the restore base (the source folder, or the chosen
  folder, whose `<source label>` folder is checked too) every folder is made one at a time
  (`Mkdir`, never `MkdirAll`) and checked with `Lstat`: a symlink, junction, mount point or
  other reparse point (Windows: `FILE_ATTRIBUTE_REPARSE_POINT`, its tag read with
  `FILE_FLAG_OPEN_REPARSE_POINT`; a OneDrive cloud tag is a real folder) or a file in its
  place fails. A folder that fails takes everything inside it with it («ο φάκελος που το
  περιέχει δεν επανήλθε»). The folders are checked again right before the final rename.
  (A program racing between that check and the rename is not excluded; it would need to
  run as the user on this PC already.)
- Not «Αντικατάσταση»: the final rename does not replace (Windows `MoveFileEx` without
  `MOVEFILE_REPLACE_EXISTING`; elsewhere a hard link), so a file that appeared meanwhile is
  kept and reported. «Αντικατάσταση» replaces only a regular file, never a link or folder.
- A restore holds `readers` (see prune) and first checks that its snapshot is still on the
  disk (it may have been pruned since the wizard opened it).
- «Προβολή»: text, PDF and images open in the in-memory viewers, never written to the disk.
- Paths from the index are checked again (no `..`, drive, ADS, trailing dot/space, and the
  device names of `isReservedWin`: CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM/LPT 0-9 and
  ¹²³, also with an extension or with spaces before it).

## Password and recovery

- A repo password with the usual rules (≥ 20 characters, strength ≥ 70 bit), or the
  session password if the user ticks it (the same rules; it does not follow later changes of
  the session password, said in the dialog).
- Automatic runs (disk plugged in, schedule) need the key without anyone typing:
  «Να θυμάται αυτός ο υπολογιστής το κλειδί» keeps the master key DPAPI-sealed for this
  Windows account (`%LOCALAPPDATA%\Zzip\backup\<repo-id>.key`), with backup-specific DPAPI
  entropy bound to the repo id (`SealBackupKey`; not the shared `DPAPIJournal`, so a blob
  of another part of Zzip or of another repository does not open as this key, nor this one
  there). A key remembered by 2.6.0 (no entropy) is read once and sealed again the new way.
  The disk alone, lost or stolen, is still only openable with the password or the kit.
  Off: automatic runs ask.
- The box is on by default only when the Windows drive is BitLocker-encrypted
  (`BitLockerStatuses`; unknown counts as not). Otherwise it starts off, the page and the
  setup say why, and turning it on shows a warning first (the key is then protected only by
  the Windows logon password of whoever gets the PC).
- Recovery kit: the repo joins `extraRecoveryStores`; slot `recovery.zzrk` holds the master
  key, bound to repo_id. «Ξέχασα τον κωδικό» opens it, checks the kcv, and sets a new
  password. The slot is resealed when the repo is unlocked and the kit changed.

## Triggers

- «Αντίγραφο τώρα» on the page.
- Disk connected: the running (tray) Zzip handles `WM_DEVICECHANGE`/`DBT_DEVICEARRIVAL`
  for volumes, identifies the disk by volume GUID, else serial + size, then confirms the
  repo id folder is there (drive letters change). Setting: ask (default) or run silently.
  **A silent run needs the volume-GUID match** (the very volume the user chose on this
  PC). A disk recognised only by serial/label or by the repository folder on it (anyone
  can copy repo.json to a disk of theirs) gets the question, with a line saying why and
  that «Επιλογή δίσκου…» binds it again. The scheduled run (`--backup-run`, also «Δοκιμή
  αυτόματου αντιγράφου») follows the same rule: no GUID match, no silent run; it notifies
  and waits (`Due`).
- Schedule: daily / weekly, Task Scheduler task `Zzip\Αντίγραφα ασφαλείας` (the schedclean
  XML, `--backup-run`), which runs only when the disk is connected, else waits for it.
  «Εκτέλεση τώρα» through the task path uses a one-time token (`BackupNowToken`, M4 rule).
- At the end: «Αποσύνδεσε τον δίσκο με ασφάλεια» (`CM_Request_Device_Eject` on the disk's
  parent device; a veto names the program that holds it) and the ransomware advice.

## Honest notes (on the page)

- 3-2-1: three copies, two kinds of media, one elsewhere. One disk next to the PC is not
  enough against fire, theft or a flood.
- Forgotten password and no recovery kit: nothing can be recovered, by anyone.
- Disks fail; run «Έλεγχος αντιγράφου» now and then and replace a disk that reports errors.
- Keep the disk disconnected between backups: ransomware encrypts every connected disk.
- Test a restore once a month (the dashboard reminds).

## Dashboard and privacy

- A «Αντίγραφα ασφαλείας» row: not set up → «Ανενεργό» (counts 30 %), ≤ 14 days → OK,
  14–30 → amber, > 30 or a failed check → «Χρειάζεται εσένα». «Χρειάζεσαι εσύ» items for
  the same, and «Δοκίμασε μια επαναφορά» when none was tested for 30 days.
- The local state (`HKCU\Software\Zzip\Backup*`) keeps the repo id, the volume identity, the
  sources, the times and the last 10 runs as counts only (files, bytes, new bytes, skipped,
  errors via `SafeErrText`). The times, counts and rollback numbers belong to one
  repository (`backupState.Repo`): choosing another disk forgets them, so it shows neither
  a false «Ενημερωμένο» nor a false rollback. The activity log records backups as `actLock/areaBackup` and
  restores as `actUnlock/areaBackup`, counts only. No file names leave the encrypted repo.

## Hooks (files owned by others)

1. `main_windows.go`: page index 13 in `pageNames`/`pageSubs` (`ui_pages.go`), the page in
   the content list, `showPage`, `navRowOf` (under «Έλεγχος & διαγραφή»), `--backup-run`.
2. `panic_windows.go`: `WM_DEVICECHANGE` → `backupDeviceChange`.
3. `wipeui_windows.go`/`ui_pages.go`: a 10th action card «Αντίγραφα ασφαλείας…».
4. `dashmodel.go`/`dash_windows.go`: the row, needs and `goBackup`.
5. Installer: delete the task on uninstall.
