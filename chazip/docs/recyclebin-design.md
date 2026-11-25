# «Κάδος (ασφαλής)»: design (Zzip 2.4.0)

User request: empty the Recycle Bin through Zzip with Gutmann (35 passes), and read the
bin safely from Zzip.

## Files

| File | What |
|---|---|
| `core/recyclebin.go` | `$I` parsing, pairing, folder counting, in-memory read, restore, shred job, status |
| `core/recyclebin_windows.go` | bin folders (current SID only), no-replace move, shell refresh |
| `core/recyclebin_linux.go`, `core/recyclebin_other.go`, `core/recyclebin_unix_other.go` | test and portability stubs |
| `core/recyclebin_test.go` | parsing (v1/v2, hostile input, fuzz), pairing/orphans, restore with collisions, shredding with both methods, certificate, status |
| `recyclebinui_windows.go` | the page, previews, restore, shred jobs, `--empty-bin`, right-click verb, automatic emptying |

## Reading the bin

* Folders: `X:\$Recycle.Bin\<SID>\` on every fixed and removable drive, where `<SID>` is
  the SID of the process token (`userSID`). **Only the current user's folder** is read:
  other users' folders are never listed or opened. The page says so.
* The bin folder must be a real folder (not a link or junction); otherwise it is skipped.
* Entries are paired by the text after `$I` / `$R`, case-insensitively. Orphans are kept
  in the list, because Explorer hides them but their data or their original name is
  still on the disk:
  * `$I` without `$R`: "Μόνο στοιχεία"; it can only be shredded;
  * `$R` without `$I`: "Χωρίς στοιχεία"; it can be shredded or restored to a folder you
    choose;
  * an invalid `$I`: "Κατεστραμμένα στοιχεία"; the `$R` can still be shredded or
    restored to a folder you choose.
* `$I` format (little-endian), read with `ParseRecycleInfo`:
  * v1 (Vista–8.1): version 8 bytes, size 8, FILETIME 8, path 520 bytes (UTF-16, padded
    with NULs): 544 bytes in all;
  * v2 (Windows 10+): version 8, size 8, FILETIME 8, length 4 (characters, NUL
    included), path.
* The parser refuses, and never guesses: files under 24 bytes or over 64 KiB, unknown
  versions, a size over int64, a length of 0, over 32768 or past the end, a path without
  its NUL, and an empty path. Unpaired surrogates become U+FFFD, which also makes the
  path invalid for a restore. A FILETIME of 0 or past the year 9999 is shown as "—".
  The tests cover hostile input; `FuzzParseRecycleInfo` checks that nothing panics and
  that whatever is accepted can be written again and read the same.
* `$R` folders are walked to count their files and bytes, without following links or
  junctions (at most 200 000 files and 64 levels; past that the size is shown as "> …").
* `RecycleBinStatus` (for the overview) reads only the `$I` files and uses the `$I` size
  for folders, so it is fast.

## Preview

Only inside Zzip, from memory, read straight from the `$R` file (`ReadRecycleFile`). The
file must be a plain file (no links), really inside the bin (links resolved), within
the viewer's limit, and the file that is opened must be the one that was checked
(`os.SameFile`). Nothing goes through the shell, so Explorer builds no thumbnails, and
nothing is added to Recent or copied to temp.

* text: `openTextViewer` with no archive (read-only);
* PDF: `openPDFViewer` (WebView2). Without WebView2 there is **no** temp-file fallback;
* images: `openImageViewer`, with every image in the list (◀ ▶);
* other types: details and «Επαναφορά» only.

## Restore

Decision: **direct move, without the shell's «undelete» verb**. Reasons:

* the verb needs the shell to enumerate the bin (IShellFolder of CLSID_RecycleBin and
  IContextMenu `undelete`). That is exactly the Explorer path this page avoids
  (thumbnail, icon and property handlers run on the items), and the verb name is not
  a documented canonical verb;
* a move on the same volume is atomic, keeps the data where it is (nothing is copied),
  and can be tested.

`RestoreRecycleItem`:

1. Target: the original path, or a folder you choose plus the original name.
2. `ValidRestorePath` accepts only `X:\…` with no UNC or device paths, no `.`/`..`/empty
   parts, no named streams, no forbidden characters, no trailing dot or space, no
   reserved names (the shared `isReservedWin` of `archive.go`: CON, PRN, AUX, NUL,
   CONIN$, CONOUT$, COM0-9/LPT0-9 and the superscript COM¹²³/LPT¹²³ that Windows also
   reserves, checked as written and NFKC-folded), and no U+FFFD. The target must be on
   the bin's drive (`ErrRestoreOtherDrive`).
3. Every folder on the way, from the drive root down to the parent, is checked with
   `Lstat` (`mkdirNoLinks`): a link, a junction (any reparse point) or a non-folder
   anywhere refuses the restore (rev24: a junction ABOVE the parent used to move the item
   elsewhere); a missing folder is created one level at a time and checked again. A
   folder with a reparse point (e.g. a OneDrive placeholder) is refused too: choose
   another target.
4. The move never replaces a file (`MoveFileEx` without `MOVEFILE_REPLACE_EXISTING`; on
   Linux tests, `renameat2(RENAME_NOREPLACE)`). On a name collision it tries
   «όνομα (2).ext», «(3)»… up to 1000. A folder gets «Φάκελος (2)».
5. The `$I` is shredded, because it holds the original path, and the shell is notified.

## Secure emptying

`ShredRecycleItems(ctx, items, method, prog, cert)` reuses the shred engine:

* every file of each `$R` goes through `core.ShredPaths`, in batches of 32. That covers
  exclusive open, named streams, all passes over the allocated space, read-back, neutral
  times, a random name and the folder-index scrub. Every file is checked again right
  before its batch to be really inside the bin;
* links and junctions inside `$R` are removed as links and never followed (the tests
  check that the target survives);
* then the emptied folders are removed (`RemoveEmptyDir`: scrubbed, random name);
* the `$I` comes **last**, so an item cancelled or failed halfway is still listed and
  can be tried again. An item with any failure keeps its `$I`;
* progress is in bytes (+4 KiB per file), and «Ακύρωση» stops between files;
* the certificate (`core.CertRecycleBin`, shown as «Κάδος») has one line per file, by
  its **original** path (hidden with «Χωρίς ονόματα αρχείων» like every other path),
  plus notes;
* afterwards `RecycleBinChanged`: `SHChangeNotify(SHCNE_UPDATEDIR)` on each bin folder,
  then `SHUpdateRecycleBinIcon`.

Method: the bin has its own box. The default is «35 περάσματα — πιο αργό (Gutmann)»;
DoD 7 is the other choice (setting `BinWipeMethod`). The engine uses the global
`core.Method`, so the job **raises** it to Gutmann while it runs (`boostMethod`, counted)
and never lowers it: if the app's method is Gutmann, the bin also uses Gutmann
(`RecycleMethod`). Other jobs running at the same time can only get more passes. When
the job ends, the UI re-reads the app's own setting (`applyWipeMethod`).

## Zzip as the way to empty the bin

* Per-user verb: `HKCU\Software\Classes\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell\ZzipEmpty`,
  with the text «Οριστικό άδειασμα με Zzip (Gutmann 35)», `Icon`, and the command
  `"<Zzip.exe>" --empty-bin`. It is a checkbox on the page (setting `BinMenu`). Removing
  it deletes the verb, and then the parent keys only if they have no values and no
  subkeys.
  **Note:** the Recycle Bin's CLSID is `…-9F08-00AA002F954E`; `…-9F08-08002B30309D` (as
  first specified) is not the Recycle Bin.
* Windows 11 shows classic registry verbs only in the full menu («Εμφάνιση περισσότερων
  επιλογών», Shift+F10). The compact menu takes only IExplorerCommand handlers from
  packaged apps (sparse package / MSIX), which this build does not have.
* `--empty-bin` → inbox request `::empty-bin:`. A running Zzip gets it through
  `sendToRunning`/`readInbox`; a new Zzip gets it through `handlePaths`. Zzip comes to
  the front on the «Κάδος» page, reads the list and asks (`askShred`, default «Άκυρο»).
  It never empties silently.
* «Άδειασμα κάδου αυτόματα με Zzip» (`BinAutoDays`: 0 = default off, 7, 30). Turning it
  on asks first (default No). At every session end (`onSessionEnd`) the items older than
  N days are shredded in the background, with a certificate. It is not tied to the Task
  Scheduler.

## Honest limits (shown on the page and in the questions)

* SSD (TRIM, spare cells) and no BitLocker: a perfect wipe is not guaranteed.
* Copies can also be in OneDrive's own recycle bin (web), in Previous Versions and in
  restore points.
* Hard-linked data is still readable through its other names (reported).
* Exiting Zzip during an automatic emptying stops it between files; what is left stays
  in the bin.
