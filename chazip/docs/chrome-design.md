# «Κλείδωσε το Chrome μου» (Zzip 2.3.0)

Goal: the user's REAL, everyday Chrome / Edge / Brave is locked: bookmarks, history,
saved passwords, cookies, autofill, extensions and settings live only inside the
encrypted Zzip profile (`%LOCALAPPDATA%\Zzip\<browser>\profile.zzip`), and the
browser the user clicks every day is that locked one.

## 1. What App-Bound Encryption means for us (researched, Chromium source)

* Chrome 127+ on Windows protects secrets with App-Bound Encryption (ABE). The key is
  `os_crypt.app_bound_encrypted_key` in `Local State`, wrapped with user DPAPI and then
  SYSTEM DPAPI by the elevation service, and bound to the path of `chrome.exe`.
  Values encrypted with it start with `v20`; the older user-DPAPI key
  (`os_crypt.encrypted_key`, values `v10`/`v11`) still decrypts on the same PC + Windows user.
* `chrome/browser/os_crypt/app_bound_encryption_win.cc`, `GetAppBoundEncryptionSupportLevel`:
  if the user data dir is not the default one, the level is `kNotUsingDefaultUserDataDir`.
* `app_bound_encryption_provider_win.cc`, `GetKey`: for `kNotUsingDefaultUserDataDir` it
  returns `kTemporarilyUnavailable` before the decrypt path: "decrypts will not work, but
  neither will new encrypts". Zzip ALWAYS runs the browser with `--user-data-dir=<live>`,
  so `v20` values copied from the normal profile are unreadable there (they are kept,
  not deleted, so a later export back to the default folder can read them again).
* Cookies have been `v20` since Chrome 127; passwords may be `v20` on newer builds.

Decision: copy the WHOLE user data (Local State + profile folders) so that every `v10`
value keeps working (same PC, same Windows user), and COUNT the `v10`/`v20` values per
profile before and after. `v20` passwords go through the CSV route (export from the normal
browser, import in the locked one at `chrome://password-manager/settings`, then Zzip
shreds the CSV). For `v20` cookies the user signs in again; the UI says so plainly.
The locked profile itself never gets ABE (non-default dir), only user DPAPI + Zzip's
encryption at rest.

## 2. Migration wizard (`chromemigrate*.go`)

1. Pick browser and «Όλα τα προφίλ» or one profile (from `Local State` `profile.info_cache`).
2. The normal browser must be closed: `User Data\lockfile` held open = running (exactly that
   user-data-dir). Running `chrome.exe` processes outside our own job/tree are listed only
   as a hint. Zzip asks the user to close it, never kills it.
3. Scan (read-only): bookmarks (Bookmarks JSON, url nodes), history (`urls` rows), passwords
   (`logins` rows in Login Data + Login Data For Account, v10/v20), cookies (v10/v20),
   autofill (`autofill` rows). A small read-only pure-Go SQLite reader (`chromesqlite.go`):
   there is no SQLite package in deps. If a database is not readable (WAL not checkpointed,
   unknown format) the count is "unknown" and verification falls back to size + SHA-256.
4. The vault is unlocked with its password (session password when the session API gives it).
   If it already holds a profile, it is kept encrypted as `profile-before-migration.zzip`.
5. Copy `Local State` (info_cache pruned to the chosen profiles) + profile folders into
   `.migrate/`, skipping caches/locks (`chromeExclude`), rename to `live/`, lock (encrypt +
   sign), then VERIFY: extract the new archive into `.verify/`, recount, compare with the
   scan, wipe `.verify/`. Only a verified result writes `migrated.json` (counts, profile
   names, no URLs) which unlocks step 3.

## 3. Wipe the normal profile (after verification only)

7-pass shredding (core.Method, DoD 5220.22-M ECE default) of a fixed relative list per
profile: History, Bookmarks(+.bak), Login Data(+For Account), Cookies, Web Data, Top Sites,
Favicons, Sessions, Shortcuts, Visited Links, Network Action Predictor, Cache, Code Cache,
GPUCache, extension local storage (Local Extension Settings, Sync Extension Settings,
IndexedDB, Local Storage, …), Sync Data, Preferences, plus SQLite side files. Every target
must resolve INSIDE the profile folder (no `..`, no symlink/junction on the way). The profile
folder and `Local State` stay, so the browser starts with an empty profile. The dialog lists
exactly what goes, default button No. If `v20` passwords were found and the user has not
confirmed the CSV import, a second warning.

## 4. Make the locked browser the everyday one

* Shortcuts: user-level `.lnk` only (Desktop, OneDrive Desktop, Start menu Programs, taskbar
  `User Pinned\TaskBar`). A pure-Go MS-SHLLINK reader finds links whose target is the
  browser exe. Originals are backed up to `<vault>\shortcuts\` with a manifest; desktop/start
  links become «Chrome (κλειδωμένο)», taskbar pins are rewritten IN PLACE (same file) so the
  pin survives. All point to `Zzip.exe --chrome <id>`.
* Links: user-level registration (no admin): `HKCU\Software\Classes\ZzipChromeURL`
  (`shell\open\command` = `"Zzip.exe" --chrome-url chrome "%1"`),
  `HKCU\Software\Clients\StartMenuInternet\ZzipChrome\Capabilities` (http, https, .htm, .html)
  and `HKCU\Software\RegisteredApplications`. Windows 10/11 do not allow setting the default
  programmatically, so Zzip opens `ms-settings:defaultapps?registeredAppUser=…` and explains.
* A link while locked: `chromeSessionPassword` (set by `chromeUnlockPassword(f)`, the session
  API) gives the password, else the Browsers page asks for it; the URL waits and is opened
  after unlock. While unlocked, the URL goes to the running instance (same user-data-dir:
  Chrome forwards it). Only http/https URLs and existing local .htm/.html files are passed,
  always after `--` so nothing can become a Chrome switch.
* Undo «Επαναφορά Chrome»: restore shortcut bytes, remove the registry keys, and optionally
  export the locked profile back to the normal folder (the old normal folder is renamed
  aside, never overwritten), with a warning that it is then unprotected.

## 5. Lock on session end: `(*app).chromeLockNow(force bool) <-chan error`

The browser is started by Zzip with CreateProcess(CREATE_SUSPENDED), put in a job object and
resumed, so every child is in the job. Our tree = job members ∪ descendants of the root PID
created after it (Toolhelp snapshot, for safety). Other Chrome instances are never touched.

* non-force (exit, Win+L, idle): WM_CLOSE to visible top-level windows of our tree only,
  wait up to 5 s, one more WM_CLOSE + 3 s, then terminate our tree (the session is over; a
  plaintext profile must not stay), relock.
* force (Panic): TerminateJobObject + tree at once, relock; if relocking fails the plaintext
  live folder is shredded anyway (the changes since unlock are lost, the archive stays).

The decision is a pure function (`chromeLockStep`) and is unit tested.

## 6. Honest limits (UI + ΔΙΑΒΑΣΕ_ΜΕ section 6)

Sync keeps a copy at Google/Microsoft/Brave; links opened by other programs go to the
normal browser unless «Chrome (κλειδωμένο)» is the default; another PC or a Windows password
reset can lose passwords/cookies; while unlocked the profile is plaintext in a protected
temp folder (`%LOCALAPPDATA%\Zzip\<id>\live`).
