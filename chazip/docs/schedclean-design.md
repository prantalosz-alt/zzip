# Προγραμματισμένος καθαρισμός (2.2.0): design

Files: `core/schedule.go` (pure logic, tested in `core/schedule_test.go`),
`schedclean_windows.go` (dialog, runner, shutdown hook, Task Scheduler).

## What runs, and when

| When | What | Who runs it |
|---|---|---|
| Every shutdown / restart / logoff | chosen trace categories except Office copies / Notepad tabs (and Temp while Office/Notepad run), max 20 s | the running Zzip (tray), on `WM_ENDSESSION` with wParam TRUE |
| Daily or weekly (day + time) | traces + (optional) the sure leftovers + (weekly only, optional) free space of chosen drives | Task Scheduler task `Zzip\Καθαρισμός` → `Zzip.exe --scheduled-clean` |
| Logon (2 min after) | catch-up: a missed daily/weekly run (full job), or the traces if the last session ended without a whole shutdown cleaning | the same task (logon trigger) |
| «Εκτέλεση τώρα» | the full job as saved | `Zzip.exe --scheduled-clean --now <token>`, started by the dialog |

## Only what the user saved (security review M4)

- Runs nobody watches (shutdown, Task Scheduler, logon, `--now`) read the config with
  `loadSavedSchedule`: no saved `Schedule` value, or an invalid one → **nothing** is cleaned.
  The defaults are only what the dialog shows before the first save.
- `--now` needs a one-time token: the dialog saves the config, writes
  `HKCU\Software\Zzip\ScheduleNowToken` = 32 random bytes (hex) + time, and starts
  `--scheduled-clean --now <hex>`. The run reads **and deletes** the value first (one use, even
  when wrong), then `core.CheckRunToken` compares in constant time and refuses tokens older than
  2 minutes. Without it the process exits with code 2, cleaning nothing. (A process running as
  the same user can still read HKCU and the saved config; the token stops blind/foreign launches,
  e.g. a shortcut or another program passing `--now`.)

## Unsaved work is never destroyed by an unattended run (M5)

- The shutdown cleaning runs at `WM_ENDSESSION` (wParam TRUE), after every app has accepted the
  shutdown, not at `WM_QUERYENDSESSION` (where the user or an app can still cancel). A
  `WM_ENDSESSION` with wParam FALSE (shutdown cancelled) re-arms the "already cleaned" guard.
- `core.ShutdownTraces`: `office`, `officecache` and `notepad` are never cleaned at shutdown; `temp`
  is left out while WINWORD/EXCEL/POWERPNT/notepad run. Anything left out marks the run
  «Deferred» and it is **not** recorded as a whole shutdown cleaning, so the logon catch-up
  cleans the full set.
- `core.UnattendedTraces` (periodic and catch-up runs): while those apps run, `office`,
  `officecache`, `notepad` and `temp` wait; a deferred catch-up is not marked done (retried at
  the next logon). «Εκτέλεση τώρα» (user present, confirmed) cleans the full saved set.

- Trace categories: `core.TraceCategoryList()` (= the traces page's list, without the
  information-only page file). Default: the page's pre-ticked ones (`officecache` is off).
- Leftovers: `ScanLeftovers` then `CleanLeftovers` on **only** the items with
  `Default == true` (exact copies in the profile, copies in the Recycle Bin, shortcuts to the
  locked file). Never at shutdown (the scan walks every drive).
- Free space: weekly only (`Validate` refuses it otherwise), never at shutdown or in the
  catch-up. On the Windows drive the fillers go to `%LOCALAPPDATA%\Zzip` (as on the wipe card).
- Method: `core.Method` / `core.VerifyFull` from the settings (`applyWipeMethod`), i.e. DoD 7
  passes by default or Gutmann. Nothing ever uses fewer than 7 passes.

## Why the shutdown cleaning is done by the running Zzip

Chosen: the tray instance handles `WM_ENDSESSION` (wParam TRUE), calls `ShutdownBlockReasonCreate`
(«Το Zzip καθαρίζει ίχνη…»), runs `CleanTraces` with a 20 s context deadline (+3 s for the file
in hand, then it returns regardless), `ShutdownBlockReasonDestroy`, and lets Windows continue.

Rejected: a Task Scheduler task on an event trigger (System log, source User32, event 1074).
- 1074 is written when shutdown is *initiated*; the task is started asynchronously while
  Windows is already closing user processes. Nothing makes Windows wait for it: it is killed
  mid-overwrite, with no reason shown to the user.
- 1074 is not written for a plain logoff, and not for every shutdown path (power button /
  forced / crash / power loss); the event trigger also depends on the Event Log and Task
  Scheduler services still accepting work during shutdown.
- Group Policy shutdown/logoff scripts would wait, but need administrator rights and
  gpedit (not on Home editions).

The tray approach is the only one where Windows actually waits and shows *why*. Its limits
(said honestly in the dialog):
- Zzip must be running (tray). If not, the logon catch-up cleans the traces of the session
  that ended uncleaned.
- Windows / the user («Τερματισμός οπωσδήποτε») may cut it short. A run that did not finish
  whole is logged as «διακόπηκε» and **not** marked done, so the next logon catches up.
- Skipped when the Restart Manager only closes Zzip (`ENDSESSION_CLOSEAPP`, e.g. an
  installer), when unlocked files / the locked browser are open (re-locking them comes first,
  existing panic path) and when another scheduled run holds the lock.
- The UI thread is blocked for the duration by design. Windows gives `WM_ENDSESSION` handlers
  about 5 s before it shows the blocking screen with the reason; past that the user (or a forced
  shutdown) may end Zzip, and the catch-up covers it.

## Missed runs (catch-up), `core.ScheduleConfig.Plan`

- Periodic: due when the latest scheduled time ≤ now + 30 min is after `LastSlot` (the last
  time served) and not before `Since` (when the schedule was set or changed). Several missed
  days give one run. `LastSlot` is written before the run, so a run that keeps crashing does
  not loop. Task Scheduler's `StartWhenAvailable` also starts a missed time as soon as possible;
  both paths go through `Plan`, so a time is served once.
- Shutdown: each session is identified by its logon time (`WTSQuerySessionInformationW`,
  `WTSSessionInfo.LogonTime`; works with Fast Startup, unlike the boot time). On a new logon,
  if the previous session's start (`SessionStart`) is after the last whole shutdown cleaning
  (`LastShutdownOK`), the previous session ended uncleaned → traces now. Unknown logon time →
  never a catch-up (no false runs). Enabling the option marks the current session as started.

### Clock changes

- Autumn DST (a wall time that happens twice, e.g. Athens 2026-10-25 03:30): `slotOn` always
  uses the **earlier** instant. Task Scheduler may fire at either occurrence; both resolve to
  that one slot, so the day runs once and is never skipped. Spring (a time that does not exist):
  `time.Date` moves it forward and the 30 min slack covers a trigger at the start of the gap.
- A wrong clock: saved times later than now + 30 min (`LastSlot`, `Since`, `LastShutdownOK`,
  session markers) are ignored by `Plan` and cleared by `ScheduleState.FixClock`, and the run log
  gets «το ρολόι είχε λάθος ώρα». Without this a future `LastSlot` would stop the schedule
  until that date.

## The task (`core.TaskXML`)

- Registered with `schtasks.exe /Create /TN "Zzip\Καθαρισμός" /XML <tmp> /F`; the XML is
  UTF-16 LE with BOM in `%TEMP%\zzip-task-<random>.xml`, deleted right after. Removed with
  `schtasks /Delete … /F` when nothing is scheduled any more, and by the uninstaller.
- Principal: the current user (`DOMAIN\user`), `InteractiveToken` (runs only while logged on),
  `LeastPrivilege` (no elevation). Calendar trigger (daily / weekly day) when periodic; logon
  trigger for this user with `Delay PT2M` whenever anything is scheduled.
- `StartWhenAvailable=true`, `MultipleInstancesPolicy=IgnoreNew`, `ExecutionTimeLimit=PT24H`,
  `Priority=7`.
- Battery: the task itself never refuses battery (`DisallowStartIfOnBatteries=false`),
  otherwise the logon trigger (catch-up, session marker) would not run on a laptop. Instead
  Zzip checks `GetSystemPowerStatus` for the periodic job when «Όχι με μπαταρία» is ticked: it
  logs «αναβλήθηκε» and leaves `LastSlot`, so the next logon on mains power catches up.
- Command: `"<installed Zzip.exe>" --scheduled-clean`. The exe must be the installed one
  (`HKCU\Software\Zzip\InstallDir\Zzip.exe`, resolved through links) and the running process
  must be it; `core.ValidTaskExe` refuses relative / UNC paths, quotes, `%` (Task Scheduler
  expands variables), control characters, `.`/`..` and non-`.exe`. Every value is XML-escaped.
  The updater replaces the exe in place, so the task stays valid.

## `--scheduled-clean`

- No main window, never asks anything. One run at a time across processes: lock file
  `%LOCALAPPDATA%\Zzip\schedclean.lock` (no sharing, delete-on-close; a crash releases it). The
  shutdown cleaning in the tray Zzip takes the same lock.
- Single instance: there is no existing IPC that does not show the window (the inbox always
  shows it), so the scheduled process does not hand over to the tray Zzip; it just runs, and the
  lock keeps it apart from the tray's shutdown run.
- A hidden window carries a tray icon while it runs and the notification at the end
  («Καθαρισμός ολοκληρώθηκε: N στοιχεία», warning style when cut short or with errors). On
  `WM_QUERYENDSESSION` the run is cancelled (free-space fillers removed; leftovers of a hard
  kill are removed by `CleanupStaleWipeFillers` at the next start).

## Storage and log

- `HKCU\Software\Zzip\Schedule`: `ScheduleConfig` JSON (validated on read; invalid → nothing
  scheduled).
- `HKCU\Software\Zzip\ScheduleState`: `LastSlot`, `SessionLogon`, `SessionStart`,
  `LastShutdownOK` and the last 10 runs: start, duration, kind, counts (items, skipped, free
  bytes, drives), partial, postponed, up to 5 errors. **No file names**: skipped files are only
  counted and errors go through `core.SafeErrText` (path of `PathError`/`LinkError` dropped,
  anything path-like replaced by «…», 120 characters max).

## Hooks (in files owned by others)

1. `main_windows.go`, `main()`, before the `--unregister-quiet` check:
   `if len(os.Args) >= 2 && os.Args[1] == core.ScheduleArg { os.Exit(runScheduledClean(os.Args[2:])) }`
2. `main_windows.go`, `--unregister-quiet` branch: `removeScheduleTask()`
3. `panic_windows.go`, `shutdownWndProc`, in the `switch` (not in the `wmQueryEndSession` case):
   `case msg == 0x0016: runShutdownClean(hwnd, wp, lp)` (WM_ENDSESSION)
4. `wipeui_windows.go`, wipe card button grid:
   `PushButton{Text: "Προγραμματισμένος καθαρισμός…", OnClicked: func() { showScheduleDialog(a.mw) }},`
5. `installer/zzip.nsi`, `Section "Uninstall"`, before `Delete "$INSTDIR\Zzip.exe"`:
   `nsExec::Exec '"$SYSDIR\schtasks.exe" /Delete /TN "Zzip\Καθαρισμός" /F'`
   (the empty task folder `Zzip` stays in Task Scheduler; schtasks cannot delete folders).
