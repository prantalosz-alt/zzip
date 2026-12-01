Unicode true
Target amd64-unicode
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WordFunc.nsh"

!define APPNAME "Zzip"
!define VERSION "2.8.0"
!define PUBLISHER "Zac Prada"
; folder of the browser extension to install; override for test builds with
; makensis -DEXTDIR=/path/to/extension zzip.nsi
; Build with a UTF-8 locale (LC_ALL=C.UTF-8 makensis ...): on Linux makensis 3.09
; crashes in File /r on non-ASCII names (extension\ΟΔΗΓΙΕΣ.txt) under LC_ALL=POSIX.
!ifndef EXTDIR
  !define EXTDIR "..\extension"
!endif
!if /FileExists "${EXTDIR}\manifest.json"
!else
  !warning "${EXTDIR}\manifest.json is missing: the browser extension in this build is incomplete"
!endif
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zzip"

Name "${APPNAME}"
OutFile "Zzip-Setup-${VERSION}.exe"
InstallDir "$LOCALAPPDATA\Programs\Zzip"
InstallDirRegKey HKCU "Software\Zzip" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "${APPNAME} ${VERSION} · ${PUBLISHER}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APPNAME}"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "FileDescription" "Zzip Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "© 2026 ${PUBLISHER}"

Var OldVer   ; version already installed ("" = new install)
Var DirState ; the install folder before anything is written: new, empty, zzip or other
Var WTitle
Var WText

!define MUI_ICON "../chazip.ico"
!define MUI_UNICON "../chazip.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEFINISHPAGE_BITMAP "welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "welcome.bmp"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "header.bmp"
!define MUI_WELCOMEPAGE_TITLE "$WTitle"
!define MUI_WELCOMEPAGE_TEXT "$WText"
!define MUI_FINISHPAGE_RUN "$INSTDIR\Zzip.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Άνοιγμα του Zzip"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\ΔΙΑΒΑΣΕ_ΜΕ.txt"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Εμφάνιση οδηγιών"
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfUpgrade
!insertmacro MUI_PAGE_LICENSE "license_el.txt"
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfUpgrade
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE ZzipSubfolder
!insertmacro MUI_PAGE_DIRECTORY
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfUpgrade
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Greek"


Function .onInit
  StrCpy $WTitle "Καλώς ήρθες στο Zzip ${VERSION}"
  StrCpy $WText "Κρυπτογραφημένη συμπίεση με XChaCha20-Poly1305 και Argon2id.$\r$\n$\r$\nΗ εγκατάσταση γίνεται μόνο για τον δικό σου λογαριασμό και δεν χρειάζεται δικαιώματα διαχειριστή.$\r$\n$\r$\nΔημιουργός: ${PUBLISHER}"
  ReadRegStr $OldVer HKCU "${UNINSTKEY}" "DisplayVersion"
  ReadRegStr $0 HKCU "Software\Zzip" "InstallDir"
  ${If} $0 == ""
    ReadRegStr $0 HKCU "${UNINSTKEY}" "InstallLocation"
  ${EndIf}
  ${If} $0 == ""
  ${AndIf} ${FileExists} "$LOCALAPPDATA\Programs\Zzip\Zzip.exe"
    StrCpy $0 "$LOCALAPPDATA\Programs\Zzip"
  ${EndIf}
  ${If} $0 != ""
  ${AndIf} ${FileExists} "$0\Zzip.exe"
    StrCpy $INSTDIR $0
    ${If} $OldVer == ""
      StrCpy $OldVer "προηγούμενη έκδοση"
    ${EndIf}
    StrCpy $WTitle "Αναβάθμιση του Zzip"
    StrCpy $WText "Βρέθηκε το Zzip ($OldVer). Θα αναβαθμιστεί αυτόματα στην ${VERSION}.$\r$\n$\r$\nΤα κλειδιά σου, οι κωδικοί και τα αρχεία .zzip μένουν όπως είναι. Αν το Zzip είναι ανοιχτό, θα κλείσει μόνο του.$\r$\n$\r$\nΠάτα «Επόμενο»."
    ${VersionCompare} "$OldVer" "${VERSION}" $1
    ${If} $1 == 1
      MessageBox MB_YESNO|MB_ICONQUESTION "Είναι ήδη εγκατεστημένη νεότερη έκδοση του Zzip ($OldVer).$\r$\n$\r$\nΝα μπει παρ' όλα αυτά η ${VERSION};" IDYES +2
      Abort
    ${EndIf}
  ${Else}
    StrCpy $OldVer ""
  ${EndIf}
FunctionEnd

Function SkipIfUpgrade
  ${If} $OldVer != ""
    Abort ; upgrade: same folder and options as before, skip this page
  ${EndIf}
FunctionEnd

; Close every running Zzip so its exe can be replaced: first politely (it locks
; what is open), then by force. A forced close is safe: on the next start Zzip
; re-locks a browser or files that were left open.
!macro CLOSE_ZZIP
  nsExec::Exec '"$SYSDIR\taskkill.exe" /IM Zzip.exe'
  Pop $0
  StrCpy $1 0
  ${Do}
    Sleep 500
    nsExec::Exec '"$SYSDIR\cmd.exe" /c "$SYSDIR\tasklist.exe" /FI "IMAGENAME eq Zzip.exe" /NH | "$SYSDIR\find.exe" /I "Zzip.exe"'
    Pop $0
    ${IfThen} $0 != 0 ${|} ${Break} ${|}
    IntOp $1 $1 + 1
  ${LoopUntil} $1 >= 10
  ${If} $1 >= 10
    nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM Zzip.exe'
    Pop $0
    Sleep 1500
  ${EndIf}
!macroend

Function CloseZzip
  !insertmacro CLOSE_ZZIP
FunctionEnd

Function un.CloseZzip
  !insertmacro CLOSE_ZZIP
FunctionEnd

; A new install always goes into a folder of its own named Zzip: a folder picked by hand
; (C:\Tools, D:\, a shared drive…) gets "\Zzip" added, so its own permissions and
; files are never changed. An upgrade stays where Zzip.exe already is.
Function ZzipSubfolder
  ${If} ${FileExists} "$INSTDIR\Zzip.exe"
    Return
  ${EndIf}
  ; drop trailing backslashes ("D:\" → "D:")
  ${Do}
    StrCpy $0 "$INSTDIR" "" -1
    ${IfThen} $0 != "\" ${|} ${Break} ${|}
    StrCpy $INSTDIR "$INSTDIR" -1
  ${Loop}
  StrCpy $0 "$INSTDIR" "" -5
  ${If} $0 != "\Zzip" ; StrCmp ignores case
    StrCpy $INSTDIR "$INSTDIR\Zzip"
  ${EndIf}
FunctionEnd

; InstDirState: what the install folder holds before anything is written to it: "new"
; (missing), "empty", "zzip" (Zzip.exe is there: an upgrade) or "other" (an unrelated
; folder with files in it, whose permissions are never changed).
Function InstDirState
  ${If} ${FileExists} "$INSTDIR\Zzip.exe"
    StrCpy $DirState "zzip"
    Return
  ${EndIf}
  ${IfNot} ${FileExists} "$INSTDIR\*.*"
    StrCpy $DirState "new"
    Return
  ${EndIf}
  StrCpy $DirState "empty"
  FindFirst $0 $1 "$INSTDIR\*.*"
  ${DoWhile} $1 != ""
    ${If} $1 != "."
    ${AndIf} $1 != ".."
      StrCpy $DirState "other"
      ${Break}
    ${EndIf}
    FindNext $0 $1
  ${Loop}
  FindClose $0
FunctionEnd

; The install folder gets its own protected permissions, whatever folder it is in:
; only you and SYSTEM may change it, Administrators may read it; nothing is inherited
; from the parent. A folder picked by hand (C:\Tools, a shared drive…) would otherwise
; keep its parent's permissions, and anyone allowed to write there could replace
; Zzip.exe. Done before any file is written; the files already there (upgrade) are
; reset to inherit exactly that. Outside $LOCALAPPDATA\Programs a failure stops the
; installation (the folder cannot be made safe); inside it the inherited permissions
; are already only yours.
;
; icacls changes only the DACL, never the owner, and the owner of a folder keeps
; WRITE_DAC whatever the DACL says: an empty folder made by another account (e.g. a
; standard user's C:\Tools) would let that account give itself write access again
; and replace Zzip.exe. So a custom folder is accepted only if its owner is this
; account (it is, when the installer created it with SetOutPath), Administrators
; (an elevated run creates folders owned by them) or SYSTEM; never a junction or
; symbolic link. Checked after SetOutPath, so a folder slipped in between the check
; in InstDirState and its creation is caught too. Ownership is not taken over
; (icacls /setowner): without admin rights only "take ownership" of a folder that
; already grants it would work, and a foreign folder is refused instead.
;
; InstDirOwner: $R3 = "ok", or why not: "link", "unreadable", "nosid" or the owner's SID.
; In: $R1 = this account ("*S-1-5-..." from whoami, or DOMAIN\user if that failed).
Function InstDirOwner
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i .r0'
  ${If} $0 = -1
    StrCpy $R3 "unreadable"
    Return
  ${EndIf}
  IntOp $1 $0 & 0x400 ; FILE_ATTRIBUTE_REPARSE_POINT
  ${If} $1 <> 0
    StrCpy $R3 "link"
    Return
  ${EndIf}
  ; GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, 0, 0, 0, &sd)
  System::Call 'advapi32::GetNamedSecurityInfoW(w "$INSTDIR", i 1, i 1, *p .r2, p 0, p 0, p 0, *p .r3) i .r0'
  ${If} $0 <> 0
    StrCpy $R3 "unreadable"
    Return
  ${EndIf}
  StrCpy $5 ""
  System::Call 'advapi32::ConvertSidToStringSidW(p r2, *p .r4) i .r0'
  ${If} $0 <> 0
    System::Call '*$4(&w256 .r5)'
    System::Call 'kernel32::LocalFree(p r4)'
  ${EndIf}
  System::Call 'kernel32::LocalFree(p r3)'
  ${If} $5 == ""
    StrCpy $R3 "unreadable"
    Return
  ${EndIf}
  StrCpy $R3 "$5"
  ${If} $5 == "S-1-5-32-544"  ; Administrators
  ${OrIf} $5 == "S-1-5-18"    ; SYSTEM
  ${OrIf} "*$5" == $R1        ; this account
    StrCpy $R3 "ok"
    Return
  ${EndIf}
  StrCpy $6 $R1 1
  ${If} $6 != "*"
    StrCpy $R3 "nosid" ; this account's SID is unknown: cannot tell whose the folder is
  ${EndIf}
FunctionEnd

Function SecureInstDir
  ; is $INSTDIR inside $LOCALAPPDATA\Programs? (StrCmp ignores case)
  StrCpy $R2 "custom"
  StrCpy $7 "$LOCALAPPDATA\Programs\"
  StrLen $8 $7
  StrCpy $9 "$INSTDIR" $8
  StrCmp $9 $7 0 +2
    StrCpy $R2 "default"
  ; never a drive root, never a folder with other files in it (only a new or empty
  ; folder, or one that already holds Zzip.exe)
  StrLen $1 "$INSTDIR"
  ${If} $1 <= 3
  ${OrIf} $DirState == "other"
    ${If} $R2 == "default"
      Return ; inside $LOCALAPPDATA\Programs the inherited permissions are already only yours
    ${EndIf}
    MessageBox MB_OK|MB_ICONSTOP "Ο φάκελος εγκατάστασης έχει ήδη άλλα αρχεία (ή είναι ολόκληρος δίσκος):$\r$\n$INSTDIR$\r$\n$\r$\nΤο Zzip δεν αλλάζει τα δικαιώματα ενός ξένου φακέλου, και χωρίς δικά του ασφαλή δικαιώματα όποιος γράφει εκεί θα μπορούσε να αντικαταστήσει το Zzip.exe. Η εγκατάσταση σταματά: διάλεξε άδειο φάκελο (π.χ. τον προτεινόμενο)." /SD IDOK
    Abort
  ${EndIf}
  ; this account's SID, from whoami (fallback: DOMAIN\user)
  StrCpy $R1 ""
  nsExec::ExecToStack '"$SYSDIR\whoami.exe" /user /fo csv /nh'
  Pop $0
  Pop $1
  ${If} $0 == 0
    ${WordFind} "$1" "S-1-" "+1}" $2
    ${WordFind} "$2" '"' "+1{" $3
    StrCpy $4 $3 2
    ${If} $4 == "5-"
      StrCpy $R1 "*S-1-$3"
    ${EndIf}
  ${EndIf}
  ${If} $R1 == ""
    ReadEnvStr $5 USERDOMAIN
    ReadEnvStr $6 USERNAME
    StrCpy $R1 "$5\$6"
  ${EndIf}
  ; a custom folder must be this account's own (see InstDirOwner)
  ${If} $R2 == "custom"
    Call InstDirOwner
    ${If} $R3 != "ok"
      MessageBox MB_OK|MB_ICONSTOP "Ο φάκελος εγκατάστασης δεν ανήκει στον λογαριασμό σου:$\r$\n$INSTDIR$\r$\n$\r$\nΤον έφτιαξε άλλος λογαριασμός (ή είναι σύνδεσμος/junction, ή δεν διαβάζεται ο ιδιοκτήτης του: $R3). Ο ιδιοκτήτης ενός φακέλου μπορεί πάντα να αλλάξει τα δικαιώματά του, άρα θα μπορούσε να αντικαταστήσει το Zzip.exe. Η εγκατάσταση σταματά: διάλεξε φάκελο που δεν υπάρχει ακόμη (θα τον φτιάξει ο εγκαταστάτης), άδειο φάκελο που έφτιαξες εσύ, ή τον προτεινόμενο." /SD IDOK
      Abort
    ${EndIf}
  ${EndIf}
  nsExec::Exec '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r "$R1:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)RX" /Q'
  Pop $0
  ${If} $0 != 0
  ${AndIf} $R2 == "custom"
    MessageBox MB_OK|MB_ICONSTOP "Δεν ορίστηκαν ασφαλή δικαιώματα στον φάκελο εγκατάστασης:$\r$\n$INSTDIR$\r$\n$\r$\nΧωρίς αυτά, όποιος έχει δικαίωμα εγγραφής εκεί θα μπορούσε να αντικαταστήσει το Zzip.exe. Η εγκατάσταση σταματά: διάλεξε άλλον φάκελο (π.χ. τον προτεινόμενο)." /SD IDOK
    Abort
  ${EndIf}
  ; files and folders already there (upgrade): inherit only these permissions
  ${If} $DirState == "zzip"
    nsExec::Exec '"$SYSDIR\icacls.exe" "$INSTDIR\*" /reset /T /C /Q'
    Pop $0
  ${EndIf}
FunctionEnd

Section "Zzip (απαραίτητο)" SecMain
  SectionIn RO
  DetailPrint "Κλείσιμο του Zzip αν είναι ανοιχτό…"
  Call CloseZzip
  Call ZzipSubfolder ; also for a silent install with /D=
  Call InstDirState  ; before SetOutPath creates the folder
  SetOutPath "$INSTDIR"
  DetailPrint "Ασφαλή δικαιώματα στον φάκελο εγκατάστασης…"
  Call SecureInstDir
  ; a running exe cannot be overwritten but can be renamed: move it out of the way
  Delete "$INSTDIR\Zzip.exe.old"
  Delete "$INSTDIR\Zzip.exe.new"
  ${If} ${FileExists} "$INSTDIR\Zzip.exe"
    Rename "$INSTDIR\Zzip.exe" "$INSTDIR\Zzip.exe.old"
    Delete /REBOOTOK "$INSTDIR\Zzip.exe.old"
  ${EndIf}
  SetOverwrite on
  File "Zzip.exe"
  File "/oname=ΔΙΑΒΑΣΕ_ΜΕ.txt" "readme.txt"
  File "Inter-LICENSE.txt"
  File "/oname=ΑΛΛΑΓΕΣ.txt" "changes.txt"
  File "/oname=ΑΔΕΙΕΣ_ΤΡΙΤΩΝ.txt" "third-party.txt"
  ; browser extension (Load unpacked). Remove stale files of older versions first.
  ; KEY.txt is not needed at runtime: the key is inside manifest.json.
  RMDir /r "$INSTDIR\extension"
  SetOutPath "$INSTDIR\extension"
  File /r /x KEY.txt "${EXTDIR}\*.*"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Zzip" "InstallDir" "$INSTDIR"
  CreateDirectory "$SMPROGRAMS\Zzip"
  CreateShortcut "$SMPROGRAMS\Zzip\Zzip.lnk" "$INSTDIR\Zzip.exe"
  CreateShortcut "$SMPROGRAMS\Zzip\Απεγκατάσταση Zzip.lnk" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "Zzip"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\Zzip.exe,0"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1
  ; renew the .zzip association (padlock icon «Κλειδωμένο αρχείο Zzip», tip) and the
  ; right-click entries the user already chose; Zzip calls SHChangeNotify itself
  ExecWait '"$INSTDIR\Zzip.exe" --register-quiet'
  ${If} $OldVer != ""
  ${AndIf} ${Silent}
    Exec '"$INSTDIR\Zzip.exe" --tray'
  ${EndIf}
SectionEnd

Section "Συντόμευση στην επιφάνεια εργασίας" SecDesk
  CreateShortcut "$DESKTOP\Zzip.lnk" "$INSTDIR\Zzip.exe"
SectionEnd

Section "Uninstall"
  Call un.CloseZzip
  ; remove file association and right-click menu (user data and keys are KEPT)
  ExecWait '"$INSTDIR\Zzip.exe" --unregister-quiet'
  nsExec::Exec '"$SYSDIR\schtasks.exe" /Delete /TN "Zzip\Καθαρισμός" /F'
  DeleteRegKey HKCU "Software\Classes\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell\ZzipEmpty"
  Delete "$INSTDIR\Zzip.exe"
  Delete "$INSTDIR\Zzip.exe.old"
  Delete "$INSTDIR\Zzip.exe.new"
  Delete "$INSTDIR\ΔΙΑΒΑΣΕ_ΜΕ.txt"
  Delete "$INSTDIR\Inter-LICENSE.txt"
  Delete "$INSTDIR\ΑΛΛΑΓΕΣ.txt"
  Delete "$INSTDIR\ΑΔΕΙΕΣ_ΤΡΙΤΩΝ.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\extension"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Zzip\Zzip.lnk"
  Delete "$SMPROGRAMS\Zzip\Απεγκατάσταση Zzip.lnk"
  RMDir "$SMPROGRAMS\Zzip"
  Delete "$DESKTOP\Zzip.lnk"
  DeleteRegKey HKCU "${UNINSTKEY}"
  ; right-click «Οριστική διαγραφή (Zzip)» (normally removed by --unregister-quiet too)
  DeleteRegKey HKCU "Software\Classes\*\shell\ZzipShred"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\ZzipShred"
  DeleteRegKey HKCU "Software\Classes\lnkfile\shell\ZzipShred"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Zzip"
  ; browser autofill: native messaging host registration (HKCU only).
  ; $LOCALAPPDATA\Zzip itself is KEPT (user vaults live there).
  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\com.zzip.autofill"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.zzip.autofill"
  DeleteRegKey HKCU "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.zzip.autofill"
  DeleteRegValue HKCU "Software\Zzip" "Autofill"
  DeleteRegValue HKCU "Software\Zzip" "AutofillPipe"
  RMDir /r "$LOCALAPPDATA\Zzip\native"
  MessageBox MB_OK|MB_ICONINFORMATION "Το Zzip απεγκαταστάθηκε.$\r$\n$\r$\nΤα κλειδιά σου (ταυτότητα, κλειδωμένο Chrome) και τα αρχεία .zzip ΔΕΝ σβήστηκαν, ώστε να μπορείς να τα ανοίξεις αν το ξαναεγκαταστήσεις." /SD IDOK
SectionEnd
