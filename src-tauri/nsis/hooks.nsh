; Cyber6 NSIS installer hooks (Tauri 2 `installerHooks`).
;
; Install layout this file assumes (see docs/PACKAGING.md):
;   $INSTDIR\Cyber6.exe            Tauri UI (mainBinaryName)
;   (single binary: Cyber6.exe --helper-service IS the service;
;    no Cyber6Helper.exe ships anymore)
;   $INSTDIR\binaries\<cores>      xray/sing-box/usque/hev/wintun/geo data
;   $INSTDIR\licenses\<licenses>   core license files + cores-manifest.json
;
; The helper runs as the auto-start Windows service "Cyber6Helper"
; (crates/cyber6-helper SERVICE_NAME; no arguments = SCM service mode).
; Per-machine install (Program Files) is required: the service binary
; and the secret-bearing $INSTDIR\runtime\core-config.json must not be
; writable by unprivileged users.
;
; Everything here is Windows-unproven until the first real install
; test. Only NSIS builtins + nsExec are used (nsExec ships with the
; Tauri NSIS bundle; no extra plugins are assumed).

!include "LogicLib.nsh"

; ---------------------------------------------------------------------------
; Helper functions, defined twice: plain for the installer, un.-prefixed
; for the uninstaller (NSIS requires the prefix for uninstall code).
; ---------------------------------------------------------------------------

; Cyber6StrContains: $R0 = haystack, $R1 = needle -> $R2 = 1 if found.
; Pure-builtin substring search (avoids depending on StrFunc.nsh).
!macro Cyber6DefineStrContains PREFIX
  Function ${PREFIX}Cyber6StrContains
    Push $R3
    Push $R4
    Push $R5
    Push $R6
    StrCpy $R2 0
    StrLen $R3 $R0
    StrLen $R4 $R1
    StrCpy $R5 0
    ${Do}
      IntOp $R6 $R5 + $R4
      ${If} $R6 > $R3
        ${ExitDo}
      ${EndIf}
      StrCpy $R6 $R0 $R4 $R5
      ${If} $R6 == $R1
        StrCpy $R2 1
        ${ExitDo}
      ${EndIf}
      IntOp $R5 $R5 + 1
    ${Loop}
    Pop $R6
    Pop $R5
    Pop $R4
    Pop $R3
  FunctionEnd
!macroend
!insertmacro Cyber6DefineStrContains ""
!insertmacro Cyber6DefineStrContains "un."

; Cyber6ServiceState: $R0 = wanted state word ("STOPPED" / "RUNNING")
;   -> $R2 = 1 if `sc.exe query Cyber6Helper` output contains it,
;      $R9 = sc.exe exit code (1060 = service does not exist).
; Clobbers $R0/$R1. Callers preserve what they need.
!macro Cyber6DefineServiceState PREFIX
  Function ${PREFIX}Cyber6ServiceState
    Push $0
    Push $1
    StrCpy $R1 $R0
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query Cyber6Helper'
    Pop $0 ; exit code, or "error"/"timeout"
    Pop $1 ; stdout+stderr
    StrCpy $R9 $0
    ${If} $0 == "error"
    ${OrIf} $0 == "timeout"
      StrCpy $R2 0
    ${Else}
      StrCpy $R0 $1
      Call ${PREFIX}Cyber6StrContains
    ${EndIf}
    Pop $1
    Pop $0
  FunctionEnd
!macroend
!insertmacro Cyber6DefineServiceState ""
!insertmacro Cyber6DefineServiceState "un."

; Cyber6StopService: stop Cyber6Helper if it exists and wait (up to
; ~15 s) until the SCM reports STOPPED, so the helper/core files are
; unlocked before they are overwritten (upgrade) or deleted
; (uninstall). Service stop runs the helper's teardown (routes/DNS
; restored, cores killed, kill switch disengaged). Never aborts:
; a timeout is logged and the caller proceeds, where a locked file
; will surface as a normal NSIS copy/delete error instead of being
; silently ignored here.
!macro Cyber6DefineStopService PREFIX
  Function ${PREFIX}Cyber6StopService
    Push $0
    Push $1
    Push $R7
    ; Does the service exist at all? 1060 = ERROR_SERVICE_DOES_NOT_EXIST.
    StrCpy $R0 "STOPPED"
    Call ${PREFIX}Cyber6ServiceState
    ${If} $R9 == 1060
      DetailPrint "Cyber6Helper service not installed; nothing to stop."
      Goto cyber6_stop_done
    ${EndIf}
    ${If} $R2 == 1
      DetailPrint "Cyber6Helper service already stopped."
      Goto cyber6_stop_done
    ${EndIf}
    DetailPrint "Stopping Cyber6Helper service..."
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop Cyber6Helper'
    Pop $0
    ; 1062 = ERROR_SERVICE_NOT_ACTIVE (raced with a stop): not an error.
    ${If} $0 != 0
    ${AndIf} $0 != 1062
      DetailPrint "sc.exe stop Cyber6Helper returned $0; waiting for STOPPED anyway."
    ${EndIf}
    StrCpy $R7 0
    ${Do}
      StrCpy $R0 "STOPPED"
      Call ${PREFIX}Cyber6ServiceState
      ${If} $R2 == 1
      ${OrIf} $R9 == 1060
        DetailPrint "Cyber6Helper service stopped."
        ${ExitDo}
      ${EndIf}
      IntOp $R7 $R7 + 1
      ${If} $R7 >= 30
        DetailPrint "WARNING: Cyber6Helper did not report STOPPED within 15 seconds."
        ${ExitDo}
      ${EndIf}
      Sleep 500
    ${Loop}
    cyber6_stop_done:
    Pop $R7
    Pop $1
    Pop $0
  FunctionEnd
!macroend
!insertmacro Cyber6DefineStopService ""
!insertmacro Cyber6DefineStopService "un."

; ---------------------------------------------------------------------------
; Install
; ---------------------------------------------------------------------------

; Cyber6CloseForUpgrade: seamless in-place upgrade. The service stop
; above already tore the tunnel down (routes/DNS restored, cores
; killed); now close the UI if it is still running so Cyber6.exe is
; unlocked, without asking the user to uninstall or close anything
; by hand. taskkill exit 128 = process not running, not an error.
; Core processes are killed only when their executable path is
; under $INSTDIR (see below), never by generic name alone.
Function Cyber6CloseForUpgrade
  Push $0
  Push $1
  Push $R7
  Push $R8
  Push $R9
  DetailPrint "Closing Cyber6 if it is running (in-place upgrade)..."
  ; Kill ONLY processes whose executable lives under $INSTDIR (UI,
  ; legacy helper, and cores xray/sing-box/usque/hev). A running core
  ; holds binaries\geoip.dat open, which made upgrades fail with
  ; "Error opening file for writing: ...\binaries\geoip.dat" when the
  ; service stop left a core behind. Generic core names are never
  ; killed by name alone, so another client's xray.exe is untouched.
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$dir = \"$INSTDIR\\\"; Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$dir, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"'
  Pop $0
  ; Wait (up to ~15 s) until every file we are about to overwrite can
  ; be opened for writing; re-kill stragglers each round.
  StrCpy $R7 0
  cyber6_unlock_wait:
    StrCpy $1 1
    ${If} ${FileExists} "$INSTDIR\Cyber6.exe"
      ClearErrors
      FileOpen $0 "$INSTDIR\Cyber6.exe" a
      ${If} ${Errors}
        StrCpy $1 0
      ${Else}
        FileClose $0
      ${EndIf}
    ${EndIf}
    FindFirst $R8 $R9 "$INSTDIR\binaries\*.*"
    cyber6_bin_loop:
      StrCmp $R9 "" cyber6_bin_done
      StrCmp $R9 "." cyber6_bin_next
      StrCmp $R9 ".." cyber6_bin_next
      ClearErrors
      FileOpen $0 "$INSTDIR\binaries\$R9" a
      ${If} ${Errors}
        StrCpy $1 0
      ${Else}
        FileClose $0
      ${EndIf}
      cyber6_bin_next:
      FindNext $R8 $R9
      Goto cyber6_bin_loop
    cyber6_bin_done:
    FindClose $R8
    ${If} $1 = 1
      Goto cyber6_unlock_done
    ${EndIf}
    IntOp $R7 $R7 + 1
    ${If} $R7 >= 30
      DetailPrint "WARNING: Cyber6 files still locked after 15 seconds; continuing anyway."
      Goto cyber6_unlock_done
    ${EndIf}
    nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$dir = \"$INSTDIR\\\"; Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$dir, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"'
    Pop $0
    Sleep 500
    Goto cyber6_unlock_wait
  cyber6_unlock_done:
  Pop $R9
  Pop $R8
  Pop $R7
  Pop $1
  Pop $0
FunctionEnd

!macro NSIS_HOOK_PREINSTALL
  Call Cyber6StopService
  Call Cyber6CloseForUpgrade
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; --- Shortcuts (all users; per-machine install) -------------------------
  ; Created explicitly so they exist regardless of template options.
  ; Same names the Tauri template uses, so this is idempotent.
  SetShellVarContext all
  CreateShortCut "$DESKTOP\Cyber6.lnk" "$INSTDIR\Cyber6.exe" "" "$INSTDIR\Cyber6.exe" 0 SW_SHOWNORMAL "" "Cyber6 VPN client"
  CreateShortCut "$SMPROGRAMS\Cyber6.lnk" "$INSTDIR\Cyber6.exe" "" "$INSTDIR\Cyber6.exe" 0 SW_SHOWNORMAL "" "Cyber6 VPN client"

  ; --- Helper service ------------------------------------------------------
  ${IfNot} ${FileExists} "$INSTDIR\Cyber6.exe"
    MessageBox MB_ICONSTOP|MB_OK "Cyber6.exe is missing from $INSTDIR.$\n$\nPlease reinstall Cyber6." /SD IDOK
    Abort
  ${EndIf}
  ${IfNot} ${FileExists} "$INSTDIR\WebView2Loader.dll"
    MessageBox MB_ICONSTOP|MB_OK "WebView2Loader.dll is missing from $INSTDIR.$\n$\nCyber6 cannot open its window without it. Please reinstall Cyber6." /SD IDOK
    Abort
  ${EndIf}
  ; Remove the legacy separate helper binary (<=1.0.0); the
  ; service registration below migrates to Cyber6.exe.
  Delete "$INSTDIR\Cyber6Helper.exe"

  ; Create the service. binPath quoting: sc.exe needs the value after
  ; "binPath= " to itself contain a quoted path, i.e. the command line
  ; must read:  binPath= "\"C:\Program Files\Cyber6\Cyber6.exe\" --helper-service\""
  ; so the stored ImagePath is "C:\Program Files\Cyber6\Cyber6.exe\" --helper-service"
  ; (quoted, because the path contains spaces). $\" emits one literal
  ; quote character into the command line.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" create Cyber6Helper binPath= "$\"$INSTDIR\Cyber6.exe$\" --helper-service" start= auto DisplayName= "Cyber6 Helper"'
  Pop $0
  ${If} $0 == 1073
    ; ERROR_SERVICE_EXISTS: upgrade over an existing registration.
    ; Repoint it at this install dir and keep auto-start.
    nsExec::ExecToLog '"$SYSDIR\sc.exe" config Cyber6Helper binPath= "$\"$INSTDIR\Cyber6.exe$\" --helper-service" start= auto DisplayName= "Cyber6 Helper"'
    Pop $0
  ${EndIf}
  ${If} $0 != 0
    MessageBox MB_ICONSTOP|MB_OK "Failed to install the Cyber6Helper Windows service (sc.exe exit code $0).$\n$\nCyber6 will not be able to connect without it. If you just uninstalled Cyber6, restart Windows and run this installer again. Otherwise, run the installer as administrator and retry." /SD IDOK
    Abort
  ${EndIf}

  ; Description is cosmetic; failure here must not fail the install.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description Cyber6Helper "Privileged helper for Cyber6: Wintun adapter, routes, DNS and core processes. Installed automatically with Cyber6."'
  Pop $0

  ; Start it now (auto-start covers future boots). 1056 =
  ; ERROR_SERVICE_ALREADY_RUNNING counts as success.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start Cyber6Helper'
  Pop $0
  ${If} $0 != 0
  ${AndIf} $0 != 1056
    MessageBox MB_ICONSTOP|MB_OK "The Cyber6Helper service was installed but failed to start (sc.exe exit code $0).$\n$\nCyber6 will not be able to connect until it runs. Check the Windows Event Viewer (System log, Service Control Manager) for the reason, then start the 'Cyber6 Helper' service or reinstall Cyber6." /SD IDOK
    Abort
  ${EndIf}

  ; sc.exe start returns once the start is pending; confirm RUNNING.
  StrCpy $R7 0
  ${Do}
    StrCpy $R0 "RUNNING"
    Call Cyber6ServiceState
    ${If} $R2 == 1
      ${ExitDo}
    ${EndIf}
    IntOp $R7 $R7 + 1
    ${If} $R7 >= 20
      MessageBox MB_ICONSTOP|MB_OK "The Cyber6Helper service did not reach the RUNNING state within 10 seconds.$\n$\nCyber6 will not be able to connect until it runs. Check the Windows Event Viewer (System log, Service Control Manager) for the reason, then start the 'Cyber6 Helper' service or reinstall Cyber6." /SD IDOK
      Abort
    ${EndIf}
    Sleep 500
  ${Loop}
!macroend

; ---------------------------------------------------------------------------
; Uninstall
; ---------------------------------------------------------------------------

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop (teardown: routes/DNS restored, cores killed), then delete the
  ; registration. 1060 = does not exist, 1072 = marked for deletion
  ; (a handle is still open somewhere, e.g. services.msc; Windows
  ; removes it once handles close or after a restart) -- both are OK.
  Call un.Cyber6StopService
  ; Single binary: close the UI too so files can be deleted.
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /T /IM Cyber6.exe'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /T /IM Cyber6Helper.exe'
  Pop $0
  DetailPrint "Removing Cyber6Helper service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete Cyber6Helper'
  Pop $0
  ${If} $0 != 0
  ${AndIf} $0 != 1060
  ${AndIf} $0 != 1072
    DetailPrint "WARNING: sc.exe delete Cyber6Helper returned $0. If the service remains, remove it from an elevated prompt: sc.exe delete Cyber6Helper"
  ${EndIf}

  ; System-proxy leftover cleanup (defensive, exact-match only).
  ; The current helper does NOT set the Windows system proxy (that is
  ; still a stub), so normally there is nothing to clean. If a future
  ; or manual Proxy-mode setup pointed this user's WinINet proxy at
  ; Cyber6's local HTTP inbound (127.0.0.1:8080), turn it off so the
  ; machine is not left proxying to a dead port. Any other proxy
  ; value is left untouched. Note: this only covers the hive of the
  ; user running the uninstaller; see docs/PACKAGING.md.
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyServer"
  ${If} $0 == "127.0.0.1:8080"
    DetailPrint "Clearing Cyber6 system-proxy leftover (127.0.0.1:8080)..."
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyEnable" 0
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyServer"
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  SetShellVarContext all
  Delete "$DESKTOP\Cyber6.lnk"
  Delete "$SMPROGRAMS\Cyber6.lnk"
  ; Helper runtime dir (secret-bearing core-config.json; normally
  ; deleted by the helper on stop, removed here after a crash).
  RMDir /r "$INSTDIR\runtime"
  ; Remove now-empty bundle dirs; non-recursive so anything the user
  ; placed in the install folder is never deleted. User data in
  ; %APPDATA%\Cyber6 is deliberately preserved.
  RMDir "$INSTDIR\binaries"
  RMDir "$INSTDIR\licenses"
  RMDir "$INSTDIR"
!macroend
