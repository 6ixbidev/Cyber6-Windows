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

; Append one line to $INSTDIR\install.log (best-effort; never fails
; the install). Exact stage + exit codes land here so a failure can
; be diagnosed from the log instead of guessed from a screenshot.
; $R0 = message. Clobbers nothing else.
Function Cyber6Log
  Push $0
  Push $1
  CreateDirectory "$INSTDIR"
  ClearErrors
  FileOpen $1 "$INSTDIR\install.log" a
  ${IfNot} ${Errors}
    FileWrite $1 "$R0$\r$\n"
    FileClose $1
  ${EndIf}
  Pop $1
  Pop $0
FunctionEnd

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
  System::Call 'kernel32::SetEnvironmentVariable(t "CYBER6_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$dir = $$env:CYBER6_INSTDIR; if (-not $$dir.EndsWith([char]92)) { $$dir += [char]92 }; Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$dir, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"'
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
    System::Call 'kernel32::SetEnvironmentVariable(t "CYBER6_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$dir = $$env:CYBER6_INSTDIR; if (-not $$dir.EndsWith([char]92)) { $$dir += [char]92 }; Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$dir, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"'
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

; Remove/rename any pre-existing copy of a file we are about to
; extract. A leftover from a failed first install (or an uninstall
; that could not delete it) may be read-only or still locked, which
; makes NSIS fail with "Error opening file for writing" even on a
; first install with AV off and admin rights. Clearing attributes +
; deleting, and renaming locked files aside (delete on reboot),
; guarantees the extract target path is free.
!macro Cyber6ClearStale RELPATH
  ${If} ${FileExists} "$INSTDIR\${RELPATH}"
    SetFileAttributes "$INSTDIR\${RELPATH}" NORMAL
    ClearErrors
    Delete "$INSTDIR\${RELPATH}"
    ${If} ${FileExists} "$INSTDIR\${RELPATH}"
      Delete "$INSTDIR\${RELPATH}.cyber6-old"
      Rename /REBOOTOK "$INSTDIR\${RELPATH}" "$INSTDIR\${RELPATH}.cyber6-old"
    ${EndIf}
  ${EndIf}
!macroend

Function Cyber6ClearStaleFiles
  CreateDirectory "$INSTDIR\binaries"
  CreateDirectory "$INSTDIR\licenses"
  !insertmacro Cyber6ClearStale "Cyber6.exe"
  !insertmacro Cyber6ClearStale "WebView2Loader.dll"
  !insertmacro Cyber6ClearStale "binaries\geoip.dat"
  !insertmacro Cyber6ClearStale "binaries\geosite.dat"
  !insertmacro Cyber6ClearStale "binaries\xray.exe"
  !insertmacro Cyber6ClearStale "binaries\sing-box.exe"
  !insertmacro Cyber6ClearStale "binaries\usque.exe"
  !insertmacro Cyber6ClearStale "binaries\hev-socks5-tunnel.exe"
  !insertmacro Cyber6ClearStale "binaries\wintun.dll"
  !insertmacro Cyber6ClearStale "binaries\libcronet.dll"
FunctionEnd

!macro NSIS_HOOK_PREINSTALL
  StrCpy $R0 "preinstall: $INSTDIR"
  Call Cyber6Log
  Call Cyber6StopService
  Call Cyber6CloseForUpgrade
  Call Cyber6ClearStaleFiles
!macroend

!macro Cyber6Require RELPATH
  ${IfNot} ${FileExists} "$INSTDIR\${RELPATH}"
    StrCpy $R0 "postinstall FAILED: missing $INSTDIR\${RELPATH}"
    Call Cyber6Log
    MessageBox MB_ICONSTOP|MB_OK "Cyber6 install is incomplete: ${RELPATH} is missing from $INSTDIR.$\n$\nThis is usually antivirus quarantine or a full disk. Allow Cyber6 in your antivirus, free some disk space, then run this installer again. Details: $INSTDIR\install.log" /SD IDOK
    Abort
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  StrCpy $R0 "postinstall: verifying payload in $INSTDIR"
  Call Cyber6Log
  ; --- Self-check: every payload file must be present -------------
  ; Catches AV quarantine / disk-full / partial extract with the
  ; exact missing file named, instead of a broken first launch.
  !insertmacro Cyber6Require "Cyber6.exe"
  !insertmacro Cyber6Require "WebView2Loader.dll"
  !insertmacro Cyber6Require "binaries\xray.exe"
  !insertmacro Cyber6Require "binaries\sing-box.exe"
  !insertmacro Cyber6Require "binaries\usque.exe"
  !insertmacro Cyber6Require "binaries\hev-socks5-tunnel.exe"
  !insertmacro Cyber6Require "binaries\wintun.dll"
  !insertmacro Cyber6Require "binaries\geoip.dat"
  !insertmacro Cyber6Require "binaries\geosite.dat"
  ; libcronet.dll is x64/arm64 only (no x86 build upstream).
  ; Remove the legacy separate helper binary (<=1.0.0).
  Delete "$INSTDIR\Cyber6Helper.exe"
  ; Clean renamed-aside leftovers from the pre-install clear.
  Delete "$INSTDIR\Cyber6.exe.cyber6-old"
  Delete "$INSTDIR\WebView2Loader.dll.cyber6-old"
  Delete "$INSTDIR\binaries\*.cyber6-old"

  ; --- Shortcuts (all users; per-machine install) -----------------
  SetShellVarContext all
  CreateShortCut "$DESKTOP\Cyber6.lnk" "$INSTDIR\Cyber6.exe" "" "$INSTDIR\Cyber6.exe" 0 SW_SHOWNORMAL "" "Cyber6 VPN client"
  CreateShortCut "$SMPROGRAMS\Cyber6.lnk" "$INSTDIR\Cyber6.exe" "" "$INSTDIR\Cyber6.exe" 0 SW_SHOWNORMAL "" "Cyber6 VPN client"

  ; --- Helper service ---------------------------------------------
  ; Primary path: Cyber6.exe --install-service uses the SCM API
  ; (CreateServiceW/ChangeServiceConfigW) directly -- no sc.exe
  ; command-line parsing at all, so binPath quoting (the 1639
  ; ERROR_INVALID_COMMAND_LINE failure on paths with spaces) can
  ; never recur. It creates or repoints the service, sets
  ; auto-start, starts it and waits for RUNNING. The installer is
  ; already elevated. Retry: a just-uninstalled service can be
  ; marked for deletion (1072) until handles close.
  StrCpy $R8 0
  StrCpy $0 1
  cyber6_svc_retry:
    nsExec::ExecToLog '"$INSTDIR\Cyber6.exe" --install-service --quiet'
    Pop $0
    StrCpy $R0 "postinstall: --install-service attempt $R8 exit $0"
    Call Cyber6Log
    ${If} $0 == 0
      Goto cyber6_svc_ok
    ${EndIf}
    IntOp $R8 $R8 + 1
    ${If} $R8 < 6
      Sleep 2000
      Goto cyber6_svc_retry
    ${EndIf}
  ; Fallback: sc.exe with backslash-escaped inner binPath quotes.
  ; Without the backslashes the parser splits "C:\Program Files\..."
  ; at the space and sc.exe fails with 1639.
  DetailPrint "Service self-install failed ($0); trying sc.exe..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" create Cyber6Helper binPath= "\$\"$INSTDIR\Cyber6.exe\$\" --helper-service" start= auto DisplayName= "Cyber6 Helper"'
  Pop $0
  ${If} $0 == 1073
    nsExec::ExecToLog '"$SYSDIR\sc.exe" config Cyber6Helper binPath= "\$\"$INSTDIR\Cyber6.exe\$\" --helper-service" start= auto DisplayName= "Cyber6 Helper"'
    Pop $0
  ${EndIf}
  StrCpy $R0 "postinstall: sc.exe create/config exit $0"
  Call Cyber6Log
  ${If} $0 != 0
    MessageBox MB_ICONSTOP|MB_OK "Failed to install the Cyber6Helper Windows service (exit code $0).$\n$\nCyber6 will not be able to connect without it. Restart Windows and run this installer again as administrator. If it still fails, send $INSTDIR\install.log for diagnosis." /SD IDOK
    Abort
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start Cyber6Helper'
  Pop $0
  ${If} $0 != 0
  ${AndIf} $0 != 1056
    StrCpy $R0 "postinstall: sc.exe start exit $0"
    Call Cyber6Log
    MessageBox MB_ICONSTOP|MB_OK "The Cyber6Helper service was installed but failed to start (exit code $0).$\n$\nCheck Windows Event Viewer (System log, Service Control Manager) for the reason, then run this installer again. Details: $INSTDIR\install.log" /SD IDOK
    Abort
  ${EndIf}
  cyber6_svc_ok:
  ; Cosmetic display name + description (failure never fails install).
  nsExec::ExecToLog '"$SYSDIR\sc.exe" config Cyber6Helper DisplayName= "Cyber6 Helper"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description Cyber6Helper "Privileged helper for Cyber6: Wintun adapter, routes, DNS and core processes. Installed automatically with Cyber6."'
  Pop $0
  ; --- Self-check: service RUNNING and pointing at THIS install ---
  StrCpy $R7 0
  ${Do}
    StrCpy $R0 "RUNNING"
    Call Cyber6ServiceState
    ${If} $R2 == 1
      ${ExitDo}
    ${EndIf}
    IntOp $R7 $R7 + 1
    ${If} $R7 >= 30
      StrCpy $R0 "postinstall FAILED: service not RUNNING in 15s"
      Call Cyber6Log
      MessageBox MB_ICONSTOP|MB_OK "The Cyber6Helper service did not reach the RUNNING state within 15 seconds.$\n$\nCheck Windows Event Viewer (System log, Service Control Manager) for the reason, then run this installer again. Details: $INSTDIR\install.log" /SD IDOK
      Abort
    ${EndIf}
    Sleep 500
  ${Loop}
  nsExec::ExecToStack '"$SYSDIR\sc.exe" qc Cyber6Helper'
  Pop $0
  Pop $1
  StrCpy $R0 $1
  StrCpy $R1 "$INSTDIR\Cyber6.exe"
  Call Cyber6StrContains
  ${If} $R2 != 1
    StrCpy $R0 "postinstall FAILED: service binPath does not point at $INSTDIR\Cyber6.exe"
    Call Cyber6Log
    MessageBox MB_ICONSTOP|MB_OK "The Cyber6Helper service is registered to a different folder than $INSTDIR.$\n$\nRestart Windows and run this installer again. Details: $INSTDIR\install.log" /SD IDOK
    Abort
  ${EndIf}
  StrCpy $R0 "postinstall: OK, service RUNNING at $INSTDIR\Cyber6.exe"
  Call Cyber6Log
  DetailPrint "Cyber6Helper service installed and running."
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
