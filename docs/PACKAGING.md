# Cyber6 Windows — Packaging (NSIS installer + CI)

How the Windows installer is built, what it installs, and what is
still unproven. **Nothing in this document is Windows-proven yet**:
the installer, the service registration, and the CI workflow have
never run on Windows. Their first run is part of the first real
Windows test (checklist at the bottom).

## What gets installed

Per-machine install (default `C:\Program Files\Cyber6`, admin/UAC
required — the helper service binary must not be user-writable):

```
Cyber6.exe            Tauri UI; with --helper-service it IS the
                      privileged helper (single binary, v1.0.1+)
WebView2Loader.dll    arch-matched, load-time import of Cyber6.exe
                      (missing in v1.0.0 x86/ARM64 installers =
                      silent no-open; bundled for every arch now)
Cyber6.exe --helper-service      privileged helper, registered as the
                      auto-start Windows service "Cyber6Helper"
                      (display name "Cyber6 Helper", runs as SYSTEM)
binaries\             pinned cores, all together (wintun.dll and
                      libcronet.dll must sit beside the cores that
                      load them):
                        xray.exe  sing-box.exe  usque.exe
                        hev-socks5-tunnel.exe  wintun.dll
                        libcronet.dll  geoip.dat  geosite.dat
licenses\             xray / sing-box-lx / usque / wintun / hev
                      license files + cores-manifest.json (the
                      pin list with versions, URLs and SHA-256s)
runtime\              created by the helper at connect time
                      (core-config.json); removed on disconnect
                      and by the uninstaller
```

This layout is what the code expects: the helper resolves cores as
`<helper exe dir>\binaries\<core>.exe`
(`crates/cyber6-helper/src/windows/platform.rs`), so
`Cyber6.exe --helper-service` and `binaries\` must stay side by side.

Shortcuts: Desktop and Start Menu `Cyber6.lnk` (all users), created
by the NSIS hooks in `src-tauri/nsis/hooks.nsh`. WebView2: the
installer downloads and silently runs Microsoft's bootstrapper if
the runtime is missing (preinstalled on Windows 11), so a first
install on a machine without WebView2 needs internet.

User data (`%APPDATA%\Cyber6\data.json`, profiles/settings) is
**not** touched by install, upgrade, or uninstall.

## Service install behavior (NSIS hooks)

`src-tauri/nsis/hooks.nsh`, wired via
`bundle.windows.nsis.installerHooks` in `src-tauri/tauri.conf.json`:

- **Pre-install (upgrade):** if `Cyber6Helper` exists and is
  running, `sc.exe stop` + wait up to ~15 s for STOPPED, so the
  helper/core files are unlocked before being replaced. Stopping
  runs the helper's teardown (routes/DNS restored, cores killed).
  The UI is then closed automatically (`taskkill Cyber6.exe`) and
  the installer waits until both exes are unlocked, so an upgrade
  never asks the user to close or uninstall anything by hand.
- **No reinstall page:** `src-tauri/nsis/installer.nsi` is a custom
  template forked from Tauri's (wired via
  `bundle.windows.nsis.template`) with the upstream
  reinstall/uninstall-before-installing page removed — its default
  option told users to uninstall first. Upgrades always install
  in place at the previous location
  (`RestorePreviousInstallLocation`), preserving user data. Keep
  the template in sync when Tauri is upgraded (diff the generated
  `target/.../nsis/x64/installer.nsi`).
- **Post-install:** verifies `Cyber6.exe` + `WebView2Loader.dll` landed, then
  `sc.exe create Cyber6Helper binPath= "\"<install dir>\Cyber6.exe\" --helper-service" start= auto`
  (the inner quotes are required because the path contains spaces).
  If the service already exists (1073), `sc.exe config` repoints it
  at the new install dir instead. Then `sc.exe start` and a wait
  for RUNNING. **Any failure aborts the install with an explanatory
  message** — Cyber6 cannot connect without the service, so a
  silently broken install is worse than a loud failure. (Files and
  the uninstaller are already in place at that point, so the
  partial install can be uninstalled cleanly.)
- **Pre-uninstall:** stop + wait, then `sc.exe delete`. "Does not
  exist" (1060) and "marked for deletion" (1072, e.g. services.msc
  still open — Windows finishes removal when handles close or after
  a restart) are treated as success.
- **Post-uninstall:** removes the shortcuts, the `runtime\` dir
  (secret-bearing config leftover after a crash), and the now-empty
  bundle dirs. It never recursively deletes the install folder, so
  files the user placed there survive.

### System-proxy leftover note

The current helper does **not** set the Windows system proxy (Proxy
mode runs the core's local SOCKS5/HTTP inbounds only; system-proxy
set/restore is still a stub). The uninstaller therefore normally
has nothing to clean. Defensively, if the uninstalling user's
WinINet `ProxyServer` is exactly `127.0.0.1:8080` (Cyber6's local
HTTP inbound), the uninstaller turns `ProxyEnable` off and removes
`ProxyServer`; any other proxy value is left untouched. Limits:
only the hive of the user running the uninstaller is covered, and
already-running browsers may need a restart to notice. If a
connection ever leaves the machine proxying to a dead
`127.0.0.1:8080`, check Settings → Network & internet → Proxy.

## Unsigned installer / SmartScreen (honest version)

There is **no code-signing certificate** for this project, and the
CI workflow deliberately uses no signing keys or secrets. The
installer, `Cyber6.exe`, and `Cyber6.exe --helper-service` are unsigned, so:

- Windows SmartScreen will show "Windows protected your PC" /
  "Unknown publisher" on first run. To proceed: **More info →
  Run anyway**. UAC will also show an unknown publisher.
- Some antivirus products flag unsigned VPN installers/services
  heuristically. That risk is real until signing exists; do not
  disable antivirus to force an install — if it quarantines a
  file, report which one instead.
- Only run an installer you built yourself or downloaded from this
  project's own CI artifacts, and compare its SHA-256 with the
  hash printed in the workflow run summary before running it.
  The cores inside are hash-verified against official upstream
  releases at build time (`resources/cores/manifest.json`), but
  that does not authenticate the installer file itself.

## Building locally (Windows)

Prerequisites: Rust stable (MSVC), Node 20+, Microsoft C++ Build
Tools. From the project root, in PowerShell:

```powershell
npm ci
npm run build
cargo build --release -p cyber6-helper --locked
powershell -ExecutionPolicy Bypass -File scripts\package-cores.ps1 -RequireHelper
npm run tauri -- build --bundles nsis
# -> target\release\bundle\nsis\Cyber6_<version>_x64-setup.exe
```

`scripts\package-cores.ps1` runs `scripts\fetch-cores.ps1`
(downloads the pinned cores from official URLs, SHA-256-verifies
every archive, hard-fails on mismatch), checks the exact bundle
file set, and stages the helper to
`src-tauri\binaries\Cyber6Helper-x86_64-pc-windows-msvc.exe`
(Tauri `externalBin` sidecar naming; installed as
`Cyber6.exe --helper-service`). Without `-RequireHelper` a missing helper is
only a warning (cores-only staging); `tauri build` then fails
because the sidecar is absent. `scripts/package-cores.sh` is the
same staging for POSIX shells (Linux-rig verification).

Core binaries, archives, licenses, and the staged sidecar are
git-ignored and must never be committed.

## Building via GitHub Actions

`.github/workflows/windows-installer.yml` (`windows-latest`):
checkout → Node 22 → Rust stable MSVC (asserted) → `npm ci` →
`npm run build` → `cargo test -p cyber6-core -p cyber6-helper` →
helper release build → `package-cores.ps1 -RequireHelper`
(hash-verified core fetch) → `tauri build --bundles nsis` →
verify exactly one installer + print its SHA-256 → upload artifact
`Cyber6-Windows-NSIS-<commit sha>` (30-day retention). Action
versions are pinned (`actions/checkout@v4.2.2`,
`actions/setup-node@v4.1.0`, `actions/upload-artifact@v4.4.3`).
Triggers: manual (`workflow_dispatch`) and `v*` tags. No secrets,
no signing.

To download the installer: GitHub repo → **Actions** tab → the
"Windows installer (NSIS)" run → **Artifacts** section at the
bottom → `Cyber6-Windows-NSIS-<sha>` (a zip containing the
`-setup.exe`). To start a build manually: Actions → "Windows
installer (NSIS)" → **Run workflow**. Compare the downloaded
installer's SHA-256 with the run summary before running it (see
the SmartScreen section). Note the project folder is not a git
repository yet; the workflow only exists once it is pushed to
GitHub.

## First-test checklist (summary)

Installer/service-specific checks, on top of the tunnel checks in
`README.md` (adapter, routes, DNS, exit IP, counters, clean
disconnect per family):

1. Run the installer: SmartScreen "More info → Run anyway", UAC
   prompt, default `C:\Program Files\Cyber6`.
2. Layout matches the tree above; Desktop + Start Menu shortcuts
   launch Cyber6.
3. `sc.exe query Cyber6Helper` → `STATE: 4 RUNNING`;
   `sc.exe qc Cyber6Helper` → `BINARY_PATH_NAME` is the quoted
   install path, `START_TYPE: 2 AUTO_START`. Service also visible
   in services.msc as "Cyber6 Helper".
4. Reboot: service auto-starts; Cyber6 shows Disconnected (not a
   cached Connected) before connecting.
5. Upgrade: run a newer installer over the install; service is
   stopped, updated, and RUNNING again afterwards.
6. Uninstall (Settings → Apps): service gone
   (`sc.exe query Cyber6Helper` → 1060), shortcuts and install
   folder removed, `%APPDATA%\Cyber6` data still present, system
   proxy settings unchanged (or the `127.0.0.1:8080` leftover
   cleared), normal internet works.
7. Report any installer error message verbatim, including the
   `sc.exe` exit code it names.

## Assumptions / still unproven

- Tauri installs `externalBin` sidecars and mapped `resources`
  exactly at the layout above, and names the installer
  `Cyber6_<version>_x64-setup.exe` — standard Tauri 2 behavior,
  but not yet observed from a real build of this project.
- The NSIS hooks compile under Tauri's bundled NSIS (only builtins
  + nsExec are used) and the stop/create/start/delete sequence
  works against the real SCM, including upgrade-over-running and
  uninstall-while-connected.
- The CI workflow's first run: action pins resolve, the
  windows-latest image provides rustup + MSVC, core downloads and
  hash verification pass from GitHub's network, and the NSIS
  bundle step succeeds.
- No auto-restart failure actions are configured for the service
  (matching the manual `sc.exe create ... start= auto` in the
  README); if the helper crashes, it stays down until restarted
  manually or by reboot. Revisit after first-test evidence.
