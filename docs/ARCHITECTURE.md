# Cyber6 Windows — Architecture

Tauri 2 + Rust, mirroring Android Cyber6 v3.0.0 identity and rules,
native and optimized for Windows. Staged delivery: Phase 1 was the
shell + core logic; Phase 2 added pinned cores, config generators;
Phase 3 added the WFP kill switch, system-proxy set/restore, Iran
data inlining, Smart Connect/scanner/speed test, Share VPN, TLS
fragmentation, and NSIS + CI packaging (all Windows-unproven).
the privileged helper and the wired connect flow. Nothing
tunnel-related should be read as Windows-proven until it is tested
on a real Windows machine.

## Layout

```
cyber6-windows/
  src/                  React + TypeScript UI (Vite)
  src-tauri/            Tauri 2 shell, commands, tray (Phase 2)
  crates/cyber6-core/   Platform-independent Rust: models, import
                        parsers, persistence/backup, health rules,
                        core-process supervisor. Shared by the app
                        and the future privileged helper service.
  docs/                 This file, PARITY.md
```

Why React/TS over vanilla: the Android UI is state-heavy (three
sections, per-family selection, ping lists, settings, fa/en + RTL);
React keeps that manageable, and Tauri keeps the binary small and
native (WebView2) instead of bundling Chromium like Electron.

## Process model (Phase 2, implemented; runtime unproven)

```
┌────────────────────────────┐   named pipe (ACL'd, versioned msgs)
│ Cyber6.exe (Tauri, user)   │◄──────────────────────────────┐
│ UI, profiles, subscriptions│                               │
│ scanner, Smart Connect     │   ┌───────────────────────────┴─┐
└────────────────────────────┘   │ Cyber6Helper service (SYSTEM)│
                                 │ Wintun adapter, routes, DNS, │
                                 │ kill switch (WFP), per-      │
                                 │ process rules, core spawn    │
                                 └──────┬───────────┬───────────┘
                                        │           │
                              xray.exe  │  sing-box.exe (lx fork)
                              + tun2socks│  WG/AWG/MASQUE/Hy2/TUIC
```

- The UI process never runs elevated. Everything that needs admin —
  creating the Wintun adapter, installing routes, setting DNS,
  WFP kill-switch filters, per-process routing — lives in a small
  Windows service (`Cyber6Helper`) installed once with elevation.
  This mirrors how mature Windows VPN clients split UI/helper and
  avoids a UAC prompt on every connect.
- UI ⇄ helper talk over a named pipe with an ACL restricted to the
  interactive user + SYSTEM, versioned JSON messages, and hard
  timeouts on every request. The helper only accepts a closed set of
  commands (start/stop tunnel with a validated config, status,
  traffic counters) — never arbitrary commands or paths.
- Connected is shown only after the helper confirms adapter + routes
  + DNS are up (Windows equivalent of "no Connected before the VPN
  key icon"). On reopen, state is queried from the helper; cached UI
  state is never trusted (Android reopen rule).

## Engines (Android rules preserved)

| Family | Engine | Notes |
|---|---|---|
| VLESS/VMess/Trojan/Shadowsocks | **Xray only** | No sing-box fallback, no engine choice; ping via Xray. TUN front-end: tun2socks → Xray SOCKS inbound (same shape as Android v2rayNG-style path), unless Xray's own TUN inbound proves out on Windows. |
| Hysteria2/TUIC | sing-box | The narrow sing-box exception inside the V2Ray section. |
| WireGuard/AmneziaWG | sing-box-lx | Fork adds AmneziaWG 2.0/3.x on the standard WireGuard endpoint. |
| MASQUE (WARP) | usque (parity) or sing-box-lx `masque` | Android runs MASQUE on its own usque-based engine, separate from sing-box. Phase 2 spikes native usque.exe first for parity; sing-box-lx MASQUE is the alternative if usque-on-Windows proves unstable (upstream warns only Linux amd64 was tested). |

### Official core sources (verified 2026-12-09; re-verify at packaging)

Binaries are **never committed**; `scripts/fetch-cores.ps1`/`.sh`
fetch the pinned versions below from the official repos and verify
SHA-256 before extracting (see `docs/CORES.md` +
`resources/cores/manifest.json` for exact hashes). All versions
re-verified against official release pages 2026-12-09.

- **Xray-core** — https://github.com/XTLS/Xray-core (MPL-2.0).
  Windows amd64 asset `Xray-windows-64.zip` (`xray.exe`, bundles an
  unmodified official `wintun.dll`). Pinned: v26.11.9.
- **sing-box** — https://github.com/SagerNet/sing-box
  (GPL-3.0-or-later + name clause). Asset pattern
  `sing-box-<version>-windows-amd64.zip`; (not bundled — lx below covers it).
  WireGuard endpoint, Hysteria2, TUIC, TUN inbound (Wintun,
  `auto_route`/`strict_route` with WFP) all supported upstream.
- **sing-box-lx** — https://github.com/Leadaxe/sing-box-lx
  (GPL-3.0, inherits sing-box terms). Adds AmneziaWG + MASQUE/WARP;
  pinned `1.14.8-lx.52` (official Windows amd64 zip verified),
  `libcronet.dll` shipped beside `sing-box.exe`.
- **usque** — https://github.com/Diniboy1123/usque (MIT). WARP
  MASQUE reimplementation; Windows binaries exist but upstream warns
  only Linux amd64 was tested; `nativetun` needs `wintun.dll` beside
  the exe, admin rights, and manual routing. Pinned v4.2.1 (official Windows build verified). MASQUE
  engine, as on Android; `nativetun` adapter name is `usque`.
- **Wintun** — https://www.wintun.net/ 0.14.1, signed DLLs under the
  Prebuilt Binaries License: ship unmodified, alongside the app,
  via the permitted API only.
- **tun2socks** — heiher/hev-socks5-tunnel 2.21.0 pinned (MIT,
  official Windows exe; no FFI DLL in the official archive). Helper
  spawns it in Xray TUN mode with adapter name `Cyber6`, feeding
  Xray SOCKS 127.0.0.1:10808.

Licensing consequence: shipping sing-box(-lx) makes the combined
distribution GPL-3.0-or-later (plus the sing-box name clause — the
app must not imply association with SagerNet). Xray is MPL-2.0,
usque/hev/tun2socks MIT, Wintun DLL under its own license. Final
license files ship with the installer (Phase 2+), as on Android
v3.0.0.

## Networking design

- **TUN**: Wintun adapter `Cyber6` (`usque` for MASQUE nativetun).
  sing-box TUN inbound with `interface_name: Cyber6` and
  `auto_route: false` — the helper owns split-default routes/DNS.
  hev-socks5-tunnel fronting Xray SOCKS for the Xray family.
- **Loop prevention**: the server endpoint route is pinned to the
  physical gateway before the default route moves into the tunnel;
  core processes are excluded from the tunnel by process rule
  (Windows equivalent of Android UID exclusion). DNS is forced
  through the tunnel resolver; no system-DNS leakage path.
- **Iran mode**: Iranian CIDRs/domains go direct, everything else
  through the tunnel; custom routing rules (domain/IP/process,
  direct/proxy/block, ordered) evaluate **above** Iran mode
  (Android rule). Route counts are aggregated to supernets where
  needed — Android learned the hard way that thousands of exact
  exclusion routes break validation; the same aggregation discipline
  applies to Windows route installation.
- **Per-process tunnel**: sing-box process rules / WFP app-id
  filters, replacing Android per-app tunnel. UI lists running
  processes + saved executables.
- **Kill switch**: WFP filters installed by the helper that block
  non-tunnel egress after an unexpected drop of an established
  tunnel (default off; manual stop/pause/switch never triggers it —
  Android rule). Filters are removed on clean disconnect and on
  service stop; a watchdog cleans up after crashes so the machine
  is never left offline.
- **Proxy mode**: no TUN; Xray/sing-box expose local SOCKS5/HTTP
  and the Windows system proxy is set/restored by the helper with
  crash-safe restore of the previous values.
- **Share VPN**: HTTP/SOCKS5 listeners on LAN while connected;
  fully off when the app closes (Android rule).
- **Tray/autostart**: tray icon with connect/disconnect + status
  (replacing widget/QS tile); autostart via registry Run key or
  scheduled task; auto-connect-on-boot connects the last profile
  after network is up (helper-assisted, direct connect — Smart/
  auto-scan semantics as on Android).

## Data & secrets

- `%APPDATA%\Cyber6\data.json`, atomic writes. Phase 2 wraps it
  with DPAPI (current-user). Profile credentials/keys are secrets:
  never logged, never in reports.
- **Built-in subscription**: source ships only a locked placeholder
  (`Subscription::built_in_placeholder`, `url: None`). The real link
  is injected at release packaging from a local, uncommitted
  `release-config.local.json` (git-ignored; see `.env.example`),
  is never visible/editable/renamable in the UI, never enters
  backups, and only update/auto-update are offered.
- Backup/restore: versioned JSON; import also accepts Android
  v3.0.0 backups (`app/version/profiles[].raw/subscriptions/
  settings{lang,theme,iranMode,...}`) so configs move phone → PC.

## Health & state rules (ported, unit-tested in cyber6-core)

- Manual cancel while Connecting → blue Disconnected, never red.
- Health judged only by download movement, ignoring ping:
  <10 KB in the first 10 s, or download frozen 15 s mid-session →
  Connection failed.
- Selected config always first in its family list, even during
  ping tests/sorting. Selection is per family.
- Smart Connect: accuracy over speed, up to 20 candidates, ≤15 s
  budget, fall back through up to 3 ranked candidates.
- Auto-scan (WG/MASQUE): 24-hour + direct-first combined rule;
  endpoint/SNI scanning with real handshakes, not ping.
- Scanner lives inside each WireGuard/MASQUE profile (Android rule).

## Proof levels

Every feature is labelled in README.md as **code-checked**
(compiles/tests on the Linux rig), **Linux-rig-checked** (ran here),
or **Windows-unproven** (needs the user's Windows machine). Nothing
tunnel-related can leave the last category from this environment.
