# Android → Windows parity map (v0.2.6-alpha)

Goal (user, 2026-12-10): recreate the Android app exactly and
completely from the start — **everything except Share VPN**
(excluded by the user; existing Share code stays but is not
surfaced in the UI and not verified). Status key: **done** =
implemented + Linux-rig checked (tests/config validation),
**Windows-equivalent** = Android-only surface mapped to the
Windows way, **N/A** = no Windows meaning, **Share-excluded**.
Nothing tunnel-related is Windows-proven until the user's test.

## Screen-by-screen checklist

| Android screen | Windows | Status |
|---|---|---|
| MainActivity home (hero ring, status, timer) | Fullscreen/maximized, one frame, NO scroll: cards beside ring, scaling with window; hamburger top-left, Cyber6 logo center | done |
| Info card before/after connect | Exact Android states: disconnected NETWORK (mode+operator) \| COUNTRY (flag+country, IP beneath) \| SMART/AUTO-SCAN toggle; connected V2Ray PING \| COUNTRY \| LOG; connected WG/MASQUE NETWORK \| COUNTRY \| LOG; direct/exit IP+country+ISP via Android GeoIp endpoints | done |
| Download/Upload cards + live rates | Only while connected (hidden before), arrow disc + total + speed, green chrome | done |
| Bottom nav V2Ray/WireGuard/MASQUE | Only the 3 protocols, Android Bolt/Shield/Mask icons above names, active pill; no Settings (drawer only) | done |
| Home config access | Hero-only home; only «● Selected \| name ›» row, click opens list page; bottom nav hidden on list page | done |
| Config lists (search, sort, selected-first, ping dots) | Separate list page, same | done |
| Ping test | V2Ray only (WG/MASQUE: no test UI, PING card pulse only); results stream row-by-row via ping-progress events | done |
| Group chips (All/Manual/subscriptions) | Same | done |
| Import sheet per section (ImportSheetPlan order) | Same composition | done |
| — V2Ray: clipboard/file/paste/QR/subscription | Same | done |
| — WireGuard: … + «دریافت WARP رایگان» (only there) | Same, anonymous Cloudflare registration | done |
| — MASQUE: H3 fetch, H2 fetch, clipboard/file/paste/QR | Same, two-step Cloudflare enrollment | done |
| Built-in Cyber6 subscription row (locked) | Update + auto-update only; link injected at packaging, never shown | done |
| Built-in-sub config details | Only name + IP/address + port; no export/copy/QR/rename | done |
| ProfileDetailActivity | Same fields/actions per family | done |
| Export copy/QR/file per family | Same (builtin excluded) | done |
| TLS fragmentation selector | Same (Off/Mild/Strong) | done |
| ScannerActivity (WG endpoint, real handshake) | Same | done |
| MasqueScannerActivity (endpoint + SNI scan) | Same; probe = transport handshake (QUIC VN / TLS ClientHello), labelled, never faked | done |
| Drawer (hamburger, items, theme+language at bottom) | Same drawer; theme Light/Dark/System | done |
| SettingsActivity grouping | Same: General / مسیریابی و تانل / V2Ray / WG / MASQUE / Support / Backup | done |
| RoutingRulesActivity | Same editor (domain/IP/process, reorder) | done |
| PerAppActivity | Per-process tunnel (all/only/except + process list) | Windows-equivalent |
| Iran mode + add-site | Same, data inlined; MASQUE exclusion routes via helper | done |
| SpeedTestActivity | Same (Cloudflare, path labelled) | done |
| UsageActivity chart | Same daily/weekly/monthly chart | done |
| SwitchActivity (pause/resume/switch) | Same controls + helper Pause/Resume/Switch | done |
| QrScanActivity (camera) | QR image import (file picker, rqrr decode) | Windows-equivalent |
| Backup/restore | Same + Android backup import; builtin profiles excluded from export | done |
| Update check | GitHub Releases check | done |
| Duplicate/broken cleanup | Same | done |
| Subscription auto-update hourly | Same (app-side hourly thread) | done |
| Kill switch | WFP filters via helper | done |
| Proxy mode + system proxy | Same, crash-safe restore | done |
| Smart Connect | Same (≤20, ≤15 s, 3 fallbacks, Xray ping) | done |
| Auto-scan 24h + direct-first | Same decision + sequencing logic | done |
| App icon (katana C6 launcher) | Same asset → icon.ico 16–256, tray, in-app logo | done |
| fa/en + RTL, light/dark/system | Same, exact Android palette | done |
| ShareActivity / Share VPN | — | Share-excluded-by-user |
| QS tile + home widget | System tray icon/menu | Windows-equivalent |
| Notification (pause/duration) | Tray menu | Windows-equivalent |
| Auto-connect on boot | Autostart + auto-connect setting | Windows-equivalent |
| GPS mock location | — | N/A |
| Battery management | — | N/A |

## Notes

- v0.2.3: user-approved fullscreen no-scroll home (1920×1080
  previews): maximized window, cards beside the connect ring,
  ring fully blue before connect / green after, Pause/Resume in
  the drawer (Android: notification).
- v0.2.2: helper routes/DNS via IP Helper API
  (CreateIpForwardEntry2/DeleteIpForwardEntry2/
  SetInterfaceDnsSettings) — no netsh/route.exe anywhere in
  the helper; teardown failures never mask the connect error.
  Connect ring animation is compositor-only and never resets
  between Finding/Smart/Connecting stages.

- MASQUE probe measures the transport handshake only (usque has
  no standalone CONNECT-IP probe CLI); delays are labelled as
  such and never invented.
- Per-process enforcement: sing-box `process_name` rules in
  config; Xray/MASQUE via helper WFP app-id filters.
- Built-in subscription link: injected at packaging from a
  git-ignored local config / env var; never in source, UI,
  backup, export, or logs. Its configs are non-exportable.
- Proof levels: core+helper unit tests and generated-config
  validation run on the Linux rig; tunnel, WFP, registry,
  service, tray and installer runtime remain Windows-unproven
  until the user's test.
