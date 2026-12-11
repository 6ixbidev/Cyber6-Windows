# Cyber6 for Windows

One Windows client for **V2Ray**, **WireGuard/AmneziaWG**, and
**MASQUE** — the Windows edition of
[Cyber6 for Android](https://github.com/6ixbidev/Cyber6-Android),
with the same design and feature set, built natively for Windows
with **Tauri 2 + Rust**.

## Download

Get **`Cyber6-Windows-v1.0.0-Setup.exe`** from the
[latest release](https://github.com/6ixbidev/Cyber6-Windows/releases/latest)
and run it. You choose the install location; updates install
directly over the previous version and keep your data. The helper
service installs and starts automatically — no manual steps.

> **SmartScreen note:** the installer is not code-signed yet, so
> Windows may show “Windows protected your PC”. Click
> **More info → Run anyway**. Verify your download against the
> `SHA256SUMS` file in the release if you like.

## Features

- **V2Ray** — VLESS, VMess, Trojan, Shadowsocks (Xray-core),
  Hysteria2 and TUIC; subscriptions with auto-update, live ping
  testing with instant re-sorting, Smart Connect
- **WireGuard / AmneziaWG** — import `.conf`, free Cloudflare WARP
  fetch, endpoint scanner with real handshakes
- **MASQUE** — Cloudflare WARP over HTTP/2 and HTTP/3, separate
  endpoint and SNI scanners
- Auto-recovery: no real download for 15 s (V2Ray) / 10 s
  (WireGuard, MASQUE) triggers a ping test + config switch or a
  re-scan + reconnect; network/operator changes re-scan too
- Iran mode, custom routing rules (direct / proxy / block),
  per-process tunnel
- Kill switch, Proxy mode, speed test, data-usage charts
- Backup/restore (Android backups import too), QR import/export
- Persian/English UI, light/dark/system themes, system tray,
  autostart

## Building

Rust (stable), Node 20+, and WebView2 (preinstalled on Windows 11).
The proxy cores (Xray-core, sing-box-lx, usque, Wintun,
hev-socks5-tunnel) are not committed; they are fetched from their
official upstream releases and SHA-256-verified against pinned
hashes — see [docs/CORES.md](docs/CORES.md) and
[docs/PACKAGING.md](docs/PACKAGING.md).

```powershell
npm install
./scripts/fetch-cores.ps1
npm run tauri -- build --bundles nsis
```

## License

GPL-3.0-or-later — see [LICENSE](LICENSE). Bundled core licenses
ship inside the installer (`licenses\` folder).

Special thanks to Katana 🗡️🇯🇵
