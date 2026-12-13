<p align="center">
  <img src=".github/cyber6-logo.png" width="160" alt="Cyber6 logo">
</p>

<h1 align="center">Cyber6 for Windows</h1>

<p align="center">
  One Windows client for <b>V2Ray, WireGuard and MASQUE</b> — with endpoint
  scanning, Smart Connect and per-process routing.
</p>

<p align="center">
  <a href="https://github.com/6ixbidev/Cyber6-Windows/releases/latest"><img src="https://img.shields.io/github/v/release/6ixbidev/Cyber6-Windows?label=release" alt="Latest release"></a>
  <a href="https://github.com/6ixbidev/Cyber6-Windows/releases"><img src="https://img.shields.io/github/downloads/6ixbidev/Cyber6-Windows/total?label=downloads" alt="Downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0"></a>
  <img src="https://img.shields.io/badge/Windows-10%2F11-blue" alt="Windows 10/11">
  <a href="https://t.me/the6ixbiprojects"><img src="https://img.shields.io/badge/Telegram-6ixbi%20Projects-2CA5E0" alt="Telegram"></a>
</p>

## Screenshots

![V2Ray connected](docs/screenshots/v2ray-connected.jpg)

![WireGuard connected](docs/screenshots/wireguard-connected.jpg)

![WireGuard home](docs/screenshots/wireguard-home.jpg)

![Support](docs/screenshots/support.jpg)

## Download

Get the installer for your architecture (x64 / x86 / ARM64) from the
**[latest release](https://github.com/6ixbidev/Cyber6-Windows/releases/latest)**
and run it. You choose the install location; the helper service
installs and starts automatically — no manual steps.

> **SmartScreen note:** the installer is not code-signed yet, so
> Windows may show "Windows protected your PC". Click
> **More info → Run anyway**. Verify your download against the
> `SHA256SUMS` file in the release if you like.

Android version: [Cyber6-Android](https://github.com/6ixbidev/Cyber6-Android) ·
Telegram: [@the6ixbiprojects](https://t.me/the6ixbiprojects)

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
- Iran mode, ad blocker, custom routing rules (direct / proxy /
  block), per-process tunnel
- Kill switch, Proxy mode, speed test, data-usage charts
- Backup/restore (Android backups import too), QR import/export
- Persian/English UI, light/dark/system themes, system tray,
  autostart

Built natively for Windows with **Tauri 2 + Rust**, mirroring the
Android app's design and feature set.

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

---

## فارسی

**Cyber6** نسخه ویندوز همان کلاینت اندرویدی است: **V2Ray، WireGuard و
MASQUE** در یک اپ، با اتصال هوشمند، اسکن اندپوینت و SNI، تانل
per-process، حالت ایران، ادبلاکر و رابط فارسی/انگلیسی. دانلود از
[آخرین ریلیز](https://github.com/6ixbidev/Cyber6-Windows/releases/latest)؛
کانال تلگرام: [@the6ixbiprojects](https://t.me/the6ixbiprojects)

Special thanks to Katana 🗡️🇯🇵
