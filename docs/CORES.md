# Cyber6 Windows — Bundled cores

Pinned official upstream cores for Windows x64. The machine-readable pin
list is [`resources/cores/manifest.json`](../resources/cores/manifest.json);
this file is the human-readable summary. Versions, asset names and hashes
below were re-verified on **2026-12-09** against the official upstream
release pages only (GitHub Releases for the GitHub projects, wintun.net for
Wintun), and every archive was downloaded and hash-checked on the Linux
rig. Nothing here is Windows-proven: no core was run on Windows, and no
tunnel or installer claim is made.

## Pinned cores (Windows x64)

| Core | Version | Official source | Archive | Archive SHA-256 | Extracted to `resources/cores/bin/` | License |
|---|---|---|---|---|---|---|
| Xray-core | v26.11.9 | [XTLS/Xray-core release](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | `Xray-windows-64.zip` (16,697,596 B) | `1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d` | `xray.exe`, `geoip.dat`, `geosite.dat` | MPL-2.0 |
| sing-box-lx | 1.14.8-lx.52 | [Leadaxe/sing-box-lx release](https://github.com/Leadaxe/sing-box-lx/releases/tag/v1.14.8-lx.52) | `sing-box-1.14.8-lx.52-windows-amd64.zip` (30,563,654 B) | `9ce34dddb3af1ff16685247e464335ad2b643cbcc0aca99a0f750ff71b994c4b` | `sing-box.exe`, `libcronet.dll` | GPL-3.0-or-later + sing-box name/association clause |
| usque | v4.2.1 | [Diniboy1123/usque release](https://github.com/Diniboy1123/usque/releases/tag/v4.2.1) | `usque_4.2.1_windows_amd64.zip` (5,158,958 B) | `f6f7f0a1a2bc9bcc15cf563ec1f892d00690a92c086b23ed3211b802209099e7` | `usque.exe` | MIT |
| Wintun | 0.14.1 | [wintun.net](https://www.wintun.net/) | `wintun-0.14.1.zip` (750,540 B) | `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51` | `wintun.dll` (amd64) | Wintun Prebuilt Binaries License |
| hev-socks5-tunnel | 2.21.0 | [heiher/hev-socks5-tunnel release](https://github.com/heiher/hev-socks5-tunnel/releases/tag/2.21.0) | `hev-socks5-tunnel-win-x64.zip` (452,461 B) | `cd29efd53b03948e234bf94cd111e11e3504156e6b1f8c5d575c15dfbbc5bf5e` | `hev-socks5-tunnel.exe` | MIT |

Full download URLs, contained binary names, per-file extract lists and
license file hashes are in the manifest.

Notes per core:

- **Xray** is the only engine for VLESS/VMess/Trojan/Shadowsocks (no
  sing-box fallback, per `docs/ARCHITECTURE.md`). Its archive also bundles
  a `wintun.dll`; that copy is deliberately **not** extracted.
- **sing-box-lx** covers WireGuard/AmneziaWG, MASQUE and the
  Hysteria2/TUIC exception. It has an official Windows amd64 build, so
  plain SagerNet sing-box is not bundled. `libcronet.dll` must stay beside
  `sing-box.exe` (the `naive` outbound loads it from the exe directory).
  Shipping it makes the combined distribution GPL-3.0-or-later, and the
  app must not use the sing-box name or imply association with SagerNet.
- **usque** is the MASQUE parity/fallback engine. Upstream provides
  Windows amd64 binaries but warns only Linux amd64 was tested;
  `nativetun` needs `wintun.dll` beside `usque.exe`, admin rights and
  manual routing.
- **Wintun** is the single shipped `wintun.dll`, taken unmodified from the
  official signed archive (the only supported distribution form), beside
  the cores that load it. The copies bundled inside the Xray and
  hev-socks5-tunnel archives are not extracted.
- **hev-socks5-tunnel** is the tun2socks front-end for the Xray SOCKS
  inbound (loads `wintun.dll` at runtime, needs admin). The alternative,
  xjasonlyu/tun2socks, also has an official Windows amd64 build
  (v2.7.0, verified 2026-12-09) but is not bundled. The hev official
  Windows archive contains the `.exe` only (plus its bundled
  `wintun.dll`) — no hev `.dll` for FFI.

## Fallbacks

**None needed.** All five components have an official Windows x64 build,
so there is no build-from-source fallback script and no third-party binary
anywhere in the pin list. The one gap: if an FFI `hev-socks5-tunnel.dll`
is ever required, it must be built from the pinned source tag `2.21.0`
(upstream documents an MSVC + Clang `make shared` build), not taken from
a third party.

## Fetching

```powershell
# Windows (packaging machine)
scripts\fetch-cores.ps1
```

```bash
# Linux rig
scripts/fetch-cores.sh
# additionally fetch Linux amd64 builds of the same pinned Xray +
# sing-box-lx for config validation (default dir /tmp/cyber6-cores-linux)
scripts/fetch-cores.sh --linux-rig [dir]
```

Both scripts read only `resources/cores/manifest.json`, download each
pinned archive from its official URL into `resources/cores/archives/`,
verify its SHA-256 (**hard failure on mismatch** — nothing is extracted,
and a mismatching cached archive is never silently re-downloaded),
extract the listed members to `resources/cores/bin/`, and copy each
license file (hash-verified) to `resources/cores/licenses/`. The hev
archive contains no license file, so its license is fetched from the
pinned upstream tag and hash-verified the same way. The `.sh` script
needs `bash`, `curl` and `python3`; the `.ps1` script needs only
PowerShell. The `.ps1` script has not been run on Windows yet.

Linux-rig pins (same versions, config validation only, never shipped):
Xray `Xray-linux-64.zip`
SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`,
sing-box-lx `sing-box-1.14.8-lx.52-linux-amd64.tar.gz`
SHA-256 `5d28d4a4b871136a667f099a2649dcd6642faba96c98dd92a4aa2a3efee5c31d`.

## Packaging

- Packaging runs the fetch script for the target machine, then bundles
  `resources/cores/bin/` (all files together — `libcronet.dll` beside
  `sing-box.exe`, `wintun.dll` beside the cores that load it) and
  `resources/cores/licenses/` with the installer.
- Binaries and archives are **never committed**. The current `.gitignore`
  only covers `src-tauri/binaries/`; the parent needs to add:

  ```gitignore
  resources/cores/bin/
  resources/cores/archives/
  resources/cores/licenses/
  ```

- Updating a core = edit the pin in `resources/cores/manifest.json`
  (version, URL, archive SHA-256, size, extract members, license hash)
  after re-verifying against the official release page, then re-run the
  fetch script. Never bump a version without its new hash.

## Verification done (2026-12-09, Linux rig)

- `scripts/fetch-cores.sh --linux-rig /tmp/cyber6-cores-linux` ran clean:
  all five Windows archives and both Linux archives downloaded from the
  official URLs and matched their pinned SHA-256.
- `file` on every extracted Windows binary reports PE32+ x86-64:
  `xray.exe` (34,864,640 B), `sing-box.exe` (72,115,200 B),
  `libcronet.dll` (9,901,056 B), `usque.exe` (13,038,080 B),
  `hev-socks5-tunnel.exe` (520,192 B), `wintun.dll` (427,552 B).
- A corrupted cached archive makes the script exit non-zero with a
  SHA-256 mismatch error and extract nothing (tested in a scratch copy).
- Linux rig binaries report their pinned versions (`Xray 26.11.9`,
  `sing-box version 1.14.8-lx.52`).
- Not verified: running any core on Windows, TUN/route/DNS behaviour,
  the PowerShell script on Windows, installer packaging.
