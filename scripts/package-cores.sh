#!/usr/bin/env bash
# Stage everything the NSIS bundle needs besides the Tauri app itself.
# POSIX counterpart of scripts/package-cores.ps1 (same layout, same
# checks); usable on the Linux rig to verify the staging set, and on
# any machine that cross-builds or receives the helper binary.
#
#   1. Runs scripts/fetch-cores.sh (pinned official cores, SHA-256
#      verified; hard failure on mismatch) into resources/cores/bin/
#      and resources/cores/licenses/.
#   2. Verifies the exact file set src-tauri/tauri.conf.json bundles
#      as resources (install layout: binaries/<cores>,
#      licenses/<licenses>) is present, non-empty, and PE for
#      .exe/.dll files.
#   3. Stages the helper as a Tauri externalBin sidecar:
#        target/release/Cyber6Helper.exe
#          -> src-tauri/binaries/Cyber6Helper-x86_64-pc-windows-msvc.exe
#      Override the source with $CYBER6_HELPER_EXE.
#
# Usage: scripts/package-cores.sh [--require-helper]
# Without --require-helper a missing helper is a warning (cores-only
# staging). Release packaging must pass --require-helper.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="$ROOT/resources/cores/bin"
LICENSES_DIR="$ROOT/resources/cores/licenses"
MANIFEST="$ROOT/resources/cores/manifest.json"
SIDECAR_DIR="$ROOT/src-tauri/binaries"
SIDECAR="$SIDECAR_DIR/Cyber6Helper-x86_64-pc-windows-msvc.exe"
HELPER_EXE="${CYBER6_HELPER_EXE:-$ROOT/target/release/Cyber6Helper.exe}"
REQUIRE_HELPER=0

case "${1:-}" in
  "") ;;
  --require-helper) REQUIRE_HELPER=1 ;;
  *) echo "usage: $0 [--require-helper]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { echo "usage: $0 [--require-helper]" >&2; exit 2; }

# Must stay in sync with bundle.resources in src-tauri/tauri.conf.json.
CORE_FILES=(xray.exe sing-box.exe usque.exe hev-socks5-tunnel.exe
            wintun.dll libcronet.dll geoip.dat geosite.dat)
LICENSE_FILES=(xray-LICENSE.txt sing-box-lx-LICENSE.txt usque-LICENSE.txt
               wintun-LICENSE.txt hev-socks5-tunnel-LICENSE.txt)

fail() { echo "error: $*" >&2; exit 1; }

assert_bundle_file() { # path what
  local path="$1" what="$2" size magic
  [ -f "$path" ] || fail "$what missing: $path (fetch-cores did not produce it; refusing to stage an incomplete bundle)"
  size="$(stat -c %s "$path" 2>/dev/null || stat -f %z "$path")"
  [ "$size" -gt 0 ] || fail "$what is empty: $path"
  case "$path" in
    *.exe|*.dll)
      magic="$(head -c 2 "$path")"
      [ "$magic" = "MZ" ] || fail "$what is not a PE image (no MZ header): $path"
      ;;
  esac
  echo "  ok $path ($size bytes)"
}

echo "== Fetching pinned cores (SHA-256 verified) =="
"$ROOT/scripts/fetch-cores.sh"

echo "== Verifying bundle resource set =="
for f in "${CORE_FILES[@]}"; do
  assert_bundle_file "$BIN_DIR/$f" "core binaries/$f"
done
for f in "${LICENSE_FILES[@]}"; do
  assert_bundle_file "$LICENSES_DIR/$f" "license licenses/$f"
done
assert_bundle_file "$MANIFEST" "licenses/cores-manifest.json (resources/cores/manifest.json)"

echo "== Staging Cyber6Helper sidecar =="
if [ -f "$HELPER_EXE" ]; then
  assert_bundle_file "$HELPER_EXE" "helper source"
  mkdir -p "$SIDECAR_DIR"
  cp -f "$HELPER_EXE" "$SIDECAR"
  assert_bundle_file "$SIDECAR" "staged sidecar"
  echo "  Cyber6Helper.exe will install beside Cyber6.exe (service binary)."
elif [ "$REQUIRE_HELPER" -eq 1 ]; then
  fail "Cyber6Helper.exe not found at $HELPER_EXE. Build it first: cargo build --release -p cyber6-helper --locked"
else
  echo "warning: Cyber6Helper.exe not found at $HELPER_EXE; cores staged only." >&2
  echo "         Build the helper and re-run with --require-helper before 'tauri build'." >&2
fi

echo
echo "Bundle staging ready. Install layout:"
echo "  Cyber6.exe, Cyber6Helper.exe"
echo "  binaries/{xray.exe,sing-box.exe,usque.exe,hev-socks5-tunnel.exe,wintun.dll,libcronet.dll,geoip.dat,geosite.dat}"
echo "  licenses/{*-LICENSE.txt,cores-manifest.json}"
