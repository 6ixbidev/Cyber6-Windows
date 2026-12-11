#!/usr/bin/env bash
# Fetch the pinned official Windows x64 cores (resources/cores/manifest.json),
# verify every archive's SHA-256 (hard failure on mismatch), extract the
# listed binaries to resources/cores/bin/ and copy license files to
# resources/cores/licenses/.
#
# Usage:
#   scripts/fetch-cores.sh                  # Windows cores (for packaging)
#   scripts/fetch-cores.sh --linux-rig [dir]
#       additionally fetch the Linux amd64 builds of the same pinned Xray
#       and sing-box-lx into [dir] (default /tmp/cyber6-cores-linux) for
#       config validation on the Linux rig. Not part of the Windows package.
#
# Requires: bash, curl, python3. Archives are cached in
# resources/cores/archives/ (git-ignored); a cached archive whose hash does
# not match the manifest is a hard failure, never silently re-downloaded.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$ROOT/resources/cores/manifest.json"
LINUX_RIG_DIR=""
if [ "${1:-}" = "--linux-rig" ]; then
  LINUX_RIG_DIR="${2:-/tmp/cyber6-cores-linux}"
elif [ $# -gt 0 ]; then
  echo "usage: $0 [--linux-rig [dir]]" >&2
  exit 2
fi

command -v curl >/dev/null || { echo "error: curl is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "error: python3 is required" >&2; exit 1; }
[ -f "$MANIFEST" ] || { echo "error: manifest not found: $MANIFEST" >&2; exit 1; }

ROOT="$ROOT" MANIFEST="$MANIFEST" LINUX_RIG_DIR="$LINUX_RIG_DIR" python3 - <<'PYEOF'
import hashlib, io, json, os, stat, subprocess, sys, tarfile, zipfile
from pathlib import Path

root = Path(os.environ["ROOT"])
manifest = json.loads(Path(os.environ["MANIFEST"]).read_text())
linux_rig_dir = os.environ.get("LINUX_RIG_DIR") or None

def fail(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def download(url: str, dest: Path):
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(tmp), url], check=True)
    tmp.replace(dest)

def fetch_archive(core, cache_dir: Path) -> Path:
    arc = core["archive"]
    dest = cache_dir / arc["fileName"]
    if not dest.exists():
        print(f"downloading {core['id']} {core['version']}: {arc['url']}")
        download(arc["url"], dest)
    digest = sha256(dest.read_bytes())
    if digest != arc["sha256"]:
        fail(f"SHA-256 mismatch for {arc['fileName']}\n"
             f"  expected {arc['sha256']}\n  actual   {digest}\n"
             f"  refusing to extract; delete {dest} only if you trust the source")
    print(f"verified {arc['fileName']} sha256={digest}")
    return dest

def read_member(archive: Path, member: str) -> bytes:
    # Member names in the manifest use '/'; some upstream zips (hev) store
    # backslash-separated names, so compare normalized.
    want = member.replace("\\", "/")
    if archive.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive, "r:gz") as tf:
            for m in tf.getmembers():
                if m.name.replace("\\", "/") == want and m.isfile():
                    return tf.extractfile(m).read()
    else:
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.filename.replace("\\", "/") == want:
                    return zf.read(info)
    fail(f"member {member!r} not found in {archive.name}")

def safe_output(base: Path, output: str) -> Path:
    if ".." in Path(output).parts or Path(output).is_absolute():
        fail(f"unsafe output path in manifest: {output!r}")
    return base / output

def extract_core(core, archive: Path, bin_dir: Path):
    bin_dir.mkdir(parents=True, exist_ok=True)
    for item in core["extract"]:
        data = read_member(archive, item["member"])
        out = safe_output(bin_dir, item["output"])
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        print(f"  {item['member']} -> {out} ({len(data)} bytes)")

# --- Windows cores -------------------------------------------------------
cores_dir = root / "resources" / "cores"
bin_dir = cores_dir / "bin"
licenses_dir = cores_dir / "licenses"
licenses_dir.mkdir(parents=True, exist_ok=True)

for core in manifest["cores"]:
    archive = fetch_archive(core, cores_dir / "archives")
    extract_core(core, archive, bin_dir)
    lic = core["license"]
    if "member" in lic:
        data = read_member(archive, lic["member"])
    else:
        tmp = licenses_dir / (lic["output"] + ".part")
        download(lic["url"], tmp)
        data = tmp.read_bytes()
        tmp.unlink()
    if sha256(data) != lic["sha256"]:
        fail(f"license SHA-256 mismatch for {core['id']}: expected {lic['sha256']}, "
             f"actual {sha256(data)}")
    out = safe_output(licenses_dir, lic["output"])
    out.write_bytes(data)
    print(f"  license -> {out}")

print(f"Windows cores ready in {bin_dir}")

# --- Linux rig (optional, config validation only) ------------------------
if linux_rig_dir:
    rig = Path(linux_rig_dir)
    for core in manifest["linuxRig"]["cores"]:
        archive = fetch_archive(core, rig / "archives")
        extract_core(core, archive, rig / core["id"])
        for item in core["extract"]:
            p = rig / core["id"] / item["output"]
            if p.suffix == "" and p.name in ("xray", "sing-box"):
                p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Linux rig cores ready in {rig}")
PYEOF
