#!/usr/bin/env bash
set -euo pipefail

ROOT="${APPLEWORM_ROOT:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
cd "$ROOT"

LOCKDIR="$ROOT/work/pcc-vre-asset-preflight.lock"
if ! mkdir "$LOCKDIR" 2>/dev/null; then
  printf 'another pcc-vre-asset-preflight holds %s; no-op.\n' "$LOCKDIR" >&2
  exit 0
fi
trap 'rmdir "$LOCKDIR" 2>/dev/null || true' EXIT

OUT="${APPLEWORM_PCC_VRE_ASSET_ROOT:-work/pcc-vre-assets}"
mkdir -p "$OUT"

if [ "$#" -eq 0 ]; then
  set -- 37684 42442
fi

SUMMARY="$OUT/pcc_asset_preflight.txt"
TMP_SUMMARY="$SUMMARY.tmp.$$"

pcc_asset_name_for_role() {
  case "$1" in
    OS) printf 'OS.ipsw' ;;
    PCS) printf 'PCS.aar' ;;
    HOST_TOOLS) printf 'HOST_TOOLS.dmg' ;;
    DEBUG_SHELL) printf 'DEBUG_SHELL.aar' ;;
    *) printf '%s' "$1" ;;
  esac
}

download_pcc_assets_with_curl() {
  rel_dir="$1"
  urls_file="$2"
  awk '/https:\/\// {print $1, $2}' "$urls_file" | while read -r role url; do
    digest="${url##*/}"
    name="$(pcc_asset_name_for_role "$role")"
    dest="$rel_dir/$name"
    tmp="$dest.download"
    if [ -f "$dest" ]; then
      got="$(shasum -a 256 "$dest" | awk '{print $1}')"
      if [ "$got" = "$digest" ]; then
        printf 'asset already hash-valid role=%s path=%s\n' "$role" "$dest"
        continue
      fi
    fi
    printf 'curl download role=%s digest=%s path=%s\n' "$role" "$digest" "$tmp"
    curl -fL --retry 5 --retry-delay 2 -C - -o "$tmp" "$url"
    got="$(shasum -a 256 "$tmp" | awk '{print $1}')"
    if [ "$got" != "$digest" ]; then
      printf 'sha256 mismatch role=%s expected=%s got=%s path=%s\n' "$role" "$digest" "$got" "$tmp" >&2
      return 1
    fi
    mv "$tmp" "$dest"
  done
}

{
  printf 'PCC VRE ASSET PREFLIGHT\n'
  printf 'date=%s\n' "$(date -u +%FT%TZ)"
  printf 'root=%s\n' "$ROOT"
  printf 'output=%s\n' "$OUT"
  printf 'release_indexes=%s\n' "$*"
  printf 'source_rev=%s\n' "$(git rev-parse HEAD 2>/dev/null || printf UNKNOWN)"
  printf '\n'
} > "$TMP_SUMMARY"

for idx in "$@"; do
  case "$idx" in
    *[!0-9]*|'')
      printf 'invalid PCC release index: %s\n' "$idx" >&2
      exit 2
      ;;
  esac
  rel_dir="$OUT/$idx"
  if [ ! -e "$rel_dir" ]; then
    existing_dir=""
    for candidate in "$OUT/$idx"-*; do
      if [ -d "$candidate" ]; then
        if [ -n "$existing_dir" ]; then
          existing_dir=""
          break
        fi
        existing_dir="$candidate"
      fi
    done
    if [ -n "$existing_dir" ]; then
      rel_dir="$existing_dir"
    fi
  fi
  mkdir -p "$rel_dir"
  printf '== release %s ==\n' "$idx" | tee -a "$TMP_SUMMARY"
  ipsw download pcc "$idx" --urls --no-color > "$rel_dir/release.urls.txt"
  sed -n '1,80p' "$rel_dir/release.urls.txt" >> "$TMP_SUMMARY"
  if python3 - "$rel_dir" "$rel_dir/release.urls.txt" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

rel_dir = Path(sys.argv[1])
info = Path(sys.argv[2]).read_text(errors="replace")

def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def role_names(role):
    return {
        "OS": ["OS.ipsw"],
        "PCS": ["PCS.aar"],
        "HOST_TOOLS": ["HOST_TOOLS.dmg"],
        "DEBUG_SHELL": ["DEBUG_SHELL.aar"],
    }.get(role, [role])

def find_asset(role, digest):
    matches = []
    for path in rel_dir.rglob("*"):
        if not path.is_file():
            continue
        name = path.name
        if name == digest or name.startswith(digest + ".") or digest in name or name in role_names(role):
            matches.append(path)
    if not matches:
        return None
    matches.sort(key=lambda p: (-p.stat().st_size, str(p)))
    return matches[0]

needed = []
for line in info.splitlines():
    m = re.match(r"\s*([A-Z_]+)\s+(https://\S+)\s*$", line)
    if not m:
        continue
    role, url = m.group(1), m.group(2)
    digest = url.rstrip("/").split("/")[-1]
    path = find_asset(role, digest)
    if path is None or sha256_file(path).lower() != digest.lower():
        needed.append(role)

if needed:
    raise SystemExit(1)
PY
  then
    printf 'assets already present and hash-valid for release %s\n' "$idx" | tee "$rel_dir/download.log"
  else
    download_rc=0
    printf '\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n' | ipsw download pcc "$idx" --output "$rel_dir" --no-color 2>&1 | tee "$rel_dir/download.log" || download_rc=$?
    if [ "$download_rc" -ne 0 ]; then
      printf 'ipsw download failed rc=%s; falling back to curl range downloads\n' "$download_rc" | tee -a "$rel_dir/download.log"
      download_pcc_assets_with_curl "$rel_dir" "$rel_dir/release.urls.txt" 2>&1 | tee -a "$rel_dir/download.log"
    fi
  fi
  printf '\n' >> "$TMP_SUMMARY"
done

python3 - "$OUT" "$TMP_SUMMARY" "$@" <<'PY'
import hashlib
import json
import os
import re
import sys
from pathlib import Path

out = Path(sys.argv[1])
summary = Path(sys.argv[2])
indexes = sys.argv[3:]

manifest = {
    "version": 1,
    "generated_at": os.popen("date -u +%FT%TZ").read().strip(),
    "tool": "scripts/pcc-vre-asset-preflight.sh",
    "releases": [],
}

def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def role_names(role):
    return {
        "OS": ["OS.ipsw"],
        "PCS": ["PCS.aar"],
        "HOST_TOOLS": ["HOST_TOOLS.dmg"],
        "DEBUG_SHELL": ["DEBUG_SHELL.aar"],
    }.get(role, [role])

def find_asset_file(rel_dir, role, digest):
    matches = []
    for path in rel_dir.rglob("*"):
        if not path.is_file():
            continue
        name = path.name
        if name == digest or name.startswith(digest + ".") or digest in name or name in role_names(role):
            matches.append(path)
    if not matches:
        return None
    matches.sort(key=lambda p: (-p.stat().st_size, str(p)))
    return matches[0]

def release_dir_for(idx):
    direct = out / idx
    if direct.exists():
        return direct
    matches = sorted(p for p in out.glob(f"{idx}-*") if p.is_dir())
    if len(matches) == 1:
        return matches[0]
    return direct

missing = []
for idx in indexes:
    rel_dir = release_dir_for(idx)
    info_path = rel_dir / "release.urls.txt"
    info = info_path.read_text(errors="replace")
    header = next((line.strip() for line in info.splitlines() if re.match(rf"^{re.escape(idx)}\)", line.strip())), "")
    build = ""
    m = re.search(r"\b([0-9]+[A-Z][A-Za-z0-9.]+)\s*/\s*([0-9]+[A-Z][A-Za-z0-9]+)", header)
    if m:
        build = f"{m.group(1)} / {m.group(2)}"
    assets = []
    for line in info.splitlines():
        m = re.match(r"\s*([A-Z_]+)\s+(https://\S+)\s*$", line)
        if not m:
            continue
        role, url = m.group(1), m.group(2)
        digest = url.rstrip("/").split("/")[-1]
        path = find_asset_file(rel_dir, role, digest)
        if path is None:
            missing.append(f"{idx}:{role}:{digest}")
            continue
        size = path.stat().st_size
        got = sha256_file(path)
        if got.lower() != digest.lower():
            missing.append(f"{idx}:{role}:sha256 mismatch expected={digest} got={got} path={path}")
            continue
        assets.append({
            "role": role,
            "url": url,
            "digest": digest,
            "path": str(path),
            "sha256": got,
            "size": size,
        })
    manifest["releases"].append({
        "index": idx,
        "build": build or "UNKNOWN",
        "info_path": str(info_path),
        "assets": assets,
    })

manifest_path = out / "manifest.json"
tmp_manifest = out / f"manifest.json.tmp.{os.getpid()}"
tmp_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
tmp_manifest.replace(manifest_path)

with summary.open("a") as f:
    f.write(f"manifest={manifest_path}\n")
    for release in manifest["releases"]:
        f.write(f"release={release['index']} build={release['build']} assets={len(release['assets'])}\n")
        for asset in release["assets"]:
            f.write(f"  {asset['role']} size={asset['size']} sha256={asset['sha256']} path={asset['path']}\n")
    if missing:
        f.write("missing_or_invalid_assets=\n")
        for item in missing:
            f.write(f"  {item}\n")

if missing:
    raise SystemExit("missing or invalid PCC assets: " + ", ".join(missing))

if len(manifest["releases"]) < 2:
    raise SystemExit("need at least two PCC releases for affected/fixed preflight")

for release in manifest["releases"]:
    roles = {asset["role"] for asset in release["assets"]}
    if "OS" not in roles or len(roles) < 3:
        raise SystemExit(f"release {release['index']} lacks required PCC assets: roles={sorted(roles)}")
PY

mv "$TMP_SUMMARY" "$SUMMARY"
printf 'PCC_VRE_ASSET_PREFLIGHT_OK artifact=%s manifest=%s\n' "$SUMMARY" "$OUT/manifest.json"
