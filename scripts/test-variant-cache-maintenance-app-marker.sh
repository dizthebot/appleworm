#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p \
  "$TMP/scripts" \
  "$TMP/data/intel" \
  "$TMP/home/ipsw-macos/27.2" \
  "$TMP/work/variant-diff/new/26B5101f__Mac14,5/components/usr/share/sandbox" \
  "$TMP/work/variant-kernel/26B5101F"

cp "$ROOT/scripts/variant-cache-maintenance.py" "$TMP/scripts/variant-cache-maintenance.py"

cat > "$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[
  {"version":"27.2","build":"26B5101f","title":"new"}
]
JSON

cache_dir="$TMP/work/variant-diff/new/26B5101f__Mac14,5"
printf 'cache\n' > "$cache_dir/dyld_shared_cache_arm64e"
printf 'subcache\n' > "$cache_dir/dyld_shared_cache_arm64e.01"
touch "$cache_dir/components/.components_extracted.test"
printf '(version 1)\n' > "$cache_dir/components/usr/share/sandbox/test.sb"
printf 'kernel\n' > "$TMP/work/variant-kernel/26B5101F/kernelcache.release.macos"

raw="$TMP/home/ipsw-macos/27.2/UniversalMac_27.2_26B5101f_Restore.ipsw"
printf 'raw ipsw\n' > "$raw"

APPLEWORM_OWNER_HOME="$TMP/home" \
  python3 "$TMP/scripts/variant-cache-maintenance.py" --retain --platforms macos --dry-run \
  > "$TMP/no-app-marker.out"

if grep -q 'RETAIN-IPSW:' "$TMP/no-app-marker.out"; then
  echo "raw macOS IPSW was prunable before app bundle marker was durable" >&2
  cat "$TMP/no-app-marker.out" >&2
  exit 1
fi

touch "$cache_dir/components/.app_bundles_extracted.test"

APPLEWORM_OWNER_HOME="$TMP/home" \
  python3 "$TMP/scripts/variant-cache-maintenance.py" --retain --platforms macos --dry-run \
  > "$TMP/with-app-marker.out"

if ! grep -q 'RETAIN-IPSW:' "$TMP/with-app-marker.out"; then
  echo "raw macOS IPSW was not prunable after dyld, component, app, and kernel inputs were durable" >&2
  cat "$TMP/with-app-marker.out" >&2
  exit 1
fi

echo "PASS scripts/test-variant-cache-maintenance-app-marker.sh"
