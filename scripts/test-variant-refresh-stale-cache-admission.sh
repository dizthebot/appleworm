#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/bin" "$TMP/data/intel" "$TMP/logs" \
  "$TMP/home/ipsw-macos/26.6" "$TMP/home/ipsw-macos/26.6.2"
cp "$ROOT/scripts/variant-refresh.sh" "$TMP/scripts/variant-refresh.sh"
cp "$ROOT/scripts/mlx-pause-lock-lib.sh" "$TMP/scripts/mlx-pause-lock-lib.sh"
cp "$ROOT/scripts/dyld-cache-lib.sh" "$TMP/scripts/dyld-cache-lib.sh"
cp "$ROOT/scripts/bounded-command.sh" "$TMP/scripts/bounded-command.sh"

cat > "$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"25G72","title":"old"},{"version":"26.6.2","build":"25G83","title":"new"}]
JSON

: > "$TMP/home/ipsw-macos/26.6/UniversalMac_26.6_25G72_Restore.ipsw"
: > "$TMP/home/ipsw-macos/26.6.2/UniversalMac_26.6.2_25G83_Restore.ipsw"

old_cache_dir="$TMP/work/variant-diff/old/25G83__Mac14,5"
mkdir -p "$old_cache_dir/components/usr/share/sandbox"
printf 'dyld\n' > "$old_cache_dir/dyld_shared_cache_arm64e"
old_sha="$(shasum -a 256 "$old_cache_dir/dyld_shared_cache_arm64e" | awk '{print $1}')"
printf '{"build":"25G83","cache_sha256":"%s","source":"fixture"}\n' "$old_sha" > "$old_cache_dir/dyld_shared_cache_arm64e.appleworm-provenance.json"
printf '(version 1)\n' > "$old_cache_dir/components/usr/share/sandbox/stale.sb"
touch "$old_cache_dir/components/.components_extracted.oldpattern" "$old_cache_dir/components/.app_bundles_extracted.oldpattern"

cat > "$TMP/bin/df" <<'SH'
#!/bin/sh
printf 'Filesystem 1G-blocks Used Avail Capacity Mounted on\n'
printf '/dev/disk-test 200 100 80 56%% /System/Volumes/Data\n'
SH

cat > "$TMP/bin/sysctl" <<'SH'
#!/bin/sh
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "hw.model" ]; then
  printf 'Mac14,5\n'
  exit 0
fi
exit 1
SH

cat > "$TMP/bin/sw_vers" <<'SH'
#!/bin/sh
case "${1:-}" in
  -buildVersion) printf '26Z999\n'; exit 0 ;;
  -productVersion) printf '27.0.1\n'; exit 0 ;;
esac
exit 1
SH

cat > "$TMP/bin/ipsw" <<'SH'
#!/bin/sh
if [ "${1:-}" = "extract" ] && [ "${2:-}" = "--files" ]; then
  out=""
  pattern=""
  build="UNKNOWN"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --output)
        out="$2"
        shift 2
        ;;
      --pattern)
        pattern="$2"
        shift 2
        ;;
      *_Restore.ipsw)
        base="${1##*/}"
        build="$(printf '%s\n' "$base" | sed -n 's/.*_\([0-9][0-9A-Z]*\)_Restore\.ipsw/\1/p')"
        shift
        ;;
      *)
        shift
        ;;
    esac
  done
  [ -n "$out" ] || exit 2
  printf 'extract %s %s\n' "$build" "$pattern" >> "$APPLEWORM_TEST_IPSW_CALLS"
  mkdir -p "$out/usr/share/sandbox"
  printf '(version 1)\n' > "$out/usr/share/sandbox/test.sb"
  for app in \
    "/System/Applications/App Store.app" \
    "/System/Applications/Automator.app" \
    "/System/Applications/Image Capture.app" \
    "/System/Applications/Mail.app" \
    "/System/Applications/Photos.app" \
    "/System/Applications/Reminders.app" \
    "/System/Applications/Shortcuts.app" \
    "/System/Applications/System Settings.app" \
    "/System/Applications/Utilities/Directory Utility.app" \
    "/System/Applications/Utilities/Keychain Access.app" \
    "/System/Applications/Utilities/Terminal.app"; do
    exe="${app##*/}"
    exe="${exe%.app}"
    mkdir -p "$out$app/Contents/MacOS"
    printf 'mach-o %s\n' "$exe" > "$out$app/Contents/MacOS/$exe"
  done
  exit 0
fi
exit 42
SH

cat > "$TMP/bin/appleworm-mem" <<'SH'
#!/bin/sh
case "${1:-}" in
  variant-materialize)
    printf '%s\n' "$*" >> "$APPLEWORM_TEST_MATERIALIZE_CALLS"
    exit 0
    ;;
  diff)
    printf '%s\n' "$*" >> "$APPLEWORM_TEST_DIFF_CALLS"
    exit 0
    ;;
esac
exit 2
SH

chmod +x "$TMP/bin/df" "$TMP/bin/sysctl" "$TMP/bin/sw_vers" "$TMP/bin/ipsw" "$TMP/bin/appleworm-mem"

APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
APPLEWORM_TEST_DIFF_CALLS="$TMP/diff.calls" \
APPLEWORM_TEST_MATERIALIZE_CALLS="$TMP/materialize.calls" \
PATH="$TMP/bin:/usr/bin:/bin" \
HOME="$TMP/home" \
APPLEWORM_VARIANT_MIN_FREE_DISK_GB=50 \
APPLEWORM_VARIANT_EXTRACT_MIN_FREE_GB=5 \
APPLEWORM_VARIANT_MIN_FREE_RAM_GB=0 \
APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS=0 \
bash "$TMP/scripts/variant-refresh.sh" --platform macos > "$TMP/variant-refresh.out" 2>&1

grep -q -- "-old-cache" "$TMP/materialize.calls" || {
  echo "valid dyld cache was not kept cache-backed while repairing stale components" >&2
  cat "$TMP/materialize.calls" >&2
  cat "$TMP/variant-refresh.out" >&2
  exit 1
}

if grep -q -- "-old-ipsw" "$TMP/materialize.calls"; then
  echo "stale component repair tried to rematerialize the old dyld cache from IPSW" >&2
  cat "$TMP/materialize.calls" >&2
  exit 1
fi

if [ -e "$old_cache_dir/components/usr/share/sandbox/stale.sb" ]; then
  echo "stale component tree was not reset before current extraction" >&2
  cat "$TMP/variant-refresh.out" >&2
  exit 1
fi

grep -q "COMPONENT_EXTRACT_RESET: old 25G83" "$TMP/variant-refresh.out" || {
  echo "missing stale component reset log" >&2
  cat "$TMP/variant-refresh.out" >&2
  exit 1
}

echo "PASS scripts/test-variant-refresh-stale-cache-admission.sh"
