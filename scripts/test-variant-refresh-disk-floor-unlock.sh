#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/bin" "$TMP/data/intel" "$TMP/logs" "$TMP/home/ipsw-ios/26.6" "$TMP/home/ipsw-ios/26.5.2"
cp "$ROOT/scripts/variant-refresh.sh" "$TMP/scripts/variant-refresh.sh"
cp "$ROOT/scripts/mlx-pause-lock-lib.sh" "$TMP/scripts/mlx-pause-lock-lib.sh"
cp "$ROOT/scripts/dyld-cache-lib.sh" "$TMP/scripts/dyld-cache-lib.sh"
cp "$ROOT/scripts/bounded-command.sh" "$TMP/scripts/bounded-command.sh"

cat > "$TMP/data/intel/ios_variant_targets.json" <<'JSON'
[
  {"version":"26.6","build":"23G71","title":"new","device":"iPhone17,1"},
  {"version":"26.5.2","build":"23F84","title":"old","device":"iPhone17,1"}
]
JSON

: > "$TMP/home/ipsw-ios/26.6/iPhone17,1_26.6_23G71_Restore.ipsw"
: > "$TMP/home/ipsw-ios/26.5.2/iPhone17,1_26.5.2_23F84_Restore.ipsw"

cat > "$TMP/bin/df" <<'SH'
#!/bin/sh
if [ -n "${APPLEWORM_TEST_FREE_FILE:-}" ] && [ -f "$APPLEWORM_TEST_FREE_FILE" ]; then
  free="$(cat "$APPLEWORM_TEST_FREE_FILE")"
else
  free="${APPLEWORM_TEST_FREE_GB:-49}"
fi
printf 'Filesystem 1G-blocks Used Avail Capacity Mounted on\n'
printf '/dev/disk-test 100 50 %s 50%% /System/Volumes/Data\n' "$free"
SH

cat > "$TMP/bin/ipsw" <<'SH'
#!/bin/sh
if [ "${1:-}" = "extract" ] && [ "${2:-}" = "--files" ]; then
  out=""
  build="UNKNOWN"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --output)
        out="$2"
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
  printf 'extract %s\n' "$build" >> "$APPLEWORM_TEST_IPSW_CALLS"
  mkdir -p "$out/usr/libexec"
  printf 'component %s\n' "$build" > "$out/usr/libexec/testd"
  exit 0
fi
exit 42
SH

cat > "$TMP/bin/appleworm-mem" <<'SH'
#!/bin/sh
if [ "${1:-}" = "variant-materialize" ]; then
  printf 'materialize\n' >> "$APPLEWORM_TEST_MATERIALIZE_CALLS"
  exit 0
fi
if [ "${1:-}" = "diff" ]; then
  printf 'diff\n' >> "$APPLEWORM_TEST_DIFF_CALLS"
  exit 0
fi
exit 2
SH

chmod +x "$TMP/bin/df" "$TMP/bin/ipsw" "$TMP/bin/appleworm-mem"

APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
APPLEWORM_TEST_DIFF_CALLS="$TMP/diff.calls" \
APPLEWORM_TEST_MATERIALIZE_CALLS="$TMP/materialize.calls" \
APPLEWORM_TEST_FREE_GB=49 \
PATH="$TMP/bin:/usr/bin:/bin" \
HOME="$TMP/home" \
APPLEWORM_IOS_VARIANT_MIN_FREE_DISK_GB=50 \
APPLEWORM_VARIANT_EXTRACT_MIN_FREE_GB=5 \
APPLEWORM_VARIANT_MIN_FREE_RAM_GB=0 \
APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS=0 \
bash "$TMP/scripts/variant-refresh.sh" --platform ios > "$TMP/soft-floor.out" 2>&1

grep -q "ADMIT: free 49GB below disk floor 50GB; variant-refresh starts no downloads" "$TMP/soft-floor.out" || {
  echo "variant-refresh did not admit already-staged IPSWs below the soft floor" >&2
  cat "$TMP/soft-floor.out" >&2
  exit 1
}
grep -q "COMPONENT_EXTRACT_ADMIT: old 23F84 free 49GB below disk floor 50GB; extracting existing IPSW to unlock raw-IPSW retention" "$TMP/soft-floor.out" || {
  echo "component extraction did not log the retention-unlock floor bypass" >&2
  cat "$TMP/soft-floor.out" >&2
  exit 1
}
[ "$(wc -l < "$TMP/ipsw.calls" | tr -d ' ')" = "2" ] || {
  echo "expected both staged IPSWs to be extracted below the soft floor" >&2
  cat "$TMP/soft-floor.out" >&2
  exit 1
}
[ "$(wc -l < "$TMP/diff.calls" | tr -d ' ')" = "1" ] || {
  echo "expected the pair diff to run after retention-unlock extraction" >&2
  cat "$TMP/soft-floor.out" >&2
  exit 1
}
[ "$(wc -l < "$TMP/materialize.calls" | tr -d ' ')" = "1" ] || {
  echo "expected the staged IPSW pair to be materialized before diff" >&2
  cat "$TMP/soft-floor.out" >&2
  exit 1
}

rm -f "$TMP/ipsw.calls" "$TMP/diff.calls" "$TMP/materialize.calls"
rm -rf "$TMP/work"
APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
APPLEWORM_TEST_DIFF_CALLS="$TMP/diff.calls" \
APPLEWORM_TEST_MATERIALIZE_CALLS="$TMP/materialize.calls" \
APPLEWORM_TEST_FREE_GB=20 \
PATH="$TMP/bin:/usr/bin:/bin" \
HOME="$TMP/home" \
APPLEWORM_IOS_VARIANT_MIN_FREE_DISK_GB=50 \
APPLEWORM_VARIANT_EXTRACT_MIN_FREE_GB=5 \
APPLEWORM_VARIANT_EXTRACT_IPSW_OVERHEAD_GB=32 \
APPLEWORM_VARIANT_MIN_FREE_RAM_GB=0 \
APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS=0 \
bash "$TMP/scripts/variant-refresh.sh" --platform ios > "$TMP/temp-floor.out" 2>&1 && {
  echo "variant-refresh unexpectedly extracted below the IPSW temp floor" >&2
  cat "$TMP/temp-floor.out" >&2
  exit 1
}

grep -q "COMPONENT_EXTRACT_DEFER: old 23F84 free 20GB below extract temp floor 32GB" "$TMP/temp-floor.out" || {
  echo "variant-refresh did not enforce the IPSW temp extraction floor" >&2
  cat "$TMP/temp-floor.out" >&2
  exit 1
}
[ ! -s "$TMP/ipsw.calls" ] || {
  echo "temp floor still attempted IPSW extraction" >&2
  cat "$TMP/temp-floor.out" >&2
  exit 1
}

rm -f "$TMP/ipsw.calls" "$TMP/diff.calls" "$TMP/materialize.calls"
rm -rf "$TMP/work"
APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
APPLEWORM_TEST_DIFF_CALLS="$TMP/diff.calls" \
APPLEWORM_TEST_MATERIALIZE_CALLS="$TMP/materialize.calls" \
APPLEWORM_TEST_FREE_GB=4 \
PATH="$TMP/bin:/usr/bin:/bin" \
HOME="$TMP/home" \
APPLEWORM_IOS_VARIANT_MIN_FREE_DISK_GB=50 \
APPLEWORM_VARIANT_EXTRACT_MIN_FREE_GB=5 \
APPLEWORM_VARIANT_MIN_FREE_RAM_GB=0 \
APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS=0 \
bash "$TMP/scripts/variant-refresh.sh" --platform ios > "$TMP/hard-floor.out" 2>&1

grep -q "ABORT: free 4GB below hard extract floor 5GB" "$TMP/hard-floor.out" || {
  echo "variant-refresh did not respect the hard extract floor" >&2
  cat "$TMP/hard-floor.out" >&2
  exit 1
}
[ ! -s "$TMP/ipsw.calls" ] || {
  echo "hard floor still attempted IPSW extraction" >&2
  cat "$TMP/hard-floor.out" >&2
  exit 1
}

cat > "$TMP/scripts/variant-cache-maintenance.py" <<'PY'
#!/usr/bin/env python3
import os
import sys

with open(os.environ["APPLEWORM_TEST_PRUNE_ARGS"], "a", encoding="utf-8") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")

args = sys.argv[1:]
platforms = ""
for i, arg in enumerate(args):
    if arg == "--platforms" and i + 1 < len(args):
        platforms = args[i + 1]
if platforms == "macos,ios,ipados":
    with open(os.environ["APPLEWORM_TEST_FREE_FILE"], "w", encoding="utf-8") as f:
        f.write("45\n")
PY
chmod +x "$TMP/scripts/variant-cache-maintenance.py"

rm -f "$TMP/ipsw.calls" "$TMP/diff.calls" "$TMP/materialize.calls"
rm -rf "$TMP/work"
printf '20\n' > "$TMP/free-state"
APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
APPLEWORM_TEST_DIFF_CALLS="$TMP/diff.calls" \
APPLEWORM_TEST_MATERIALIZE_CALLS="$TMP/materialize.calls" \
APPLEWORM_TEST_FREE_FILE="$TMP/free-state" \
APPLEWORM_TEST_PRUNE_ARGS="$TMP/prune.args" \
PATH="$TMP/bin:/usr/bin:/bin" \
HOME="$TMP/home" \
APPLEWORM_IOS_VARIANT_MIN_FREE_DISK_GB=50 \
APPLEWORM_VARIANT_EXTRACT_MIN_FREE_GB=5 \
APPLEWORM_VARIANT_EXTRACT_IPSW_OVERHEAD_GB=32 \
APPLEWORM_VARIANT_MIN_FREE_RAM_GB=0 \
APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS=0 \
bash "$TMP/scripts/variant-refresh.sh" --platform ios > "$TMP/cross-platform-prune.out" 2>&1

grep -q -- "--platforms macos,ios,ipados" "$TMP/prune.args" || {
  echo "variant-refresh did not pressure-prune across all variant platforms" >&2
  cat "$TMP/prune.args" >&2
  cat "$TMP/cross-platform-prune.out" >&2
  exit 1
}
[ "$(wc -l < "$TMP/ipsw.calls" | tr -d ' ')" = "2" ] || {
  echo "cross-platform pressure prune did not unlock component extraction" >&2
  cat "$TMP/cross-platform-prune.out" >&2
  exit 1
}

echo "PASS scripts/test-variant-refresh-disk-floor-unlock.sh"
