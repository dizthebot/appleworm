#!/bin/bash
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# These cases pin the bare-floor and reclaim mechanics. Download-size headroom has its own
# coverage in scripts/test-stage-download-headroom.sh, so zero the size estimate here (the stub
# curl answers no HEAD) to keep the floor arithmetic these cases assert unchanged.
export APPLEWORM_MACOS_IPSW_EST_GB=0 APPLEWORM_IOS_IPSW_EST_GB=0 APPLEWORM_IPADOS_IPSW_EST_GB=0
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/data/intel" "$TMP/work" "$TMP/logs" "$TMP/bin" "$TMP/ipsw-ios" "$TMP/home"
cp "$ROOT/scripts/variant-stage.sh" "$TMP/scripts/"
cp "$ROOT/scripts/stage-download-headroom-lib.sh" "$TMP/scripts/"
cp "$ROOT/scripts/dyld-cache-lib.sh" "$TMP/scripts/"
cp "$ROOT/scripts/variant_stage_blocked_marker.py" "$TMP/scripts/"

cat > "$TMP/data/intel/ios_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"23G71","device":"iPhone17,1","ipsw_url":"https://example.invalid/iPhone17,1_26.6_23G71_Restore.ipsw"}]
JSON

cat > "$TMP/bin/df" <<'SH'
#!/bin/sh
free="$(cat "${APPLEWORM_TEST_FREE_FILE:?}")"
printf 'Filesystem 1G-blocks Used Available Capacity iused ifree %%iused Mounted on\n'
printf '/dev/test 926 820 %s 89%% 0 0 0%% /System/Volumes/Data\n' "$free"
SH

cat > "$TMP/bin/curl" <<'SH'
#!/bin/sh
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$out" ] || exit 2
mkdir -p "$(dirname "$out")"
: > "$out"
printf 'called\n' >> "${APPLEWORM_TEST_CURL_CALLS:?}"
SH

cat > "$TMP/scripts/variant-cache-maintenance.py" <<'PY'
#!/usr/bin/env python3
import os
import pathlib
import sys

pathlib.Path(os.environ["APPLEWORM_TEST_PRUNE_LOG"]).write_text(" ".join(sys.argv[1:]) + "\n")
pathlib.Path(os.environ["APPLEWORM_TEST_FREE_FILE"]).write_text(os.environ.get("APPLEWORM_TEST_FREE_AFTER", "120"))
PY

chmod +x "$TMP/bin/df" "$TMP/bin/curl"

printf '99' > "$TMP/free-gb"
: > "$TMP/curl.calls"

APPLEWORM_TEST_FREE_FILE="$TMP/free-gb" \
APPLEWORM_TEST_FREE_AFTER=120 \
APPLEWORM_TEST_PRUNE_LOG="$TMP/prune.args" \
APPLEWORM_TEST_CURL_CALLS="$TMP/curl.calls" \
PATH="$TMP/bin:/usr/bin:/bin" \
HOME="$TMP/home" \
APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" \
APPLEWORM_MOBILE_STAGE_MIN_FREE_GB=100 \
APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 \
APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/stage.out" 2>&1

grep -q "RECLAIM: free 99GB below disk floor 100GB" "$TMP/stage.out"
grep -q "RECLAIM: pressure-prune free 99GB -> 120GB" "$TMP/stage.out"
grep -q "DOWNLOAD: ios 26.6 (23G71)" "$TMP/stage.out"
grep -q -- "--pressure-prune-gb 100 --platforms macos,ios,ipados" "$TMP/prune.args"
grep -q "called" "$TMP/curl.calls"
if [ -e "$TMP/work/variant-stage-blocked-ios.json" ]; then
  echo "pressure prune recovered disk floor but stager still left a blocked marker" >&2
  cat "$TMP/stage.out" >&2
  exit 1
fi

echo "PASS scripts/test-variant-stage-pressure-prune.sh"
