#!/bin/bash
# variant-firmware-static-leads.sh
#
# APPLEWORM autostage wrapper for static firmware lead generation.
# Scans the last five staged IPSWs per platform for hardcoded keys, certs,
# dev/test trust roots, and trust-boundary symbols, then emits APPLEWORM manifests.
#
# Trigger: run after variant-bootrom-pattern-replay in variant-autostage.sh.

set -u
cd "$(dirname "$0")/.." || exit 1

ROOT="$(pwd)"
LOG="$ROOT/logs/variant-firmware-static-leads.log"
LOCKDIR="$ROOT/work/variant-firmware-static-leads.lock"
LEADS_DIR="$ROOT/work/variant-firmware-static-leads"
MIN_FREE_DISK_GB="${APPLEWORM_FIRMWARE_STATIC_MIN_FREE_GB:-60}"

PLATFORM="ipados"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --platform)
      shift
      PLATFORM="${1:-ipados}"
      shift
      ;;
    --platform=*)
      PLATFORM="${1#*=}"
      shift
      ;;
    -p)
      shift
      PLATFORM="${1:-ipados}"
      shift
      ;;
    -p=*)
      PLATFORM="${1#*=}"
      shift
      ;;
    *) shift ;;
  esac
done

configure_platform() {
  case "$PLATFORM" in
    macos)
      TARGETS="$ROOT/data/intel/macos_variant_targets.json"
      IPSW_ROOT="${APPLEWORM_MACOS_IPSW_ROOT:-$HOME/ipsw-macos}"
      ;;
    ios)
      TARGETS="$ROOT/data/intel/ios_variant_targets.json"
      IPSW_ROOT="${APPLEWORM_IOS_IPSW_ROOT:-$HOME/ipsw-ios}"
      ;;
    ipados)
      TARGETS="$ROOT/data/intel/ipados_variant_targets.json"
      IPSW_ROOT="${APPLEWORM_IPADOS_IPSW_ROOT:-$HOME/ipsw-ipados}"
      ;;
    *)
      echo "ERROR: unknown platform '$PLATFORM'; expected macos|ios|ipados" >&2
      exit 2
      ;;
  esac
}
configure_platform

log() { echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"; }

mkdir -p "$LEADS_DIR" "$ROOT/logs"

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  log "another firmware-static-leads holds $LOCKDIR; no-op."
  exit 0
fi
trap 'rmdir "$LOCKDIR" 2>/dev/null' EXIT

FREE_GB="$(df -g /System/Volumes/Data | tail -1 | awk '{print $4}')"
if [ "${FREE_GB:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
  log "ABORT: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB."
  exit 0
fi

if [ ! -s "$TARGETS" ]; then
  log "ABORT: missing $TARGETS"
  exit 1
fi

resolve_ipsw() {
  version="$1"
  build="$2"
  local glob=""
  if [ "$PLATFORM" = "macos" ]; then
    glob="UniversalMac_${version}_${build}_Restore.ipsw"
  else
    glob="*_${version}_${build}_Restore.ipsw"
  fi
  for base in "$IPSW_ROOT" "$IPSW_ROOT/$version" "$IPSW_ROOT/$build" \
              "$HOME"/ipsw* "$HOME"/ipsw*/"$version" "$HOME"/ipsw*/"$build" \
              "$ROOT/work/ipad_m4_firmware" "$ROOT/work/ios_firmware" "$ROOT/work/macbook_firmware" \
              "$ROOT/work"/"$PLATFORM"*_firmware; do
    [ -e "$base" ] || continue
    for candidate in "$base"/$glob; do
      [ -f "$candidate" ] || continue
      printf '%s\n' "$candidate"
      return 0
    done
  done
  return 1
}

log "START: $PLATFORM firmware-static-leads pass."

TARGET_LINES_FILE="$ROOT/work/${PLATFORM}-firmware-static-target-lines.$$"
python3 - "$TARGETS" > "$TARGET_LINES_FILE" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
for row in rows[:5]:
    print("\t".join([row.get("version", ""), row.get("build", ""), row.get("title", ""), row.get("device", "")]))
PY

processed=0
missing=0
while IFS=$'\t' read -r version build title device; do
  [ -n "$version" ] || continue
  [ -n "$build" ] || continue

  ipsw_path="$(resolve_ipsw "$version" "$build" || true)"
  if [ -z "$ipsw_path" ]; then
    log "MISSING: ${PLATFORM} ${version} (${build}) no staged IPSW."
    missing=$((missing+1))
    continue
  fi

  log "PROCESSING: ${PLATFORM} ${version} (${build}) ${ipsw_path}"
  if python3 "$ROOT/scripts/firmware-static-lead-generator.py" \
       --ipsw "$ipsw_path" --platform "$PLATFORM" --build "$build" \
       --out "$LEADS_DIR" >> "$LOG" 2>&1; then
    processed=$((processed+1))
  else
    log "WARN: generator failed for ${PLATFORM} ${build}"
    missing=$((missing+1))
  fi
done < "$TARGET_LINES_FILE"
rm -f "$TARGET_LINES_FILE"

manifestcount="$(find "$ROOT/work/leads" -maxdepth 2 -name 'manifest.json' 2>/dev/null | wc -l | tr -d ' ')"
log "DONE: ${PLATFORM} firmware-static-leads pass processed=${processed} missing=${missing} total_manifests=${manifestcount}."
