#!/bin/bash
# variant-bootrom-dfu-state-leads.sh
#
# Passive usbliter8-class DFU/EP0 state-machine signature lane.
# Runs only static scans over staged SecureROM dumps, extracted mutable firmware,
# and optional local PoC source checkouts. It never sends USB traffic.

set -u
cd "$(dirname "$0")/.." || exit 1

ROOT="$(pwd)"
BOOTROM_DATA_DIR="${APPLEWORM_BOOTROM_DATA_DIR:-$ROOT/work/bootrom_pattern_hunt}"
DUMPS_DIR="$BOOTROM_DATA_DIR/dumps"
REPORTS_DIR="$BOOTROM_DATA_DIR/reports"
RAW_ROOT="$ROOT/work/variant-bootrom-pattern-replay/raw"
LOG="$ROOT/logs/variant-bootrom-dfu-state-leads.log"
LOCKDIR="$ROOT/work/variant-bootrom-dfu-state-leads.lock"
MIN_FREE_DISK_GB="${APPLEWORM_BOOTROM_DFU_STATE_MIN_FREE_GB:-20}"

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

case "$PLATFORM" in
  macos|ios|ipados) ;;
  *)
    echo "ERROR: unknown platform '$PLATFORM'; expected macos|ios|ipados" >&2
    exit 2
    ;;
esac

log() { echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"; }

mkdir -p "$REPORTS_DIR" "$ROOT/logs" "$ROOT/work"

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  log "another bootrom-dfu-state-leads holds $LOCKDIR; no-op."
  exit 0
fi
trap 'rmdir "$LOCKDIR" 2>/dev/null' EXIT

FREE_GB="$(df -g /System/Volumes/Data | tail -1 | awk '{print $4}')"
if [ "${FREE_GB:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
  log "ABORT: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB."
  exit 0
fi

inputs=()
if [ -d "$DUMPS_DIR" ]; then
  while IFS= read -r -d '' dump; do
    inputs+=("$dump")
  done < <(find "$DUMPS_DIR" -maxdepth 2 -path "$DUMPS_DIR/surrogate" -prune -o -type f -name '*.bin' -print0)
fi

if [ -d "$RAW_ROOT" ]; then
  for raw_dir in "$RAW_ROOT/${PLATFORM}_"*; do
    [ -d "$raw_dir" ] || continue
    while IFS= read -r -d '' raw; do
      inputs+=("$raw")
    done < <(find "$raw_dir" -maxdepth 1 -type f \( -name '*.raw' -o -name 'sptm*.release' -o -name 'txm.*.release' \) -print0)
  done
fi

source_args=()
if [ -n "${APPLEWORM_USBLITER8_SOURCE_ROOTS:-}" ]; then
  IFS=':' read -r -a source_roots <<< "$APPLEWORM_USBLITER8_SOURCE_ROOTS"
  for source_root in "${source_roots[@]}"; do
    [ -d "$source_root" ] || continue
    source_args+=(--source-root "$source_root")
  done
fi

for candidate in \
  "$ROOT/work/bootrom_pattern_hunt/intel/usbliter8" \
  "$ROOT/work/research_intel/usbliter8" \
  "$ROOT/work/usbliter8"; do
  [ -d "$candidate" ] || continue
  source_args+=(--source-root "$candidate")
done

if [ "${#inputs[@]}" -eq 0 ] && [ "${#source_args[@]}" -eq 0 ]; then
  log "ABORT: no SecureROM dumps, raw firmware, or usbliter8 source roots to scan."
  exit 0
fi

report="$REPORTS_DIR/${PLATFORM}_dfu_state_signatures.json"
log "START: ${PLATFORM} bootrom-dfu-state-leads pass inputs=${#inputs[@]} source_args=${#source_args[@]}."

cmd=(
  python3 "$ROOT/scripts/bootrom_pattern_hunt/dfu_state_signature_scan.py"
  --platform "$PLATFORM" --build "last-five" --emit-leads
  --out "$report"
)
if [ "${#source_args[@]}" -gt 0 ]; then
  cmd+=("${source_args[@]}")
fi
if [ "${#inputs[@]}" -gt 0 ]; then
  cmd+=("${inputs[@]}")
fi

if "${cmd[@]}" >> "$LOG" 2>&1; then
  manifestcount="$(find "$ROOT/work/leads" -maxdepth 2 -name 'manifest.json' 2>/dev/null | wc -l | tr -d ' ')"
  log "DONE: ${PLATFORM} bootrom-dfu-state-leads pass report=$report total_manifests=${manifestcount}."
else
  rc=$?
  log "WARN: bootrom-dfu-state-leads failed for ${PLATFORM} rc=$rc."
  exit "$rc"
fi
