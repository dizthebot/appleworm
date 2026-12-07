#!/bin/bash
# variant-bootrom-pattern-replay.sh
#
# Replay BootROM-derived bug-class patterns against newly-staged mutable firmware
# (iBoot, SEPOS, SPTM, TXM) as part of the APPLEWORM variant-hunting lane.
#
# Trigger: run after variant-stage.sh / variant-kernel-stage.sh when a new
# macOS / iOS / iPadOS build lands. Requires at least one SecureROM dump in
# work/bootrom_pattern_hunt/dumps/<soc>.bin.

set -u
cd "$(dirname "$0")/.." || exit 1

ROOT="$(pwd)"
BOOTROM_DATA_DIR="${APPLEWORM_BOOTROM_DATA_DIR:-$ROOT/work/bootrom_pattern_hunt}"
BOOTROM_TOOLS_DIR="${APPLEWORM_BOOTROM_TOOLS_DIR:-$ROOT/scripts/bootrom_pattern_hunt}"
DUMPS_DIR="$BOOTROM_DATA_DIR/dumps"
PATTERNS_DIR="$BOOTROM_DATA_DIR/patterns"
REPORTS_DIR="$BOOTROM_DATA_DIR/reports"
LEADS_DIR="$ROOT/work/variant-bootrom-pattern-replay/leads"
LOG="$ROOT/logs/variant-bootrom-pattern-replay.log"
LOCKDIR="$ROOT/work/variant-bootrom-pattern-replay.lock"
MIN_FREE_DISK_GB="${APPLEWORM_BOOTROM_REPLAY_MIN_FREE_GB:-60}"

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

mkdir -p "$BOOTROM_DATA_DIR" "$DUMPS_DIR" "$PATTERNS_DIR" "$REPORTS_DIR" "$LEADS_DIR" "$ROOT/work" "$ROOT/logs"

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  log "another bootrom-pattern-replay holds $LOCKDIR; no-op."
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

# Collect available SecureROM dumps: dumps/<soc>.bin and dumps/public/<soc>.bin.
# Keep the synthetic surrogate opt-in so a real-dump pass never consumes it by
# accident.
ROM_DUMPS=()
while IFS= read -r -d '' dump; do
  ROM_DUMPS+=("$dump")
done < <(find "$DUMPS_DIR" -maxdepth 2 -path "$DUMPS_DIR/surrogate" -prune -o -type f -name '*.bin' -print0)

USE_SURROGATE=0
if [ "${#ROM_DUMPS[@]}" -eq 0 ]; then
  if [ "${APPLEWORM_BOOTROM_USE_SURROGATE:-0}" = "1" ]; then
    SURROGATE_BIN="$DUMPS_DIR/surrogate/synthetic_usbliter8.bin"
    SURROGATE_PATTERNS="$PATTERNS_DIR/synthetic_usbliter8_ring_patterns.json"
    if [ ! -s "$SURROGATE_BIN" ] || [ ! -s "$SURROGATE_PATTERNS" ]; then
      log "generating synthetic usbliter8 surrogate in $DUMPS_DIR ..."
      python3 "$BOOTROM_TOOLS_DIR/create_usbliter8_surrogate.py" --out "$SURROGATE_BIN" >> "$LOG" 2>&1
      python3 "$BOOTROM_TOOLS_DIR/extract_ring_patterns.py" "$SURROGATE_BIN" \
        --base 0x100000000 --soc synthetic_usbliter8 --out "$SURROGATE_PATTERNS" >> "$LOG" 2>&1
    fi
    if [ -s "$SURROGATE_BIN" ]; then
      ROM_DUMPS=("$SURROGATE_BIN")
      USE_SURROGATE=1
      log "WARNING: no real SecureROM dumps; using synthetic usbliter8 surrogate for testing."
    fi
  fi
fi

if [ "${#ROM_DUMPS[@]}" -eq 0 ]; then
  log "ABORT: no SecureROM dumps in $DUMPS_DIR. Dump a device first (see work/iphone8_bootrom_dump/), or set APPLEWORM_BOOTROM_USE_SURROGATE=1 for a test pass."
  exit 0
fi

log "found ${#ROM_DUMPS[@]} dump(s) (surrogate=${USE_SURROGATE})."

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

extract_firmware_raw() {
  ipsw_path="$1"
  out_dir="$2"
  mkdir -p "$out_dir"

  # Only re-extract if missing key files.
  if [ -n "$(find "$out_dir" -maxdepth 3 -name '*.raw' -print -quit 2>/dev/null)" ]; then
    log "    raw firmware already present in $out_dir"
    return 0
  fi

  # If the IPSW lives next to an existing extraction directory, reuse it.
  local ipsw_dir
  ipsw_dir="$(dirname "$ipsw_path")"
  if [ -d "$ipsw_dir/extracted" ]; then
    log "    reusing existing extraction in $ipsw_dir/extracted"
    find "$ipsw_dir/extracted" -type f \( -name '*.raw' -o -name 'sptm*.release' -o -name 'txm.*.release' \) -print0 |
      while IFS= read -r -d '' f; do
        local base
        base="$(basename "$f")"
        cp "$f" "$out_dir/$base"
      done
    return 0
  fi

  local tmp_extract
  tmp_extract="$out_dir/.extract.$$"
  rm -rf "$tmp_extract"
  mkdir -p "$tmp_extract"

  log "    extracting iBoot/SEP/SPTM/TXM from $ipsw_path ..."
  if ! ipsw extract "$ipsw_path" --output "$tmp_extract" --iboot --sep --sptm >> "$LOG" 2>&1; then
    log "    ERROR: ipsw extract failed for $ipsw_path"
    rm -rf "$tmp_extract"
    return 1
  fi

  # Convert im4p payloads to raw.
  find "$tmp_extract" -name '*.im4p' -print0 | while IFS= read -r -d '' im4p; do
    raw="${im4p%.im4p}.raw"
    [ -f "$raw" ] && continue
    ipsw img4 im4p extract "$im4p" --output "$raw" >> "$LOG" 2>&1 || true
  done

  # Flatten raw binaries into out_dir.
  find "$tmp_extract" \( -name '*.raw' -o -name 'sptm*.release' -o -name 'txm.*.release' \) -print0 |
    while IFS= read -r -d '' f; do
      local base
      base="$(basename "$f")"
      cp "$f" "$out_dir/$base"
    done

  rm -rf "$tmp_extract"
  return 0
}

run_replay_for_dump() {
  dump="$1"
  soc="$(basename "$dump" .bin)"
  pattern_file="$PATTERNS_DIR/${soc}_ring_patterns.json"

  log "[*] extracting patterns from $soc ..."
  if ! python3 "$BOOTROM_TOOLS_DIR/extract_ring_patterns.py" "$dump" \
       --base 0x100000000 --soc "$soc" --out "$pattern_file" >> "$LOG" 2>&1; then
    log "  ERROR: pattern extraction failed for $soc"
    return 1
  fi

  local raw_bins=()
  local platform_raw_dir="$LEADS_DIR/../raw/${PLATFORM}_"
  for raw_dir in "${platform_raw_dir}"*; do
    [ -d "$raw_dir" ] || continue
    while IFS= read -r -d '' f; do
      raw_bins+=("$f")
    done < <(find "$raw_dir" -maxdepth 1 -type f \( -name '*.raw' -o -name 'sptm*.release' -o -name 'txm.*.release' \) -print0)
  done

  if [ "${#raw_bins[@]}" -eq 0 ]; then
    log "  no raw firmware binaries to search for $soc"
    return 0
  fi

  local report_file="$REPORTS_DIR/${soc}_${PLATFORM}_firmware_matches.json"
  log "  replaying against ${#raw_bins[@]} raw binaries ..."
  if python3 "$BOOTROM_TOOLS_DIR/search_macos_patterns.py" \
       --patterns "$pattern_file" \
       --bins "${raw_bins[@]}" \
       --raw --base 0x100000000 \
       --out "$report_file" >> "$LOG" 2>&1; then
    log "  report: $report_file"
  else
    log "  ERROR: pattern replay failed for $soc"
    return 1
  fi
}

# Main pass: for each staged IPSW in the last-five manifest, extract raw firmware
# and run replay for every available ROM dump.
TARGET_LINES_FILE="$ROOT/work/${PLATFORM}-bootrom-target-lines.$$"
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

  raw_out="$ROOT/work/variant-bootrom-pattern-replay/raw/${PLATFORM}_${build}"
  if ! extract_firmware_raw "$ipsw_path" "$raw_out"; then
    missing=$((missing+1))
    continue
  fi
  processed=$((processed+1))
done < "$TARGET_LINES_FILE"
rm -f "$TARGET_LINES_FILE"

# Run replay for every ROM dump against all extracted raw firmware.
for dump in "${ROM_DUMPS[@]}"; do
  if run_replay_for_dump "$dump"; then
    soc="$(basename "$dump" .bin)"
    report_file="$REPORTS_DIR/${soc}_${PLATFORM}_firmware_matches.json"
    log "  generating APPLEWORM leads from $report_file ..."
    python3 "$ROOT/scripts/bootrom-pattern-lead-to-appleworm.py" "$report_file" "$PLATFORM" "last-five" >> "$LOG" 2>&1
  fi
done

leadcount="$(find "$LEADS_DIR" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
manifestcount="$(find "$ROOT/work/leads" -maxdepth 2 -name 'manifest.json' 2>/dev/null | wc -l | tr -d ' ')"
log "DONE: ${PLATFORM} bootrom-pattern-replay pass processed=${processed} missing=${missing} summary_files=${leadcount} appleworm_manifests=${manifestcount}."
