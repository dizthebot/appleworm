#!/bin/bash
# variant-gamekit-xpc-path-traversal.sh
#
# APPLEWORM autostage wrapper for the GameKit XPC path-traversal static-audit pass.
# Runs the per-platform campaign config if the dyld cache is staged, otherwise
# logs a skip so missing firmware does not fail the autostage pass.
#
# Trigger: run after variant-firmware-static-leads in variant-autostage.sh.

set -u
cd "$(dirname "$0")/.." || exit 1

ROOT="$(pwd)"
LOG="$ROOT/logs/variant-gamekit-xpc-path-traversal.log"
LEADS_DIR="$ROOT/work/gamekit-xpc-path-traversal"

PLATFORM="macos"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --platform)
      shift
      PLATFORM="${1:-macos}"
      shift
      ;;
    --platform=*)
      PLATFORM="${1#*=}"
      shift
      ;;
    -p)
      shift
      PLATFORM="${1:-macos}"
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
  *) echo "ERROR: unknown platform '$PLATFORM'; expected macos|ios|ipados" >&2; exit 2 ;;
esac

log() { echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"; }

mkdir -p "$LEADS_DIR" "$ROOT/logs"

CAMPAIGN="$ROOT/config/campaigns/gamekit-xpc-path-traversal"
if [ "$PLATFORM" != "macos" ]; then
  CAMPAIGN="${CAMPAIGN}-${PLATFORM}"
fi
CAMPAIGN="${CAMPAIGN}.yaml"

if [ ! -s "$CAMPAIGN" ]; then
  log "SKIP: campaign config missing for ${PLATFORM}: ${CAMPAIGN}"
  exit 0
fi

# Extract the cache path from the campaign so we can skip gracefully when firmware
# is not yet staged.
CACHE_PATH=""
if [ -s "$CAMPAIGN" ]; then
  CACHE_PATH="$(sed -n 's/^dyld_cache_path:[[:space:]]*//p' "$CAMPAIGN" | head -n1)"
fi
if [ -n "$CACHE_PATH" ]; then
  # Strip optional surrounding quotes.
  CACHE_PATH="${CACHE_PATH%\"}"; CACHE_PATH="${CACHE_PATH#\"}"
  CACHE_PATH="${CACHE_PATH%\'}"; CACHE_PATH="${CACHE_PATH#\'}"
  # Resolve relative to campaign directory.
  case "$CACHE_PATH" in
    /*) ;;
    *) CACHE_PATH="$(dirname "$CAMPAIGN")/$CACHE_PATH" ;;
  esac
  if [ ! -e "$CACHE_PATH" ]; then
    log "SKIP: ${PLATFORM} dyld cache not staged at ${CACHE_PATH}"
    exit 0
  fi
fi

log "START: ${PLATFORM} gamekit-xpc-path-traversal pass."
if node "$ROOT/runner/gamekit-xpc-path-traversal.mjs" --campaign "$CAMPAIGN" >> "$LOG" 2>&1; then
  manifestcount="$(find "$ROOT/work/leads" -maxdepth 2 -name 'manifest.json' 2>/dev/null | wc -l | tr -d ' ')"
  log "DONE: ${PLATFORM} gamekit-xpc-path-traversal pass ok; total_manifests=${manifestcount}."
else
  log "WARN: ${PLATFORM} gamekit-xpc-path-traversal runner exited non-zero."
fi
