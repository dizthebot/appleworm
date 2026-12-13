#!/bin/bash
# Deterministic auto-mapper for unmapped cross-platform Apple CVEs.
# Maps iOS/iPadOS components that also ship on macOS to concrete macOS
# binary/framework/kext paths and marks the row as needs-diff with durable
# evidence. This consumes no LLM cycles; the mapping table lives in appleworm-mem.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MEM="$ROOT/bin/appleworm-mem"
LOG="$ROOT/logs/apple-cves-auto-map.log"
LOCKDIR="$ROOT/work/apple-cves-auto-map.lock"
LAST="$ROOT/work/apple-cves-auto-map.last"
COOLDOWN_SEC="${APPLEWORM_AUTO_MAP_COOLDOWN_SEC:-900}"
PLATFORM="all"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --platform) shift; PLATFORM="$1"; shift ;;
    --platform=*) PLATFORM="${arg#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
  esac
done

mkdir -p "$ROOT/logs" "$ROOT/work"

log() {
  echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"
}

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  log "another auto-map owns $LOCKDIR; no-op."
  exit 0
fi
trap 'rmdir "$LOCKDIR" 2>/dev/null' EXIT

now="$(date +%s)"
last="$(cat "$LAST" 2>/dev/null || echo 0)"
if [ "$DRY_RUN" != "1" ] && [ "$last" -gt 0 ] && [ $((now - last)) -lt "$COOLDOWN_SEC" ]; then
  log "cooldown active: last=${last} age=$((now - last))s floor=${COOLDOWN_SEC}s; no-op."
  exit 0
fi

product="all"
case "$PLATFORM" in
  macos) product="macOS" ;;
  ios|ipados) product="iOS" ;;
esac

args=(-product "$product")
if [ "$DRY_RUN" = "1" ]; then
  args+=(-dry-run)
fi

if [ "$DRY_RUN" != "1" ]; then
  "$MEM" apple-cves refresh-inventory -if-stale >> "$LOG" 2>&1 || log "WARN: refresh-inventory failed rc=$?"
fi

log "RUN: $MEM apple-cves auto-map ${args[*]}"
if "$MEM" apple-cves auto-map "${args[@]}" >> "$LOG" 2>&1; then
  log "OK: auto-map completed"
else
  rc=$?
  log "WARN: auto-map exited $rc"
  exit "$rc"
fi

printf '%s\n' "$now" > "$LAST"
log "DONE: auto-map pass."
exit 0
