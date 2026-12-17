#!/bin/bash
# Structural rotation for data/hunt_events.jsonl so agentd AppendBatchChecked's readAllLocked()
# stays fast (bounded live file) WITHOUT losing intel: old segments are gzip-ARCHIVED, never
# deleted. The durable intel (findings/outcomes/escalations/feedback/false_positives/research-intel)
# lives in SEPARATE ledgers and is untouched; this only bounds the telemetry event stream.
# Added 2026-12-17 after the 6.5GB bloat caused ETIMEDOUT on hunter telemetry/finding appends.
set -euo pipefail
ROOT="${APPLEWORM_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
cd "$ROOT"
f=data/hunt_events.jsonl
CAP_MB="${APPLEWORM_HUNT_EVENTS_CAP_MB:-300}"      # rotate when the live file exceeds this
KEEP_MB="${APPLEWORM_HUNT_EVENTS_KEEP_MB:-100}"    # recent tail retained live (dedup/self-audit window)
ARCH_KEEP="${APPLEWORM_HUNT_EVENTS_ARCH_KEEP:-90}" # newest gzip archives to retain
ARCH="data/archive/hunt_events"
LOG="logs/hunt-events-rotate.log"
mkdir -p "$ROOT/logs"
log(){ printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >>"$LOG"; }
[ -f "$f" ] || { log "no $f; noop"; exit 0; }
sz=$(stat -f %z "$f" 2>/dev/null || echo 0)
cap=$((CAP_MB*1024*1024))
[ "$sz" -le "$cap" ] && exit 0   # under cap: cheap no-op (this runs often)
mkdir -p "$ARCH"
ts=$(date -u +%Y%m%dT%H%M%SZ)
tmp="$f.rotating-$ts"
# Atomic rename: any in-flight append-batch keeps its fd to the old inode and finishes safely;
# new appends create/open the fresh small file.
mv "$f" "$tmp"
# Reseed the live file with the recent KEEP_MB tail; drop the partial first line so JSON stays clean.
tail -c "${KEEP_MB}m" "$tmp" | sed '1d' > "$f" || : > "$f"
# Preserve the FULL rotated segment compressed (intel-safe). gzip -1 = fast, low CPU under host load.
gzip -1 -c "$tmp" > "$ARCH/hunt_events-$ts.jsonl.gz"
rm -f "$tmp"
# Bounded retention: keep the newest ARCH_KEEP gzip archives (gzipped, so cheap).
ls -1t "$ARCH"/hunt_events-*.jsonl.gz 2>/dev/null | tail -n +"$((ARCH_KEEP+1))" | while read -r old; do rm -f "$old"; done
newsz=$(stat -f %z "$f" 2>/dev/null || echo 0)
log "rotated ${f}: $((sz/1048576))MB -> $((newsz/1048576))MB live; archived $ARCH/hunt_events-$ts.jsonl.gz ($(stat -f %z "$ARCH/hunt_events-$ts.jsonl.gz" 2>/dev/null | awk '{print int($1/1048576)}')MB gz); archives=$(ls -1 "$ARCH"/*.jsonl.gz 2>/dev/null | wc -l | tr -d ' ')"
