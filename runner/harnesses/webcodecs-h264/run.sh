#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

VIDEO="${1:?usage: $0 <input.mp4> [port] [hw]}"
PORT="${2:-18800}"
HW="${3:-prefer-software}"
OUTDIR="webcodecs_run"

rm -rf "$OUTDIR"
python3 demux.py "$VIDEO" "$OUTDIR"

/usr/bin/python3 -m http.server "$PORT" --bind 127.0.0.1 >/tmp/webcodecs_harness_server.log 2>&1 &
SERVER=$!
cleanup() { kill "$SERVER" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
sleep 1

./observe_media.sh >observer.log 2>&1 &
OBS=$!
cleanup_all() { kill "$OBS" 2>/dev/null || true; kill "$SERVER" 2>/dev/null || true; }
trap cleanup_all EXIT INT TERM

./WKProbeLoader "http://127.0.0.1:$PORT/probe.html?dir=$OUTDIR&hw=$HW" 30 >producer.log 2>&1

kill "$OBS" 2>/dev/null || true
wait "$OBS" 2>/dev/null || true

echo "=== PRODUCER ==="; cat producer.log
echo "=== OBSERVER ==="; grep -E "PROCESS_(NEW|BASELINE)" observer.log | head -20
