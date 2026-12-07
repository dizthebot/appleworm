#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
PAYLOAD="${1:-poc.html}"
PORT="${2:-18500}"
DURATION="${3:-30}"

case "$PORT" in
  ''|*[!0-9]*) echo "PORT must be numeric" >&2; exit 64 ;;
esac
case "$DURATION" in
  ''|*[!0-9]*) echo "DURATION must be numeric seconds" >&2; exit 64 ;;
esac

PAYLOAD_PATH="${PAYLOAD%%\?*}"
if [[ "$PAYLOAD_PATH" = /* || "$PAYLOAD_PATH" == *".."* || ! -f "$ROOT/$PAYLOAD_PATH" ]]; then
  echo "payload must be a file under $ROOT" >&2
  exit 66
fi

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
OUT_BASE="${APPLEWORM_BROWSER_VICTIM_OUT:-$ROOT/runs}"
OUTDIR="$OUT_BASE/$RUN_ID"
mkdir -p "$OUTDIR/crashes"

if [[ "$PAYLOAD" == *"?"* ]]; then
  URL="http://127.0.0.1:${PORT}/${PAYLOAD}&appleworm_run=${RUN_ID}&attempt=1"
else
  URL="http://127.0.0.1:${PORT}/${PAYLOAD}?appleworm_run=${RUN_ID}&attempt=1"
fi

START_MARKER="$OUTDIR/start.marker"
touch "$START_MARKER"

{
  printf 'APPLEWORM_BROWSER_VICTIM_PROVENANCE\n'
  printf 'run_id=%s\n' "$RUN_ID"
  printf 'url=%s\n' "$URL"
  printf 'payload=%s\n' "$PAYLOAD"
  printf 'payload_sha256='
  shasum -a 256 "$ROOT/$PAYLOAD_PATH" | awk '{print $1}'
  printf 'started_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  sw_vers 2>/dev/null || true
  printf 'safari_version='
  defaults read /Applications/Safari.app/Contents/Info CFBundleShortVersionString 2>/dev/null || printf 'unknown'
  printf '\nwebkit_bundle_version='
  defaults read /System/Library/Frameworks/WebKit.framework/Resources/Info.plist CFBundleVersion 2>/dev/null || printf 'unknown'
  printf '\n'
} >"$OUTDIR/provenance.txt"

/usr/bin/python3 "$ROOT/server.py" --root "$ROOT" --out "$OUTDIR" --port "$PORT" >"$OUTDIR/server.log" 2>&1 &
SERVER_PID=$!

cleanup() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sleep 1

if /usr/bin/open -a Safari "$URL" >"$OUTDIR/safari-launch.log" 2>&1; then
  printf 'launch_route=launchservices\nsafari_open_rc=0\n' >>"$OUTDIR/provenance.txt"
else
  launch_rc=$?
  printf 'launch_route=launchservices\nsafari_open_rc=%s\n' "$launch_rc" >>"$OUTDIR/provenance.txt"
  printf 'BROWSER_LAUNCH_FAILED=1 rc=%s\n' "$launch_rc" >>"$OUTDIR/safari-launch.log"
fi

sleep "$DURATION"

CRASH_ROOT="$HOME/Library/Logs/DiagnosticReports"
if [[ -d "$CRASH_ROOT" ]]; then
  while IFS= read -r -d '' crash; do
    cp -p "$crash" "$OUTDIR/crashes/" 2>/dev/null || true
  done < <(find "$CRASH_ROOT" -type f -newer "$START_MARKER" \( -name 'Safari*.ips' -o -name 'com.apple.WebKit*.ips' \) -print0 2>/dev/null)
fi

/usr/bin/python3 - "$OUTDIR" "$RUN_ID" >"$OUTDIR/classification.txt" <<'PY'
import json
import pathlib
import re
import sys

outdir = pathlib.Path(sys.argv[1])
run_id = sys.argv[2]
marks_path = outdir / "marks.jsonl"
page_executed = False
if marks_path.is_file():
    for line in marks_path.read_text(errors="replace").splitlines():
        try:
            mark = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(mark, dict):
            continue
        fields = mark.get("fields", {})
        if not isinstance(fields, dict):
            continue
        if (mark.get("path") == "/mark" and
                fields.get("run") == run_id and
                fields.get("phase") == "positive-control-script-executed"):
            page_executed = True
            break
victims = {
    "Safari",
    "com.apple.WebKit.WebContent",
    "com.apple.WebKit.GPU",
    "com.apple.WebKit.Networking",
}
crashes = sorted((outdir / "crashes").glob("*.ips"))
procs = []
for path in crashes:
    text = path.read_text(errors="replace")
    match = re.search(r'"procName"\s*:\s*"([^"]+)"', text)
    if match:
        procs.append((match.group(1), path.name))

if not page_executed:
    print("GATE0_BROWSER_VICTIM=HARNESS_MISS_NO_PAGE_EXECUTION")
    print("TARGET_TRIGGER_SENT=0")
    print("reason=no page-execution marker; launcher/admission failure is not a browser negative")
elif not procs:
    print("GATE0_BROWSER_VICTIM=NO_CRASH_OR_SIDE_EFFECT_YET")
    print("reason=no Safari/WebKit crash report collected after start marker")
elif any(proc in victims for proc, _ in procs):
    print("GATE0_BROWSER_VICTIM=CANDIDATE_DISTINCT_VICTIM")
    for proc, name in procs:
        print(f"crash={name} procName={proc}")
else:
    print("GATE0_BROWSER_VICTIM=HOLD_NON_BROWSER_PROC")
    for proc, name in procs:
        print(f"crash={name} procName={proc}")
PY

cat "$OUTDIR/provenance.txt"
printf '\n'
cat "$OUTDIR/classification.txt"
printf '\nOUTDIR=%s\n' "$OUTDIR"
