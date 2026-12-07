#!/bin/zsh
# APPLEWORM mapped-leaf Fuzzilli supervisor for WebKit/JSC.
#
# This wrapper makes the standing coverage-guided JSC fuzzer compliant with the
# APPLEWORM self-audit: it records a live data/active_methods.json marker with the
# required mapped_leaf / seed_contract / coverage_target fields, recovers an
# aborted corpus import, and refreshes the marker while the fuzzer runs so the
# self-audit never treats it as an unmapped generic fuzzer.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${APPLEWORM_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
FZ="${APPLEWORM_FUZZILLI_ROOT:-/Users/example/fuzzilli-m2}"
METHOD="webkit-fuzzilli"
MARKER_FILE="$ROOT/data/active_methods.json"
MARKER_ID="${$}-$(date +%s)-${RANDOM:-0}"
REFRESH_INTERVAL="${APPLEWORM_FUZZILLI_MARKER_REFRESH_SEC:-300}"
STORAGE_SUFFIX="${APPLEWORM_FUZZILLI_STORAGE_SUFFIX:-}"
STORAGE_PATH="${APPLEWORM_FUZZILLI_STORAGE_PATH:-$FZ/storage${STORAGE_SUFFIX}}"

mkdir -p "$STORAGE_PATH" "$STORAGE_PATH/crashes" "$STORAGE_PATH/corpus" "$STORAGE_PATH/stats"

# Recover a previous corpus if Fuzzilli aborted while importing it.
# Fuzzilli moves the old corpus to storage/old_corpus; moving it back into
# the active corpus dir lets --resume rebuild the full state without discarding edges.
if [[ -d "$STORAGE_PATH/old_corpus" ]]; then
  if [[ -n "$(ls -A "$STORAGE_PATH/old_corpus" 2>/dev/null)" ]]; then
    echo "$(date -u +%FT%TZ) fuzzilli-appleworm: recovering old corpus into ${STORAGE_PATH}/corpus"
    mv -n "$STORAGE_PATH/old_corpus"/* "$STORAGE_PATH/corpus"/ 2>/dev/null || true
  fi
  rm -rf "$STORAGE_PATH/old_corpus"
fi

# Drop any stale marker for this method owned by a previous wrapper run.
__strip_method() {
  python3 - "$MARKER_FILE" "$METHOD" <<'PY'
import json, os, sys
path, method = sys.argv[1], sys.argv[2]
try:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
except OSError:
    raise SystemExit(0)
entries = [e for e in (doc.get("entries") or []) if isinstance(e, dict) and e.get("method") != method]
if entries:
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": 1, "entries": entries}, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)
else:
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
PY
}

__write_marker() {
  local pid="${1:-$fz_pid}"
  mkdir -p "${MARKER_FILE:h}"
  python3 - "$MARKER_FILE" "$METHOD" "$(date +%s)" "$pid" "$MARKER_ID" "$STORAGE_PATH" <<'PY'
import json, os, sys, time
path, method, ts, pid, marker_id, out = sys.argv[1:7]
try:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
except Exception:
    doc = {"version": 1, "entries": []}
entries = [e for e in (doc.get("entries") or []) if isinstance(e, dict) and e.get("method") != method]
entries.append({
    "method": method,
    "ts": int(ts),
    "pid": int(pid),
    "marker_id": marker_id,
    "phase": "sustained-fuzzilli",
    "mapped_leaf": "JavaScriptCore:Fuzzilli_profile_jsc",
    "seed_contract": "structure-preserving",
    "coverage_target": "Fuzzilli_edges",
    "out": out,
})
tmp = f"{path}.{os.getpid()}.tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump({"version": 1, "updated_unix": int(time.time()), "entries": entries}, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(tmp, path)
PY
}

__cleanup_marker() {
  python3 - "$MARKER_FILE" "$METHOD" "$MARKER_ID" <<'PY'
import json, os, sys
path, method, marker_id = sys.argv[1:4]
try:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
except OSError:
    raise SystemExit(0)
entries = [
    e for e in (doc.get("entries") or [])
    if isinstance(e, dict) and not (e.get("method") == method and e.get("marker_id") == marker_id)
]
if entries:
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": 1, "entries": entries}, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)
else:
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
PY
}

__refresh_loop() {
  local target_pid="$1"
  while kill -0 "$target_pid" 2>/dev/null; do
    sleep "$REFRESH_INTERVAL"
    if kill -0 "$target_pid" 2>/dev/null; then
      __write_marker "$target_pid"
    fi
  done
}

__strip_method
trap '__cleanup_marker' EXIT INT TERM

# Launch Fuzzilli in the background (not exec) so we can publish its PID in the
# active_methods marker and keep refreshing the timestamp.
Fuzzilli_ARGS=(
  --profile=jsc
  --jobs="${APPLEWORM_FUZZILLI_JOBS:-2}"
  --timeout="${APPLEWORM_FUZZILLI_TIMEOUT_MS:-250}"
  --resume
  --storagePath="$STORAGE_PATH"
)
[[ "${APPLEWORM_FUZZILLI_WASM:-0}" == "1" ]] && Fuzzilli_ARGS+=(--wasm)

/usr/bin/nice -n 10 "$FZ/FuzzilliCli" "${Fuzzilli_ARGS[@]}" "$FZ/jsc" &
fz_pid=$!

__write_marker "$fz_pid"

__refresh_loop "$fz_pid" &
refresh_pid=$!

set +e
wait "$fz_pid"
rc=$?
set -e

if (( refresh_pid > 0 )); then
  kill "$refresh_pid" >/dev/null 2>&1 || true
  wait "$refresh_pid" 2>/dev/null || true
fi

__cleanup_marker
exit "$rc"
