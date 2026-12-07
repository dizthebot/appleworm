#!/bin/zsh -l
# APPLEWORM producer/consumer/trigger/observer packet executor.
# Reads a packet produced by scripts/producer-materialize.sh, arms the observer,
# runs the trigger, collects the artifact, runs the denied baseline, and records
# a typed feedback observation.
set -u
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PACKET=""
DRY_RUN=0
RECORD=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --packet) PACKET="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-record) RECORD=0; shift ;;
    -h|--help)
      echo "Usage: $0 --packet PATH [--dry-run] [--no-record]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$PACKET" ]]; then
  echo "producer-run: --packet required" >&2
  exit 2
fi
if [[ ! -f "$PACKET" ]]; then
  echo "producer-run: packet not found: $PACKET" >&2
  exit 2
fi

# Validate packet JSON and required fields.
python3 - "$PACKET" <<'PY' || { echo "producer-run: packet schema validation failed" >&2; exit 2; }
import sys, json
p = json.load(open(sys.argv[1]))
required = ["schema", "lead", "producer_command", "consumer_command", "input_shape",
            "trigger_command", "observer_command", "denied_baseline", "artifact_path"]
missing = [k for k in required if not p.get(k) or "TODO" in str(p.get(k))]
if missing:
    print(f"producer-run: packet has unresolved TODO fields: {', '.join(missing)}", file=sys.stderr)
    sys.exit(2)
if p.get("schema") != "producer-consumer-trigger-observer-v1":
    print("producer-run: unsupported schema", file=sys.stderr)
    sys.exit(2)
PY

LEAD="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["lead"])' "$PACKET")"
PRODUCER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["producer_command"])' "$PACKET")"
CONSUMER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["consumer_command"])' "$PACKET")"
INPUT_SHAPE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["input_shape"])' "$PACKET")"
TRIGGER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["trigger_command"])' "$PACKET")"
OBSERVER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["observer_command"])' "$PACKET")"
DENIED="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["denied_baseline"])' "$PACKET")"
ARTIFACT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["artifact_path"])' "$PACKET")"

ARTIFACT_DIR="$(dirname "$ARTIFACT")"
mkdir -p "$ARTIFACT_DIR"

TS="$(date -u +%Y%m%d-%H%M%S)"
RUN_LOG="$ARTIFACT_DIR/run-$TS.log"

log() {
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$RUN_LOG"
}

log "producer-run: lead=$LEAD"
log "producer-run: packet=$PACKET"
log "producer-run: artifact=$ARTIFACT"

if [[ "$DRY_RUN" -eq 1 ]]; then
  log "dry-run: would run producer, observer, trigger, denied baseline"
  echo "producer-run: dry-run complete; see $RUN_LOG"
  exit 0
fi

# 1. Producer: build the attacker-controlled input.
log "producer-run: running producer: $PRODUCER"
if ! (cd "$ROOT" && eval "$PRODUCER") >>"$RUN_LOG" 2>&1; then
  log "producer-run: producer failed"
  echo "producer-run: producer failed; see $RUN_LOG"
  exit 1
fi

# 2. Arm observer BEFORE payload delivery.
log "producer-run: arming observer: $OBSERVER"
(
  cd "$ROOT"
  eval "$OBSERVER"
) > "$ARTIFACT" 2>&1 &
OBSERVER_PID=$!
log "producer-run: observer pid=$OBSERVER_PID"

# Give observer time to start.
sleep 1

# Verify observer is still alive.
if ! kill -0 "$OBSERVER_PID" 2>/dev/null; then
  log "producer-run: observer exited before trigger"
  echo "producer-run: observer exited before trigger; see $RUN_LOG"
  exit 1
fi

# 3. Trigger: deliver payload to the stock consumer.
log "producer-run: running trigger: $TRIGGER"
TRIGGER_RC=0
(cd "$ROOT" && eval "$TRIGGER") >>"$RUN_LOG" 2>&1 || TRIGGER_RC=$?
log "producer-run: trigger exit=$TRIGGER_RC"

# 4. Stop observer after a short grace period to capture trailing events.
sleep 2
if kill -0 "$OBSERVER_PID" 2>/dev/null; then
  kill -TERM "$OBSERVER_PID" 2>/dev/null || true
  sleep 1
  kill -KILL "$OBSERVER_PID" 2>/dev/null || true
fi
wait "$OBSERVER_PID" 2>/dev/null || true
log "producer-run: observer stopped"

# 5. Denied baseline: run the same input without the vulnerable state/privilege.
log "producer-run: running denied baseline: $DENIED"
DENIED_RC=0
(cd "$ROOT" && eval "$DENIED") >>"$RUN_LOG" 2>&1 || DENIED_RC=$?
log "producer-run: denied baseline exit=$DENIED_RC"

# Summarize artifact.
ARTIFACT_SIZE=0
if [[ -f "$ARTIFACT" ]]; then
  ARTIFACT_SIZE="$(wc -c < "$ARTIFACT" | tr -d ' ')"
fi
log "producer-run: artifact size=$ARTIFACT_SIZE bytes"

# 6. Record feedback observation if requested.
if [[ "$RECORD" -eq 1 ]]; then
  OUTCOME="parsed"
  if [[ "$TRIGGER_RC" -ne 0 ]]; then
    OUTCOME="crashed"
  fi
  if [[ "$ARTIFACT_SIZE" -gt 0 ]] && grep -qE 'crash|exception|fault|SIG|panic|denied|allowed|readback|FLAG' "$ARTIFACT" 2>/dev/null; then
    OUTCOME="flagged"
  fi
  # Keep outcome conservative if artifact is empty.
  if [[ "$ARTIFACT_SIZE" -eq 0 ]]; then
    OUTCOME="timeout"
  fi
  OBSERVATION="producer-run lead=$LEAD trigger_rc=$TRIGGER_RC denied_rc=$DENIED_RC artifact=$ARTIFACT artifact_size=$ARTIFACT_SIZE"
  log "producer-run: recording observation outcome=$OUTCOME"
  "$ROOT/bin/appleworm-mem" feedback observation \
    -lead "$LEAD" \
    -outcome "$OUTCOME" \
    -oracle-result "$OBSERVATION" \
    -failure-class "producer-materialization" \
    -next-action "review artifact and either promote to impact upgrade or record hard-wall blocker" \
    -memory-write "data/learning/producer_packets/$LEAD.json" \
    -provenance "scripts/producer-run.sh --packet $PACKET" >>"$RUN_LOG" 2>&1 || true
fi

echo "producer-run: complete; artifact=$ARTIFACT log=$RUN_LOG"
exit 0
