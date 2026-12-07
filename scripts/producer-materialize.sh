#!/bin/zsh -l
# APPLEWORM producer/consumer/trigger/observer packet materializer.
# Blocked leads with blocker_class=producer-materialization use this script to
# turn prose contracts into a concrete, build-matched packet that the overseer
# can run. The script writes a JSON template; the researcher fills the TODO
# fields, runs the trigger with observer armed before payload delivery, and
# records the resulting artifact.
set -u
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

LEAD=""
SKILL=""
CONSUMER=""
PRODUCER=""
INPUT_SHAPE=""
TRIGGER=""
OBSERVER=""
DENIED_BASELINE=""
ARTIFACT_PATH=""
OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --lead) LEAD="$2"; shift 2 ;;
    --skill) SKILL="$2"; shift 2 ;;
    --producer) PRODUCER="$2"; shift 2 ;;
    --consumer) CONSUMER="$2"; shift 2 ;;
    --input-shape) INPUT_SHAPE="$2"; shift 2 ;;
    --trigger) TRIGGER="$2"; shift 2 ;;
    --observer) OBSERVER="$2"; shift 2 ;;
    --denied-baseline) DENIED_BASELINE="$2"; shift 2 ;;
    --artifact-path) ARTIFACT_PATH="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 --lead LEAD [--skill SKILL] [--producer CMD] [--consumer CONSUMER] [--input-shape SHAPE] [--trigger CMD] [--observer CMD] [--denied-baseline CMD] [--artifact-path PATH] --out PATH"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$LEAD" ]]; then
  echo "producer-materialize: --lead required" >&2
  exit 2
fi
if [[ -z "$OUT" ]]; then
  echo "producer-materialize: --out required" >&2
  exit 2
fi

if [[ "$LEAD" == capability-opportunity:feedback-failure-class-remediation:*:producer-absent ]]; then
  missing_fields=()
  [[ -z "$SKILL" ]] && missing_fields+=("skill")
  [[ -z "$PRODUCER" ]] && missing_fields+=("producer")
  [[ -z "$CONSUMER" ]] && missing_fields+=("consumer")
  [[ -z "$INPUT_SHAPE" ]] && missing_fields+=("input_shape")
  [[ -z "$TRIGGER" ]] && missing_fields+=("trigger")
  [[ -z "$OBSERVER" ]] && missing_fields+=("observer")
  [[ -z "$DENIED_BASELINE" ]] && missing_fields+=("denied_baseline")
  if (( ${#missing_fields[@]} > 0 )); then
    rm -f "$OUT"
    echo "producer-materialize: failure_class=transient-infra failure_subtype=producer-absent pre_target_blocked=true concrete_child_required=1 missing_fields=${(j:,:)missing_fields} lead=$LEAD" >&2
    exit 3
  fi
fi

SLUG="$(echo "$LEAD" | sed 's/[^a-zA-Z0-9._-]/-/g' | tr '[:upper:]' '[:lower:]' | sed 's/-*$//')"
DIR="$(dirname "$OUT")"
mkdir -p "$DIR"

BUILD="$(sw_vers -buildVersion 2>/dev/null || echo "unknown")"
HOST="$(hostname -s 2>/dev/null || echo "unknown")"
TS="$(date -u +%Y%m%d-%H%M%S)"

if [[ -z "$ARTIFACT_PATH" ]]; then
  ARTIFACT_PATH="$DIR/artifact-$TS.log"
fi

python3 - "$OUT" "$TS" "$HOST" "$BUILD" "$LEAD" \
  "${SKILL:-TODO: yield skill lane}" \
  "${PRODUCER:-TODO: exact command that creates attacker-controlled input (e.g. python3 build_poc.py --output work/pocs/$SLUG/payload.bin)}" \
  "${CONSUMER:-TODO: stock Apple consumer binary/path that receives the input across a real boundary}" \
  "${INPUT_SHAPE:-TODO: structure-preserving sample shape; keep lengths/counts/types/entitlements self-consistent}" \
  "${TRIGGER:-TODO: stock consumer command or verify-vm run that sends the sample across the boundary}" \
  "${OBSERVER:-TODO: distinct-victim crash/log/protected readback/Target Flag observer armed BEFORE trigger}" \
  "${DENIED_BASELINE:-TODO: command that runs the same input through the consumer without the vulnerable state/privilege and shows no artifact}" \
  "$ARTIFACT_PATH" <<'PY'
import json
import sys

(
    out, generated_at, host, build, lead, skill, producer, consumer,
    input_shape, trigger, observer, denied_baseline, artifact_path,
) = sys.argv[1:]

packet = {
    "schema": "producer-consumer-trigger-observer-v1",
    "generated_at": generated_at,
    "host": host,
    "build": build,
    "lead": lead,
    "skill": skill,
    "producer_command": producer,
    "consumer_command": consumer,
    "input_shape": input_shape,
    "trigger_command": trigger,
    "observer_command": observer,
    "denied_baseline": denied_baseline,
    "artifact_path": artifact_path,
    "run_checklist": [
        "producer output is deterministic and versioned",
        "observer is armed and recording before trigger runs",
        "payload crosses a real Apple boundary (not same-process harness)",
        "denied baseline produces no target artifact",
        "SIP-on unless the boundary is SIP-independent",
    ],
    "reject_if": [
        "same-process harness constructs the victim context",
        "observer armed after trigger",
        "SIP-off-only capture for a SIP-dependent boundary",
        "return-code-only evidence",
    ],
}

with open(out, "w", encoding="utf-8") as handle:
    json.dump(packet, handle, indent=2)
    handle.write("\n")
PY

echo "producer-materialize: wrote packet to $OUT"
