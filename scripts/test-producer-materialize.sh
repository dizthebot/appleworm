#!/bin/zsh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PACKET="$TMP/packet.json"
PRODUCER='/bin/cp "a b" "c d"'
TRIGGER='printf "%s\n" "x"'
OBSERVER='/usr/bin/log stream --predicate '\''process == "kernel"'\'''

"$ROOT/scripts/producer-materialize.sh" \
  --lead 'test:quoted-packet' \
  --skill 'feedback-loop-optimizer' \
  --producer "$PRODUCER" \
  --consumer '/usr/bin/true' \
  --input-shape 'benign "quoted" shape' \
  --trigger "$TRIGGER" \
  --observer "$OBSERVER" \
  --denied-baseline '/usr/bin/true' \
  --artifact-path "$TMP/artifact with spaces.log" \
  --out "$PACKET"

python3 - "$PACKET" "$PRODUCER" "$TRIGGER" "$OBSERVER" <<'PY'
import json
import sys

path, producer, trigger, observer = sys.argv[1:]
with open(path, encoding="utf-8") as handle:
    packet = json.load(handle)

assert packet["producer_command"] == producer
assert packet["trigger_command"] == trigger
assert packet["observer_command"] == observer
assert packet["input_shape"] == 'benign "quoted" shape'
assert "TODO" not in packet["producer_command"]
PY

if "$ROOT/scripts/producer-materialize.sh" --lead test --unknown value --out "$TMP/no.json" >/dev/null 2>&1; then
  echo "unknown options must fail closed" >&2
  exit 1
fi

GENERIC_ERR="$TMP/generic.err"
GENERIC_OUT="$TMP/generic.json"
if "$ROOT/scripts/producer-materialize.sh" \
  --lead 'capability-opportunity:feedback-failure-class-remediation:transient-infra:producer-absent' \
  --out "$GENERIC_OUT" >"$TMP/generic.out" 2>"$GENERIC_ERR"; then
  echo "generic producer-absent remediation rows must fail before writing TODO-only packets" >&2
  exit 1
fi
grep -q 'failure_class=transient-infra' "$GENERIC_ERR"
grep -q 'failure_subtype=producer-absent' "$GENERIC_ERR"
grep -q 'concrete_child_required=1' "$GENERIC_ERR"
if [[ -e "$GENERIC_OUT" ]]; then
  echo "generic producer-absent failure must not leave a packet" >&2
  exit 1
fi

echo "ok: producer materializer preserves quoted command fields as valid JSON"
