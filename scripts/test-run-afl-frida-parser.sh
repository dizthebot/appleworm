#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMPROOT="${TMPDIR:-/tmp}/appleworm-afl-launcher-test-$$"
mkdir -p "$TMPROOT/bin" "$TMPROOT/campaign/seeds" "$TMPROOT/campaign/out" "$TMPROOT/root/scripts"

cat > "$TMPROOT/campaign/harness" <<'SH'
#!/bin/sh
exit 0
SH
chmod +x "$TMPROOT/campaign/harness"
printf 'seed\n' > "$TMPROOT/campaign/seeds/seed"
printf 'structure-preserving seed corpus\n' > "$TMPROOT/campaign/STRUCTURE.md"
printf 'llm disasm steering\n' > "$TMPROOT/campaign/LLM_DISASM_STEERING.md"
cat > "$TMPROOT/campaign/.campaign.json" <<'JSON'
{
  "llm_disasm_steering": {
    "required": true,
    "analysis_artifact": "campaigns/unit/LLM_DISASM_STEERING.md",
    "model_policy": {
      "planning": {
        "profile": "heavy",
        "purpose": "unit planning"
      },
      "monitoring": {
        "profile": "light",
        "purpose": "unit monitoring"
      },
      "refresh": {
        "profile": "heavy",
        "purpose": "unit refresh"
      }
    },
    "decision_challenge": {
      "required": true,
      "reviewer_profile": "heavy",
      "challenged_decisions": ["unit stop decision"],
      "evidence_required": ["unit evidence"],
      "push_triggers": ["unit push trigger"],
      "rejection_rules": ["unit rejection rule"],
      "escalation_actions": ["unit escalation action"]
    },
    "llm_role": "unit steering",
    "disassembly_sources": ["unit disassembly"],
    "target_functions": ["UnitParse"],
    "input_grammar": "unit grammar",
    "mutation_hypotheses": ["mutate length"],
    "coverage_objectives": ["edge growth"],
    "stop_or_rotate": ["rotate on no novelty"],
    "refresh_triggers": ["new build"]
  }
}
JSON

cat > "$TMPROOT/bin/afl-fuzz" <<'SH'
#!/bin/sh
printf '%s\n' "$@" > "$APPLEWORM_FAKE_AFL_ARGS"
exit 0
SH
chmod +x "$TMPROOT/bin/afl-fuzz"

ARGS_FILE="$TMPROOT/args.txt"
APPLEWORM_ROOT="$TMPROOT/root" \
APPLEWORM_AFL_ALLOW_REPORTCRASH=1 \
APPLEWORM_AFL_FUZZ_BIN="$TMPROOT/bin/afl-fuzz" \
APPLEWORM_AFL_INSTRUMENTATION=source \
APPLEWORM_FAKE_AFL_ARGS="$ARGS_FILE" \
"$ROOT/scripts/run-afl-frida-parser.sh" "$TMPROOT/campaign" --method parser-jackalope-test

if grep -qx -- '-O' "$ARGS_FILE"; then
  echo "source-instrumented mode must not pass -O to afl-fuzz" >&2
  exit 1
fi

grep -qx -- '-i' "$ARGS_FILE"
grep -qx -- '--' "$ARGS_FILE"

cat > "$TMPROOT/bin/afl-fuzz" <<'SH'
#!/bin/sh
printf '%s\n' "$@" > "$APPLEWORM_FAKE_AFL_ARGS"
printf '%s\n' "$$" > "$APPLEWORM_FAKE_AFL_PID"
sleep 4
SH
chmod +x "$TMPROOT/bin/afl-fuzz"

PID_FILE="$TMPROOT/fake-afl.pid"
MARKER_FILE="$TMPROOT/root/data/active_methods.json"
marker_query() {
  python3 - "$MARKER_FILE" "$1" "${2:-}" <<'PY'
import json, os, sys
path, method = sys.argv[1], sys.argv[2]
field = sys.argv[3] if len(sys.argv) > 3 else ""
try:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
except OSError:
    raise SystemExit(1)
for entry in doc.get("entries") or []:
    if isinstance(entry, dict) and entry.get("method") == method:
        if field:
            value = entry.get(field)
            if value is None:
                raise SystemExit(1)
            print(value)
        else:
            print(json.dumps(entry, sort_keys=True))
        raise SystemExit(0)
raise SystemExit(1)
PY
}
cat > "$TMPROOT/root/scripts/stage-campaign.py" <<'PY'
#!/usr/bin/env python3
import os
import json
import signal
import sys

root = os.environ["APPLEWORM_ROOT"]
marker_path = os.path.join(root, "data", "active_methods.json")
try:
    doc = json.load(open(marker_path, encoding="utf-8"))
except OSError as exc:
    raise SystemExit(f"stage preflight marker missing: {exc}")
entry = next((e for e in doc.get("entries", []) if e.get("method") == "parser-jackalope-test"), None)
if not entry:
    raise SystemExit("stage preflight marker missing parser-jackalope-test entry")
if entry.get("phase") != "restage-micro":
    raise SystemExit("stage preflight marker missing phase=restage-micro")
pid = int(entry.get("pid") or 0)
if not pid:
    raise SystemExit("stage preflight marker missing pid")
os.kill(pid, 0)
with open(os.path.join(root, "stage-marker-ok"), "w", encoding="utf-8") as f:
    f.write(json.dumps(entry, sort_keys=True) + "\n")
PY
chmod +x "$TMPROOT/root/scripts/stage-campaign.py"

APPLEWORM_ROOT="$TMPROOT/root" \
APPLEWORM_AFL_ALLOW_REPORTCRASH=1 \
APPLEWORM_AFL_FUZZ_BIN="$TMPROOT/bin/afl-fuzz" \
APPLEWORM_AFL_INSTRUMENTATION=source \
APPLEWORM_FAKE_AFL_ARGS="$ARGS_FILE" \
APPLEWORM_FAKE_AFL_PID="$PID_FILE" \
"$ROOT/scripts/run-afl-frida-parser.sh" "$TMPROOT/campaign" --campaign-id unit-preflight --method parser-jackalope-test
grep -q '"phase": "restage-micro"' "$TMPROOT/root/stage-marker-ok"
if marker_query parser-jackalope-test >/dev/null 2>&1; then
  echo "launcher left stale active_methods marker after restage-preflight run" >&2
  exit 1
fi

mkdir -p "$TMPROOT/campaign/out/default"
printf 'execs_done : 123\n' > "$TMPROOT/campaign/out/default/fuzzer_stats"
cat > "$TMPROOT/root/scripts/stage-campaign.py" <<'PY'
#!/usr/bin/env python3
import os
root = os.environ["APPLEWORM_ROOT"]
with open(os.path.join(root, "stage-marker-ok"), "w", encoding="utf-8") as f:
    f.write("unexpected restage\n")
raise SystemExit("stage-campaign should not run for resumable AFL state")
PY
chmod +x "$TMPROOT/root/scripts/stage-campaign.py"
rm -f "$TMPROOT/root/stage-marker-ok" "$ARGS_FILE"
APPLEWORM_ROOT="$TMPROOT/root" \
APPLEWORM_AFL_ALLOW_REPORTCRASH=1 \
APPLEWORM_AFL_FUZZ_BIN="$TMPROOT/bin/afl-fuzz" \
APPLEWORM_AFL_INSTRUMENTATION=source \
APPLEWORM_FAKE_AFL_ARGS="$ARGS_FILE" \
APPLEWORM_FAKE_AFL_PID="$PID_FILE" \
"$ROOT/scripts/run-afl-frida-parser.sh" "$TMPROOT/campaign" --campaign-id unit-resume --method parser-jackalope-test
if [[ -f "$TMPROOT/root/stage-marker-ok" ]]; then
  echo "launcher restaged despite resumable AFL state" >&2
  exit 1
fi
grep -qx -- '-i' "$ARGS_FILE"
if marker_query parser-jackalope-test >/dev/null 2>&1; then
  echo "launcher left stale active_methods marker after resume run" >&2
  exit 1
fi

APPLEWORM_ROOT="$TMPROOT/root" \
APPLEWORM_AFL_ALLOW_REPORTCRASH=1 \
APPLEWORM_AFL_FUZZ_BIN="$TMPROOT/bin/afl-fuzz" \
APPLEWORM_AFL_INSTRUMENTATION=source \
APPLEWORM_AFL_HEARTBEAT_SEC=1 \
APPLEWORM_FAKE_AFL_ARGS="$ARGS_FILE" \
APPLEWORM_FAKE_AFL_PID="$PID_FILE" \
"$ROOT/scripts/run-afl-frida-parser.sh" "$TMPROOT/campaign" --method parser-jackalope-test &
launcher_pid=$!

for _ in {1..30}; do
  if marker_query parser-jackalope-test >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

if ! marker_query parser-jackalope-test >/dev/null 2>&1; then
  echo "launcher did not publish active_methods marker while AFL was live" >&2
  kill "$launcher_pid" >/dev/null 2>&1 || true
  exit 1
fi

marker_pid="$(marker_query parser-jackalope-test pid)"
[[ -n "$marker_pid" ]] || { echo "active_methods marker missing pid=" >&2; exit 1; }
kill -0 "$marker_pid" >/dev/null 2>&1 || { echo "active_methods marker pid is not live: $marker_pid" >&2; exit 1; }
marker_query parser-jackalope-test marker_id >/dev/null
marker_query parser-jackalope-test campaign >/dev/null
marker_query parser-jackalope-test out >/dev/null
marker_query parser-jackalope-test steering >/dev/null
marker_query parser-jackalope-test mapped_leaf >/dev/null
[[ "$(marker_query parser-jackalope-test seed_contract)" == "structure-preserving" ]]
marker_query parser-jackalope-test coverage_target >/dev/null

wait "$launcher_pid"
if marker_query parser-jackalope-test >/dev/null 2>&1; then
  echo "launcher left stale active_methods marker after AFL exit" >&2
  exit 1
fi

rm -f "$TMPROOT/campaign/.campaign.json"
if APPLEWORM_ROOT="$TMPROOT/root" \
  APPLEWORM_AFL_ALLOW_REPORTCRASH=1 \
  APPLEWORM_AFL_FUZZ_BIN="$TMPROOT/bin/afl-fuzz" \
  APPLEWORM_AFL_INSTRUMENTATION=source \
  APPLEWORM_FAKE_AFL_ARGS="$ARGS_FILE" \
  "$ROOT/scripts/run-afl-frida-parser.sh" "$TMPROOT/campaign" --method parser-jackalope-test 2>"$TMPROOT/missing-contract.err"; then
  echo "launcher accepted fuzzing without managed LLM/disasm campaign contract" >&2
  exit 1
fi
grep -q 'missing .campaign.json' "$TMPROOT/missing-contract.err"
