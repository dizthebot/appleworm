#!/bin/zsh
# Run one managed parser AFL++ campaign.

set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${APPLEWORM_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
METHOD="${APPLEWORM_AFL_METHOD:-parser-jackalope}"
INSTRUMENTATION="${APPLEWORM_AFL_INSTRUMENTATION:-frida}"
AFL_FUZZ_BIN="${APPLEWORM_AFL_FUZZ_BIN:-afl-fuzz}"
INTERVAL="${APPLEWORM_AFL_HEARTBEAT_SEC:-45}"
CAMPAIGN_ID="${APPLEWORM_CAMPAIGN_ID:-}"
RESTAGE="${APPLEWORM_AFL_RESTAGE_MODE:-auto}"
CAMPAIGN=""
HARNESS=""
SEEDS=""
OUTDIR=""
EXTRA_ARGS=()

usage() {
  cat >&2 <<'EOF'
usage: scripts/run-afl-frida-parser.sh <campaign-dir> [--campaign-id id] [--method key]
       [--instrumentation frida|source] [--harness path] [--seeds dir] [--out dir]
 [--no-restage|--force-restage] [-- harness-extra-args...]

Runs: afl-fuzz [-O for frida mode] -i <seeds> -o <out> -- <harness> @@ [extra args]

Refuses blind/random/dumb-mode fuzzing. Managed campaigns are staged from
tracked config/campaigns/*.json and must document structure-preserving,
coverage-guided, LLM/disassembly steering. Heavy model profiles plan and
refresh target/seed/mutation strategy; light profiles monitor runtime stats.
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --campaign-id)
      CAMPAIGN_ID="${2:-}"; shift 2 ;;
    --method)
      METHOD="${2:-}"; shift 2 ;;
    --instrumentation)
      INSTRUMENTATION="${2:-}"; shift 2 ;;
    --harness)
      HARNESS="${2:-}"; shift 2 ;;
    --seeds)
      SEEDS="${2:-}"; shift 2 ;;
    --out)
      OUTDIR="${2:-}"; shift 2 ;;
 --no-restage)
 RESTAGE=never; shift ;;
 --force-restage)
 RESTAGE=always; shift ;;
    --)
      shift
      EXTRA_ARGS+=("$@")
      break ;;
    -*)
      echo "unknown option: $1" >&2
      usage
      exit 2 ;;
    *)
      if [[ -z "$CAMPAIGN" ]]; then
        CAMPAIGN="$1"
      else
        EXTRA_ARGS+=("$1")
      fi
      shift ;;
  esac
done

[[ -n "$CAMPAIGN" ]] || { usage; exit 2; }

cd "$ROOT"
mkdir -p data logs work/coverage-fuzz

CAMPAIGN="${CAMPAIGN:A}"
case "$RESTAGE" in
  auto|always|never) ;;
  *) echo "unknown restage mode: $RESTAGE (expected auto, always, never)" >&2; exit 2 ;;
esac

# Retire gate (memcorrupt review, redesign #1): never (re)launch a campaign the coverage-SLO
# watchdog or an operator has retired -- a coverage-blind saturated-target run burns a core for
# zero crashes. Honors a tracked spec "retired": true (survives a work/ wipe) AND a host-state
# RETIRED.txt marker. Exit 0 cleanly so a KeepAlive plist just throttles instead of relaunching afl.
_cid="${CAMPAIGN_ID:-${CAMPAIGN:t}}"
_spec="$ROOT/config/campaigns/${_cid}.json"
_retired_marker="${${OUTDIR:-$CAMPAIGN/out}:h}/RETIRED.txt"
retired_reason() {
  if [[ -f "$_spec" ]] && grep -qE '"retired"[[:space:]]*:[[:space:]]*true' "$_spec"; then
    echo "spec retired:true"
    return 0
  fi
  if [[ -f "$_retired_marker" ]]; then
    echo "RETIRED.txt"
    return 0
  fi
  return 1
}
if _retire_reason="$(retired_reason)"; then
  # KeepAlive may probe this gate indefinitely. Retirement is durable in the
  # tracked spec/marker, so repeating the same line on every probe only grows
  # the operator log and obscures new failures. Idle (silently) for the throttle
  # window so the KeepAlive job stays alive-idle instead of flapping "not running"
  # every 300s; APPLEWORM_AFL_IDLE_SEC defaults to 0 for direct callers/tests.
  [[ "${APPLEWORM_AFL_IDLE_SEC:-0}" == <1-> ]] && sleep "${APPLEWORM_AFL_IDLE_SEC}"
  exit 0
fi

marker_file="$ROOT/data/active_methods.json"
marker_id="${$}-$(date +%s)-${RANDOM:-0}"
marker_pid="$$"
marker_phase="preflight"
marker_mapped_leaf="${APPLEWORM_MAPPED_LEAF:-unknown}"
marker_seed_contract="${APPLEWORM_SEED_CONTRACT:-unknown}"
marker_coverage_target="${APPLEWORM_COVERAGE_TARGET:-unknown}"

refresh_marker_contract() {
  [[ -f "$CAMPAIGN/.campaign.json" ]] || return 0
  local contract key value
  contract="$(python3 - "$CAMPAIGN/.campaign.json" <<'PY' 2>/dev/null || true
import json
import re
import sys

def token(value):
    value = str(value or "").strip()
    value = re.sub(r"[^A-Za-z0-9_./:@+-]+", "_", value)
    return (value[:180] or "unknown")

with open(sys.argv[1], encoding="utf-8") as f:
    spec = json.load(f)
steering = spec.get("steering") or {}
llm = spec.get("llm_disasm_steering") or {}
symbols = steering.get("target_symbols") or llm.get("target_functions") or []
framework = steering.get("framework") or "target"
leaf = "%s:%s" % (framework, symbols[0]) if symbols else framework
seed_contract = "structure-preserving" if steering.get("structure_preserving") is True or llm.get("input_grammar") else "unknown"
coverage = steering.get("coverage_objectives") or llm.get("coverage_objectives") or ["edges_found"]
print("mapped_leaf=%s" % token(leaf))
print("seed_contract=%s" % token(seed_contract))
print("coverage_target=%s" % token(coverage[0]))
PY
)"
  while IFS='=' read -r key value; do
    case "$key" in
      mapped_leaf) marker_mapped_leaf="$value" ;;
      seed_contract) marker_seed_contract="$value" ;;
      coverage_target) marker_coverage_target="$value" ;;
    esac
  done <<< "$contract"
}

write_marker() {
  refresh_marker_contract
  mkdir -p "${marker_file:h}"
  python3 - "$marker_file" "$METHOD" "$(date +%s)" "$marker_pid" "$marker_id" "$marker_phase" "$CAMPAIGN_ID" "$CAMPAIGN" "$HARNESS" "$OUTDIR" "$CAMPAIGN/LLM_DISASM_STEERING.md" "$marker_mapped_leaf" "$marker_seed_contract" "$marker_coverage_target" <<'PY'
import json, os, sys, time
(
    path, method, ts, pid, marker_id, phase, campaign_id, campaign, harness,
    out, steering, mapped_leaf, seed_contract, coverage_target,
) = sys.argv[1:15]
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
    "phase": phase,
    "campaign_id": campaign_id,
    "campaign": campaign,
    "harness": harness,
    "out": out,
    "steering": steering,
    "mapped_leaf": mapped_leaf,
    "seed_contract": seed_contract,
    "coverage_target": coverage_target,
})
tmp = f"{path}.{os.getpid()}.tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump({"version": 1, "updated_unix": int(time.time()), "entries": entries}, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(tmp, path)
PY
}

cleanup_marker() {
  python3 - "$marker_file" "$METHOD" "$marker_pid" "$marker_id" <<'PY'
import json, os, sys
path, method, pid, marker_id = sys.argv[1:5]
try:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
except OSError:
    raise SystemExit(0)
entries = []
for entry in doc.get("entries") or []:
    if not isinstance(entry, dict):
        continue
    same_method = entry.get("method") == method
    same_pid = not pid or str(entry.get("pid") or "") == pid
    same_marker = not marker_id or entry.get("marker_id") == marker_id
    if same_method and same_pid and same_marker:
        continue
    entries.append(entry)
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

cleanup_bg() {
  if (( ${guard_pid:-0} > 0 )); then
    kill "$guard_pid" >/dev/null 2>&1 || true
  fi
  if (( $+functions[release_lease] )); then
    release_lease
  fi
  cleanup_marker
}

campaign_bootstrap_complete() {
  local ready_harness="${HARNESS:-$CAMPAIGN/harness}"
  local ready_seeds="${SEEDS:-$CAMPAIGN/seeds}"
  local seed

  [[ -d "$CAMPAIGN" ]] || return 1
  [[ -x "$ready_harness" ]] || return 1
  [[ -d "$ready_seeds" ]] || return 1
  [[ -f "$CAMPAIGN/STRUCTURE.md" || -f "$CAMPAIGN/structure.txt" ]] || return 1
  for seed in "$ready_seeds"/**/*(.N); do
    [[ -s "$seed" ]] && return 0
  done
  return 1
}

campaign_resume_ready() {
  local ready_out="${OUTDIR:-$CAMPAIGN/out}"
  local queued

  campaign_bootstrap_complete || return 1
  [[ -f "$CAMPAIGN/.campaign.json" ]] || return 1
  [[ -s "$ready_out/default/fuzzer_stats" ]] && return 0
  for queued in "$ready_out"/default/queue/*(.N); do
    [[ -s "$queued" ]] && return 0
  done
  return 1
}

guard_pid=0
trap cleanup_bg EXIT INT TERM

STAGE_SCRIPT="$ROOT/scripts/stage-campaign.py"
if [[ "$RESTAGE" != "never" ]] && [[ -x "$STAGE_SCRIPT" || -f "$STAGE_SCRIPT" ]]; then
  restage_needed=0
  if [[ "$RESTAGE" == "always" ]]; then
    restage_needed=1
  elif ! campaign_resume_ready; then
    if [[ -n "$CAMPAIGN_ID" ]] || ! campaign_bootstrap_complete; then
      restage_needed=1
    fi
  fi

  if (( restage_needed )); then
    marker_phase="restage-micro"
    write_marker
    if [[ -n "$CAMPAIGN_ID" ]]; then
      python3 "$STAGE_SCRIPT" "$CAMPAIGN_ID" --tier micro --reuse
    else
      python3 "$STAGE_SCRIPT" --from-work-dir "$CAMPAIGN" --tier micro --reuse
    fi
    cleanup_marker
    marker_pid="$$"
    marker_phase="preflight"
  fi
fi

[[ -d "$CAMPAIGN" ]] || { echo "campaign dir missing: $CAMPAIGN" >&2; exit 2; }

HARNESS="${HARNESS:-$CAMPAIGN/harness}"
SEEDS="${SEEDS:-$CAMPAIGN/seeds}"
OUTDIR="${OUTDIR:-$CAMPAIGN/out}"

if [[ "$METHOD $CAMPAIGN $HARNESS $SEEDS ${EXTRA_ARGS[*]:-}" =~ "(^|[^[:alnum:]])(blind|random|coverage-blind|dumb)([^[:alnum:]]|$)" ]]; then
  echo "refusing blind/random/coverage-blind fuzzing; use structure-preserving coverage-guided campaign" >&2
  exit 2
fi
for arg in "${EXTRA_ARGS[@]}"; do
  [[ "$arg" == "-n" ]] && { echo "refusing afl-fuzz dumb mode (-n); campaign must be coverage-guided" >&2; exit 2; }
done

[[ -f "$CAMPAIGN/STRUCTURE.md" || -f "$CAMPAIGN/structure.txt" ]] || {
  echo "campaign missing STRUCTURE.md/structure.txt documenting parseable seeds preserved fields" >&2
  exit 2
}
[[ -f "$CAMPAIGN/.campaign.json" ]] || {
  echo "campaign missing .campaign.json; fuzzing must be a managed LLM/disasm-steered campaign" >&2
  exit 2
}
python3 - "$CAMPAIGN/.campaign.json" "$CAMPAIGN/LLM_DISASM_STEERING.md" <<'PY'
import json
import os
import sys

campaign_json, copied_artifact = sys.argv[1], sys.argv[2]
with open(campaign_json) as f:
    spec = json.load(f)
llm = spec.get("llm_disasm_steering") or {}
required_lists = (
    "disassembly_sources",
    "target_functions",
    "mutation_hypotheses",
    "coverage_objectives",
    "stop_or_rotate",
    "refresh_triggers",
)
if llm.get("required") is not True:
    raise SystemExit("campaign .campaign.json lacks llm_disasm_steering.required=true")
missing = [k for k in required_lists if not any(isinstance(x, str) and x.strip() for x in llm.get(k, []))]
model_policy = llm.get("model_policy") or {}
for key in ("planning", "monitoring", "refresh"):
    phase = model_policy.get(key)
    if not isinstance(phase, dict):
        missing.append("model_policy." + key)
        continue
    for field in ("profile", "purpose"):
        if not isinstance(phase.get(field), str) or not phase.get(field).strip():
            missing.append("model_policy." + key + "." + field)
for key in ("analysis_artifact", "llm_role", "input_grammar"):
    if not isinstance(llm.get(key), str) or not llm.get(key).strip():
        missing.append(key)
challenge = llm.get("decision_challenge") or {}
if challenge.get("required") is not True:
    missing.append("decision_challenge.required")
for key in ("reviewer_profile",):
    if not isinstance(challenge.get(key), str) or not challenge.get(key).strip():
        missing.append("decision_challenge." + key)
for key in ("challenged_decisions", "evidence_required", "push_triggers", "rejection_rules", "escalation_actions"):
    if not any(isinstance(x, str) and x.strip() for x in challenge.get(key, [])):
        missing.append("decision_challenge." + key)
if missing:
    raise SystemExit("campaign .campaign.json missing LLM/disasm steering fields: " + ",".join(missing))
if not os.path.isfile(copied_artifact):
    raise SystemExit("campaign missing staged LLM_DISASM_STEERING.md")
PY

command -v "$AFL_FUZZ_BIN" >/dev/null 2>&1 || { echo "afl-fuzz missing: $AFL_FUZZ_BIN" >&2; exit 1; }
if [[ -f "$CAMPAIGN/harness.c" && ! -x "$HARNESS" ]]; then
  clang -O2 "$CAMPAIGN/harness.c" -o "$HARNESS"
fi
[[ -x "$HARNESS" ]] || { echo "harness not executable: $HARNESS" >&2; exit 2; }
[[ -d "$SEEDS" ]] || { echo "seed dir missing: $SEEDS" >&2; exit 2; }

has_seed=0
for seed in "$SEEDS"/**/*(.N); do
  if [[ -s "$seed" ]]; then
    has_seed=1
    break
  fi
done
(( has_seed )) || { echo "seed dir no non-empty files: $SEEDS" >&2; exit 2; }

RESOURCE_GUARD="$ROOT/scripts/resource-guard.py"
if [[ -x "$RESOURCE_GUARD" || -f "$RESOURCE_GUARD" ]]; then
  python3 "$RESOURCE_GUARD" \
    --once \
    --root "$ROOT" \
    --path "$OUTDIR" \
    --label "$METHOD" >/dev/null
fi

LEASE_DIR="$ROOT/work/campaign-leases/intensive"
lease_acquired=0
acquire_lease() {
  [[ "${APPLEWORM_CAMPAIGN_ALLOW_CONCURRENT:-0}" == "1" ]] && return 0
  mkdir -p "${LEASE_DIR:h}"
  if mkdir "$LEASE_DIR" 2>/dev/null; then
    printf "%s method=%s campaign=%s ts=%s\n" "$$" "$METHOD" "$CAMPAIGN" "$(date +%s)" > "$LEASE_DIR/owner"
    lease_acquired=1
    return 0
  fi
  local owner_pid
  owner_pid="$(awk '{print $1}' "$LEASE_DIR/owner" 2>/dev/null || true)"
  if [[ -n "$owner_pid" ]] && kill -0 "$owner_pid" >/dev/null 2>&1; then
    echo "intensive campaign lease already held by pid=$owner_pid ($LEASE_DIR)" >&2
    exit 75
  fi
  rm -rf "$LEASE_DIR"
  mkdir "$LEASE_DIR"
  printf "%s method=%s campaign=%s ts=%s\n" "$$" "$METHOD" "$CAMPAIGN" "$(date +%s)" > "$LEASE_DIR/owner"
  lease_acquired=1
}

release_lease() {
  if (( lease_acquired )); then
    rm -rf "$LEASE_DIR"
  fi
}

case "$INSTRUMENTATION" in
  frida)
    afl_bin_dir="$(cd "$(dirname "$(command -v "$AFL_FUZZ_BIN")")" && pwd)"
    frida_runtime=""
    for cand in \
      "${AFL_PATH:-}" \
      "$afl_bin_dir" \
      "$afl_bin_dir/../lib/afl" \
      "$afl_bin_dir/../libexec" \
      "/opt/homebrew/opt/afl++/lib/afl" \
      "/opt/homebrew/opt/afl++/libexec" \
      "/usr/local/opt/afl++/lib/afl" \
      "/usr/local/opt/afl++/libexec"; do
      [[ -n "$cand" ]] || continue
      if [[ -f "$cand/afl-frida-trace.so" ]]; then
        frida_runtime="$cand"
        break
      fi
    done
    if [[ -z "$frida_runtime" ]]; then
      cat >&2 <<EOF
frida instrumentation unavailable: afl-frida-trace.so not found for $AFL_FUZZ_BIN.
Install AFL++ frida_mode or run --instrumentation source with an AFL-instrumented harness.
EOF
      exit 4
    fi
    export AFL_PATH="$frida_runtime" ;;
  source) ;;
  *)
    echo "unknown instrumentation mode: $INSTRUMENTATION (expected frida or source)" >&2
    exit 2 ;;
esac

if [[ "$INSTRUMENTATION" == "frida" ]] && launchctl print system/com.apple.ReportCrash >/dev/null 2>&1; then
  cat >&2 <<'EOF'
com.apple.ReportCrash appears loaded. AFL++ frida_mode on macOS usually requires an
unloaded fuzz window. Unload/reload must be coordinated with crash-capture expectations
before running the campaign. Set APPLEWORM_AFL_ALLOW_REPORTCRASH=1 to run anyway.
EOF
  [[ "${APPLEWORM_AFL_ALLOW_REPORTCRASH:-}" == "1" ]] || exit 3
fi

mkdir -p "$OUTDIR"
marker_phase="sustained-launch"
write_marker

export AFL_SKIP_CPUFREQ=1
export AFL_NO_AFFINITY=1
export AFL_NO_UI="${AFL_NO_UI:-1}"

case "$INSTRUMENTATION" in
  frida) AFL_MODE_ARGS=(-O) ;;
  source) AFL_MODE_ARGS=() ;;
esac

echo "[afl-parser] method=$METHOD instrumentation=$INSTRUMENTATION campaign=$CAMPAIGN harness=$HARNESS seeds=$SEEDS out=$OUTDIR pid=$$"
acquire_lease
"$AFL_FUZZ_BIN" "${AFL_MODE_ARGS[@]}" -i "$SEEDS" -o "$OUTDIR" -- "$HARNESS" "@@" "${EXTRA_ARGS[@]}" &
afl_pid=$!
marker_pid="$afl_pid"
marker_phase="sustained-afl"
write_marker

if [[ -x "$RESOURCE_GUARD" || -f "$RESOURCE_GUARD" ]]; then
  python3 "$RESOURCE_GUARD" \
    --root "$ROOT" \
    --path "$OUTDIR" \
    --pid "$afl_pid" \
    --label "$METHOD" \
    --interval "${APPLEWORM_RESOURCE_INTERVAL_SEC:-30}" &
  guard_pid=$!
fi

next_marker_ts=$(( $(date +%s) + INTERVAL ))
retired_stop=0
while kill -0 "$afl_pid" >/dev/null 2>&1; do
  if _retire_reason="$(retired_reason)"; then
    retired_stop=1
    echo "$(date -u +%FT%TZ) campaign ${_cid} became RETIRED (${_retire_reason}); terminating live afl pid ${afl_pid}." >&2
    kill -TERM "$afl_pid" >/dev/null 2>&1 || true
    for _ in {1..20}; do
      kill -0 "$afl_pid" >/dev/null 2>&1 || break
      sleep 1
    done
    kill -KILL "$afl_pid" >/dev/null 2>&1 || true
    break
  fi
  now_ts=$(date +%s)
  if (( now_ts >= next_marker_ts )); then
    write_marker
    next_marker_ts=$(( now_ts + INTERVAL ))
  fi
  sleep 1
done

set +e
wait "$afl_pid"
rc=$?
set -e
if (( guard_pid > 0 )); then
  kill "$guard_pid" >/dev/null 2>&1 || true
fi
if (( retired_stop > 0 )); then
  exit 0
fi
exit "$rc"
