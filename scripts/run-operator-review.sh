#!/bin/zsh
# APPLEWORM operator-review launcher.
#
# This is a one-shot launchd job, separate from the APPLEWORM overseer. It performs an
# external maintenance pass over the live M2 runtime: inspect doctor/queue/source
# state, fix internal APPLEWORM bugs or blockers, commit/push verified source changes,
# and activate runtime changes on the M2 without treating overseer telemetry as
# sufficient proof.

set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT" || exit 1
source "$ROOT/scripts/model-provider-env.sh"
appleworm_load_cloud_model_env

mkdir -p "$ROOT/logs" "$ROOT/data/operator_review" "$ROOT/logs/claude-debug"

if [[ -f "$ROOT/data/APPLEWORM_LOCAL_DISABLED" ]]; then
  echo "APPLEWORM disabled locally by $ROOT/data/APPLEWORM_LOCAL_DISABLED; operator review not started." >&2
  exit 0
fi

if [[ "${APPLEWORM_OPERATOR_REVIEW_LOCKED:-}" != "1" ]] && command -v lockf >/dev/null 2>&1; then
  export APPLEWORM_OPERATOR_REVIEW_LOCKED=1
	exec lockf -s -k -t 0 "$ROOT/logs/operator-review.lock" /bin/zsh "$ROOT/scripts/run-operator-review.sh" "$@"
fi

cleanup_children() {
  [[ -n "${lease_touch_pid:-}" ]] && kill "$lease_touch_pid" 2>/dev/null || true
  pkill -TERM -P $$ 2>/dev/null || true
  sleep 0.5
  pkill -KILL -P $$ 2>/dev/null || true
  [[ -n "${source_lease:-}" ]] && rm -f "$source_lease" 2>/dev/null || true
}
terminate_operator_review() {
  if [[ -n "${RUN_ID:-}" ]] && typeset -f write_state >/dev/null 2>&1; then
    write_state "failed" "143" "operator review terminated" || true
  fi
  cleanup_children
  exit 143
}
trap cleanup_children EXIT
trap terminate_operator_review TERM INT

timestamp() {
  date -u +%Y-%m-%dT%H:%M:%SZ
}

rotate_operator_review_err() {
  local err_log="$ROOT/logs/operator-review.err"
  [[ -s "$err_log" ]] || return 0
  local size
  size="$(stat -f%z "$err_log" 2>/dev/null || echo 0)"
  # Rotate when the aggregated stderr log exceeds 64 KiB so the launchd sink
  # stays fresh and operator-review failures remain readable.
  if (( size > 65536 )); then
    local rotated="$ROOT/logs/operator-review.err.rotated-$(date -u +%Y%m%dT%H%M%SZ)"
    mv "$err_log" "$rotated"
    touch "$err_log"
    chmod 644 "$err_log"
    echo "operator-review: rotated stderr log to $(rel "$rotated") (${size} bytes)" >&2
  fi
}

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
rotate_operator_review_err
STARTED_AT="$(timestamp)"
STATE_FILE="$ROOT/data/operator_review/latest.json"
HISTORY_FILE="$ROOT/data/operator_review/history.jsonl"
SNAPSHOT_FILE="$ROOT/data/operator_review/snapshot-$RUN_ID.txt"
PROMPT_FILE="$ROOT/data/operator_review/prompt-$RUN_ID.txt"
LAST_MESSAGE_FILE="$ROOT/data/operator_review/last-message-$RUN_ID.txt"
RESPONSE_LOG="$ROOT/logs/operator-review.$RUN_ID.log"
source_lease="$ROOT/data/APPLEWORM_OVERSEER_SOURCE_LEASE"
lease_touch_pid=""

rel() {
  local p="$1"
  p="${p#$ROOT/}"
  printf "%s" "$p"
}

write_state() {
  local state_status="$1"
  local exit_code="${2:-}"
  local detail="${3:-}"
  local completed_at=""
  local head=""
  local dirty=""
  [[ "$state_status" == "running" ]] || completed_at="$(timestamp)"
  head="$(git rev-parse --short=12 HEAD 2>/dev/null || true)"
  dirty="$(git status --short 2>/dev/null | sed -n '1,20p' | tr '\n' '; ' || true)"
  python3 - "$STATE_FILE" "$HISTORY_FILE" "$RUN_ID" "$STARTED_AT" "$completed_at" "$state_status" "$exit_code" "$detail" "$ROOT" "$head" "$dirty" "$(rel "$SNAPSHOT_FILE")" "$(rel "$PROMPT_FILE")" "$(rel "$LAST_MESSAGE_FILE")" "$(rel "$RESPONSE_LOG")" <<'PY'
import json
import os
import sys

state_path, history_path, run_id, started_at, completed_at, status, exit_code, detail, root, head, dirty, snapshot, prompt, last_message, response_log = sys.argv[1:]
row = {
    "run_id": run_id,
    "status": status,
    "started_at": started_at,
    "completed_at": completed_at or None,
    "exit_code": int(exit_code) if exit_code not in ("", None) else None,
    "detail": detail or None,
    "root": root,
    "head": head or None,
    "dirty": dirty or "clean",
    "snapshot": snapshot,
    "prompt": prompt,
    "last_message": last_message,
    "response_log": response_log,
}
os.makedirs(os.path.dirname(state_path), exist_ok=True)
tmp = state_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(row, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(tmp, state_path)
with open(history_path, "a", encoding="utf-8") as f:
    f.write(json.dumps(row, sort_keys=True) + "\n")
PY
}

reconcile_stale_history() {
  [[ -s "$HISTORY_FILE" ]] || return 0
  python3 - "$HISTORY_FILE" <<'PY'
import datetime
import json
import sys

history_path = sys.argv[1]
terminal = {"complete", "failed", "skipped"}
rows = []
with open(history_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if row.get("run_id"):
            rows.append(row)

by_run = {}
for row in rows:
    by_run.setdefault(row["run_id"], []).append(row)

completed_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
append_rows = []
for run_id, run_rows in by_run.items():
    if any(row.get("status") in terminal for row in run_rows):
        continue
    last = dict(run_rows[-1])
    if last.get("status") != "running":
        continue
    last["status"] = "skipped"
    last["completed_at"] = completed_at
    last["exit_code"] = 0
    last["detail"] = "reconciled stale running row before new operator-review start"
    append_rows.append(last)

if append_rows:
    with open(history_path, "a", encoding="utf-8") as f:
        for row in append_rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    print(f"operator-review: reconciled {len(append_rows)} stale running row(s)", file=sys.stderr)
PY
}

section() {
  printf "\n## %s\n" "$1" >> "$SNAPSHOT_FILE"
}

capture() {
  local label="$1"
  shift
  section "$label"
  printf '$' >> "$SNAPSHOT_FILE"
  printf ' %q' "$@" >> "$SNAPSHOT_FILE"
  printf '\n' >> "$SNAPSHOT_FILE"
  set +e
  "$@" >> "$SNAPSHOT_FILE" 2>&1
  local rc="$?"
  set -e
  printf '\n[exit=%s]\n' "$rc" >> "$SNAPSHOT_FILE"
  return 0
}

capture_doctor_with_lock_retry() {
  local max_wait="${APPLEWORM_OPERATOR_REVIEW_DOCTOR_LOCK_WAIT_SEC:-300}"
  case "$max_wait" in ''|*[!0-9]*) max_wait=300 ;; esac
  section "doctor"
  printf '$ ./bin/appleworm-mem doctor -wait-lock %s\n' "$max_wait" >> "$SNAPSHOT_FILE"
  set +e
  ./bin/appleworm-mem doctor -wait-lock "$max_wait" >> "$SNAPSHOT_FILE" 2>&1
  local doctor_rc="$?"
  set -e
  printf '\n[exit=%s]\n' "$doctor_rc" >> "$SNAPSHOT_FILE"
  return 0
}

recent_log_max_age_sec() {
  local max_age="${APPLEWORM_OPERATOR_REVIEW_LOG_MAX_AGE_SEC:-86400}"
  case "$max_age" in ''|*[!0-9]*) max_age=86400 ;; esac
  printf "%s" "$max_age"
}

capture_recent_log_file() {
  local log_path="$1"
  local lines="${2:-120}"
  local full_path="$ROOT/$log_path"
  local max_age=""
  local mtime=""
  local now=""
  local age=""
  local iso=""
  max_age="$(recent_log_max_age_sec)"
  printf '\n### %s\n' "$log_path" >> "$SNAPSHOT_FILE"
  if [[ ! -e "$full_path" ]]; then
    printf '[missing]\n' >> "$SNAPSHOT_FILE"
    return 0
  fi
  mtime="$(stat -f %m "$full_path" 2>/dev/null || true)"
  now="$(date +%s)"
  case "$mtime" in ''|*[!0-9]*) mtime="$now" ;; esac
  age=$((now - mtime))
  if (( age < 0 )); then age=0; fi
  iso="$(date -u -r "$mtime" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf unknown)"
  printf '[mtime=%s age=%ss max_age=%ss]\n' "$iso" "$age" "$max_age" >> "$SNAPSHOT_FILE"
  if (( age > max_age )); then
    printf '[stale: not tailing %s; older than %ss]\n' "$log_path" "$max_age" >> "$SNAPSHOT_FILE"
    return 0
  fi
  tail "-$lines" "$full_path" >> "$SNAPSHOT_FILE" 2>&1 || true
}

capture_recent_logs() {
  section "recent logs"
  printf '$ capture_recent_logs\n' >> "$SNAPSHOT_FILE"
  capture_recent_log_file "hunt.log" 120
  capture_recent_log_file "logs/overseer.err" 120
  capture_recent_log_file "logs/self-audit.err" 120
  printf '\n[exit=0]\n' >> "$SNAPSHOT_FILE"
}

active_overseer_pass() {
  local marker age mtime now max_age
  now="$(date +%s)"
  for marker in APPLEWORM_MAINTENANCE_RESTART APPLEWORM_DEPLOY_DRAIN; do
    [[ -f "$ROOT/data/$marker" ]] || continue
    mtime="$(stat -f %m "$ROOT/data/$marker" 2>/dev/null || true)"
    case "$mtime" in ''|*[!0-9]*) continue ;; esac
    age=$((now - mtime))
    max_age=900
    [[ "$marker" == "APPLEWORM_DEPLOY_DRAIN" ]] && max_age=120
    if (( age >= 0 && age <= max_age )); then
      [[ "$marker" == "APPLEWORM_DEPLOY_DRAIN" ]] && print deploy-drain || print maintenance-restart
      return 0
    fi
  done
  ps -axo pid=,command= | awk '
    $2 ~ /(^|\/)node$/ && $3 ~ /(^|\/)runner\/overseer\.mjs$/ && NF == 3 { found = 1 }
    END { if (found) print "overseer-process"; exit found ? 0 : 1 }
  '
}

wait_for_overseer_quiet() {
  local max_wait="${APPLEWORM_OPERATOR_REVIEW_OVERSEER_WAIT_SEC:-5400}"
  local interval="${APPLEWORM_OPERATOR_REVIEW_OVERSEER_WAIT_INTERVAL_SEC:-5}"
  local waited=0
  local active=""
  local last_active=""
  case "$max_wait" in ''|*[!0-9]*) max_wait=5400 ;; esac
  case "$interval" in ''|*[!0-9]*) interval=5 ;; esac
  if (( interval <= 0 )); then interval=5; fi
  while active="$(active_overseer_pass 2>/dev/null)"; do
    if (( waited >= max_wait )); then
      echo "operator-review: skipped because overseer pass stayed active for ${waited}s" >&2
      write_state "skipped" "0" "overseer pass still active after ${waited}s: $active"
      exit 0
    fi
    if [[ "$active" != "$last_active" ]]; then
      echo "operator-review: waiting for $active (${waited}/${max_wait}s)" >&2
      last_active="$active"
    fi
    sleep "$interval"
    waited=$((waited + interval))
  done
}

reconcile_stale_history
write_state "running" "" "collecting preflight snapshot"

{
  echo "APPLEWORM operator-review preflight"
  echo "started_at=$STARTED_AT"
  echo "run_id=$RUN_ID"
  echo "root=$ROOT"
} > "$SNAPSHOT_FILE"

capture "host" hostname -s
capture "runtime processes" /bin/bash -lc "pgrep -fl 'runner/(hunt-(orchestrator|claude)|overseer)\\.mjs|run-(autonomous|overseer)\\.sh' || true"
capture "launchd operator-review" /bin/bash -lc "launchctl print system/com.appleworm.operator-review 2>&1 | sed -n '1,180p'"
capture "launchd hunter/overseer" /bin/bash -lc "launchctl print gui/$(id -u)/com.appleworm.hunt 2>&1 | sed -n '1,80p'; launchctl print system/com.appleworm.overseer 2>&1 | sed -n '1,80p'"

write_state "running" "" "waiting for overseer quiet"
wait_for_overseer_quiet

capture "git head" git rev-parse --short=12 HEAD
capture "git status" git status --short --branch
capture "origin divergence" /bin/bash -lc "git fetch origin --quiet && git rev-list --left-right --count HEAD...origin/main"
capture "research intel verify" ./bin/appleworm-mem research-intel verify
capture_doctor_with_lock_retry
capture "self-audit summary" /bin/bash -lc "python3 scripts/print-self-audit-summary.py '$ROOT' 40 2>&1 || true"
capture "queue top 20" /bin/bash -lc "./bin/appleworm-mem yield-plan next -n 20 -json -autonomous > 'data/operator_review/yield-next-$RUN_ID.json' && jq -r '.[] | [.kind,.status,.lead_key,(.blocker_class//\"\"),(.blocker_reason//\"\")] | @tsv' 'data/operator_review/yield-next-$RUN_ID.json' | sed -n '1,40p'"
capture_recent_logs

# Admit a provider from the same persisted cap state the hunter uses. A missing
# credential or a live cap is a typed skip, not an hourly failed review.
if [[ -z "${APPLEWORM_CODEX_BIN:-}" && -x "$HOME/.local/bin/codex" ]]; then
  export APPLEWORM_CODEX_BIN="$HOME/.local/bin/codex"
fi
CODEX_BIN="${APPLEWORM_CODEX_BIN:-codex}"
codex_available() {
  command -v "$CODEX_BIN" >/dev/null 2>&1 || return 1
  python3 - "$ROOT/data/learning/codex_cap_state.json" <<'PY'
import json, sys, time
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        capped_until = float(json.load(f).get("cappedUntil", 0))
except (OSError, ValueError, TypeError):
    capped_until = 0
sys.exit(0 if capped_until <= time.time() * 1000 else 1)
PY
}
cap_window_clear() {
  python3 - "$1" "$2" <<'PY_CAP'
import json, sys, time
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        until = float(json.load(f).get(sys.argv[2], 0))
except (OSError, ValueError, TypeError):
    until = 0
sys.exit(0 if until <= time.time() * 1000 else 1)
PY_CAP
}
claude_available() {
  # APPLEWORM drives Claude via the Agent SDK (runner/operator-review-claude.mjs), not a
  # CLI binary, so availability = OAUTH token present (env or ~/claude.txt, the same
  # source the hunter/overseer use) and the cap window clear -- never a `claude` bin.
  [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" || -r "$HOME/claude.txt" ]] || return 1
  cap_window_clear "$ROOT/data/learning/claude_cap_state.json" cappedUntil
}
claude_api_available() {
  [[ -s "$HOME/.appleworm_anthropic_key" ]] || return 1
  cap_window_clear "$ROOT/data/learning/claude_api_cap_state.json" cappedUntil
}
K3_HEALTH_CHECKED=0
K3_HEALTH_OK=0
k3_available() {
  [[ -n "${APPLEWORM_K3_API_KEY:-}${MOONSHOT_API_KEY:-}${KIMI_API_KEY:-}" ]] || return 1
  cap_window_clear "$ROOT/data/learning/k3_provider_state.json" retryAfterMs || return 1
  if [[ "$K3_HEALTH_CHECKED" == "0" ]]; then
    K3_HEALTH_CHECKED=1
    # A key plus an expired cooldown is not positive availability. The hunter
    # admits K3 only after this same bounded probe succeeds.
    if command -v node >/dev/null 2>&1 && (cd "$ROOT" && node --input-type=module -e       'import { probeK3Health } from "./runner/k3-agent.mjs"; const result = await probeK3Health({ timeoutMs: 8000 }); process.exit(result.ok ? 0 : 1)'       >/dev/null 2>&1); then
      K3_HEALTH_OK=1
    fi
  fi
  [[ "$K3_HEALTH_OK" == "1" ]]
}
VENICE_HEALTH_CHECKED=0
VENICE_HEALTH_OK=0
venice_available() {
  if [[ "$VENICE_HEALTH_CHECKED" == "0" ]]; then
    VENICE_HEALTH_CHECKED=1
    # Use the official Venice adapter for credential, endpoint, model-profile,
    # quota-circuit, and bounded health validation. Do not duplicate key paths
    # or endpoint configuration in this launcher.
    if command -v node >/dev/null 2>&1 && (cd "$ROOT" && node --input-type=module -e \
      'import { probeVeniceHealth, veniceProfileForRole } from "./runner/venice-agent.mjs"; const result = await probeVeniceHealth({ timeoutMs: 8000, profile: veniceProfileForRole("operator-review") }); process.exit(result.ok ? 0 : 1)' \
      >/dev/null 2>&1); then
      VENICE_HEALTH_OK=1
    fi
  fi
  [[ "$VENICE_HEALTH_OK" == "1" ]]
}

run_venice_operator_review() {
  APPLEWORM_OPERATOR_REVIEW_CWD="$ROOT" \
  APPLEWORM_OPERATOR_REVIEW_LAST_MESSAGE="$LAST_MESSAGE_FILE" \
  node --input-type=module -e '
import fs from "node:fs";
import { runVeniceAgent, veniceAvailable, veniceProfileForRole } from "./runner/venice-agent.mjs";

const cwd = process.env.APPLEWORM_OPERATOR_REVIEW_CWD;
const lastMessageFile = process.env.APPLEWORM_OPERATOR_REVIEW_LAST_MESSAGE;
const profile = veniceProfileForRole("operator-review");
if (!veniceAvailable(profile)) throw new Error("Venice API key not configured");
const prompt = fs.readFileSync(0, "utf8");
const system = [
  "You are the APPLEWORM operator-review pass on the live runtime host.",
  "You are a separate external checker from the APPLEWORM overseer. Verify runtime state directly before trusting queue progress or generated data.",
  "Follow the complete operator-review contract in the user prompt and work only inside the supplied repository root.",
].join("\n");
const { transcript } = await runVeniceAgent({
  prompt,
  system,
  cwd,
  profile,
  maxTurns: 30,
  allowedTools: ["Read", "Grep", "Glob", "Bash", "Edit", "Write"],
  disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)", "Bash(rm *)", "Bash(git rebase*)", "Bash(git reset --hard*)", "Bash(git push --force*)", "Bash(git push -f *)"],
});
console.log(transcript);
if (lastMessageFile) {
  const lines = transcript.split("\n").filter((line) => line.trim() !== "");
  fs.writeFileSync(lastMessageFile, `${lines.at(-1) || ""}\n`, "utf8");
}
'
}

select_codex_route() {
  local route_json
  route_json="$(
    cd "$ROOT" &&
    APPLEWORM_CODEX_BIN="$CODEX_BIN" \
    APPLEWORM_CODEX_OVERSEER_MODEL="${APPLEWORM_OPERATOR_REVIEW_CODEX_MODEL:-${APPLEWORM_CODEX_OVERSEER_MODEL:-}}" \
    APPLEWORM_CODEX_OVERSEER_REASONING_EFFORT="${APPLEWORM_OPERATOR_REVIEW_CODEX_REASONING_EFFORT:-${APPLEWORM_CODEX_OVERSEER_REASONING_EFFORT:-}}" \
    node --input-type=module -e 'import { resolveCodexRoute } from "./runner/codex-model.mjs"; console.log(JSON.stringify(resolveCodexRoute("overseer")))' | tail -n 1
  )" || return 1
  CODEX_ROUTE_MODEL="$(print -r -- "$route_json" | jq -er '.model | select(type == "string" and length > 0)')" || return 1
  CODEX_ROUTE_EFFORT="$(print -r -- "$route_json" | jq -r '.reasoningEffort // ""')" || return 1
}

PROVIDER="${APPLEWORM_OPERATOR_REVIEW_PROVIDER:-auto}"
if [[ "$PROVIDER" == "auto" ]]; then
  if venice_available; then
    PROVIDER="venice"
  elif codex_available; then
    PROVIDER="codex"
  elif k3_available; then
    PROVIDER="k3"
  elif claude_available; then
    PROVIDER="claude"
  else
    write_state "skipped" "0" "provider-unavailable:auto"
    echo "operator-review: skipped provider-unavailable:auto"
    exit 0
  fi
elif [[ "$PROVIDER" == "venice" ]] && ! venice_available; then
  write_state "skipped" "0" "provider-unavailable:$PROVIDER"
  echo "operator-review: skipped provider-unavailable:$PROVIDER"
  exit 0
elif [[ "$PROVIDER" == "codex" ]] && ! codex_available; then
  write_state "skipped" "0" "provider-unavailable:$PROVIDER"
  echo "operator-review: skipped provider-unavailable:$PROVIDER"
  exit 0
elif [[ "$PROVIDER" == "k3" ]] && ! k3_available; then
  write_state "skipped" "0" "provider-unavailable:$PROVIDER"
  echo "operator-review: skipped provider-unavailable:$PROVIDER"
  exit 0
elif [[ "$PROVIDER" != "venice" && "$PROVIDER" != "codex" && "$PROVIDER" != "k3" && "$PROVIDER" != "claude" ]]; then
  write_state "skipped" "0" "provider-unavailable:$PROVIDER"
  echo "operator-review: skipped provider-unavailable:$PROVIDER"
  exit 0
fi

# The review must leave at least one independently healthy hunter provider.
# A configured model is not enough: persisted cap/cooldown windows are typed
# negative evidence, and a sole healthy provider belongs to the hunter.
if [[ "$PROVIDER" == "venice" ]] && ! claude_available && ! claude_api_available && ! codex_available && ! k3_available; then
  write_state "skipped" "0" "provider-contention"
  echo "operator-review: skipped provider-contention"
  exit 0
elif [[ "$PROVIDER" == "codex" ]] && ! claude_available && ! claude_api_available && ! k3_available && ! venice_available; then
  write_state "skipped" "0" "provider-contention"
  echo "operator-review: skipped provider-contention"
  exit 0
elif [[ "$PROVIDER" == "k3" ]] && ! claude_available && ! claude_api_available && ! codex_available && ! venice_available; then
  write_state "skipped" "0" "provider-contention"
  echo "operator-review: skipped provider-contention"
  exit 0
fi

if [[ "$PROVIDER" == "codex" ]]; then
  if [[ -z "${APPLEWORM_CODEX_BIN:-}" && -x "$HOME/.local/bin/codex" ]]; then
    export APPLEWORM_CODEX_BIN="$HOME/.local/bin/codex"
  fi
  CODEX_BIN="${APPLEWORM_CODEX_BIN:-codex}"
  if ! command -v "$CODEX_BIN" >/dev/null 2>&1; then
    write_state "failed" "127" "codex binary not found: $CODEX_BIN"
    echo "operator-review: codex binary not found: $CODEX_BIN" >&2
    exit 127
  fi
  if [[ -z "${CLAUDE_CODE_DEBUG_LOGS_DIR:-}" || -d "${CLAUDE_CODE_DEBUG_LOGS_DIR:-}" ]]; then
    export CLAUDE_CODE_DEBUG_LOGS_DIR="$ROOT/logs/claude-debug/operator-review-$$.txt"
  fi
fi

# The hunter blast-radius guard honors this lease marker. Keep touching it while
# the operator-review backend is live so a long but valid repair is not reverted mid-pass.
mkdir -p "$(dirname "$source_lease")"
printf 'operator-review acquired %s run_id=%s provider=%s\n' "$(timestamp)" "$RUN_ID" "$PROVIDER" > "$source_lease"
python3 - "$source_lease" "$RUN_ID" <<'PY' &
import datetime
import pathlib
import sys
import time

lease_path = pathlib.Path(sys.argv[1])
run_id = sys.argv[2]

while True:
    time.sleep(300)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        lease_path.write_text(f"operator-review refreshed {stamp} run_id={run_id}\n", encoding="utf-8")
    except Exception:
        pass
PY
lease_touch_pid="$!"

cat > "$PROMPT_FILE" <<EOF
Authorized local APPLEWORM operator-review pass on the M2 runtime host.

This is NOT the APPLEWORM overseer. Treat overseer output as one signal only; verify the runtime from outside before trusting queue progress or generated data.

Read and obey ./AGENTS.md, ./CLAUDE.md, skills/appleworm-pass-provenance/SKILL.md, skills/i-have-adhd/SKILL.md, and runner/hunter-contracts.mjs before acting. Apply LOOP_ENGINEERING_CONTRACT and AGENTIC_REVIEW_LANE_CONTRACT: before source, package, VM, service, or runtime mutation, keep bounded loop state visible and require typed review-lane packets or an equivalent deterministic maintenance contract with a separate checker.

Current preflight snapshot: $SNAPSHOT_FILE

Objective for this hourly pass:
1. Review M2 APPLEWORM health and queue progress: doctor, self-audit, git/origin drift, launchd state, hunter/overseer liveness, research-intel verify, top yield queue, recent logs, and whether the queue is actually moving.
2. Fix internal APPLEWORM bugs/blockers. Do not just record blockers for fixable source, generated-intel, cache, stale-ledger, queue-routing, launcher, verifier, deploy, or doctor defects. Repair the producer/source/state and verify the failing signal is gone.
3. Preserve M2-generated data. Back up generated JSON before modifying it, and do not overwrite data/intel/apple_research_intel.json or data/intel/apple_research_refresh_ledger.json with stale local/source snapshots.
4. If source/control-plane edits are needed: keep them minimal, run targeted tests plus the failing verifier, commit, push origin/main, and activate the runtime change on the M2. Because this pass runs on the M2, deployment means rebuilding changed Go binaries when needed, installing launchd plist changes when touched, and restarting only the affected service. Do not restart the hunter unless the fix requires it; wait for a cycle boundary before disruptive actions.
5. Calaccessd was submitted; do not re-hunt or re-package it.
6. Finish autonomously-actionable HELD submission packages — do NOT skip them as "external/long-running, not source bugs" (that skip IS the operator-flagged bug, 2026-11-26). For each submissions/* at status=hold, read its typed blocker_class and EXECUTE the fix with a SEPARATE checker, then re-run package-lint: report-structure/apple-facing-fragment -> author the corrected Apple-facing REPORT.md/README.txt as a complete, honest, non-hedged claim; completeness-incomplete/repackage-needed/evidence-integrity -> re-run the package PoC to regenerate provenance-clean evidence and refresh COMPLETENESS.txt/EVIDENCE_MANIFEST.txt; sip-on-content-audit -> schedule ./bin/appleworm-mem verify-vm -sip-on for a genuine distinct-app artifact. Promote only to triage-ready/submit-ready for the OPERATOR send decision; NEVER auto-send to Apple. Do NOT fabricate impact or novelty — insufficient-impact / duplicate / invalid-oracle holds STAY held. Also repair the source deadlock that strands these (a queue-routing/source defect, in scope for objective 2): runner/overseer.mjs packageUpgradeReviewAutoFinalize classifies and re-holds without executing the nextAction, and runner/hunt-orchestrator.mjs packageNeedsRetackle returns null for status=hold — make an autonomously-actionable held package retackle-eligible and routed to execution, with tests.
6. If a blocker is genuinely external (hardware, OS setup, credentials, host policy, unavailable Apple/device input), record an exact typed blocker with evidence. Everything internal should be fixed.

Before finishing:
- Run ./bin/appleworm-mem research-intel verify.
- Run ./bin/appleworm-mem doctor.
- Leave git clean unless an external condition makes that impossible; explain exact residual state.
- Include a concise final status with: changed files/commit, tests, deployment action, M2 doctor result, and next queue item if no bug needed fixing.
EOF

write_state "running" "" "running $PROVIDER operator review"
echo "operator-review: starting $PROVIDER pass run_id=$RUN_ID"
set +e
if [[ "$PROVIDER" == "venice" ]]; then
  run_venice_operator_review < "$PROMPT_FILE" > "$RESPONSE_LOG" 2>&1
  rc="$?"
elif [[ "$PROVIDER" == "codex" ]]; then
  if ! select_codex_route; then
    write_state "skipped" "0" "provider-unavailable:codex-model"
    echo "operator-review: skipped provider-unavailable:codex-model" >&2
    exit 0
  fi
  codex_args=(
    --ask-for-approval never
    exec
    --cd "$ROOT"
    --sandbox danger-full-access
    --skip-git-repo-check
    --color never
    --output-last-message "$LAST_MESSAGE_FILE"
  )
  codex_args+=("--model" "$CODEX_ROUTE_MODEL")
  if [[ -n "$CODEX_ROUTE_EFFORT" ]]; then
    codex_args+=("-c" "model_reasoning_effort=\"$CODEX_ROUTE_EFFORT\"")
  fi
  codex_args+=("-")
  "$CODEX_BIN" "${codex_args[@]}" < "$PROMPT_FILE" > "$RESPONSE_LOG" 2>&1
  rc="$?"
elif [[ "$PROVIDER" == "claude" ]]; then
  if [[ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" && -r "$HOME/claude.txt" ]]; then
    export CLAUDE_CODE_OAUTH_TOKEN="$(tr -d "[:space:]" < "$HOME/claude.txt")"
  fi
  unset ANTHROPIC_API_KEY
  node "$ROOT/runner/operator-review-claude.mjs" --cd "$ROOT" --output-last-message "$LAST_MESSAGE_FILE" < "$PROMPT_FILE" > "$RESPONSE_LOG" 2>&1
  rc="$?"
else
  node "$ROOT/runner/operator-review-k3.mjs" --cd "$ROOT" --output-last-message "$LAST_MESSAGE_FILE" < "$PROMPT_FILE" > "$RESPONSE_LOG" 2>&1
  rc="$?"
fi
set -e

if [[ "$rc" == "0" ]]; then
  write_state "complete" "$rc" "$PROVIDER operator review completed"
  echo "operator-review: complete run_id=$RUN_ID"
else
  write_state "failed" "$rc" "$PROVIDER exited non-zero"
  echo "operator-review: failed run_id=$RUN_ID rc=$rc provider=$PROVIDER; see $RESPONSE_LOG" >&2
  if [[ "$PROVIDER" == "codex" ]]; then
    # codex_available() keys off codex_cap_state.json, not a live probe, so a failing codex
    # (usage-limit/auth/model) is otherwise re-picked every run. Cap it: a usage/rate limit for
    # ~3 days (covers the reset), any other non-zero for 1h. Both windows auto-clear, so codex
    # self-heals without stranding the auto-chain on a provider that cannot answer.
    cap_sec=3600
    grep -qiE "usage limit|rate limit|too many requests" "$RESPONSE_LOG" 2>/dev/null && cap_sec=259200
    now_s=$(date +%s)
    printf '{"cappedUntil": %s, "unix": %s}' "$((now_s * 1000 + cap_sec * 1000))" "$now_s" > "$ROOT/data/learning/codex_cap_state.json"
    echo "operator-review: capped codex ${cap_sec}s after non-zero exit so the auto-chain self-heals"
  fi
fi

exit "$rc"
