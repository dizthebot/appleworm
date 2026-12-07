#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/run-operator-review.sh"

if ! grep -q '^reconcile_stale_history()' "$SCRIPT"; then
  echo "expected operator-review launcher to reconcile stale running history rows" >&2
  exit 1
fi

reconcile_call_line="$(grep -n '^reconcile_stale_history$' "$SCRIPT" | head -n 1 | cut -d: -f1 || true)"
running_line="$(grep -n 'write_state "running"' "$SCRIPT" | head -n 1 | cut -d: -f1 || true)"
if [[ -z "$reconcile_call_line" || -z "$running_line" || "$reconcile_call_line" -ge "$running_line" ]]; then
  echo "expected stale-history reconciliation before the new running state is written" >&2
  exit 1
fi

if ! sed -n '/terminate_operator_review()/,/^}/p' "$SCRIPT" | grep -q 'write_state "failed" "143" "operator review terminated"'; then
  echo "expected TERM/INT handler to write a terminal failed state before cleanup" >&2
  exit 1
fi

if ! sed -n '/terminate_operator_review()/,/^}/p' "$SCRIPT" | grep -q 'exit 143'; then
  echo "expected TERM/INT handler to exit non-zero after recording failure" >&2
  exit 1
fi

recent_logs_line="$(grep -n '^capture_recent_logs$' "$SCRIPT" | head -n 1 | cut -d: -f1 || true)"
wait_state_line="$(grep -n 'write_state "running" "" "waiting for overseer quiet"' "$SCRIPT" | head -n 1 | cut -d: -f1 || true)"
wait_call_line="$(grep -n '^wait_for_overseer_quiet$' "$SCRIPT" | head -n 1 | cut -d: -f1 || true)"
if [[ -z "$recent_logs_line" || -z "$wait_state_line" || -z "$wait_call_line" ||
  "$wait_state_line" -ge "$wait_call_line" || "$wait_call_line" -ge "$recent_logs_line" ]]; then
  echo "expected running state before overseer wait and recent logs after quiet" >&2
  exit 1
fi

git_head_line="$(grep -n 'capture "git head"' "$SCRIPT" | tail -n 1 | cut -d: -f1 || true)"
git_status_line="$(grep -n 'capture "git status"' "$SCRIPT" | tail -n 1 | cut -d: -f1 || true)"
origin_line="$(grep -n 'capture "origin divergence"' "$SCRIPT" | tail -n 1 | cut -d: -f1 || true)"
if [[ -z "$git_head_line" || -z "$git_status_line" || -z "$origin_line" ||
  "$git_head_line" -le "$wait_call_line" ||
  "$git_status_line" -le "$wait_call_line" ||
  "$origin_line" -le "$wait_call_line" ]]; then
  echo "expected git head/status/origin snapshot after overseer quiet wait" >&2
  exit 1
fi

provider_state_line="$(grep -n 'write_state "running" "" "running \$PROVIDER operator review"' "$SCRIPT" | head -n 1 | cut -d: -f1 || true)"
provider_start_line="$(grep -n 'echo "operator-review: starting \$PROVIDER pass run_id=\$RUN_ID"' "$SCRIPT" | head -n 1 | cut -d: -f1 || true)"
if [[ -z "$provider_state_line" || -z "$provider_start_line" || "$provider_state_line" -ge "$provider_start_line" ]]; then
  echo "expected running state to advance before the selected provider starts" >&2
  exit 1
fi

echo "ok - test-operator-review-state"
