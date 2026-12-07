#!/bin/bash
# Fast regression bundle for APPLEWORM control-plane seams that repeatedly broke in
# small follow-up fixes: status freshness, queue leasing, package promotion,
# retackle routing, and deploy/self-change harness coverage.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

descendants() {
  local parent="$1"
  local child
  while IFS= read -r child; do
    [[ -n "$child" ]] || continue
    descendants "$child"
    echo "$child"
  done < <(/usr/bin/pgrep -P "$parent" 2>/dev/null || true)
}

terminate_tree() {
  local signal="$1"
  local root_pid="$2"
  local pid
  while IFS= read -r pid; do
    kill "-$signal" "$pid" 2>/dev/null || true
  done < <(descendants "$root_pid")
  kill "-$signal" "$root_pid" 2>/dev/null || true
}

run() {
  echo "== $*"
  if [[ ! "$GLUE_COMMAND_TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]]; then
    "$@"
    return "$?"
  fi
  "$@" &
  local cmd_pid=$!
  local deadline=$((SECONDS + GLUE_COMMAND_TIMEOUT_SECONDS))
  while kill -0 "$cmd_pid" 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      echo "DEADLINE_EXCEEDED=1 command=$*" >&2
      terminate_tree TERM "$cmd_pid"
      sleep 1
      terminate_tree KILL "$cmd_pid"
      wait "$cmd_pid" 2>/dev/null || true
      return 124
    fi
    sleep 1
  done
  local rc=0
  wait "$cmd_pid" || rc=$?
  return "$rc"
}

GLUE_COMMAND_TIMEOUT_SECONDS="${APPLEWORM_GLUE_COMMAND_TIMEOUT_SECONDS:-120}"

own_gocache=0
if [ "${APPLEWORM_GLUE_ISOLATED_GOCACHE:-0}" = "1" ] && [ -z "${GOCACHE:-}" ]; then
  GOCACHE="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-control-plane-glue-gocache.XXXXXX")"
  own_gocache=1
fi
cleanup() {
  if [ "$own_gocache" = 1 ]; then
    rm -rf "$GOCACHE"
  fi
}
trap cleanup EXIT

go_env=()
if [ -n "${GOCACHE:-}" ]; then
  go_env=(env "GOCACHE=$GOCACHE")
fi

run_go_test() {
  if [ "${#go_env[@]}" -gt 0 ]; then
    run "${go_env[@]}" go test "$@"
  else
    run go test "$@"
  fi
}

run node --check runner/hunt-orchestrator.mjs
run node --check runner/overseer.mjs
run node --check runner/status-digest.mjs

node_tests=(
  runner/test-status-digest-stale-runtime-dirty.mjs
  runner/test-status-digest-git.mjs
  runner/test-status-digest-doctor-dedup.mjs
  runner/test-status-digest-package-status.mjs
  runner/test-status-digest-live-work.mjs
  runner/test-status-digest-stale-display-fast.mjs
  runner/test-yield-queue-lease.mjs
  runner/test-cycle-lead-progress.mjs
  runner/test-hunt-package-scaffold.mjs
  runner/test-retackle-impact-ceiling.mjs
  runner/test-pipeline-metrics-queue-consistency.mjs
  runner/test-pipeline-metrics-capability-queue.mjs
  runner/test-overseer-stale-self-audit-no-change.mjs
  runner/test-deploy-runner-syntax-gate.mjs
)
for test_file in "${node_tests[@]}"; do
  run node "$test_file"
done

run bash scripts/test-bounded-command.sh
run python3 scripts/test_self_audit.py
run python3 scripts/test_wedge_watchdog_overseer.py

cmd_tests='Test(PackageStatus|SubmitReadyImpactGate|PackageLint.*(PoC|SubmitReady|TargetFlag|Zip)|DoctorYield|RuntimeGitStatus|YieldNext|GeneratedFeedback|DoctorGeneratedFeedbackCommandHealth|LiveYieldProducersEmitRunnableFeedbackActions|GeneratedYieldPlanFetchesObeyHunterContractBound|PackageQuarantineRepair)'
learning_tests='Test(SentPackageEscalation|SuppressedFindingPackageEscalation|NeedsAuditDispositionNeverOverridesRealPackageStatus|ConvertedRepeatImpactGate|SipDependentHoldGate|SandboxLeakImpactProof|ReadbackOracleHold|RecordFeedbackRejectsDuplicate|FeedbackIssueSummaryFilteredDedupesPackageLintByPackage)'

run_go_test ./cmd/appleworm-mem -run "$cmd_tests" -count=1
run_go_test ./internal/huntstrategy/learning -run "$learning_tests" -count=1

echo "PASS scripts/test-control-plane-glue.sh"
