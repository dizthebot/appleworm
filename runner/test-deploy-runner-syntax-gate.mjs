import assert from "node:assert/strict";
import fs from "node:fs";

const deploySource = fs.readFileSync(new URL("../scripts/deploy-m2.sh", import.meta.url), "utf8");

assert.match(
  deploySource,
  /git ls-files -z -- 'runner\/\*\.mjs' 'runner\/\*\.js'/,
  "deploy must enumerate every tracked runner JavaScript module",
);

assert.match(
  deploySource,
  /while IFS= read -r -d '' runner_source; do[\s\S]*?node --check "\$runner_source"[\s\S]*?done\s*<\s*<\(git ls-files -z -- 'runner\/\*\.mjs' 'runner\/\*\.js'\)/,
  "deploy must syntax-check each enumerated runner JavaScript module, including pipeline-metrics.mjs",
);

assert.match(
  deploySource,
  /APPLEWORM_DEPLOY_VERIFY_MODE:-auto/,
  "deploy must expose auto|full|focused verify mode for latency control",
);

assert.match(
  deploySource,
  /deploy_prefers_focused_verify\(\) \{[\s\S]*\[\[ "\$DRAIN_DEPLOY" == "1" \]\] \|\| ! deploy_restart_enabled[\s\S]*if deploy_prefers_focused_verify; then\s+DEPLOY_VERIFY_MODE="focused"\s+else\s+DEPLOY_VERIFY_MODE="full"/,
  "active-runtime and no-restart deploys must default to focused verification instead of the full harness wall clock",
);

assert.match(
  deploySource,
  /for attempt in \$\(seq 1 "\$DEPLOY_SELF_AUDIT_RETRIES"\)/,
  "self-audit retry count must be configurable instead of hardcoded six-attempt latency",
);

assert.match(
  deploySource,
  /DEPLOY_HEALTH_RETRY_SLEEP="\$\{APPLEWORM_DEPLOY_HEALTH_RETRY_SLEEP:-\}"/,
  "deploy health retry sleep must be mode-derived when the operator did not override it",
);

assert.match(
  deploySource,
  /if \[\[ "\$DEPLOY_VERIFY_MODE" == "full" \]\]; then DEPLOY_HEALTH_RETRY_SLEEP=15; else DEPLOY_HEALTH_RETRY_SLEEP=5; fi/,
  "focused deploys must default to shorter health retry sleeps",
);
assert.match(
  deploySource,
  /if \[\[ "\$DEPLOY_VERIFY_MODE" == "full" \]\]; then DEPLOY_SELF_AUDIT_RETRIES=6; else DEPLOY_SELF_AUDIT_RETRIES=2; fi/,
  "focused self-audit must retry once after a concurrent audit releases the lock",
);
assert.match(
  deploySource,
  /if \[\[ "\$DEPLOY_VERIFY_MODE" == "full" \]\]; then DEPLOY_DOCTOR_LOCK_WAIT_SECS=180; else DEPLOY_DOCTOR_LOCK_WAIT_SECS=600; fi/,
  "focused deploy must wait through one bounded live self-audit before retrying",
);

assert.match(
  deploySource,
  /APPLEWORM_DEPLOY_DOCTOR_LOCK_WAIT_SECS:-/,
  "deploy must expose a bounded doctor-lock wait budget",
);

assert.match(
  deploySource,
  /doctor_lock_pid_from_log\(\)[\s\S]*wait_for_doctor_lock_release\(\)[\s\S]*ps -p "\$pid"/,
  "doctor lock contention must wait on the actual lock holder instead of blind retry sleeps",
);

assert.match(
  deploySource,
  /should_stage_campaign_during_health_gate\(\) \{[\s\S]*\[\[ "\$DEPLOY_VERIFY_MODE" == "full" \]\][\s\S]*\}/,
  "focused health gates must skip campaign staging unless explicitly running full verification",
);

assert.match(
  deploySource,
  /relay_runtime_source_improvements "\$phase" \|\| return "\$\?"[\s\S]*last_self_audit_signature="\$\(self_audit_blocker_signature \|\| true\)"[\s\S]*for attempt in \$\(seq 1 "\$DEPLOY_SELF_AUDIT_RETRIES"\)/,
  "source relay must run once before self-audit retries and seed blocker signature from existing summary",
);
assert.match(
  deploySource,
  /wait_for_self_audit_lock_release\(\)[\s\S]*fcntl\.flock\(fh, fcntl\.LOCK_EX \| fcntl\.LOCK_NB\)[\s\S]*self-audit lock busy[\s\S]*wait_for_self_audit_lock_release \|\| break/,
  "deploy self-audit lock contention must wait on the real lock instead of blind retry sleeps",
);
assert.match(
  deploySource,
  /self_audit_blocker_signature\(\)[\s\S]*data\/self_audit_summary\.json[\s\S]*"findings": sorted\(findings[\s\S]*last_self_audit_signature[\s\S]*self_audit_signature="\$\(self_audit_blocker_signature \|\| true\)"[\s\S]*self-audit blockers unchanged/,
  "deploy self-audit retries must stop when typed blocker signature is unchanged",
);

assert.match(
  deploySource,
  /APPLEWORM_JACKALOPE_AUTOFIX=0[\s\S]*python3 scripts\/self_audit\.py --deploy-gate/,
  "deploy self-audit must observe health without running slow campaign autofix work",
);

assert.match(
  deploySource,
  /git update-ref HEAD "\$HEAD_HASH"[\s\S]*source_pathspec=\([\s\S]*git reset --mixed --quiet "\$HEAD_HASH" -- "\$\{source_pathspec\[@\]\}"/,
  "scoped source reset must still move runtime HEAD so binary/source parity is not stale",
);

assert.match(
  deploySource,
  /refresh_maintenance_restart_marker\nstop_overseer_launchd_for_deploy_tests "pre-test"[\s\S]*run_go_verify[\s\S]*recover_overseer_launchd "pre-verify"/,
  "deploy must quiesce the source-mutating overseer around source verification even in no-restart mode",
);
assert.match(
  deploySource,
  /focused_go_verify_needed\(\)[\s\S]*git diff --quiet "\$previous_head" HEAD -- ':\(glob\)\*\*\/\*\.go' go\.mod go\.sum[\s\S]*focused Go tests skipped/,
  "focused deploy must skip expensive Go tests when no Go package inputs changed",
);

assert.match(
  deploySource,
  /run_deploy_harness\(\)[\s\S]*should_run_harness "\$harness" \|\| return 0[\s\S]*done\s*<\s*<\(git ls-files -z -- 'runner\/test-\*\.mjs'/,
  "focused deploy mode must filter inside the discovered harness runner without reintroducing hand-enumerated direct calls",
);

assert.match(
  deploySource,
  /APPLEWORM_DEPLOY_HARNESS_DEADLINE_SECONDS:-180/,
  "deploy must expose a finite per-harness deadline",
);
assert.match(
  deploySource,
  /run_deploy_harness\(\)[\s\S]*bounded-command\.sh" --deadline "\$DEPLOY_HARNESS_DEADLINE_SECONDS" -- "\$harness_interp" "\$harness"/,
  "every discovered deploy harness must run through descendant-aware bounded-command cleanup",
);

assert.match(
  deploySource,
  /scripts\/test-control-plane-glue\.sh/,
  "focused deploy mode must always run the cross-seam control-plane glue bundle",
);

assert.match(
  deploySource,
  /previous_deploy_head=.*git rev-parse --verify HEAD[\s\S]*deploy_previous_head\(\)[\s\S]*run_changed_deploy_harnesses\(\)[\s\S]*seen_deploy_harnesses\[\$harness\]=1[\s\S]*run_deploy_harness "\$harness" 1[\s\S]*git diff --name-only -z "\$previous_head" HEAD -- 'runner\/test-\*\.mjs'/,
  "deploy must run changed harnesses first with focused filtering bypassed and suppress duplicate full-suite execution",
);

assert.doesNotMatch(
  deploySource,
  /node --check runner\/(?:hunt-(?:orchestrator|claude)|overseer|status-digest)\.mjs/,
  "deploy must not rely on a hand-picked runner syntax allowlist",
);

assert.match(
  deploySource,
  /refresh_maintenance_restart_marker\s+stop_overseer_launchd_for_deploy_tests "pre-test"\s+# `\.\/\.\.\.` walks generated repro\/evidence directories/,
  "deploy must refresh the maintenance marker immediately before stopping the overseer for verification, including no-restart verification",
);

assert.match(
  deploySource,
  /project_agentd_status_projection\(\)[\s\S]*appleworm-mem hunt-log project -name agent_status -log data\/hunt_events\.jsonl -out data\/agent_status\.json -lock-timeout 20s -reuse-existing-max-age 2m/,
  "deploy must materialize live agent_status projection for the readonly agentd UI with bounded lock-contention fallback",
);

assert.match(
  deploySource,
  /project_agentd_status_projection "\$phase"[\s\S]*deploy-m2: \$\{phase\}: self-audit deploy gate/,
  "deploy must validate the agentd UI status projection before self-audit",
);

assert.match(
  deploySource,
  /scripts\/runtime-state-preflight\.sh --root "\$ROOT"/,
  "required runtime state must pass a fail-closed preflight before deploy service mutation",
);
assert.ok(
  deploySource.indexOf('scripts/runtime-state-preflight.sh --root "$ROOT"') < deploySource.indexOf('stop_overseer_launchd_for_deploy_tests "pre-test"'),
  "runtime-state preflight must run before the deploy stops or reloads services",
);

assert.match(
  deploySource,
  /DEPLOY_ARG_UNSET="__APPLEWORM_DEPLOY_ARG_UNSET__"[\s\S]*deploy_arg_or_unset\(\)[\s\S]*"\$\(deploy_arg_or_unset "\$DEPLOY_DOCTOR_RETRIES"\)"[\s\S]*DEPLOY_ARG_UNSET="\$\{12:-__APPLEWORM_DEPLOY_ARG_UNSET__\}"[\s\S]*\[\[ "\$DEPLOY_SELF_AUDIT_RETRIES" == "\$DEPLOY_ARG_UNSET" \]\] && DEPLOY_SELF_AUDIT_RETRIES=""/,
  "remote verify must preserve unset optional deploy knobs without positional shifting",
);

console.log("deploy runner syntax gate tests passed");

// Interpreter guard regression (feedback lead overseer-deploy-bash-array).
// deploy-m2.sh uses zsh-only expansions that bash rejects at runtime with "bad
// substitution"; `bash -n` does not catch them, so the only durable gate is a guard that
// re-execs under the declared interpreter no matter which shell invoked the script.
const guardMatch = deploySource.match(
  /# Interpreter guard\.[\s\S]*?\n(if \[ -z "\$\{ZSH_VERSION:-\}" \]; then[\s\S]*?\nfi\n)/,
);
assert.ok(guardMatch, "deploy must carry an interpreter guard before set -euo pipefail");
assert.ok(
  deploySource.indexOf(guardMatch[0]) < deploySource.indexOf("set -euo pipefail"),
  "interpreter guard must run before set -euo pipefail",
);

const { spawnSync } = await import("node:child_process");
const os = await import("node:os");
const path = await import("node:path");

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-deploy-guard-"));
// The probe body is the exact zsh-only expansion shape used by
// remote_interrupt_active_hunter_children; it is a runtime error under bash.
const zshOnlyBody = 'set -euo pipefail\np="a\nb"\nzarr=("${(@f)p}")\nprintf %s "GUARD_OK:${#zarr}"\n';
const guarded = path.join(scratch, "guarded.sh");
const unguarded = path.join(scratch, "unguarded.sh");
fs.writeFileSync(guarded, `${guardMatch[1]}\n${zshOnlyBody}`);
fs.writeFileSync(unguarded, zshOnlyBody);

const run = (shell, script) => {
  const res = spawnSync(shell, [script], { encoding: "utf8" });
  return { rc: res.status ?? 1, out: `${res.stdout ?? ""}${res.stderr ?? ""}` };
};

// Positive: every plausible invocation shell reaches the zsh-only code path.
for (const shell of ["/bin/zsh", "/bin/bash", "/bin/sh"]) {
  const res = run(shell, guarded);
  assert.equal(res.rc, 0, `guarded script must succeed under ${shell}: ${res.out}`);
  assert.match(res.out, /GUARD_OK:2/, `guarded script must evaluate the zsh-only expansion under ${shell}: ${res.out}`);
}

// A parent deploy may itself have re-execed from bash. Its loop sentinel must not
// poison nested guard checks once the parent is successfully running under zsh.
const inheritedSentinel = spawnSync("/bin/bash", [guarded], {
  encoding: "utf8",
  env: { ...process.env, APPLEWORM_DEPLOY_INTERPRETER_REEXEC: "1" },
});
assert.equal(
  inheritedSentinel.status,
  0,
  `guarded script must ignore an inherited re-exec sentinel: ${inheritedSentinel.stdout ?? ""}${inheritedSentinel.stderr ?? ""}`,
);

// Opposite edge: the guard must not re-exec when already running under zsh.
const alreadyZsh = run("/bin/zsh", guarded);
assert.doesNotMatch(alreadyZsh.out, /requires zsh/, "guard must be inert under zsh");

// Must-still-fail: without the guard, bash still breaks on the same expansion, proving the
// probe is a real reproduction of the invalid-command failure rather than a tautology.
const bare = run("/bin/bash", unguarded);
assert.notEqual(bare.rc, 0, `unguarded probe must fail under bash: ${bare.out}`);
assert.doesNotMatch(bare.out, /GUARD_OK:2/, "unguarded zsh-only expansion must not evaluate under bash");
assert.match(bare.out, /bad substitution/, "unguarded probe must reproduce the bad-substitution failure");

fs.rmSync(scratch, { recursive: true, force: true });

console.log("deploy interpreter guard tests passed");
