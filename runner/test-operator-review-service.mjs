#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const script = fs.readFileSync(path.join(root, "scripts", "run-operator-review.sh"), "utf8");
const plist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.operator-review.plist"), "utf8");
const install = fs.readFileSync(path.join(root, "scripts", "install-launchd.sh"), "utf8");
const deploy = fs.readFileSync(path.join(root, "scripts", "deploy-launchd.sh"), "utf8");
const deployM2 = fs.readFileSync(path.join(root, "scripts", "deploy-m2.sh"), "utf8");

function shellArrayBody(source, name) {
  const match = source.match(new RegExp(`${name}=\\(\\n([\\s\\S]*?)\\n\\)`));
  assert.ok(match, `${name} array missing`);
  return match[1];
}

function shellArrayItems(body) {
  return [...body.matchAll(/"([^"]+\.plist)"/g)].map((match) => match[1]).sort();
}

function assertTartBaseRefreshReloadGuard() {
  const helperMatch = deploy.match(/\ntart_base_refresh_active\(\) \{[\s\S]*?\n\}\n\nbootstrap_local\(\) \{[\s\S]*?\n\}\n\n/);
  assert.ok(helperMatch, "deploy-launchd reload helper block missing");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-deploy-launchd-guard-"));
  const bin = path.join(tmp, "bin");
  fs.mkdirSync(bin);
  const calls = path.join(tmp, "calls");
  const loaded = path.join(tmp, "loaded");
  fs.writeFileSync(
    path.join(bin, "ps"),
    `#!/bin/sh\nif [ "\${APPLEWORM_TEST_PS_ACTIVE:-0}" = "1" ]; then\n  printf '%s\\n' '/bin/bash /Users/example/appleworm/scripts/tart-base-refresh.sh --force'\nelse\n  printf '%s\\n' '/bin/zsh /Users/example/appleworm/scripts/run-overseer.sh'\nfi\n`,
  );
  fs.writeFileSync(
    path.join(bin, "sudo"),
    `#!/bin/sh\nprintf 'sudo' >> "$APPLEWORM_TEST_CALLS"\nfor arg in "$@"; do printf ' %s' "$arg" >> "$APPLEWORM_TEST_CALLS"; done\nprintf '\\n' >> "$APPLEWORM_TEST_CALLS"\nif [ "$1" = launchctl ]; then\n  case "$2" in\n    bootout) rm -f "$APPLEWORM_TEST_LOADED"; exit 0 ;;\n    print) test -f "$APPLEWORM_TEST_LOADED"; exit $? ;;\n    bootstrap|load) : > "$APPLEWORM_TEST_LOADED"; exit 0 ;;\n  esac\nfi\nexit 0\n`,
  );
  fs.chmodSync(path.join(bin, "ps"), 0o755);
  fs.chmodSync(path.join(bin, "sudo"), 0o755);
  const harness = path.join(tmp, "harness.zsh");
  fs.writeFileSync(
    harness,
    `#!/bin/zsh\nset -euo pipefail\n${helperMatch[0]}\nbootout_local system com.appleworm.tart-base-refresh com.appleworm.overseer\nbootstrap_local system /Library/LaunchDaemons/com.appleworm.tart-base-refresh.plist /Library/LaunchDaemons/com.appleworm.overseer.plist\n`,
  );
  const run = (active, extraEnv = {}) => {
    fs.writeFileSync(calls, "");
    fs.writeFileSync(loaded, "");
    execFileSync("/bin/zsh", [harness], {
      env: { ...process.env, ...extraEnv, APPLEWORM_TEST_PS_ACTIVE: active ? "1" : "0", APPLEWORM_TEST_CALLS: calls, APPLEWORM_TEST_LOADED: loaded, PATH: `${bin}:/usr/bin:/bin:/usr/sbin:/sbin` },
      encoding: "utf8",
    });
    return fs.readFileSync(calls, "utf8");
  };
  const activeCalls = run(true);
  assert.doesNotMatch(activeCalls, /tart-base-refresh/, "active Tart base refresh must not be booted out or bootstrapped by deploy-launchd");
  assert.match(activeCalls, /system\/com\.appleworm\.overseer/, "active Tart guard must not suppress neighboring daemon reloads");
  assert.match(activeCalls, /com\.appleworm\.overseer\.plist/, "active Tart guard must not suppress neighboring daemon bootstraps");
  const inactiveCalls = run(false);
  assert.match(inactiveCalls, /system\/com\.appleworm\.tart-base-refresh/, "inactive Tart base refresh daemon should still be booted out normally");
  assert.match(inactiveCalls, /com\.appleworm\.tart-base-refresh\.plist/, "inactive Tart base refresh daemon should still be bootstrapped normally");
  const selfHostOverseerCalls = run(false, { APPLEWORM_DEPLOY_LAUNCHD_SKIP_OVERSEER: "1" });
  assert.doesNotMatch(selfHostOverseerCalls, /system\/com\.appleworm\.overseer/, "self-host overseer deploy must not boot out its own LaunchDaemon");
  assert.doesNotMatch(selfHostOverseerCalls, /com\.appleworm\.overseer\.plist/, "self-host overseer deploy must not bootstrap its own LaunchDaemon from the parent process tree");
  assert.match(selfHostOverseerCalls, /com\.appleworm\.tart-base-refresh/, "self-host overseer guard must not suppress neighboring daemon reloads");
}

function assertDoctorLockRetryHarness() {
  const sectionMatch = script.match(/(\nsection\(\) \{[\s\S]*?\n\})\n\ncapture\(\) \{/);
  assert.ok(sectionMatch, "operator review section helper missing");
  const helperMatch = script.match(/(\ncapture_doctor_with_lock_retry\(\) \{[\s\S]*?\n\})\n\nrecent_log_max_age_sec\(\) \{/);
  assert.ok(helperMatch, "operator review doctor lock retry helper missing");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-operator-review-doctor-retry-"));
  const binDir = path.join(tmp, "bin");
  fs.mkdirSync(binDir);
  fs.writeFileSync(
    path.join(binDir, "appleworm-mem"),
    `#!/bin/sh\ncase "\${1:-}" in\n  doctor)\n    count_file="$PWD/doctor-count"\n    count="$(cat "$count_file" 2>/dev/null || printf 0)"\n    count=$((count + 1))\n    printf '%s\\n' "$count" > "$count_file"\n    if [ "\${2:-}" = "-wait-lock" ]; then\n      printf '%s\\n' 'doctor: healthy'\n      exit 0\n    fi\n    printf '%s\\n' '[SKIP] doctor lock held by process 12345; skipping overlapping run'\n    exit 75\n    ;;\nesac\nexit 64\n`,
  );
  fs.chmodSync(path.join(binDir, "appleworm-mem"), 0o755);
  const snapshot = path.join(tmp, "snapshot.txt");
  const harness = path.join(tmp, "harness.zsh");
  fs.writeFileSync(
    harness,
    `#!/bin/zsh\nset -euo pipefail\nROOT=${JSON.stringify(tmp)}\nSNAPSHOT_FILE=${JSON.stringify(snapshot)}\ncd "$ROOT"\n${sectionMatch[1]}\n${helperMatch[1]}\ncapture_doctor_with_lock_retry\n`,
  );
  execFileSync("/bin/zsh", [harness], {
    env: {
      ...process.env,
      APPLEWORM_OPERATOR_REVIEW_DOCTOR_LOCK_WAIT_SEC: "3",
      APPLEWORM_OPERATOR_REVIEW_DOCTOR_LOCK_RETRY_INTERVAL_SEC: "1",
      PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
    },
    encoding: "utf8",
  });
  const count = fs.readFileSync(path.join(tmp, "doctor-count"), "utf8").trim();
  const body = fs.readFileSync(snapshot, "utf8");
  assert.equal(count, "1", "doctor retry helper should delegate lock waiting to one appleworm-mem invocation");
  assert.match(body, /\$ \.\/bin\/appleworm-mem doctor -wait-lock 3/, "doctor retry helper should pass the bounded wait-lock budget");
  assert.match(body, /doctor: healthy/, "doctor retry helper should preserve final doctor output");
  assert.match(body, /\[exit=0\]/, "doctor retry helper should record the final doctor exit code");
}

function assertOperatorReviewWaitsForDeployGate() {
  const helperMatch = script.match(/(\nactive_overseer_pass\(\) \{[\s\S]*?\n\})\n\nwait_for_overseer_quiet\(\) \{/);
  assert.ok(helperMatch, "operator review active-overseer helper missing");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-operator-review-active-overseer-"));
  const binDir = path.join(tmp, "bin");
  fs.mkdirSync(binDir);
  fs.writeFileSync(
    path.join(binDir, "ps"),
    `#!/bin/sh\nprintf '%s\\n' "$APPLEWORM_TEST_PS_OUTPUT"\n`,
  );
  fs.chmodSync(path.join(binDir, "ps"), 0o755);
  const harness = path.join(tmp, "harness.zsh");
  fs.writeFileSync(
    harness,
    `#!/bin/zsh\nset -euo pipefail\nROOT=${JSON.stringify(tmp)}\n${helperMatch[1]}\nactive_overseer_pass\n`,
  );
  fs.mkdirSync(path.join(tmp, "data"));
  fs.writeFileSync(path.join(tmp, "data", "APPLEWORM_MAINTENANCE_RESTART"), "");
  const output = execFileSync("/bin/zsh", [harness], {
    env: {
      ...process.env,
      APPLEWORM_TEST_PS_OUTPUT: "",
      PATH: `${binDir}:/usr/bin:/bin:/usr/sbin:/sbin`,
    },
    encoding: "utf8",
  });
  assert.match(output, /maintenance-restart/, "operator review must wait on a fresh typed maintenance marker");
  const marker = path.join(tmp, "data", "APPLEWORM_MAINTENANCE_RESTART");
  fs.utimesSync(marker, new Date(Date.now() - 3600_000), new Date(Date.now() - 3600_000));
  const check = (psOutput) => spawnSync("/bin/zsh", [harness], {
    env: { ...process.env, APPLEWORM_TEST_PS_OUTPUT: psOutput, PATH: `${binDir}:/usr/bin:/bin:/usr/sbin:/sbin` },
    encoding: "utf8",
  });
  const promptOnly = check('2896 node runner/hunt-codex.mjs --prompt "appleworm-mem doctor; runner/overseer.mjs; scripts/self_audit.py --deploy-gate"');
  assert.equal(promptOnly.status, 1, "prompt text in a hunter argv must not impersonate an overseer or deploy gate");
  assert.equal(promptOnly.stdout, "", "inactive process must not print prompt content");
  fs.rmSync(marker);
  const overseer = check("55209 node /Users/example/appleworm/runner/overseer.mjs");
  assert.equal(overseer.status, 0, "real overseer argv must keep the quiet gate active");
  assert.doesNotMatch(overseer.stdout, /55209|node|overseer\.mjs/, "liveness must not echo process command lines");
}

function assertProviderAdmission() {
  const block = script.match(/(# Admit a provider[\s\S]*?)\nif \[\[ "\$PROVIDER" == "codex" \]\]; then/);
  assert.ok(block, "provider admission block missing");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-review-provider-"));
  const capDir = path.join(tmp, "data", "learning");
  fs.mkdirSync(capDir, { recursive: true });
  const codex = path.join(tmp, "codex");
  fs.writeFileSync(codex, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const harness = path.join(tmp, "select.zsh");
  fs.writeFileSync(harness, `#!/bin/zsh\nset -euo pipefail\nPATH=${JSON.stringify(`${tmp}:/usr/bin:/bin:/usr/sbin:/sbin`)}\nexport PATH\nROOT=${JSON.stringify(tmp)}\nwrite_state() { print -r -- "$1:$3"; }\n${block[1]}\nprint -r -- "selected:$PROVIDER"\n`);
  const run = (env = {}) => spawnSync("/bin/zsh", [harness], {
    env: { ...process.env, HOME: tmp, PATH: `${tmp}:${process.env.PATH}`, APPLEWORM_CODEX_BIN: codex, CLAUDE_CODE_OAUTH_TOKEN: "", APPLEWORM_K3_API_KEY: "", MOONSHOT_API_KEY: "", KIMI_API_KEY: "", APPLEWORM_OPERATOR_REVIEW_PROVIDER: "auto", ...env },
    encoding: "utf8",
  });
  const cap = path.join(capDir, "codex_cap_state.json");
  const k3State = path.join(capDir, "k3_provider_state.json");
  const fakeNode = path.join(tmp, "node");
  fs.writeFileSync(
    fakeNode,
    `#!/bin/sh
case " $* " in
  *"probeVeniceHealth"*) [ "\${APPLEWORM_TEST_VENICE_AVAILABLE:-0}" = "1" ] ;;
  *) [ "\${APPLEWORM_TEST_K3_PROBE_OK:-0}" = "1" ] ;;
esac
`,
    { mode: 0o755 },
  );
  const veniceDefault = run({ APPLEWORM_TEST_VENICE_AVAILABLE: "1", APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(veniceDefault.status, 0);
  assert.match(veniceDefault.stdout, /selected:venice/, "auto routing should prefer the official Venice provider when configured");
  fs.writeFileSync(cap, JSON.stringify({ cappedUntil: Date.now() + 3600_000 }));
  const none = run({ APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(none.status, 0);
  assert.match(none.stdout, /skipped:provider-unavailable:auto/);
  assert.doesNotMatch(none.stdout, /selected:/);
  const k3Sole = run({ APPLEWORM_K3_API_KEY: "test-key", APPLEWORM_TEST_K3_PROBE_OK: "1", APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(k3Sole.status, 0);
  assert.match(k3Sole.stdout, /skipped:provider-contention/);
  const explicit = run({ APPLEWORM_OPERATOR_REVIEW_PROVIDER: "codex", APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(explicit.status, 0);
  assert.match(explicit.stdout, /skipped:provider-unavailable:codex/);
  fs.writeFileSync(cap, JSON.stringify({ cappedUntil: Date.now() - 1000 }));
  const codexSole = run({ APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(codexSole.status, 0);
  assert.match(codexSole.stdout, /skipped:provider-contention/);
  fs.writeFileSync(k3State, JSON.stringify({ failureKind: "quota-exhausted", retryAfterMs: Date.now() + 3600_000 }));
  const k3Quota = run({ APPLEWORM_K3_API_KEY: "test-key", APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(k3Quota.status, 0);
  assert.match(k3Quota.stdout, /skipped:provider-contention/);
  fs.writeFileSync(k3State, JSON.stringify({ failureKind: "quota-exhausted", retryAfterMs: Date.now() - 1000 }));
  const unprobedK3 = run({ APPLEWORM_K3_API_KEY: "test-key", APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(unprobedK3.status, 0);
  assert.match(unprobedK3.stdout, /skipped:provider-contention/);
  const twoHealthy = run({ APPLEWORM_K3_API_KEY: "test-key", APPLEWORM_TEST_K3_PROBE_OK: "1", APPLEWORM_CLAUDE_BIN: path.join(tmp, "missing-claude") });
  assert.equal(twoHealthy.status, 0);
  assert.match(twoHealthy.stdout, /selected:codex/);
  // Claude admission uses SDK credentials, not a CLI executable. Keep real
  // parent credentials out of negative cases and inject only this fake token.
  const claudeAlternate = run({ CLAUDE_CODE_OAUTH_TOKEN: "test-oauth-token" });
  assert.equal(claudeAlternate.status, 0);
  assert.match(claudeAlternate.stdout, /selected:codex/);
  const claudeCap = path.join(capDir, "claude_cap_state.json");
  fs.writeFileSync(claudeCap, JSON.stringify({ cappedUntil: Date.now() + 3600_000 }));
  const claudeCapped = run({ CLAUDE_CODE_OAUTH_TOKEN: "test-oauth-token" });
  assert.equal(claudeCapped.status, 0);
  assert.match(claudeCapped.stdout, /skipped:provider-contention/);

}

function assertVeniceOperatorReviewLaunch() {
  const helper = script.match(/(\nrun_venice_operator_review\(\) \{[\s\S]*?\n\})\n\nselect_codex_route\(\) \{/);
  assert.ok(helper, "operator review Venice launch helper missing");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-review-venice-launch-"));
  const fakeNode = path.join(tmp, "node");
  fs.writeFileSync(
    fakeNode,
    `#!/bin/sh
printf '%s\n' "$APPLEWORM_OPERATOR_REVIEW_CWD" > "$APPLEWORM_TEST_CWD_FILE"
printf '%s\n' "$APPLEWORM_OPERATOR_REVIEW_LAST_MESSAGE" > "$APPLEWORM_TEST_LAST_MESSAGE_FILE"
printf '%s\n' "$APPLEWORM_VENICE_API_KEY" > "$APPLEWORM_TEST_KEY_FILE"
printf '%s\n' "$*" > "$APPLEWORM_TEST_ARGV_FILE"
cat > "$APPLEWORM_TEST_PROMPT_FILE"
printf '%s\n' 'venice transcript'
`,
    { mode: 0o755 },
  );
  const prompt = path.join(tmp, "prompt.txt");
  const lastMessage = path.join(tmp, "last-message.txt");
  fs.writeFileSync(prompt, "operator review prompt\n");
  const harness = path.join(tmp, "harness.zsh");
  fs.writeFileSync(
    harness,
    `#!/bin/zsh
set -euo pipefail
PATH=${JSON.stringify(`${tmp}:/usr/bin:/bin:/usr/sbin:/sbin`)}
export PATH
ROOT=${JSON.stringify(tmp)}
LAST_MESSAGE_FILE=${JSON.stringify(lastMessage)}
${helper[1]}
run_venice_operator_review < ${JSON.stringify(prompt)}
`,
  );
  const result = spawnSync("/bin/zsh", [harness], {
    env: {
      ...process.env,
      PATH: `${tmp}:/usr/bin:/bin:/usr/sbin:/sbin`,
      APPLEWORM_VENICE_API_KEY: "venice-test-key",
      APPLEWORM_TEST_CWD_FILE: path.join(tmp, "cwd"),
      APPLEWORM_TEST_LAST_MESSAGE_FILE: path.join(tmp, "last-message-path"),
      APPLEWORM_TEST_KEY_FILE: path.join(tmp, "key"),
      APPLEWORM_TEST_ARGV_FILE: path.join(tmp, "argv"),
      APPLEWORM_TEST_PROMPT_FILE: path.join(tmp, "prompt-captured"),
    },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fs.readFileSync(path.join(tmp, "cwd"), "utf8").trim(), tmp);
  assert.equal(fs.readFileSync(path.join(tmp, "last-message-path"), "utf8").trim(), lastMessage);
  assert.equal(fs.readFileSync(path.join(tmp, "key"), "utf8").trim(), "venice-test-key");
  assert.equal(fs.readFileSync(path.join(tmp, "prompt-captured"), "utf8"), "operator review prompt\n");
  const argv = fs.readFileSync(path.join(tmp, "argv"), "utf8");
  assert.match(argv, /runVeniceAgent/, "Venice launch must use the official agent adapter");
  assert.match(argv, /veniceProfileForRole\(\"operator-review\"\)/, "Venice launch must use the shared operator-review model profile");
}

function assertCodexRouteAdmission() {
  const helper = script.match(/(\nselect_codex_route\(\) \{[\s\S]*?\n\})\n\n/);
  assert.ok(helper, "operator review must resolve a supported Codex model before launch");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-review-model-"));
  const fakeCodex = path.join(tmp, "codex");
  fs.writeFileSync(fakeCodex, '#!/bin/sh\ncase " $* " in *" --model gpt-5.5 "*) echo "model not supported using Codex" >&2; exit 1;; esac\nexit 0\n', { mode: 0o755 });
  const harness = path.join(tmp, "route.zsh");
  fs.writeFileSync(harness, `#!/bin/zsh\nset -euo pipefail\nROOT=${JSON.stringify(root)}\nCODEX_BIN=${JSON.stringify(fakeCodex)}\n${helper[1]}\nselect_codex_route\nprint -r -- "$CODEX_ROUTE_MODEL|$CODEX_ROUTE_EFFORT"\n`);
  const result = spawnSync("/bin/zsh", [harness], {
    env: { ...process.env, APPLEWORM_CODEX_BIN: fakeCodex, APPLEWORM_CODEX_MODEL: "gpt-6-sol", APPLEWORM_CODEX_MODEL_DISCOVERY: "0", APPLEWORM_OPERATOR_REVIEW_CODEX_MODEL: "", APPLEWORM_OPERATOR_REVIEW_CODEX_REASONING_EFFORT: "" },
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /gpt-6-sol\|/);
  const rejectedOverride = spawnSync("/bin/zsh", [harness], {
    env: { ...process.env, APPLEWORM_CODEX_BIN: fakeCodex, APPLEWORM_CODEX_MODEL: "", APPLEWORM_CODEX_MODEL_DISCOVERY: "0", APPLEWORM_OPERATOR_REVIEW_CODEX_MODEL: "gpt-5.5", APPLEWORM_OPERATOR_REVIEW_CODEX_REASONING_EFFORT: "" },
    encoding: "utf8",
  });
  assert.equal(rejectedOverride.status, 0, rejectedOverride.stderr);
  assert.doesNotMatch(rejectedOverride.stdout, /gpt-5\.5\|/, "rejected account model cannot reach the operator review launch");
  assert.match(rejectedOverride.stdout, /gpt-5\.6-sol\|/, "a rejected override must fall through to the probed fallback");
  assert.match(script, /codex_args\+=\("--model" "\$CODEX_ROUTE_MODEL"\)/, "launch must pass the resolved model explicitly");
  assert.doesNotMatch(script, /if \[\[ -n "\$\{APPLEWORM_OPERATOR_REVIEW_CODEX_MODEL:-\}" \]\]; then\n\s*codex_args\+=\("--model"/, "unchecked override must not bypass model admission");
}

const agentFiles = shellArrayBody(deploy, "AGENT_FILES");
const daemonFiles = shellArrayBody(deploy, "DAEMON_FILES");
const installFiles = shellArrayItems(shellArrayBody(install, "FILES"));
const deployFiles = shellArrayItems(`${agentFiles}\n${daemonFiles}`);
const trackedLaunchdPlists = fs
  .readdirSync(path.join(root, "scripts"))
  .filter((name) => /^com\.appleworm\..*\.plist$/.test(name))
  .sort();
const localSystemBootout = deploy.match(/bootout_local system ([\s\S]*?)\n  bootout_local gui/);
const localSystemBootstrap = deploy.match(/bootstrap_local system \\\n([\s\S]*?)\n  bootstrap_local gui/);
const localGuiBootout = deploy.match(/bootout_local gui\/"\$UID_STR" ([\s\S]*?)\n  bootstrap_local system/);
const localGuiBootstrap = deploy.match(/bootstrap_local gui\/"\$UID_STR" \\\n([\s\S]*?)\nfi/);
assert.ok(localSystemBootout, "local system bootout block missing");
assert.ok(localSystemBootstrap, "local system bootstrap block missing");
assert.ok(localGuiBootout, "local GUI bootout block missing");
assert.ok(localGuiBootstrap, "local GUI bootstrap block missing");
assert.doesNotMatch(install, /^#!\/bin\/zsh\s+-l\b/m, "install-launchd must not source login profiles before rendering launchd plists");
assert.doesNotMatch(deploy, /^#!\/bin\/zsh\s+-l\b/m, "deploy-launchd must not source login profiles before installing launchd plists");

assert.match(script, /logs\/operator-review\.lock/, "operator review must be lock-protected");
assert.doesNotMatch(script, /local status=/, "zsh reserves $status; state variable must not use that name");
assert.match(script, /data\/operator_review\/latest\.json/, "operator review must publish a latest state file");
assert.match(script, /APPLEWORM_OVERSEER_SOURCE_LEASE/, "operator review source edits need the same blast-radius source lease");
assert.match(script, /--ask-for-approval never\s+exec/s, "Codex approval policy must be passed before exec for current CLI");
assert.match(script, /This is NOT the APPLEWORM overseer/, "operator review prompt must distinguish itself from overseer telemetry");
assert.match(script, /runner\/hunter-contracts\.mjs/, "operator review prompt must load shared hunter contracts");
assert.match(script, /LOOP_ENGINEERING_CONTRACT/, "operator review prompt must apply the shared loop-engineering contract");
assert.match(script, /AGENTIC_REVIEW_LANE_CONTRACT/, "operator review prompt must apply the shared review-lane contract before host-mutating maintenance");
assert.match(script, /Do not just record blockers for fixable source/, "operator review must fix internal blockers instead of only recording them");
assert.match(script, /research-intel verify/, "operator review must verify durable research intel");
assert.match(script, /doctor/, "operator review must run doctor");
assert.match(script, /yield-plan next -n 20 -json -autonomous/, "operator review queue snapshot must use the autonomous hunter queue with the shared bounded fetch limit");
assert.doesNotMatch(script, /yield-plan next -n 80\b/, "operator review queue snapshot must not exceed the shared yield-plan fetch bound");
assert.doesNotMatch(script, /tail -120 logs\/hunt\.log/, "operator review must tail the live hunter log path, not a stale logs/hunt.log path");
assert.match(script, /capture_recent_log_file "hunt\.log" 120/, "operator review must include the live hunter log in its recent-log snapshot");
assert.match(script, /APPLEWORM_OPERATOR_REVIEW_LOG_MAX_AGE_SEC/, "operator review recent-log capture must have an age gate");
assert.match(script, /capture_recent_log_file "logs\/self-audit\.err"/, "operator review must capture self-audit stderr through the stale-aware log helper");
assert.match(script, /stale: not tailing/, "operator review must label stale logs instead of replaying old errors as current");
assert.doesNotMatch(script, /local path=/, "zsh ties $path to PATH; helper locals must not shadow it");
assert.doesNotMatch(script, /\(\s*\n\s*while true; do[\s\S]*lease_touch_pid="\$!"/, "operator review lease refresher must not be a background zsh copy of run-operator-review.sh");
assert.match(script, /python3 - "\$source_lease" "\$RUN_ID" <<'PY' &/, "operator review lease refresher must have a distinct process title for external liveness checks");
assert.match(script, /APPLEWORM_OPERATOR_REVIEW_OVERSEER_WAIT_SEC:-5400/, "operator review must wait through a normal long overseer pass instead of skipping after 20 minutes");
assert.match(script, /APPLEWORM_OPERATOR_REVIEW_OVERSEER_WAIT_INTERVAL_SEC:-5/, "operator review must poll frequently enough to catch the quiet gap between overseer passes");
const doctorRetryHelperIndex = script.indexOf("capture_doctor_with_lock_retry()");
assert.ok(doctorRetryHelperIndex >= 0, "operator review must wrap doctor preflight with lock-held retry logic");
assert.match(script, /APPLEWORM_OPERATOR_REVIEW_DOCTOR_LOCK_WAIT_SEC:-300/, "operator review doctor lock retry must have a bounded default wait");
assert.match(script, /\.\/bin\/appleworm-mem doctor -wait-lock "\$max_wait"/, "operator review must queue once on the doctor lock instead of polling");
assert.doesNotMatch(script, /capture "doctor" \.\/bin\/appleworm-mem doctor/, "operator review must not bank a single lock-skipped doctor capture");
const doctorCaptureIndex = script.indexOf("\ncapture_doctor_with_lock_retry\n");
const quietWaitCallIndex = script.indexOf('write_state "running" "" "waiting for overseer quiet"\nwait_for_overseer_quiet');
assert.ok(doctorCaptureIndex >= 0, "operator review doctor preflight capture missing");
assert.ok(quietWaitCallIndex >= 0, "operator review quiet wait call missing");
assert.ok(
  quietWaitCallIndex < doctorCaptureIndex,
  "operator review must wait for overseer quiet before running the doctor preflight to avoid doctor-lock skip snapshots",
);

assert.match(plist, /<string>com\.appleworm\.operator-review<\/string>/, "operator review plist label missing");
assert.match(plist, /run-operator-review\.sh/, "operator review plist must launch the wrapper");
assert.match(plist, /<key>StartInterval<\/key><integer>3600<\/integer>/, "operator review must run hourly");
assert.match(plist, /logs\/operator-review\.out/, "operator review stdout log missing");
assert.match(plist, /logs\/operator-review\.err/, "operator review stderr log missing");
assert.doesNotMatch(plist, /<key>APPLEWORM_OPERATOR_REVIEW_PROVIDER<\/key>/, "launchd must not pin a provider whose credentials can disappear");
assert.match(script, /codex_cap_state\.json/, "auto routing must honor the hunter's persisted Codex cap");
assert.match(script, /provider-unavailable:\$PROVIDER/, "an explicitly selected unavailable provider must skip with typed state");
assert.match(script, /provider-unavailable:auto/, "auto routing must skip cleanly when no backend is available");

assert.deepEqual(installFiles, trackedLaunchdPlists, "install-launchd must render every tracked APPLEWORM launchd plist");
assert.deepEqual(deployFiles, trackedLaunchdPlists, "deploy-launchd must install every tracked APPLEWORM launchd plist");
assert.match(install, /com\.appleworm\.operator-review\.plist/, "install-launchd must render operator review plist");
assert.match(deploy, /DAEMON_FILES=\([\s\S]*com\.appleworm\.operator-review\.plist/, "deploy-launchd must install operator review as a system daemon");
assert.match(install, /com\.appleworm\.variant-refresh\.plist/, "install-launchd must render variant-refresh plist");
// launchd starts every APPLEWORM job with a minimal PATH (/usr/bin:/bin:/usr/sbin:/sbin), so any
// plist whose ProgramArguments run a repo shell script that shells out to Homebrew tooling
// (node, ipsw, tart) fails with "command not found" unless PATH is established. Derive the
// invariant over every tracked plist rather than naming one file, so a newly added
// plist/script pair cannot reintroduce the class. Satisfied by either the plist declaring a
// Homebrew PATH env var, or the entry script assigning such a PATH itself.
const plistPathEnvRe = /<key>PATH<\/key>\s*<string>[^<]*\/opt\/homebrew\/bin[^<]*<\/string>/;
const scriptPathAssignRe = /(^|\n)[ \t]*(export[ \t]+)?PATH=["']?[^\n]*\/opt\/homebrew\/bin/;
const plistsMissingLaunchdPath = [];
for (const plistName of trackedLaunchdPlists) {
  const plistPath = path.join(root, "scripts", plistName);
  const plistBody = fs.readFileSync(plistPath, "utf8");
  const programArgs = plistBody.match(/<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/);
  if (!programArgs) continue;
  const argv = [...programArgs[1].matchAll(/<string>([^<]*)<\/string>/g)].map((m) => m[1]);
  const repoShellScripts = argv.filter(
    (a) => a.startsWith(`${root}/`) && a.endsWith(".sh") && fs.existsSync(a),
  );
  if (repoShellScripts.length === 0) continue;
  if (plistPathEnvRe.test(plistBody)) continue;
  const unhealed = repoShellScripts.filter(
    (s) => !scriptPathAssignRe.test(fs.readFileSync(s, "utf8")),
  );
  if (unhealed.length > 0) {
    plistsMissingLaunchdPath.push(`${plistName} -> ${unhealed.map((s) => path.basename(s)).join(",")}`);
  }
}
assert.deepEqual(
  plistsMissingLaunchdPath,
  [],
  `every tracked launchd plist running a repo shell script must establish a Homebrew PATH, in the plist EnvironmentVariables or in the script itself (offenders: ${plistsMissingLaunchdPath.join("; ")})`,
);
assert.match(daemonFiles, /com\.appleworm\.iogpu-wired-limit\.plist/, "IOGPU wired limit must deploy as a root daemon");
assert.match(daemonFiles, /com\.appleworm\.tart-vm-health-watchdog\.plist/, "Tart VM health watchdog must deploy as a root daemon");
assert.match(install, /com\.appleworm\.mlx-ondemand\.plist/, "install-launchd must render MLX on-demand plist");
assert.match(agentFiles, /com\.appleworm\.mlx-ondemand\.plist/, "MLX on-demand must deploy as a GUI agent");
assert.match(agentFiles, /com\.appleworm\.fuzz-slo\.plist/, "fuzz-slo must be installed as a GUI agent");
assert.match(localSystemBootout[1], /com\.appleworm\.iogpu-wired-limit/, "local deploy must bootout stale iogpu-wired-limit state before reinstalling");
assert.match(localSystemBootout[1], /com\.appleworm\.tart-vm-health-watchdog/, "local deploy must bootout stale Tart VM health watchdog state before reinstalling");
assert.match(localSystemBootstrap[1], /com\.appleworm\.iogpu-wired-limit\.plist/, "local deploy must bootstrap iogpu-wired-limit after installing its plist");
assert.match(localSystemBootstrap[1], /com\.appleworm\.tart-vm-health-watchdog\.plist/, "local deploy must bootstrap Tart VM health watchdog after installing its plist");
assert.match(localGuiBootout[1], /com\.appleworm\.mlx-ondemand/, "local deploy must bootout stale mlx-ondemand state before reinstalling");
assert.match(localGuiBootout[1], /com\.appleworm\.fuzz-slo/, "local deploy must bootout stale fuzz-slo LWCR state before reinstalling");
assert.match(localGuiBootstrap[1], /com\.appleworm\.mlx-ondemand\.plist/, "local deploy must bootstrap mlx-ondemand after installing its plist");
assert.match(localGuiBootstrap[1], /com\.appleworm\.fuzz-slo\.plist/, "local deploy must bootstrap fuzz-slo after installing its plist");
assert.match(deploy, /remove_stale_home_agent_copies\(\)[\s\S]*AGENT_FILES\[@\][\s\S]*HOME\/Library\/LaunchAgents/, "local deploy must remove stale per-user APPLEWORM agent plist copies");
assert.match(deploy, /remove_stale_home_agent_copies\n  install_local \/Library\/LaunchDaemons/, "local deploy must clean stale per-user agents before reinstalling launchd plists");
assert.match(deploy, /tart_base_refresh_active\(\)/, "deploy-launchd must detect an active Tart base refresh before reloading one-shot refresh daemon");
assert.match(deploy, /skip_reload_active_tart_base_refresh[\s\S]*com\.appleworm\.tart-base-refresh/, "deploy-launchd must skip tart-base-refresh reload while the refresh process is active");
assertTartBaseRefreshReloadGuard();
assertDoctorLockRetryHarness();
assertOperatorReviewWaitsForDeployGate();
assertProviderAdmission();
assertVeniceOperatorReviewLaunch();
assertCodexRouteAdmission();
assert.match(daemonFiles, /com\.appleworm\.selfaudit\.plist/, "self-audit must deploy as the authoritative system daemon");
assert.match(daemonFiles, /com\.appleworm\.variant-refresh\.plist/, "variant-refresh must deploy as the authoritative system daemon");
assert.doesNotMatch(agentFiles, /com\.appleworm\.selfaudit\.plist/, "self-audit must not be reinstalled as a GUI agent");
assert.doesNotMatch(agentFiles, /com\.appleworm\.variant-refresh\.plist/, "variant-refresh must not be reinstalled as a GUI agent");
assert.match(deploy, /migrate_agent_labels_to_daemons[\s\S]*com\.appleworm\.selfaudit[\s\S]*com\.appleworm\.variant-refresh/, "deploy-launchd must remove stale GUI copies for daemon-owned periodic jobs");
assert.doesNotMatch(deployM2, /PlistBuddy[\s\S]*ThrottleInterval 10/, "deploy-m2 must not mutate installed overseer throttle away from source");
assert.match(
  deployM2,
  /git ls-files -z --[^\n]*'runner\/test-\*\.mjs'/,
  "deploy-m2 gate must discover the operator review service regression test",
);

console.log("ok - test-operator-review-service");
