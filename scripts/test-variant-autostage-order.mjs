#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import { spawnSync } from "node:child_process";

const source = fs.readFileSync(new URL("./variant-autostage.sh", import.meta.url), "utf8");
const runStep = source.slice(source.indexOf("run_step() {"), source.indexOf("\nrun_refresh_step() {")).trimEnd();
assert.ok(runStep.startsWith("run_step() {") && runStep.endsWith("\n}"),
  "extract the actual run_step implementation for exit-status checks");
for (const [childStatus, expectedStatus] of [[7, 7], [0, 0]]) {
  const result = spawnSync("bash", ["-c", `${runStep}\nLOG=/dev/null; DRY_RUN=0; log() { :; }; run_step probe bash -c 'exit ${childStatus}'`],
    { encoding: "utf8" });
  assert.equal(result.status, expectedStatus,
    `run_step must preserve child exit ${childStatus} (stderr=${result.stderr})`);
}
const stageSource = fs.readFileSync(new URL("./variant-stage.sh", import.meta.url), "utf8");
const refreshSource = fs.readFileSync(new URL("./variant-refresh.sh", import.meta.url), "utf8");
const demand = source.indexOf('run_step "${platform}-variant-demand-stage"');
const fullInstaller = source.indexOf('run_full_installer_step "macos-full-installer-stage"');
const retain = source.indexOf('run_step "${platform}-cache-retention"');
const retentionLoop = source.lastIndexOf('for platform in "${ALL_PLATFORMS[@]}"; do', retain);
const stageLoop = source.lastIndexOf('for platform in "${ALL_PLATFORMS[@]}"; do', source.indexOf('run_step "${platform}-variant-stage"'));
const stage = source.indexOf('run_step "${platform}-variant-stage"');
const kernel = source.indexOf('run_step "${platform}-kernel-stage"');
const postKernelRetain = source.indexOf('run_step "${platform}-cache-retention-post-kernel"');
const kernelDiff = source.indexOf('run_step "${platform}-kernel-diff"');
const refresh = source.indexOf('run_refresh_step "${platform}-variant-refresh"');
const postRefreshRetain = source.indexOf('run_step "${platform}-cache-retention-post-refresh"');
const unguardedRefresh = source.indexOf('run_step "${platform}-variant-refresh"');
const dedupe = source.indexOf('run_step "${platform}-cache-dedupe"');
const firmware = source.indexOf('run_step "${platform}-firmware-static-leads"');
const autoMap = source.indexOf('run_step "${platform}-auto-map"');
const metrics = source.indexOf('metrics_tmp=');
const dryRunExit = source.indexOf("DONE: variant autostage dry-run.");
const cooldownWrite = source.indexOf('printf \'%s\\n\' "$now" > "$LAST"');
const terminalResult = source.indexOf('if [ "$status" -eq 0 ]; then');
const finalExit = source.lastIndexOf('exit 0');
const resolutionStart = source.indexOf("record_guard_resolution() {");
const resolutionEnd = source.indexOf("\n}\n\nstatus=0", resolutionStart);
const resolutionBody = source.slice(resolutionStart, resolutionEnd);

assert.equal(unguardedRefresh, -1,
  "variant refresh must not be invoked directly without the refresh-step guard");
assert.ok(source.includes('REFRESH_MAX_SECONDS="${APPLEWORM_VARIANT_REFRESH_MAX_SECONDS:-14400}"'),
  "variant refresh must have a default whole-step wall-clock bound");
assert.ok(source.includes('FULL_INSTALLER_MAX_SECONDS="${APPLEWORM_VARIANT_FULL_INSTALLER_MAX_SECONDS:-1800}"'),
  "full-installer staging must have a default whole-step wall-clock bound");
assert.ok(source.includes('FAILURE_COOLDOWN_SEC="${APPLEWORM_VARIANT_AUTOSTAGE_FAILURE_COOLDOWN_SEC:-900}"'),
  "warning passes must retry sooner than the normal success cooldown");
assert.ok(source.includes('LAST_STATUS="$ROOT/work/variant-autostage.last-status"'),
  "cooldown must remember whether the previous pass completed cleanly");
assert.ok(source.includes('owner.pid'), "variant-autostage lock must record an owner pid");
assert.ok(source.includes('removed stale variant-autostage lock'), "variant-autostage must reap empty/stale lock directories");
assert.ok(source.includes("echo legacy-warn"),
  "legacy cooldown state without pass outcome must enter the short retry path once");
assert.ok(source.includes('status=${last_status}'),
  "cooldown log must expose whether the short retry path is active");
assert.ok(source.includes("DRY_RUN=0") && source.includes("--dry-run) DRY_RUN=1 ;;"),
  "variant autostage must expose a real dry-run mode for cheap staging checks");
assert.ok(/run_step\(\)[\s\S]*if \[ "\$DRY_RUN" = "1" \]; then[\s\S]*return 0[\s\S]*fi/.test(source),
  "dry-run must short-circuit every run_step before executing staging commands");
assert.ok(source.includes('AUTOSTAGE_TARGET_LIMIT="${APPLEWORM_VARIANT_AUTOSTAGE_TARGET_LIMIT:-0}"'),
  "variant autostage must default to all manifest rows so demand-appended builds are processed");
assert.ok(source.includes('ALL_PLATFORMS=(ios ipados macos)'),
  "restore-IPSW staging must service mobile platforms before macOS can consume the autostage lane");
assert.ok(source.includes('env APPLEWORM_VARIANT_TARGET_LIMIT="$AUTOSTAGE_TARGET_LIMIT" bash "$ROOT/scripts/variant-stage.sh"'),
  "variant stage must receive the autostage target window");
assert.ok(source.includes('env APPLEWORM_VARIANT_TARGET_LIMIT="$AUTOSTAGE_TARGET_LIMIT" bash "$ROOT/scripts/variant-refresh.sh"'),
  "variant refresh must receive the autostage target window");
assert.ok(source.includes('for platform in "${REFRESH_PLATFORMS[@]}"; do'),
  "refresh must use the demand-priority order rather than raw staging order");
const orderCode = source.match(/python3 -c '([\s\S]*?)' "\$\{ALL_PLATFORMS\[@\]\}"/);
assert.ok(orderCode, "refresh ordering must be computed from typed variant demand");
const checkOrder = (input) => {
  const result = spawnSync("python3", ["-c", orderCode[1], "ios", "ipados", "macos"],
    { input: JSON.stringify(input), encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim().split("\n");
};
assert.deepEqual(checkOrder({ missing_builds: [
  { platform: "ios", max_priority: 90 },
  { platform: "macos", max_priority: 135 },
  { platform: "ipados", max_priority: 125 },
] }), ["macos", "ipados", "ios"], "higher-priority missing inputs must materialize first");
assert.deepEqual(checkOrder({ missing_builds: [
  { platform: "ios", max_priority: 125 },
  { platform: "macos", max_priority: 125 },
] }), ["ios", "macos", "ipados"], "equal priorities must retain staging order");
assert.deepEqual(checkOrder({ missing_builds: [] }), ["ios", "ipados", "macos"],
  "healthy demand must preserve the existing staging order");
assert.ok(stageSource.includes("limit <= 0 or limit > len(rows)"),
  "variant-stage target limit 0 must mean all manifest rows for demand-appended builds");
assert.ok(refreshSource.includes("limit <= 0 or limit > len(rows)"),
  "variant-refresh target limit 0 must mean all manifest rows for demand-appended builds");
assert.ok(source.includes('"$ROOT/scripts/bounded-command.sh" --deadline "$REFRESH_MAX_SECONDS" --'),
  "variant refresh must run through bounded-command when available");
assert.ok(source.includes('APPLEWORM_FULL_INSTALLER_FETCH_TIMEOUT_SEC="$FULL_INSTALLER_MAX_SECONDS"'),
  "full-installer fetch must receive the autostage timeout budget");
assert.ok(source.includes('"$ROOT/scripts/bounded-command.sh" --deadline "$outer_deadline" --'),
  "full-installer staging must run through bounded-command when available");

assert.ok(demand >= 0 && retain > demand && stage > retain && fullInstaller > kernelDiff && fullInstaller < refresh && metrics > autoMap,
  "restore-IPSW/kernel and bounded full-installer staging must run before long refresh work can consume the autostage lock");
assert.ok(dryRunExit > autoMap && dryRunExit < metrics,
  "dry-run must exit after listing the full staging plan and before artifact guard or cooldown marker writes");
assert.ok(retentionLoop >= 0 && stageLoop > retain && retentionLoop !== stageLoop,
  "retention for every platform must finish before any platform begins disk-gated staging");
assert.equal(source.split('run_step "${platform}-cache-retention"').length, 2,
  "each platform must have exactly one cache-retention call per pass");
assert.ok(kernel > stage && postKernelRetain > kernel && kernelDiff > postKernelRetain,
  "kernel staging must run immediately after restore-IPSW staging so raw IPSW retention can unlock disk");
assert.ok(refresh > kernelDiff && postRefreshRetain > refresh && dedupe > postRefreshRetain,
  "refresh must be followed by retention and then dedupe so newly durable inputs can release raw IPSWs");
assert.ok(refresh >= 0 && firmware > refresh && autoMap > firmware,
  "workspace-mutating variant producers must remain in the primary platform loop");
assert.ok(kernel < refresh,
  "kernel materialization must not sit behind the long userspace refresh phase");
assert.equal(source.indexOf('run_step "${platform}-kernel-stage"', kernel + 1), -1,
  "kernel materialization must be owned by the primary per-platform loop, not repeated in a tail loop");
assert.ok(cooldownWrite > terminalResult && cooldownWrite < finalExit,
  "variant autostage must consume its cooldown only after reaching a terminal pass result, so interrupted work retries immediately");
assert.ok(resolutionStart >= 0 && resolutionEnd > resolutionStart,
  "variant autostage must keep a record_guard_resolution helper");
assert.ok(resolutionBody.includes('"$ROOT/bin/appleworm-mem" feedback action'),
  "guard success resolution must create a feedback action before writing an observation");
assert.ok(/action_id=.*recorded feedback action id=/.test(resolutionBody),
  "guard success resolution must parse the feedback action id from appleworm-mem output");
assert.ok(/awk -F'id='/.test(resolutionBody),
  "guard success resolution must strip the id= prefix from appleworm-mem action output");
assert.ok(/feedback observation[\s\S]*-id "\$action_id"/.test(resolutionBody),
  "guard success resolution must pass the same feedback action id to the observation");
assert.ok(resolutionBody.indexOf("feedback action") < resolutionBody.indexOf("feedback observation"),
  "guard success feedback action must be recorded before its observation");
assert.ok(/feedback action[\s\S]*-loop-kind proactive[\s\S]*-loop-trigger schedule[\s\S]*-progress-marker/.test(resolutionBody),
  "scheduled variant guard feedback action must declare loop shape and an objective progress marker");
assert.ok(/feedback observation[\s\S]*-memory-write "appleworm-mem intervene -tier loop -scope variant-artifact-guard -change 'resolved structured feedback issue pipeline:variant-artifact-guard'"/.test(resolutionBody),
  "scheduled variant guard success must write a structured appleworm-mem memory command, not prose");

console.log("ok: variant autostage materializes kernel inputs before long refresh work");

// Behavioral lock-reclaim cases: run the real lock-acquire block from the source.
{
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const m = source.match(/# --- autostage-lock-acquire begin\n([\s\S]*?)# --- autostage-lock-acquire end/);
  assert.ok(m, "variant-autostage lock-acquire block markers must exist");
  const runLock = (lockdir) => spawnSync("bash", ["-c",
    `LOCKDIR=${JSON.stringify(lockdir)}; log() { echo "$*"; }\n${m[1]}\necho ACQUIRED`], { encoding: "utf8" });
  const mk = () => fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-autostage-lock-"));
  // Dead pid: a short-lived child that has exited.
  const dead = spawnSync("bash", ["-c", "sh -c 'echo $$' "], { encoding: "utf8" }).stdout.trim();

  // Case A (the regression): SIGKILLed owner left owner.pid behind -> must reclaim.
  let d = mk(), lock = path.join(d, "variant-autostage.lock");
  fs.mkdirSync(lock); fs.writeFileSync(path.join(lock, "owner.pid"), `${dead}\n`);
  let r = runLock(lock);
  assert.match(r.stdout, /ACQUIRED/, `dead-owner lock with owner.pid must be reclaimed: ${r.stdout}${r.stderr}`);
  assert.match(r.stdout, /removed stale variant-autostage lock/);
  assert.equal(fs.readFileSync(path.join(lock, "owner.pid"), "utf8").trim().length > 0, true);
  assert.equal(fs.readdirSync(d).filter((n) => n.includes(".stale.")).length, 0, "stale rename dir must be cleaned");

  // Case B (must still no-op): live owner keeps the lock.
  d = mk(); lock = path.join(d, "variant-autostage.lock");
  fs.mkdirSync(lock); fs.writeFileSync(path.join(lock, "owner.pid"), `${process.pid}\n`);
  r = runLock(lock);
  assert.doesNotMatch(r.stdout, /ACQUIRED/, "live owner lock must not be stolen");
  assert.equal(fs.readFileSync(path.join(lock, "owner.pid"), "utf8").trim(), String(process.pid));

  // Case C: empty lock dir (owner died before writing pid) is reclaimed.
  d = mk(); lock = path.join(d, "variant-autostage.lock");
  fs.mkdirSync(lock);
  r = runLock(lock);
  assert.match(r.stdout, /ACQUIRED/, "empty lock dir must be reclaimed");

  // Case D: no lock at all acquires directly.
  d = mk(); lock = path.join(d, "variant-autostage.lock");
  r = runLock(lock);
  assert.match(r.stdout, /ACQUIRED/);
  assert.doesNotMatch(r.stdout, /removed stale/);
}
console.log("ok - variant-autostage lock reclaim (dead/live/empty/free)");
