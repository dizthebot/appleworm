#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { capabilityGateHealth, renderPipelineSlack, tartLabHealth } from "./pipeline-metrics.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-cap-gates-"));
const bin = path.join(tmp, "bin");
fs.mkdirSync(path.join(tmp, "data", "learning"), { recursive: true });
fs.mkdirSync(bin, { recursive: true });
fs.writeFileSync(path.join(tmp, "data", "learning", "outcomes.jsonl"), "");
const feedbackPath = path.join(tmp, "data", "learning", "feedback.jsonl");
fs.writeFileSync(feedbackPath, "");

const oldVersion = "26.5";
const oldBuild = "25F71";
const oldSipOffBase = `macos-${oldVersion}-${oldBuild.toLowerCase()}-sipoff`;
const oldSipOnBase = `macos-${oldVersion}-${oldBuild.toLowerCase()}-sipon`;
const currentVersion = "26.5.2";
const currentBuild = "25F84";
const currentSipOffBase = `macos-${currentVersion}-${currentBuild.toLowerCase()}-sipoff`;
const currentSipOnBase = `macos-${currentVersion}-${currentBuild.toLowerCase()}-sipon`;
const fallbackSipOffBase = "iogpu-uaf-25f71";

const staleLab = {
  version: 1,
  tart: {
    clone_prefix: "appleworm-vm",
    sip_off_base: oldSipOffBase,
    sip_on_base: oldSipOnBase,
    protected_bases: [oldSipOffBase, oldSipOnBase],
    bases: [
      { name: oldSipOffBase, macos_version: oldVersion, build: oldBuild, sip: "off", status: "protected" },
      { name: oldSipOnBase, macos_version: oldVersion, build: oldBuild, sip: "on", status: "protected" },
    ],
  },
};

const currentLab = {
  version: 1,
  tart: {
    clone_prefix: "appleworm-vm",
    sip_off_base: currentSipOffBase,
    sip_off_fallback_base: fallbackSipOffBase,
    sip_on_base: currentSipOnBase,
    protected_bases: [currentSipOffBase, currentSipOnBase, fallbackSipOffBase],
    bases: [
      { name: currentSipOffBase, macos_version: currentVersion, build: currentBuild, sip: "off", status: "protected" },
      { name: currentSipOnBase, macos_version: currentVersion, build: currentBuild, sip: "on", status: "protected" },
      { name: fallbackSipOffBase, macos_version: oldVersion, build: oldBuild, sip: "off", role: "cve-victim", status: "protected" },
    ],
  },
};

const labConfigPath = path.join(tmp, "lab-resources.json");
const writeLab = (lab) => {
  fs.writeFileSync(labConfigPath, JSON.stringify(lab, null, 2) + "\n");
};
writeLab(staleLab);

const mem = path.join(bin, "appleworm-mem");
fs.writeFileSync(mem, `#!/bin/sh
if [ "$1" = "lab-resources" ]; then
  cat ${JSON.stringify(labConfigPath)}
  exit 0
fi
echo '[]'
`);
fs.chmodSync(mem, 0o755);

const tart = path.join(bin, "tart");
fs.writeFileSync(tart, `#!/bin/sh
if [ "$1" = "list" ]; then
  printf '%s\\n' 'local  ${oldSipOffBase} 50 32 stopped' 'local  ${oldSipOnBase} 50 32 stopped' 'local  ${currentSipOffBase} 50 32 stopped' 'local  ${currentSipOnBase} 50 32 stopped' 'local  ${fallbackSipOffBase} 50 32 stopped'
fi
`);
fs.chmodSync(tart, 0o755);

const swVers = path.join(bin, "sw_vers");
fs.writeFileSync(swVers, `#!/bin/sh
if [ "$1" = "-productVersion" ]; then echo "${currentVersion}"; exit 0; fi
if [ "$1" = "-buildVersion" ]; then echo "${currentBuild}"; exit 0; fi
echo "ProductVersion: ${currentVersion}"
echo "BuildVersion: ${currentBuild}"
`);
fs.chmodSync(swVers, 0o755);

const oldPath = process.env.PATH;
const oldHome = process.env.HOME;
process.env.PATH = `${bin}:${oldPath || ""}`;
process.env.HOME = path.join(tmp, "home");
fs.mkdirSync(process.env.HOME, { recursive: true });

const labHealth = tartLabHealth(tmp, mem);
assert.equal(labHealth.refresh_needed, true);
assert.equal(labHealth.drift_count, 2);
assert.equal(labHealth.missing_count, 0);
assert.equal(labHealth.exact_ipsw_present, false);
assert.equal(labHealth.configured_bases.every((b) => b.present && b.protected), true);
assert.match(labHealth.configured_bases[0].reasons.join(","), new RegExp(`build=${oldBuild}-host-${currentBuild}`));

const sipQueue = [{
  kind: "chain-upgrade",
  target: "disk-image-gatekeeper-conversion",
  next: "retry clean SIP-on GUI Safari/open session with quarantine proof before accepting blocker",
}];

let gates = capabilityGateHealth(tmp, mem, sipQueue, []);
let sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.blocked_count, 1);
assert.equal(sip.present, true);
assert.equal(sip.fresh, false);
assert.equal(sip.smoke_admissible, false);
assert.equal(sip.smoke_command, "");
assert.match(sip.smoke_blocker, new RegExp(`configured base ${oldSipOnBase} is ${oldVersion}/${oldBuild}, host is ${currentVersion}/${currentBuild}`));

const packageAdministrationQueue = [...sipQueue, {
  kind: "package-repair",
  target: "submissions/quarantine/example-package",
  next: "repair quarantine metadata without running a SIP-on victim",
}];
gates = capabilityGateHealth(tmp, mem, packageAdministrationQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.blocked_count, 1, "package administration must not inflate runtime capability blockers");
assert.equal(sip.blocked.some((sample) => sample.lead.includes("submissions/quarantine")), false);

fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: Math.floor(Date.now() / 1000),
  id: "verify-vm_macos-26_5-25f71-sipon-test",
  kind: "observation",
  lead: `verify-vm:${oldSipOnBase}`,
  outcome: "runnable",
  oracle_result: `SIP-on Tart smoke completed: macOS ${oldVersion} ${oldBuild}, csrutil enabled; cannot prove host-exact ${currentVersion}/${currentBuild}`,
  memory_write: "verify-vm -sip-on smoke completed",
}) + "\n");

gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.blocked_count, 1);
assert.notEqual(sip.latest_state, "healthy");
assert.equal(sip.fresh, false);

writeLab(currentLab);
fs.writeFileSync(feedbackPath, JSON.stringify({
  unix: Math.floor(Date.now() / 1000),
  id: "verify-vm_macos-26_5_2-25f84-sipon-test",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  outcome: "runnable",
  oracle_result: `SIP-on Tart smoke completed: macOS ${currentVersion} ${currentBuild}, csrutil enabled`,
  memory_write: "verify-vm -sip-on smoke completed",
}) + "\n");

gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.blocked_count, 1);
assert.equal(sip.latest_state, "healthy");
assert.equal(sip.fresh, true);
assert.equal(sip.smoke_admissible, true);
assert.match(sip.smoke_command, /verify-vm -sip-on -smoke/);

const nowUnix = Math.floor(Date.now() / 1000);
fs.writeFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 90,
  id: "verify-vm_macos-26_5_2-25f84-sipon-smoke-timeout",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  outcome: "boot_timeout",
  failure_class: "transient-infra",
  target: "printf 'verify-vm smoke completed\\n'; sw_vers; csrutil status",
  oracle_result: "verify-vm status=boot_timeout vm=appleworm-vm-test evidence=",
  memory_write: "verify-vm boot_timeout",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "stalled");
assert.equal(sip.fresh, false);

fs.writeFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 120,
  id: "verify-vm_macos-26_5_2-25f84-sipon-stale-stall",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  outcome: "error",
  failure_class: "transient-infra",
  oracle_result: "verify-vm status=error evidence=clone failed after 3 retries: utimes(2) failed: Operation not permitted",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "stalled");
assert.equal(sip.fresh, false);
fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 30,
  id: "overseer-health-capability-20260714-test",
  kind: "observation",
  lead: "overseer-health-capability-20260714",
  outcome: "runnable",
  failure_class: "none",
  oracle_result: `current runtime SIP-on ${currentBuild} control completed_no_crash with SIP enabled; doctor healthy`,
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "healthy");
assert.equal(sip.fresh, true);
fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 25,
  id: "verify-vm_macos-26_5_2-25f84-sipon-control",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  outcome: "completed_no_crash",
  failure_class: "none",
  oracle_result: `verify-vm status=completed_no_crash vm=appleworm-vm-test evidence=ProductVersion: ${currentVersion} BuildVersion: ${currentBuild} SIP enabled control base=${currentSipOnBase} csrutil=enabled`,
  memory_write: "verify-vm completed_no_crash",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "healthy");
assert.equal(sip.fresh, true);
fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 24,
  id: "verify-vm_macos-26_5_2-25f84-sipon-legacy-smoke-fleet-contention",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  action_type: "verify",
  smoke: true,
  outcome: "error",
  failure_class: "transient-infra",
  failure_subtype: "tart-vm",
  oracle_result: "verify-vm status=error vm=appleworm-vm-test evidence=verify-vm run-slot contention: tart fleet full: running_vms=1 cap=1 running=other-vm",
  memory_write: "verify-vm error",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "stalled");
assert.equal(sip.fresh, false);
fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 22,
  id: "verify-vm_macos-26_5_2-25f84-sipon-smoke-fleet-contention",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  action_type: "verify",
  smoke: true,
  outcome: "error",
  failure_class: "transient-infra",
  failure_subtype: "tart-vm",
  pre_target: true,
  oracle_result: "verify-vm status=error vm=appleworm-vm-test evidence=verify-vm run-slot contention: tart fleet full: running_vms=1 cap=1 running=other-vm",
  memory_write: "verify-vm error",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "healthy");
assert.equal(sip.fresh, true);
fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 21,
  id: "verify-vm_macos-26_5_2-25f84-sipon-guest-proof-incomplete",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  action_type: "verify",
  smoke: true,
  outcome: "error",
  failure_class: "transient-infra",
  oracle_result: "verify-vm status=error vm=appleworm-vm-test evidence=guest environment proof incomplete after 3m0s: last probe: guest command timed out after 20s: context deadline exceeded",
  memory_write: "verify-vm error",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "healthy");
assert.equal(sip.fresh, true);
fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 20,
  id: "verify-vm_macos-26_5_2-25f84-sipon-target-clone-failure",
  kind: "observation",
  lead: `verify-vm:${currentSipOnBase}`,
  outcome: "error",
  failure_class: "transient-infra",
  oracle_result: "verify-vm status=error vm=appleworm-vm-target evidence=clone failed after 6 retries: utimes(2) failed: Operation not permitted exit status 1",
  memory_write: "verify-vm error",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "healthy");
assert.equal(sip.fresh, true);
fs.writeFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 20,
  id: "capability-opportunity_recurring-feedback-error_recurring-feedback-error_method-blocker_verify-vm-clone-utimes-eperm-test",
  kind: "observation",
  lead: "capability-opportunity:recurring-feedback-error:recurring-feedback-error:method-blocker:verify-vm-clone-utimes-eperm",
  outcome: "runnable",
  failure_class: "transient-infra",
  oracle_result: `fresh hunt control failed, then immediate current-runtime SIP-on ${currentBuild} control completed_no_crash and printed SIP enabled`,
}) + "\n");
gates = capabilityGateHealth(tmp, mem, sipQueue, []);
sip = gates.rows.find((r) => r.key === "sip-on-tart");
assert.equal(sip.latest_state, "healthy");
assert.equal(sip.fresh, true);

const genericQueue = [{
  kind: "chain-upgrade",
  target: "kernel-panic-conversion",
  next: "kernel/panic-class trigger must run in verify-vm throwaway VM; previous clone failed pre-guest",
}];

fs.writeFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 10,
  id: "verify-vm_macos-26_5-25f71-sipoff-stale-smoke",
  kind: "observation",
  lead: `verify-vm:${oldSipOffBase}`,
  outcome: "error",
  failure_class: "transient-infra",
  target: "printf 'verify-vm smoke completed\\n'; sw_vers; csrutil status",
  oracle_result: `verify-vm status=error vm=appleworm-vm-stale evidence=explicit Tart base ${oldSipOffBase} has no tart.bases metadata; cannot prove host-exact ${currentVersion}/${currentBuild}`,
  memory_write: "verify-vm error",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, genericQueue, []);
let verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");
assert.equal(verifyVm.blocked_count, 1);
assert.equal(verifyVm.present, true);
assert.notEqual(verifyVm.latest_state, "healthy");
assert.equal(verifyVm.fresh, false);

fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix - 5,
  id: "verify-vm_macos-26_5_2-25f84-sipoff-control",
  kind: "observation",
  lead: `verify-vm:${currentSipOffBase}`,
  outcome: "completed_no_crash",
  failure_class: "none",
  oracle_result: `verify-vm status=completed_no_crash vm=appleworm-vm-test evidence=ProductVersion: ${currentVersion} BuildVersion: ${currentBuild} control base=${currentSipOffBase}`,
  memory_write: "verify-vm completed_no_crash",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, genericQueue, []);
verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");
assert.equal(verifyVm.blocked_count, 1);
assert.equal(verifyVm.present, true);
assert.equal(verifyVm.fresh, true);

fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix,
  id: "verify-vm_macos-26_5_2-25f84-sipoff-smoke-failed",
  kind: "observation",
  lead: `verify-vm:${currentSipOffBase}`,
  action_type: "verify",
  smoke: true,
  outcome: "error",
  failure_class: "transient-infra",
  failure_subtype: "tart-vm",
  oracle_result: "verify-vm status=error vm=appleworm-vm-test evidence=guest environment proof incomplete after 1m0s",
  memory_write: "verify-vm error",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, genericQueue, []);
verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");
assert.equal(verifyVm.latest_state, "stalled");
assert.equal(verifyVm.fresh, false);

fs.appendFileSync(feedbackPath, JSON.stringify({
  unix: nowUnix,
  id: "verify-vm_iogpu-uaf-25f71-smoke-fallback",
  kind: "observation",
  lead: `verify-vm:${fallbackSipOffBase}`,
  action_type: "verify",
  smoke: true,
  outcome: "completed_no_crash",
  failure_class: "none",
  sip_enabled: false,
  oracle_result: `verify-vm status=completed_no_crash vm=appleworm-vm-test evidence=ProductVersion: ${oldVersion} BuildVersion: ${oldBuild} sip_off_fallback_used=true base=${fallbackSipOffBase}`,
  memory_write: "verify-vm completed_no_crash",
}) + "\n");
gates = capabilityGateHealth(tmp, mem, genericQueue, []);
verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");
assert.equal(verifyVm.configured, fallbackSipOffBase);
assert.equal(verifyVm.latest_state, "healthy");
assert.equal(verifyVm.fresh, true);
assert.match(verifyVm.latest_line, /iogpu-uaf-25f71/);

// A Tart capability is a build+SIP+role SET. served_builds is the typed intersection of the
// configured inventory with the images that exist, and blockers naming a build outside it are
// demand for a base that does not exist, not blockers on the configured host-exact base.
const instanceEscalations = [
  { kind: "escalation", lead: "cve-victim-absent-build", build: "23J30", next: genericQueue[0].next },
  { kind: "escalation", lead: "cve-victim-served-build", build: "25F71", next: genericQueue[0].next },
  { kind: "escalation", lead: "no-typed-build", next: genericQueue[0].next },
];
gates = capabilityGateHealth(tmp, mem, [], instanceEscalations);
assert.deepEqual(gates.served_builds, [oldBuild.toLowerCase(), currentBuild.toLowerCase()].sort());
verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");
assert.equal(verifyVm.blocked_count, 3);
assert.equal(verifyVm.absent_instance_blocked_count, 1, "only the unserved typed build is absent-instance demand");
assert.deepEqual(verifyVm.absent_instance_builds, [{ build: "23J30", blocked_count: 1 }]);

// Opposite edge: every blocker on a served build (or with no typed build) yields zero demand.
gates = capabilityGateHealth(tmp, mem, [], instanceEscalations.slice(1));
verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");
assert.equal(verifyVm.blocked_count, 2);
assert.equal(verifyVm.absent_instance_blocked_count, 0);
assert.deepEqual(verifyVm.absent_instance_builds, []);

// A base DECLARED in the inventory but with no image on the host is not served, so a lead
// naming its build stays absent-instance demand instead of silently reading as covered.
const declaredOnlyLab = structuredClone(currentLab);
declaredOnlyLab.tart.bases.push({
  name: "macos-15.5-24f74-sipoff",
  macos_version: "15.5",
  build: "24F74",
  sip: "off",
  role: "cve-victim",
  status: "declared",
});
writeLab(declaredOnlyLab);
gates = capabilityGateHealth(tmp, mem, [], [{ kind: "escalation", lead: "declared-only-base", build: "24F74", next: genericQueue[0].next }]);
assert.equal(gates.served_builds.includes("24f74"), false, "a declared base with no image must not count as served");
verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");
assert.equal(verifyVm.absent_instance_blocked_count, 1);
writeLab(currentLab);

gates = capabilityGateHealth(tmp, mem, genericQueue, []);
verifyVm = gates.rows.find((r) => r.key === "verify-vm-tart");

const summary = renderPipelineSlack({
  variants: { statuses: {}, macos_coverage: {}, evidence: {}, running: [], top: [], needs_diff_leads: [], diffed_leads: [] },
  yield_queue: [],
  submissions: {},
  queue_metrics: { expected_artifacts: [] },
  queue_consistency: {},
  resource_posture: {},
  conversion: {},
  model_capability: {},
  history: {},
  research_intel: {},
  token_usage: {},
  log_telemetry: {},
  pipeline_trend: {},
  capability_opportunities: [],
  mlx: {},
  alerts: [],
  capability_gates: gates,
});
assert.match(summary, /Capability gates: .*verify-vm-tart:fresh\/1/);

process.env.PATH = oldPath;
process.env.HOME = oldHome;
console.log("ok: pipeline metrics capability gates");
