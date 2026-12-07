#!/usr/bin/env node
import assert from "node:assert/strict";
import {
  CAP_SAFE_YIELD_KINDS,
  CAPABILITY_ALERT_LOCAL_RUNTIME_KINDS,
  CAPABILITY_QUEUE_STRUCTURAL_KINDS,
  CHAIN_ADVISORY_KINDS,
  CVE_PATCH_LEARNING_QUEUE_KINDS,
  DISCOVERY_METHODS,
  DIRECT_YIELD_EXECUTE_KINDS,
  FEEDBACK_ACTION_TYPE,
  HIGH_REWARD_YIELD_PREEMPT_KINDS,
  HUNTABLE_QUEUE_KINDS,
  PACKAGE_BLOCKER_KINDS,
  PACKAGE_CONVERSION_REPAIR_KINDS,
  PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS,
  PACKAGE_READY_BLOCKING_KINDS,
  PACKAGE_REPAIR_OR_BLOCKER_KINDS,
  PACKAGE_STALE_HOLD_FINALIZER_KINDS,
  PATCH_BYPASS_QUEUE_KINDS,
  PIPELINE_ACTIONABLE_HUNT_KINDS,
  QUEUE_KIND,
  QUEUE_KIND_DEFS,
  QUEUE_SERVICE_YIELD_WORK_KINDS,
  VARIANT_YIELD_KINDS,
  queueKindAutonomousConversionBlocker,
  queueKindEquals,
  queueKindFromFeedbackActionType,
  queueKindFromLeadNamespace,
  queueKindFromLeadPrefixGuess,
  queueRowIsBlockerUnlock,
} from "./queue-kinds.mjs";

for (const kind of ["cve-miss-review", "variant-needs-diff", "variant-miss-review", "variant-mutation", "parser-audit-backlog", "finding-audit", "webkit-sanitizer-lead"]) {
  assert.ok(QUEUE_KIND_DEFS[kind], `${kind} must be registered`);
  assert.ok(HUNTABLE_QUEUE_KINDS.has(kind), `${kind} must be hunter/overseer-visible`);
  assert.ok(PIPELINE_ACTIONABLE_HUNT_KINDS.has(kind), `${kind} must count as actionable hunt work`);
}

for (const kind of ["variant-diff", "variant-map", "variant-needs-diff", "variant-miss-review", "variant-triage", "variant-mutation", "variant-transactional-rollback"]) {
  assert.ok(VARIANT_YIELD_KINDS.has(kind), `${kind} must be a variant scheduler lane`);
  assert.ok(PATCH_BYPASS_QUEUE_KINDS.has(kind), `${kind} must be patch-bypass-visible`);
}

for (const kind of ["cve-miss-review", "variant-miss-review", "variant-needs-diff", "variant-diff", "variant-triage", "variant-mutation"]) {
  assert.ok(CVE_PATCH_LEARNING_QUEUE_KINDS.has(kind), `${kind} must be CVE patch-learning-visible`);
}

for (const kind of ["cve-miss-review", "parser-audit-backlog", "variant-needs-diff", "webkit-sanitizer-lead"]) {
  assert.ok(CAP_SAFE_YIELD_KINDS.has(kind), `${kind} must remain cap-safe fallback work`);
  assert.ok(HIGH_REWARD_YIELD_PREEMPT_KINDS.has(kind), `${kind} must preempt stale depth work`);
}

for (const kind of ["package-blocker", "package-repair", "package-upgrade", "package-quarantine", "chain-component", "target-flag-upgrade", "impact-upgrade"]) {
  assert.ok(PACKAGE_BLOCKER_KINDS.has(kind), `${kind} must be a package blocker`);
}

for (const kind of ["chain-upgrade", "chain-lane-cluster", "combined-vicinity", "conversion-pressure", "stale-stage"]) {
  assert.ok(PACKAGE_READY_BLOCKING_KINDS.has(kind), `${kind} must block package-ready reminders`);
}

for (const kind of ["target-flag-upgrade", "impact-upgrade"]) {
  assert.ok(PACKAGE_CONVERSION_REPAIR_KINDS.has(kind), `${kind} must be a conversion repair kind`);
  assert.ok(PACKAGE_STALE_HOLD_FINALIZER_KINDS.has(kind), `${kind} must be stale-hold finalizer work`);
}
for (const kind of ["package-repair", "package-blocker"]) {
  assert.ok(PACKAGE_REPAIR_OR_BLOCKER_KINDS.has(kind), `${kind} must be a package repair/blocker kind`);
}
for (const kind of ["package-upgrade", "package-repair"]) {
  assert.ok(PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS.has(kind), `${kind} must be lab-base-resolved finalizer work`);
}

for (const kind of ["queue-kind-eval-seed", "queue-row-oracle-contract", "variant-full-installer-staging"]) {
  assert.ok(CAPABILITY_QUEUE_STRUCTURAL_KINDS.has(kind), `${kind} must be a structural capability queue kind`);
}
assert.ok(CAPABILITY_ALERT_LOCAL_RUNTIME_KINDS.has("variant-full-installer-staging"), "full-installer staging must be a local-runtime alert");

const cveMethod = DISCOVERY_METHODS.find((m) => m.id === "apple-cve-diff");
assert.ok(cveMethod?.queue_kinds.includes("cve-miss-review"), "CVE miss review must be in Apple CVE discovery catalog");
assert.ok(cveMethod?.queue_kinds.includes("variant-needs-diff"), "needs-diff must be in Apple CVE discovery catalog");

for (const kind of ["bonus-multiplier", "bootrom-pattern-replay", "capability-opportunity", "chain-bridge", "chain-synthesis", "chain-upgrade", "combined-vicinity", "firmware-static-lead", "high-reward-lead", "package-repair", "package-upgrade", "static-lead", "variant-diff", "variant-map", "variant-triage"]) {
  assert.ok(QUEUE_SERVICE_YIELD_WORK_KINDS.has(kind), `${kind} must be a queue-service yield-work kind`);
}
for (const kind of ["chain-admission", "chain-upgrade", "chain-lane-cluster", "chain-bridge", "conversion-pressure"]) {
  assert.ok(CHAIN_ADVISORY_KINDS.has(kind), `${kind} must be a chain advisory kind`);
}
assert.equal(queueKindFromFeedbackActionType("diff"), "variant-diff");
assert.equal(FEEDBACK_ACTION_TYPE.DIFF, "diff");
assert.equal(QUEUE_KIND.BLOCKER_UNLOCK, "blocker-unlock");
assert.equal(QUEUE_KIND.PACKAGE_READY, "package-ready");
assert.ok(queueKindEquals("Blocker-Unlock", QUEUE_KIND.BLOCKER_UNLOCK));
assert.ok(queueRowIsBlockerUnlock({ kind: QUEUE_KIND.BLOCKER_UNLOCK }));
assert.ok(queueRowIsBlockerUnlock({ status: "unlock-task" }));
assert.ok(queueRowIsBlockerUnlock({ target: "blocker-unlock:external-admission" }));
assert.ok(queueKindAutonomousConversionBlocker(QUEUE_KIND.IMPACT_UPGRADE, "insufficient-impact"));
assert.ok(queueKindAutonomousConversionBlocker(QUEUE_KIND.TARGET_FLAG_UPGRADE, "target-flag"));
assert.equal(queueKindFromLeadNamespace("package-upgrade:needs-audit:foo", ""), "package-upgrade");
assert.equal(queueKindFromLeadNamespace("apple-cve-cve-2026-12345", "needs-diff"), "variant-diff");
assert.equal(queueKindFromLeadPrefixGuess("apple-cve-cve-2026-12345"), "variant-map");
for (const kind of ["apple-cve-variant-diff", "apple-cve-variant-triage", "apple-cve-variant-mutation"]) {
  assert.ok(DIRECT_YIELD_EXECUTE_KINDS.has(kind), `${kind} must be a direct yield executor kind`);
}

console.log("ok - test-queue-kinds");
