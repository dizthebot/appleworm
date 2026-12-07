#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  capabilityOpportunityQueueRows,
  injectCapabilityOpportunityQueueRows,
  outcomeRowIsUpgradeableArtifact,
  pipelineAlerts,
  renderPipelinePrompt,
} from "./pipeline-metrics.mjs";

const pipelineSource = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");
assert.match(pipelineSource, /oracle_contract: normalizeQueueOracleContract\(r\.oracle_contract\)/, "pipeline yield queue normalization must preserve row oracle contracts");
assert.match(pipelineSource, /conversion_contract: normalizeQueueConversionContract\(r\.conversion_contract\)/, "pipeline yield queue normalization must preserve variant-diff conversion contracts");
assert.match(pipelineSource, /failure_class: clip\(r\.failure_class \|\| ""/, "pipeline yield queue normalization must preserve typed failure classes");
assert.match(pipelineSource, /blocker_class: clip\(r\.blocker_class \|\| ""/, "pipeline yield queue normalization must preserve blocker contracts");
assert.match(pipelineSource, /cue_id: r\.cue_id \|\| ""/, "pipeline yield queue normalization must preserve research-intel cue IDs");
assert.match(pipelineSource, /function normalizeQueueOracleContract/, "pipeline must keep queue oracle contracts bounded and structured");
assert.match(pipelineSource, /function normalizeQueueConversionContract/, "pipeline must keep queue conversion contracts bounded and structured");

assert.equal(outcomeRowIsUpgradeableArtifact({ outcome: "crashed", evidence: "/gone/legacy.ips" }, "/"), false, "legacy IPS without a typed verdict must not inflate the typed upgradeable metric");
assert.equal(outcomeRowIsUpgradeableArtifact({ outcome: "crashed", evidence: "/gone/null.ips", crash_verdict: "null-deref-dos" }, "/"), false);
assert.equal(outcomeRowIsUpgradeableArtifact({ outcome: "crashed", evidence: "/gone/read.ips", crash_verdict: "oob-read-dos" }, "/"), true, "controlled/OOB-read neighbors remain convertible");
assert.equal(outcomeRowIsUpgradeableArtifact({ outcome: "crashed", evidence: "work/readback.log" }, "/"), true, "non-IPS runtime evidence remains admitted");
assert.equal(outcomeRowIsUpgradeableArtifact({ outcome: "parsed", evidence: "work/static-map.md" }, "/"), false, "parsed mapping evidence is not a runtime conversion artifact");
assert.equal(outcomeRowIsUpgradeableArtifact({ outcome: "hold", evidence: "work/preflight.log" }, "/"), false, "pre-target HOLD evidence is not a runtime conversion artifact");
assert.equal(outcomeRowIsUpgradeableArtifact({ outcome: "leaked", evidence: "work/readback.log" }, "/"), true, "a leaked runtime artifact remains eligible");

const opportunities = [
  {
    kind: "cloud-cap-mode-shaping",
    priority: 88,
    why: "Claude is capped",
    experiment: "route deterministic work while capped",
    oracle: "provider heartbeat",
    metric: "non-cloud metrics move",
  },
  {
    kind: "heavy-job-coexistence-profile",
    priority: 82,
    why: "heavy jobs active",
    experiment: "profile queue coexistence",
    oracle: "paired feedback rows",
    metric: "non-conflicting lanes progress",
  },
  {
    kind: "mlx-pressure-batch-sizing",
    priority: 80,
    why: "MLX active under single-lane cap",
    experiment: "benchmark smaller excerpt batches",
    oracle: "mlx-recon profile row",
    metric: "useful notes improve",
  },
  {
    kind: "artifact-to-impact-upgrade",
    priority: 79,
    why: "artifacts exist but zero converted outcomes",
    experiment: "drive one artifact toward target flag",
    oracle: "conversion artifact",
    metric: "converted increases",
  },
  {
    kind: "low-priority-note",
    priority: 40,
    why: "do not queue",
  },
  {
    kind: "unverified-usefulness-oracle",
    priority: 78,
    why: "useful combos lack oracle backing",
    experiment: "add cheap deterministic oracle",
    oracle: "replay artifact",
    metric: "useful_unverified decreases",
  },
  {
    kind: "useful-combo-oracle-gap",
    priority: 77,
    why: "useful combo lacks oracle backing",
    experiment: "wrap combo with deterministic oracle",
    oracle: "model_task_outcomes oracle row",
    metric: "guarded/candidate bucket explains outcome",
  },
  {
    kind: "useful-combo-oracle-gap",
    priority: 77,
    why: "duplicate class should not crowd out others",
    experiment: "duplicate",
    oracle: "duplicate",
    metric: "duplicate",
  },
  {
    kind: "top-log-signature-classifier",
    priority: 76,
    why: "seventh distinct row should wait behind the cap",
    experiment: "classify top recurring signature",
    oracle: "reproduction and negative test",
    metric: "signature count drops",
  },
];

const rows = capabilityOpportunityQueueRows(opportunities);
assert.deepEqual(rows.map((r) => r.target), [
  "capability-opportunity:cloud-cap-mode-shaping",
  "capability-opportunity:heavy-job-coexistence-profile",
  "capability-opportunity:mlx-pressure-batch-sizing",
  "capability-opportunity:artifact-to-impact-upgrade",
  "capability-opportunity:unverified-usefulness-oracle",
  "capability-opportunity:useful-combo-oracle-gap",
]);
assert.deepEqual(capabilityOpportunityQueueRows(opportunities, 2).map((r) => r.target), [
  "capability-opportunity:cloud-cap-mode-shaping",
  "capability-opportunity:heavy-job-coexistence-profile",
]);
assert.equal(rows.every((r) => r.kind === "capability-opportunity"), true);
assert.equal(rows.every((r) => r.skill === "meta-evolve"), true);
assert.equal(rows.every((r) => r.next_command === r.next), true, "capability queue rows must expose next_command for deterministic overseer consumers");
assert.match(rows[0].required_artifact, /provider heartbeat/);
assert.match(rows[0].required_artifact, /non-cloud metrics move/);
assert.match(pipelineSource, /m\.capability_backlog = m\.capability_opportunities\.length;/, "pipeline metrics must expose capability backlog as the active capability-opportunity count");

const scopedRows = capabilityOpportunityQueueRows([
  {
    kind: "starved-lane-combination-test",
    id: "starved-lane:high-reward-lead:browser-webcontent",
    priority: 91,
    experiment: "service browser target",
  },
  {
    kind: "starved-lane-combination-test",
    id: "starved-lane:stale-stage:quicktime-consumer",
    priority: 90,
    experiment: "service quicktime target",
  },
  {
    kind: "starved-lane-combination-test",
    id: "starved-lane:high-reward-lead:browser-webcontent",
    priority: 89,
    experiment: "duplicate exact target",
  },
]);
assert.deepEqual(scopedRows.map((r) => r.target), [
  "capability-opportunity:starved-lane:high-reward-lead:browser-webcontent",
  "capability-opportunity:starved-lane:stale-stage:quicktime-consumer",
]);

const baseQueue = Array.from({ length: 10 }, (_, i) => ({
  kind: "combined-vicinity",
  target: `combined-vicinity:${i}`,
  priority: 120 - i,
}));
const merged = injectCapabilityOpportunityQueueRows(baseQueue, rows, 8);
assert.equal(merged.length, 16);
assert.deepEqual(merged.slice(8, 14).map((r) => r.kind), [
  "capability-opportunity",
  "capability-opportunity",
  "capability-opportunity",
  "capability-opportunity",
  "capability-opportunity",
  "capability-opportunity",
]);
assert.equal(merged[0].target, "combined-vicinity:0");

const mixedQueue = [
  { kind: "blocker-unlock", target: "blocker-unlock:verification-lab", priority: 277, status: "unlock-task" },
  { kind: "package-repair", target: "submissions/hold", priority: 130, status: "hold" },
  { kind: "zero-click-scout", target: "zero-click-scout:a", priority: 190, next: "scout a" },
  { kind: "combined-vicinity", target: "combined-vicinity:a", priority: 114, required_artifact: "plan a" },
  { kind: "chain-synthesis", target: "chain-synthesis:a", priority: 163, required_artifact: "bridge a" },
  { kind: "memunsafe-radar-refresh", target: "memunsafe-radar:a", priority: 140, next: "refresh" },
  { kind: "chain-lane-cluster", target: "chain-lane:a", priority: 163, required_artifact: "lane a" },
  { kind: "chain-upgrade", target: "chain-upgrade:a", priority: 168, required_artifact: "upgrade a" },
  { kind: "high-reward-lead", target: "high-reward:a", priority: 195, required_artifact: "field a" },
  { kind: "high-reward-lead", target: "high-reward:b", priority: 195, required_artifact: "field b" },
  { kind: "high-reward-lead", target: "high-reward:c", priority: 195, required_artifact: "field c" },
];
const huntBudgetMerged = injectCapabilityOpportunityQueueRows(mixedQueue, rows.slice(0, 2), 8, { afterActionableHuntRows: true });
assert.equal(
  huntBudgetMerged.findIndex((r) => r.kind === "capability-opportunity"),
  10,
  "capability rows must be inserted after eight executable hunt rows, not after eight raw/admin rows",
);
assert.deepEqual(huntBudgetMerged.slice(2, 10).map((r) => r.kind), [
  "zero-click-scout",
  "combined-vicinity",
  "chain-synthesis",
  "memunsafe-radar-refresh",
  "chain-lane-cluster",
  "chain-upgrade",
  "high-reward-lead",
  "high-reward-lead",
]);

const terminalStatusQueue = [
  { kind: "chain-upgrade", target: "closed-sent", priority: 190, status: "sent", next: "already submitted" },
  { kind: "chain-lane-cluster", target: "closed-duplicate", priority: 188, status: "duplicate-suppressed", required_artifact: "canonical package owns it" },
  { kind: "zero-click-scout", target: "zero-click-scout:live", priority: 180, next: "materialize candidates" },
  { kind: "high-reward-lead", target: "high-reward:live", priority: 170, required_artifact: "field a" },
  { kind: "combined-vicinity", target: "combined-vicinity:later", priority: 160, required_artifact: "plan b" },
];
const terminalAwareMerged = injectCapabilityOpportunityQueueRows(terminalStatusQueue, rows.slice(0, 1), 2, { afterActionableHuntRows: true });
assert.equal(
  terminalAwareMerged.findIndex((r) => r.kind === "capability-opportunity"),
  4,
  "terminal sent/duplicate rows must not count as executable hunt rows when placing capability work",
);

const deduped = injectCapabilityOpportunityQueueRows(
  [{ kind: "capability-opportunity", target: "capability-opportunity:cloud-cap-mode-shaping" }],
  rows,
  1,
);
assert.equal(deduped.filter((r) => r.target === "capability-opportunity:cloud-cap-mode-shaping").length, 1);

const structuralRows = capabilityOpportunityQueueRows([
  {
    kind: "provider-cap-budgeting",
    priority: 68,
    why: "provider cap observed",
    experiment: "route deterministic work",
    oracle: "provider heartbeat plus pipeline movement",
    metric: "offline lanes progress",
  },
  {
    kind: "queue-kind-eval-seed",
    id: "queue-kind-eval-seed:queue-kind:known-wall:sample",
    priority: 66,
    why: "known-wall queue kind lacks measured combo",
    experiment: "append oracle-backed eval seed",
    oracle: "yield queue sample plus deterministic reviewer",
    metric: "model_capability covers known-wall",
  },
  {
    kind: "queue-row-oracle-contract",
    id: "queue-row-oracle-contract:package-upgrade:sample",
    priority: 63,
    why: "row has required_artifact/reject_if",
    experiment: "turn row contract into typed oracle",
    oracle: "deterministic artifact assertion",
    metric: "row advances or exits with complete blocker",
  },
  {
    kind: "low-priority-note",
    priority: 74,
    why: "still below threshold and not structural",
  },
]);
assert.deepEqual(structuralRows.map((r) => r.target), [
  "capability-opportunity:provider-cap-budgeting",
  "capability-opportunity:queue-kind-eval-seed:queue-kind:known-wall:sample",
  "capability-opportunity:queue-row-oracle-contract:package-upgrade:sample",
]);

const huntReadyDeferredRows = capabilityOpportunityQueueRows([
  {
    kind: "queue-kind-eval-seed",
    id: "queue-kind-eval-seed:queue-kind:high-reward-lead:sample",
    priority: 96,
    why: "advisory deterministic auto-measure can run in overseer",
  },
  {
    kind: "model-eval-seed",
    priority: 95,
    why: "advisory model measurement",
  },
  {
    kind: "package-hygiene-burn-down",
    priority: 83,
    why: "source/package capability must remain leaseable",
  },
], 6, { deferAdvisoryWhenHuntReady: true });
assert.deepEqual(
  huntReadyDeferredRows.map((r) => r.target),
  ["capability-opportunity:package-hygiene-burn-down"],
  "advisory queue-kind/model eval rows must not consume hunter queue slots while concrete hunt rows exist",
);

function alertMetrics(overrides = {}) {
  return {
    local_disabled: false,
    appleworm_mem: { ok: true },
    alerts: [],
    variants: {
      rows: 0,
      statuses: {},
      products: {},
      macos_coverage: {},
      ios_coverage: {},
      ipados_coverage: {},
      evidence: {},
      unclassified_taxonomy: {},
      unmapped_actionability: {},
      needs_diff_actionability: {},
      top: [],
      needs_diff_leads: [],
      diffed_leads: [],
      running: [],
    },
    capability_gates: { blocked: [] },
    submissions: { package_blockers: [], hardware_gated: [] },
    escalations: [],
    feedback: {},
    hunter: { cycles_window: 1, active: 0 },
    hunter_time_health: {},
    hunter_throughput: {},
    mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0 },
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    conversion: { window: 0, positive_rate: 1 },
    pipeline_trend: { rows: 0, deltas: {} },
    capability_opportunities: [{ kind: "queue-kind-eval-seed", priority: 96 }],
    yield_queue: [],
    queue_metrics: { by_kind: {}, expected_artifacts: [], package_blocker_reasons: {} },
    queue_service: { cycles_observed: 0, by_kind: {} },
    ...overrides,
  };
}

const advisoryWithReadyHunt = pipelineAlerts(alertMetrics({
  yield_queue: [{ kind: "zero-click-scout", status: "contextual-scout", next: "materialize candidates", required_artifact: "zero-click scout artifact" }],
})).join("\n");
assert.doesNotMatch(advisoryWithReadyHunt, /capability opportunity queue-kind-eval-seed/, "advisory queue-kind eval alerts must defer while executable hunt rows exist");

const advisoryWithM2CveMissReview = pipelineAlerts(alertMetrics({
  yield_queue: [{
    kind: "cve-miss-review",
    priority: 131,
    status: "required",
    lead_key: "apple-cve-cve-2026-43757-macos-26-6-kernel",
    next_command: "./bin/appleworm-mem apple-cves miss-reviews -status required -n 20 && ./bin/appleworm-mem apple-cves mark-miss-review -lead apple-cve-cve-2026-43757-macos-26-6-kernel -status complete -root-cause <typed-root-cause> -appleworm-change <typed-change> -evidence <source-commit-skill-intel-requeue-or-no-change-note>",
    required_artifact: "typed miss review answering why APPLEWORM did not find the published CVE plus a durable APPLEWORM change",
    why: "Published Apple CVE requires retrospective: macOS Tahoe 26.6 Kernel kernel priority=145 cvss=9.8",
  }],
})).join("\n");
assert.doesNotMatch(advisoryWithM2CveMissReview, /capability opportunity queue-kind-eval-seed/, "M2 runnable CVE miss-review rows must defer advisory queue-kind eval alerts");

const advisoryWithoutReadyHunt = pipelineAlerts(alertMetrics()).join("\n");
assert.match(advisoryWithoutReadyHunt, /capability opportunity queue-kind-eval-seed p96/, "advisory queue-kind eval alerts must run when no concrete hunt row is executable");

const advisoryWithOnlyTerminalRows = pipelineAlerts(alertMetrics({
  yield_queue: [
    { kind: "chain-upgrade", status: "sent", next: "already submitted" },
    { kind: "chain-lane-cluster", status: "duplicate-submitted", required_artifact: "canonical package owns it" },
  ],
})).join("\n");
assert.match(advisoryWithOnlyTerminalRows, /capability opportunity queue-kind-eval-seed p96/, "terminal sent/duplicate hunt rows must not defer advisory capability alerts");

const advisoryWithOnlyDeferredSubstatusRows = pipelineAlerts(alertMetrics({
  yield_queue: [
    { kind: "high-reward-lead", status: "open", status_substatus: "precondition-missing", next: "wait for runtime precondition", required_artifact: "runtime precondition" },
    { kind: "chain-upgrade", status: "open", status_substatus: "duplicate-submitted", next: "closed in submitted-surface ledger", required_artifact: "none" },
    { kind: "zero-click-scout", status: "open", status_substatus: "routed-lane-cluster", next: "cluster child already routed", required_artifact: "parent lane work" },
  ],
})).join("\n");
assert.match(advisoryWithOnlyDeferredSubstatusRows, /capability opportunity queue-kind-eval-seed p96/, "deferred/terminal hunt substatuses must not make advisory routing think concrete hunt work exists");

const advisoryWithSubmitReadyTargetFlagUpgrade = pipelineAlerts(alertMetrics({
  yield_queue: [{
    kind: "target-flag-upgrade",
    status: "submit-ready",
    owner: "autonomous",
    blocker_class: "target-flag",
    required_artifact: "real Target Flag capture",
  }],
})).join("\n");
assert.doesNotMatch(advisoryWithSubmitReadyTargetFlagUpgrade, /capability opportunity queue-kind-eval-seed/, "active submit-ready Target Flag upgrades must count as concrete hunt work for advisory deferral");

const advisoryWithSubmitReadyImpactUpgrade = pipelineAlerts(alertMetrics({
  yield_queue: [{
    kind: "impact-upgrade",
    status: "submission-ready",
    required_artifact: "protected bytes or protected-state mutation",
  }],
})).join("\n");
assert.doesNotMatch(advisoryWithSubmitReadyImpactUpgrade, /capability opportunity queue-kind-eval-seed/, "active submit-ready impact upgrades must count as concrete hunt work for advisory deferral");

const advisoryWithHoldConversionUpgrades = pipelineAlerts(alertMetrics({
  yield_queue: [
    {
      kind: "target-flag-upgrade",
      status: "hold",
      required_artifact: "real Target Flag capture",
    },
    {
      kind: "impact-upgrade",
      status: "hold",
      required_artifact: "protected bytes or protected-state mutation",
    },
  ],
})).join("\n");
assert.doesNotMatch(advisoryWithHoldConversionUpgrades, /capability opportunity queue-kind-eval-seed/, "hold conversion upgrade rows must count as concrete hunt work even without owner metadata");

const packageCapabilityWithReadyHunt = pipelineAlerts(alertMetrics({
  capability_opportunities: [{ kind: "package-hygiene-burn-down", priority: 96 }],
  yield_queue: [{ kind: "zero-click-scout", status: "contextual-scout", next: "materialize candidates" }],
})).join("\n");
assert.match(packageCapabilityWithReadyHunt, /capability opportunity package-hygiene-burn-down p96/, "package/source capability alerts must remain visible even when hunt rows are executable");

const actionableCapabilityBehindAdvisory = pipelineAlerts(alertMetrics({
  capability_opportunities: [
    { kind: "queue-kind-eval-seed", priority: 96 },
    { kind: "package-hygiene-burn-down", priority: 95 },
  ],
  yield_queue: [{ kind: "zero-click-scout", status: "contextual-scout", next: "materialize candidates" }],
})).join("\n");
assert.match(actionableCapabilityBehindAdvisory, /capability opportunity package-hygiene-burn-down p95/, "a suppressed advisory capability must not hide the first later actionable capability alert");

const promptWithReadyHunt = renderPipelinePrompt(alertMetrics({
  capability_opportunities: [
    { kind: "queue-kind-eval-seed", id: "queue-kind-eval-seed:queue-kind:high-reward-lead:sample", priority: 96, why: "advisory eval", experiment: "measure", oracle: "deterministic", metric: "model rows" },
    { kind: "model-eval-seed", id: "model-eval-seed", priority: 95, why: "advisory eval", experiment: "measure", oracle: "deterministic", metric: "model rows" },
    { kind: "package-hygiene-burn-down", id: "package-hygiene-burn-down", priority: 83, why: "package source fix", experiment: "fix", oracle: "package-lint", metric: "blockers" },
  ],
  yield_queue: [{ kind: "zero-click-scout", status: "contextual-scout", next: "materialize candidates", required_artifact: "zero-click scout artifact" }],
}));
assert.doesNotMatch(promptWithReadyHunt, /\[queue-kind-eval-seed\]/, "deferred advisory queue-kind eval rows must not be expanded into prompt tokens while hunt rows are executable");
assert.doesNotMatch(promptWithReadyHunt, /\[model-eval-seed\]/, "deferred advisory model eval rows must not be expanded into prompt tokens while hunt rows are executable");
assert.match(promptWithReadyHunt, /\[package-hygiene-burn-down\]/, "non-advisory package/source capability rows must remain expanded in the prompt");
assert.match(promptWithReadyHunt, /Deferred advisory capability opportunities.*queue-kind-eval-seed.*model-eval-seed/, "prompt must preserve a compact deferred advisory eval summary");

const localRuntimeCapability = pipelineAlerts(alertMetrics({
  local_disabled: true,
  capability_opportunities: [{ kind: "tart-base-refresh", priority: 96 }],
})).join("\n");
assert.doesNotMatch(localRuntimeCapability, /capability opportunity tart-base-refresh/, "local-disabled checkouts must not spend model passes on runtime-host capability alerts");

console.log("ok - test-pipeline-metrics-capability-queue");
