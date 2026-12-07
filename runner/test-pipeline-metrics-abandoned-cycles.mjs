#!/usr/bin/env node
// The stale-action watchdog synthesizes an observation for every hunt cycle that died before
// writing its own, which zeroes unpaired_actions AND abandoned_actions, and those rows are
// deliberately excluded from the transient-infra skew rate. Measured 2026-08-27 the live ledger
// carried 14% watchdog-reconciled actions while doctor, hunter stall counters, and every pipeline
// feedback metric reported zero. These assertions pin the counter and the alert that close that
// blind spot, plus the opposite edge so a healthy loop stays quiet.
import assert from "node:assert/strict";
import fs from "node:fs";
import { pipelineAlerts } from "./pipeline-metrics.mjs";

const source = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");
assert.match(source, /reconciled_actions: n\(\/reconciled actions/, "pipeline feedback metrics must parse the reconciled-action count from the ledger summary");
assert.match(source, /const FEEDBACK_RECONCILED_WARN_RATE = 0\.10;/, "pipeline alert threshold must mirror learning.FeedbackReconciledActionWatchThreshold");
assert.match(source, /const FEEDBACK_RECONCILED_MIN_ACTIONS = 40;/, "pipeline alert sample floor must mirror learning.FeedbackReconciledActionMinActions");
assert.match(source, /reconciled_actions=\$\{m\.feedback\.reconciled_actions\}/, "overseer feedback digest must show the abandoned-cycle share");

function metrics(feedback) {
  return {
    local_disabled: false,
    appleworm_mem: { ok: true },
    alerts: [],
    variants: { rows: 0, statuses: {}, products: {}, macos_coverage: {}, ios_coverage: {}, ipados_coverage: {}, evidence: {}, unclassified_taxonomy: {}, unmapped_actionability: {}, needs_diff_actionability: {}, top: [], needs_diff_leads: [], diffed_leads: [], running: [] },
    capability_gates: { blocked: [] },
    submissions: { package_blockers: [], hardware_gated: [] },
    escalations: [],
    feedback: { unpaired_actions: 0, unpaired_observations: 0, missing_memory_write: 0, abandoned_actions: 0, ...feedback },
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
    capability_opportunities: [],
    yield_queue: [],
    queue_metrics: { by_kind: {}, expected_artifacts: [], package_blocker_reasons: {} },
    queue_service: { cycles_observed: 0, by_kind: {} },
  };
}
const alertsFor = (feedback) => pipelineAlerts(metrics(feedback)).filter((a) => /abandoned hunt cycles/.test(a));

// RED edge: the exact live shape — every legacy counter clean, cycles quietly lost.
const lost = alertsFor({ reconciled_actions: 17, actions: 123 });
assert.equal(lost.length, 1, `abandoned-cycle regression must alert: ${JSON.stringify(pipelineAlerts(metrics({ reconciled_actions: 17, actions: 123 })))}`);
assert.match(lost[0], /17\/123 actions auto-closed/, lost[0]);
assert.match(lost[0], /14%/, lost[0]);

// GREEN edge 1: the historical steady-state rate (~5%) must stay quiet or the alert is noise.
assert.equal(alertsFor({ reconciled_actions: 6, actions: 123 }).length, 0, "steady-state reconciliation rate must not alert");
// GREEN edge 2: too few actions to be a rate rather than noise.
assert.equal(alertsFor({ reconciled_actions: 5, actions: 10 }).length, 0, "small-sample window must not alert");
// GREEN edge 3: a loop with zero abandoned cycles.
assert.equal(alertsFor({ reconciled_actions: 0, actions: 400 }).length, 0, "healthy loop must not alert");
// Must-still-fire edge: the pre-existing ledger-debt alert is untouched.
assert.ok(
  pipelineAlerts(metrics({ unpaired_actions: 3, reconciled_actions: 0, actions: 400 })).some((a) => /feedback ledger debt/.test(a)),
  "existing feedback ledger debt alert must still fire",
);

console.log("ok test-pipeline-metrics-abandoned-cycles");
