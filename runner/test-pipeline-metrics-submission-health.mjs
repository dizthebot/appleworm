#!/usr/bin/env node
import assert from "node:assert/strict";

import { pipelineAlertFeedbackFingerprint, pipelineAlerts } from "./pipeline-metrics.mjs";

const now = Math.floor(Date.now() / 1000);

function baseMetrics() {
  return {
    appleworm_mem: { ok: true },
    self_audit: { available: true, blocking: [], warnings: [], stale: false },
    hunter: {},
    hunter_time_health: {},
    hunter_throughput: {},
    variants: {
      statuses: {},
      products: {},
      evidence: { missing_count: 0, missing: [] },
      macos_coverage: { target_count: 0, pairs: [] },
      ios_coverage: { pairs: [] },
      ipados_coverage: { pairs: [] },
      running: [],
      unmapped_actionability: {},
      needs_diff_actionability: {},
      needs_diff_leads: [],
      diffed_leads: [],
      terminal_sibling_drift: [],
      top: [],
      variant_demand: { missing_builds: [] },
      lifecycle_audit: {},
    },
    yield_queue: [],
    queue_metrics: { by_kind: {}, source_available: true, package_blocker_reasons: {}, expected_artifacts: [] },
    queue_consistency: {},
    submissions: {
      package_blockers: [],
      hardware_gated: [],
      package_status_counts: {},
      submit_ready_status_count: 0,
      submit_ready_packages: [],
    },
    escalations: [],
    capability_gates: {},
    feedback: {},
    mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0 },
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    conversion: { window: 0, positive_rate: 1 },
    capability_opportunities: [],
  };
}

const queueUnavailableReady = pipelineAlerts({
  ...baseMetrics(),
  queue_metrics: { by_kind: {}, source_available: false, source_unavailable_reason: "yield-plan timed out", package_blocker_reasons: {}, expected_artifacts: [] },
  submissions: {
    ...baseMetrics().submissions,
    submit_ready_status_count: 2,
    submit_ready_packages: [{ target: "submissions/pkg-a" }, { target: "submissions/pkg-b" }],
  },
});
assert.ok(
  queueUnavailableReady.some((line) => /submit-ready package visibility degraded: 2 PACKAGE_STATUS submit-ready/.test(line)),
  "submit-ready PACKAGE_STATUS rows must stay visible when package handoff queue is unavailable",
);

const staleOutput = pipelineAlerts({
  ...baseMetrics(),
  submissions: {
    ...baseMetrics().submissions,
    package_status_counts: { sent: 1 },
    last_output_status: {
      target: "submissions/old-sent",
      status: "sent",
      updated_unix: now - 8 * 24 * 3600,
    },
  },
});
const staleLine = staleOutput.find((line) => /^critical-output stale:/.test(line));
assert.ok(staleLine, "critical output starvation must be a pipeline alert independent of generic finding age");
assert.equal(pipelineAlertFeedbackFingerprint(staleLine), "critical-output:stale");

const activeReadySuppressesStale = pipelineAlerts({
  ...baseMetrics(),
  submissions: {
    ...baseMetrics().submissions,
    submit_ready_status_count: 1,
    package_status_counts: { "submit-ready": 1 },
    last_output_status: {
      target: "submissions/old-ready",
      status: "submit-ready",
      updated_unix: now - 8 * 24 * 3600,
    },
  },
});
assert.equal(
  activeReadySuppressesStale.some((line) => /^critical-output stale:/.test(line)),
  false,
  "active submit-ready work is output, not stale critical-output debt",
);

console.log("ok - test-pipeline-metrics-submission-health");
