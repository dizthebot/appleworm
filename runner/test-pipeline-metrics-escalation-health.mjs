#!/usr/bin/env node
import assert from "node:assert/strict";
import { pipelineAlerts } from "./pipeline-metrics.mjs";

function baseMetrics(overrides = {}) {
  return {
    variants: {
      statuses: {},
      macos_coverage: {},
      evidence: {},
      needs_diff_actionability: {},
      needs_diff_leads: [],
      diffed_leads: [],
      running: [],
    },
    queue_metrics: { by_kind: {}, package_blocker_reasons: {} },
    queue_consistency: {},
    queue_service: { cycles_observed: 0, by_kind: {} },
    capability_gates: { blocked: [] },
    submissions: { package_blockers: [], hardware_gated: [] },
    escalations: [],
    feedback: {},
    hunter: { cycles_window: 1, active: 1, window_min: 10 },
    hunter_time_health: {},
    mlx: {},
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    capability_opportunities: [],
    conversion: { window: 0, positive_rate: 0 },
    recent_moved_items: { symptoms: [] },
    ...overrides,
  };
}

const quietAlerts = pipelineAlerts(baseMetrics({
  yield_queue: [
    {
      kind: "chain-lane-cluster",
      target: "chain-lane-cluster:privileged-consumer-conversion-lane",
      lead_key: "chain-lane-cluster:privileged-consumer-conversion-lane",
    },
  ],
  escalations: [
    {
      lead: "chain-lane-cluster:privileged-consumer-conversion-lane",
      since_progress: 249,
      last_attempt_unix: 1786205180,
    },
    {
      lead: "sideeffect-tcc-calaccessd-forged-cadobjectid-write",
      since_progress: 120,
      package_status: "sent",
    },
  ],
}));
assert.equal(
  quietAlerts.some((line) => line.includes("escalation stuck")),
  false,
  "submitted package rows and lane clusters covered by the current yield queue must not page as stuck escalations",
);

const preTargetBlockedAlerts = pipelineAlerts(baseMetrics({
  yield_queue: [],
  escalations: [
    {
      lead: "queue-recovery:fresh-primitive-discovery",
      since_progress: 159,
      pre_target_blocked: true,
      pre_target_blocked_set: true,
      next: "PRE_TARGET session-absent: controller present but no named owned connected peer; TARGET_TRIGGER_SENT=0",
    },
  ],
}));
assert.equal(
  preTargetBlockedAlerts.some((line) => line.includes("escalation stuck")),
  false,
  "structured pre-target blocker rows are not software-stuck escalations",
);

const stuckAlerts = pipelineAlerts(baseMetrics({
  yield_queue: [],
  escalations: [
    {
      lead: "uncovered-primitive-conversion",
      since_progress: 120,
      last_attempt_unix: 1786205180,
    },
  ],
}));
assert.ok(
  stuckAlerts.some((line) => line === "escalation stuck uncovered-primitive-conversion attempts=120"),
  "uncovered non-submitted escalation rows still need a stuck alert",
);

// A lead the Go scheduler is holding on its typed stale backoff (escalate-list
// stale_cooldown_remaining_sec>0) is parked with freshness, not still burning cycles.
const cooldownParkedAlerts = pipelineAlerts(baseMetrics({
  yield_queue: [],
  escalations: [
    {
      lead: "quicklook-security-qlgenerator-oob-read-conversion",
      since_progress: 134,
      last_attempt_unix: 1791548415,
      pre_target_blocked_set: true,
      stale_cooldown_remaining_sec: 244781,
    },
  ],
}));
assert.equal(
  cooldownParkedAlerts.some((line) => line.includes("escalation stuck")),
  false,
  "a scheduler-cooldown-parked escalation must not page as stuck",
);

// Opposite edge: once the cooldown lapses (0 or absent) the same stuck row pages again.
const cooldownLapsedAlerts = pipelineAlerts(baseMetrics({
  yield_queue: [],
  escalations: [
    {
      lead: "quicklook-security-qlgenerator-oob-read-conversion",
      since_progress: 134,
      last_attempt_unix: 1791548415,
      pre_target_blocked_set: true,
      stale_cooldown_remaining_sec: 0,
    },
  ],
}));
assert.ok(
  cooldownLapsedAlerts.some((line) => line === "escalation stuck quicklook-security-qlgenerator-oob-read-conversion attempts=134"),
  "an eligible (cooldown-lapsed) stuck escalation must still page",
);
