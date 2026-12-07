#!/usr/bin/env node
import assert from "node:assert/strict";

import { pipelineAlertFeedbackFingerprint, pipelineAlerts } from "./pipeline-metrics.mjs";

function metrics(noHelpHurt, repeatableNoHelpHurt = noHelpHurt) {
  return {
    variants: {
      statuses: {},
      macos_coverage: {},
      evidence: {},
      needs_diff_actionability: {},
      needs_diff_leads: [],
      diffed_leads: [],
      running: [],
      last_refresh_unix: Math.floor(Date.now() / 1000),
    },
    queue_metrics: { by_kind: {}, package_blocker_reasons: {} },
    queue_consistency: {},
    queue_service: { cycles_observed: 0, by_kind: {} },
    submissions: { package_blockers: [], hardware_gated: [] },
    escalations: [],
    yield_queue: [],
    capability_gates: {},
    feedback: { unpaired_actions: 0, unpaired_observations: 0, missing_memory_write: 0 },
    hunter: { cycles_window: 1, active: 0, providers: "providers=codex:ok" },
    hunter_time_health: {},
    mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0 },
    model_capability: { review_required: 0 },
    research_intel: { sources: 1 },
    history: {
      effect_recent: {
        no_help_hurt: noHelpHurt,
        repeatable_no_help_hurt: repeatableNoHelpHurt,
        helped: 0,
        recent_checked: 10,
      },
      memory_source_fix_pending: 0,
    },
    log_telemetry: { counts: { errors: 0, stalls: 0 } },
    capability_opportunities: [],
    conversion: { window: 0, positive_rate: 0 },
    recent_moved_items: { symptoms: [] },
  };
}

assert.equal(
  pipelineAlerts(metrics(1)).some((alert) => alert.includes("recent intervention history")),
  false,
  "one isolated ineffective verdict must stay advisory after its scope is guarded",
);
assert.equal(
  pipelineAlerts(metrics(2, 0)).some((alert) => alert.includes("recent intervention history")),
  false,
  "scoped ineffective verdicts already blocked by intervention admission must stay advisory",
);
assert.equal(
  pipelineAlerts(metrics(2, 2)).some((alert) => alert.includes("recent intervention history has repeatable NO-HELP/HURT 2/10")),
  true,
  "a repeated global ineffective pattern must remain a hard pipeline alert",
);

const rewardOnly = metrics(0);
rewardOnly.conversion = { window: 100, positive: 99, positive_rate: 0.99, novel: 0, converted: 0, artifacts: 90 };
assert.equal(
  pipelineAlerts(rewardOnly).some((alert) => alert.startsWith("outcome conversion stalled:")),
  true,
  "high positive rewards must not conceal a mature window with no converted outcomes",
);
for (const conversion of [
  { ...rewardOnly.conversion, converted: 1 },
  { ...rewardOnly.conversion, novel: 1 },
  { ...rewardOnly.conversion, novel: undefined },
  { window: 100, positive: 99, positive_rate: 0.99 },
  { ...rewardOnly.conversion, window: 49 },
]) {
  assert.equal(
    pipelineAlerts({ ...rewardOnly, conversion }).some((alert) => alert.startsWith("outcome conversion stalled:")),
    false,
    "novel, converted, unknown, or immature windows must not claim zero conversion",
  );
}
assert.equal(
  pipelineAlertFeedbackFingerprint("outcome conversion stalled: 0/100 outcomes converted; positive rewards 99"),
  "conversion:stalled",
);
assert.equal(
  pipelineAlertFeedbackFingerprint("outcome conversion stalled: 0/250 outcomes converted; positive rewards 148"),
  "conversion:stalled",
  "changing reward and window counts must not fork the same repair issue",
);

console.log("pipeline intervention alert tests: PASS");
