#!/usr/bin/env node
import assert from "node:assert/strict";
import { pipelineAlerts } from "./pipeline-metrics.mjs";

function metrics(overrides = {}) {
  return {
    local_disabled: false,
    appleworm_mem: { ok: true },
    variants: {
      statuses: {},
      macos_coverage: {
        target_count: 5,
        usable_inputs: 0,
        expected_pairs: 4,
        ready_pairs: 0,
        cached_pairs: 0,
        kernel_inputs: 0,
        kernel_ready_pairs: 0,
        targets: [],
      },
      ios_coverage: {
        pairs: [{ cached: false, missing_inputs: ["26.6(23G71)"], kernel_ready: false, missing_kernel_inputs: ["26.6(23G71):missing"] }],
      },
      ipados_coverage: {
        pairs: [{ cached: false, missing_inputs: ["26.6(23G71)"], kernel_ready: false, missing_kernel_inputs: ["26.6(23G71):missing"] }],
      },
      evidence: {},
      needs_diff_actionability: {},
      needs_diff_leads: [],
      diffed_leads: [],
      running: [],
      last_refresh_unix: 0,
    },
    capability_gates: {
      blocked: [{
        key: "sip-on-tart",
        blocked_count: 3,
        configured: "macos-27-sipon",
        present: false,
        blocked: [{ lead: "blocked-lead" }],
      }],
    },
    submissions: { package_blockers: [{ package: "submissions/hold" }], hardware_gated: [] },
    escalations: [],
    feedback: {},
    hunter: { cycles_window: 0, active: 0, window_min: 10 },
    hunter_time_health: {},
    hunter_throughput: {},
    mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0 },
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    conversion: { window: 0, positive_rate: 1 },
    capability_opportunities: [{ kind: "queue-kind-eval-seed", priority: 96 }],
    yield_queue: [],
    queue_metrics: { by_kind: {} },
    queue_service: { cycles_observed: 0, by_kind: {} },
    ...overrides,
  };
}

const enabledAlerts = pipelineAlerts(metrics()).join("\n");
assert.match(enabledAlerts, /ios variant missing inputs/);
assert.match(enabledAlerts, /ipados variant missing kernel inputs/);
assert.match(enabledAlerts, /capability gate sip-on-tart/);
assert.match(enabledAlerts, /macOS last-five inputs staged 0\/5/);
assert.match(enabledAlerts, /variant-refresh has no timestamped completion/);
assert.match(enabledAlerts, /submission package blockers 1/);
assert.match(enabledAlerts, /capability opportunity queue-kind-eval-seed p96/);
assert.match(enabledAlerts, /hunter idle/);

const packageUpgradeOnlyAlerts = pipelineAlerts(metrics({
  submissions: { package_blockers: [{ kind: "package-upgrade", target: "submissions/needs-impact" }], hardware_gated: [] },
})).join("\n");
assert.doesNotMatch(packageUpgradeOnlyAlerts, /submission package blockers/);
const packageRepairAlerts = pipelineAlerts(metrics({
  submissions: { package_blockers: [{ kind: "package-repair", target: "submissions/repair" }], hardware_gated: [] },
})).join("\n");
assert.match(packageRepairAlerts, /submission package blockers 1/);

const disabledAlerts = pipelineAlerts(metrics({ local_disabled: true })).join("\n");
assert.doesNotMatch(disabledAlerts, /variant missing inputs/);
assert.doesNotMatch(disabledAlerts, /variant missing kernel inputs/);
assert.doesNotMatch(disabledAlerts, /capability gate sip-on-tart/);
assert.doesNotMatch(disabledAlerts, /macOS last-five inputs staged/);
assert.doesNotMatch(disabledAlerts, /macOS last-five ready pairs/);
assert.doesNotMatch(disabledAlerts, /macOS last-five diff coverage/);
assert.doesNotMatch(disabledAlerts, /macOS kernelcache inputs staged/);
assert.doesNotMatch(disabledAlerts, /variant-refresh has no timestamped completion/);
assert.doesNotMatch(disabledAlerts, /hunter idle/);
assert.match(disabledAlerts, /submission package blockers 1/);
assert.match(disabledAlerts, /capability opportunity queue-kind-eval-seed p96/);

const incompleteManifestAlerts = pipelineAlerts(metrics({
  local_disabled: true,
  variants: {
    ...metrics().variants,
    macos_coverage: { target_count: 3, targets: [] },
  },
})).join("\n");
assert.match(incompleteManifestAlerts, /macOS last-five target manifest incomplete 3\/5/, "source/intel manifest gaps must remain visible under local disable");

console.log("ok - test-pipeline-metrics-local-disabled");
