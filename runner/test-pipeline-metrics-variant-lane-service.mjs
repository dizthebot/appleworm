#!/usr/bin/env node
// Regression: the aggregate variant-lane starvation signal must count EVERY variant queue kind,
// not a hardcoded two-kind subset.
//
// Observed 2026-09-06 in data/learning/pipeline_latest.json:
//   queue_service.cycles_observed = 5
//   queue_service.by_kind["variant-map"] = { count: 2, last_cycle: 5, cycles_since: 0 }
//   variant_service = { cycles_observed: 5, cycles_since_variant: 5 }
// The variant lane was serviced on the NEWEST cycle, yet the metric reported the maximal
// never-serviced fallback, because variantServiceFromQueueService hardcoded
// ["variant-triage", "variant-diff"] and dropped `variant-map` — a kind this same module lists in
// PIPELINE_ACTIONABLE_HUNT_KINDS, checks with queueKindStarved("variant-map"), and the live queue
// emits (`yield-plan next -n 40` -> variant-map: 1).
//
// The false maximum feeds adaptive-control's queue.variant_cycles_since and steers focus rotation,
// and it is the trigger for the overseer's documented "variant STALLED/IDLE" remediation: restage
// IPSWs and launch the RAM-heavy detached variant-refresh for a lane that is already running.
import assert from "node:assert/strict";
import { patchBypassHealth, variantLaneKinds, variantServiceFromQueueService } from "./pipeline-metrics.mjs";

const svc = (cyclesObserved, byKind) => ({ cycles_observed: cyclesObserved, by_kind: byKind });

// ------------------------------------------------------------- RED repro (the measured defect)
const measured = svc(5, {
  "variant-map": { count: 2, last_cycle: 5, cycles_since: 0 },
  "chain-upgrade": { count: 1, last_cycle: 2, cycles_since: 3 },
  "high-reward-lead": { count: 1, last_cycle: 4, cycles_since: 1 },
});
assert.equal(
  variantServiceFromQueueService(measured).cycles_since_variant,
  0,
  "variant-map serviced on the newest cycle must report cycles_since_variant=0, not the never-serviced fallback",
);

// -------------------------------------------- OPPOSITE EDGE: real starvation must still report
// No variant-* kind serviced at all -> the never-serviced fallback is CORRECT and must survive.
const genuinelyStarved = svc(5, {
  "chain-upgrade": { count: 1, last_cycle: 2, cycles_since: 3 },
  "high-reward-lead": { count: 1, last_cycle: 4, cycles_since: 1 },
});
assert.equal(
  variantServiceFromQueueService(genuinelyStarved).cycles_since_variant,
  5,
  "a window with no variant lane serviced must still report full starvation",
);

// A variant lane serviced only long ago must report that distance, not 0.
assert.equal(
  variantServiceFromQueueService(svc(9, { "variant-diff": { count: 1, last_cycle: 2, cycles_since: 7 } })).cycles_since_variant,
  7,
  "a stale variant lane must report its real distance",
);

// ------------------------------------------------------- pre-existing behaviour is preserved
assert.equal(
  variantServiceFromQueueService(svc(6, {
    "variant-diff": { count: 1, last_cycle: 5, cycles_since: 1 },
    "variant-triage": { count: 1, last_cycle: 2, cycles_since: 4 },
  })).cycles_since_variant,
  1,
  "min across the originally-listed variant kinds is unchanged",
);

// MIN semantics across a widened set: the freshest variant lane wins.
assert.equal(
  variantServiceFromQueueService(svc(8, {
    "variant-diff": { count: 1, last_cycle: 3, cycles_since: 5 },
    "variant-map": { count: 1, last_cycle: 8, cycles_since: 0 },
  })).cycles_since_variant,
  0,
  "the freshest variant lane sets the aggregate distance",
);

// -------------------------------------------------------- admission is the KIND namespace only
const kinds = variantLaneKinds(measured);
assert.ok(kinds.includes("variant-map"), "variant-map must be an admitted variant lane");
assert.ok(kinds.includes("variant-diff") && kinds.includes("variant-triage"), "original lanes stay admitted");
for (const kind of kinds) {
  assert.ok(/^variant-/.test(kind), `non-variant kind leaked into the lane set: ${kind}`);
}
assert.ok(!kinds.includes("chain-upgrade"), "a non-variant serviced kind must never be admitted");
assert.ok(!kinds.includes("high-reward-lead"), "a non-variant serviced kind must never be admitted");

// A newly emitted variant lane is picked up from the observed kinds with no code edit.
assert.ok(
  variantLaneKinds(svc(3, { "variant-needs-diff": { count: 1, last_cycle: 3, cycles_since: 0 } })).includes("variant-needs-diff"),
  "an observed variant-* kind must be admitted without a hardcoded list edit",
);
assert.equal(
  variantServiceFromQueueService(svc(3, { "variant-needs-diff": { count: 1, last_cycle: 3, cycles_since: 0 } })).cycles_since_variant,
  0,
  "an observed variant-* kind must clear the starvation fallback",
);

// A prose-shaped token that merely mentions the word must not be admitted.
assert.ok(
  !variantLaneKinds(svc(3, { "kernel-variant": { count: 1, last_cycle: 3, cycles_since: 0 } })).includes("kernel-variant"),
  "admission is the variant- namespace prefix, never a substring mention",
);

// ------------------------------------------------------------------------- degenerate inputs
assert.equal(variantServiceFromQueueService(undefined).cycles_since_variant, 0, "absent queue service must not throw");
assert.equal(variantServiceFromQueueService(svc(4, {})).cycles_since_variant, 4, "empty by_kind falls back to cycles_observed");

const patchBypass = patchBypassHealth({
  yield_queue: [
    { kind: "variant-mutation" },
    { kind: "cve-miss-review" },
    { kind: "high-reward-lead" },
  ],
  queue_service: svc(8, { "variant-mutation": { count: 1, last_cycle: 8, cycles_since: 0 } }),
  variants: {
    statuses: { "needs-diff": 12, diffed: 4 },
    miss_review_required: 7,
    variant_demand: { missing_builds: [{ build: "25G83", rows: 99 }] },
  },
});
assert.equal(patchBypass.active, true, "patch-bypass projection must be explicit when variant/CVE learning work exists");
assert.equal(patchBypass.queue_by_kind["variant-mutation"], 1);
assert.equal(patchBypass.learning_queue_by_kind["cve-miss-review"], 1);
assert.equal(patchBypass.blocked_cve_rows, 99);
assert.equal(patchBypass.service_cycles_since, 0);

const compactedPatchBypass = patchBypassHealth({
  queue_metrics: {
    by_kind: {
      "variant-diff": 4,
      "cve-miss-review": 3,
      "blocker-unlock": 1,
    },
  },
  variants: {
    statuses: { "needs-diff": 12, diffed: 4 },
    miss_review_required: 7,
    variant_demand: { missing_builds: [{ build: "25G83", rows: 99 }] },
  },
});
assert.equal(compactedPatchBypass.active, true, "compacted status snapshots must still expose patch-bypass health");
assert.equal(compactedPatchBypass.queue_by_kind["variant-diff"], 4);
assert.equal(compactedPatchBypass.learning_queue_by_kind["cve-miss-review"], 3);
assert.equal(compactedPatchBypass.blocked_cve_rows, 99);

console.log("PASS test-pipeline-metrics-variant-lane-service");
