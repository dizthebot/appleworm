#!/usr/bin/env node
// Regression: queue-service lane attribution must read the feedback row's TYPED
// action_type before guessing a lane from the lead's product prefix.
//
// Observed 2026-09-05 in data/learning/pipeline_latest.json: the paired feedback rows for
// lead `apple-cve-cve-2026-28995-macos-26-5-app-intents` carried action_type=diff, but the
// lead had already left the yield queue, so identity lookup missed and the legacy prefix
// ladder defaulted every unqueued `apple-cve-*` lead to `variant-map`. Result:
// queue_service.by_kind["variant-diff"].cycles_since = 19 while diff work ran that cycle,
// which fired `queue starvation: variant-diff ...` on the rank-1 row, minted a
// `capability-opportunity:starved-lane:variant-diff:*` row, and steered focus rotation at a
// lane that was never starved.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { recentQueueService } from "./pipeline-metrics.mjs";

function makeRoot(feedbackRows, huntLogLines) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-"));
  fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
  fs.writeFileSync(
    path.join(root, "data", "learning", "feedback.jsonl"),
    feedbackRows.map((r) => JSON.stringify(r)).join("\n") + "\n",
  );
  fs.writeFileSync(path.join(root, "hunt.log"), huntLogLines.join("\n") + "\n");
  return root;
}

// The ledger-scan pass is time-windowed; drive attribution through the deterministic
// hunt.log `recorded feedback observation id=` path so the assertion cannot depend on a clock.
function pairedRows(id, lead, actionType) {
  const base = { id, lead, unix: 1788598224 };
  const typed = actionType === null ? {} : { action_type: actionType };
  return [
    { ...base, kind: "action", ...typed },
    { ...base, kind: "observation", ...typed },
  ];
}

function serviceFor({ id, lead, actionType, queueRows = [] }) {
  const root = makeRoot(pairedRows(id, lead, actionType), [
    "[cycle] ===== hunt cycle 1 =====",
    `recorded feedback observation id=${id}`,
  ]);
  try {
    return recentQueueService(root, queueRows);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

// ------------------------------------------------------- RED repro (the measured defect)
const diffed = serviceFor({
  id: "apple-cve-cve-2026-28995-macos-26-5-app-intents-dl73q1a1f0bc",
  lead: "apple-cve-cve-2026-28995-macos-26-5-app-intents",
  actionType: "diff",
});
assert.ok(
  diffed.by_kind["variant-diff"],
  "a typed action_type=diff row must credit the variant-diff lane even when the lead has left the queue",
);
assert.equal(diffed.by_kind["variant-diff"].cycles_since, 0);
assert.equal(
  diffed.by_kind["variant-map"],
  undefined,
  "diff work must not be misattributed to variant-map by the apple-cve prefix guess",
);

// ------------------------------------------- opposite edge 1: identity still outranks typed
// A lead the queue currently lists is the MOST specific evidence and must keep winning, so a
// queued lane cannot be starved by crediting its service to another lane.
const queued = serviceFor({
  id: "apple-cve-cve-2026-64784-safari-26-6-1-webkit-dl77dke5xqlk",
  lead: "apple-cve-cve-2026-64784-safari-26-6-1-webkit",
  actionType: "diff",
  queueRows: [{ kind: "variant-triage", lead_key: "apple-cve-cve-2026-64784-safari-26-6-1-webkit" }],
});
assert.ok(queued.by_kind["variant-triage"], "the queue row's own kind must still win over action_type");
assert.equal(
  queued.by_kind["variant-diff"],
  undefined,
  "typed action_type must not override the lane the row is actually queued as",
);

// --------------------------------- opposite edge 2: a namespaced lead key still wins
// `chain-upgrade:` is a lane the queue mints structurally; a diff action inside it must not be
// re-credited to variant-diff, or chain-upgrade acquires a NEW false starvation.
const namespaced = serviceFor({
  id: "chain-upgrade-x1",
  lead: "chain-upgrade:apple-cve-cve-2026-43769-macos-26-6-kernel",
  actionType: "diff",
});
assert.ok(namespaced.by_kind["chain-upgrade"], "a namespaced lead key must keep naming its own lane");
assert.equal(namespaced.by_kind["variant-diff"], undefined);

// ------------------------- opposite edge 3: untyped and non-diff rows keep the legacy guess
// Only `diff` names exactly one lane. Every other enum member, and an absent action_type, must
// still fall through to the legacy prefix behaviour rather than silently changing attribution.
for (const actionType of ["verify", "static-audit", "meta-evolve", "package", null]) {
  const legacy = serviceFor({
    id: `legacy-${actionType}`,
    lead: "apple-cve-cve-2026-65400-macos-26-6-1-screen-sharing",
    actionType,
  });
  assert.ok(
    legacy.by_kind["variant-map"],
    `action_type=${actionType} must keep the legacy apple-cve prefix attribution`,
  );
  assert.equal(legacy.by_kind["variant-diff"], undefined);
}

// A typed stage still outranks action_type: an apple-cve row observed at stage=diffed is
// triage work regardless of the action verb used to record it.
const stagedTriage = (() => {
  const id = "staged-triage";
  const lead = "apple-cve-cve-2026-65341-safari-26-6-1-webkit";
  const root = makeRoot(
    [
      { id, lead, kind: "action", action_type: "diff", stage: "diffed", unix: 1788598224 },
      { id, lead, kind: "observation", action_type: "diff", stage: "diffed", unix: 1788598224 },
    ],
    ["[cycle] ===== hunt cycle 1 =====", `recorded feedback observation id=${id}`],
  );
  try {
    return recentQueueService(root, []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
})();
assert.ok(stagedTriage.by_kind["variant-triage"], "a typed stage must still outrank the action_type map");
assert.equal(stagedTriage.by_kind["variant-diff"], undefined);

console.log("ok pipeline-metrics queue-service typed action_type attribution");
