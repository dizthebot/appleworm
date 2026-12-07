#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  applewormMemBinarySourceParity,
  feedbackIssuesCurrentlyClean,
  pipelineAlertFeedbackFingerprint,
  pipelineAlerts,
} from "./pipeline-metrics.mjs";

const source = "5a37f5293b741294a186736a50076531d49d5f2e";
const staleBinary = "d328b1db230f1496f84cd1237216510abf48ba37";

const stale = applewormMemBinarySourceParity({
  binaryRevision: staleBinary,
  sourceRevision: source,
  modified: true,
  containsSource: false,
});
assert.equal(stale.ok, false);
assert.match(stale.detail, /binary=d328b1db230f source=5a37f5293b74 vcs\.modified=true binary does not contain source/);

const cleanDescendant = applewormMemBinarySourceParity({
  binaryRevision: source,
  sourceRevision: source,
  modified: false,
  containsSource: true,
});
assert.equal(cleanDescendant.ok, true);
assert.match(cleanDescendant.detail, /binary=5a37f5293b74 contains source=5a37f5293b74/);

const dirtyButCurrent = applewormMemBinarySourceParity({
  binaryRevision: source,
  sourceRevision: source,
  modified: true,
  containsSource: true,
});
assert.equal(dirtyButCurrent.ok, true);
assert.match(dirtyButCurrent.detail, /source paths unchanged/);

const recursiveRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-pipeline-active-feedback-"));
const recursiveMarker = path.join(recursiveRoot, "feedback-called");
const recursiveMem = path.join(recursiveRoot, "appleworm-mem");
fs.writeFileSync(recursiveMem, `#!/bin/sh\nprintf called > ${JSON.stringify(recursiveMarker)}\necho 'FEEDBACK ISSUES: none active'\n`);
fs.chmodSync(recursiveMem, 0o755);
const prevPipelineActive = process.env.APPLEWORM_PIPELINE_METRICS_ACTIVE;
process.env.APPLEWORM_PIPELINE_METRICS_ACTIVE = "1";
try {
  assert.equal(
    feedbackIssuesCurrentlyClean(recursiveRoot, { memBin: recursiveMem }),
    false,
    "active pipeline metrics collection must not recursively invoke appleworm-mem feedback issues",
  );
  assert.equal(fs.existsSync(recursiveMarker), false, "recursive feedback checker should not execute under the active guard");
} finally {
  if (prevPipelineActive === undefined) delete process.env.APPLEWORM_PIPELINE_METRICS_ACTIVE;
  else process.env.APPLEWORM_PIPELINE_METRICS_ACTIVE = prevPipelineActive;
}

const alerts = pipelineAlerts({
  appleworm_mem: {
    ok: false,
    detail: stale.detail,
  },
  variants: { statuses: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, needs_diff_leads: [], diffed_leads: [], running: [] },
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
  capability_opportunities: [],
  yield_queue: [],
  queue_metrics: { by_kind: {} },
  queue_service: { cycles_observed: 0, by_kind: {} },
});

assert.ok(alerts.some((line) => /appleworm-mem binary\/source drift/.test(line)), "stale appleworm-mem binary must be visible in pipeline alerts");
assert.equal(
  pipelineAlertFeedbackFingerprint(alerts.find((line) => /appleworm-mem binary\/source drift/.test(line))),
  "appleworm-mem:binary-source-drift",
);

console.log("ok - test-pipeline-metrics-appleworm-mem");
