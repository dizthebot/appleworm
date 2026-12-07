#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { capabilityOpportunities } from "./adaptive-control.mjs";
import { capabilityOpportunityQueueRows, memorySourceFixProposals, pipelineAlerts } from "./pipeline-metrics.mjs";

function git(root, args, env = {}) {
  return execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, ...env },
  }).trim();
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-memory-source-"));
fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });

const proposal = {
  unix: 100,
  tier: "loop",
  change: "Proposal: hash/truncate directory component in internal/huntstrategy/learning/leadspace.go:109 while retaining full key in manifest; add overlong-key unit test",
};
fs.writeFileSync(path.join(root, "data", "learning", "interventions.jsonl"), `${JSON.stringify(proposal)}\n`);

const hunterProbeFeedback = {
  unix: 110,
  detail: "WARN: live hunter workers detail=process probe unavailable fingerprint=live hunter workers resolution_key=doctor:live hunter workers",
  reproduce: "launchctl print system/com.appleworm.hunt 2>&1; launchctl print system/com.appleworm.overseer 2>&1; pgrep -fl 'runner/(hunt-(orchestrator|claude)|overseer).mjs'; appleworm-mem doctor",
  resolver: "inspect launchd/process/git state on the M2 runtime; restart or repair the source/deploy path; verify with appleworm-mem doctor",
  note: "runner/hunt-orchestrator.mjs remains the source surface named by the feedback text",
};
fs.writeFileSync(path.join(root, "data", "learning", "feedback.jsonl"), `${JSON.stringify(hunterProbeFeedback)}\n`);

const generatedPipelineAlertFeedback = {
  unix: 120,
  lead: "appleworm-issue:pipeline-pipeline_alert",
  target: "pipeline alert",
  input: [
    "detail=memory source-fix proposals pending implementation 4",
    "resolution_key=pipeline:memory source-fix proposals pending implementation N",
    "reproduce=node runner/pipeline-metrics.mjs --json",
    "resolver=inspect runner/pipeline-metrics.mjs and repair the backing stage",
  ].join("\n"),
  memory_write: "structured issue fed into feedback; repair stale metrics or record an external blocker",
};
fs.appendFileSync(
  path.join(root, "data", "learning", "feedback.jsonl"),
  `${JSON.stringify(generatedPipelineAlertFeedback)}\n`,
);

const preImplementationPending = memorySourceFixProposals(root);
assert.equal(
  preImplementationPending.length,
  1,
  "only the explicit Proposal intervention is source-fix work; generated alerts and generic health resolvers must not recursively become proposals",
);
assert.deepEqual(preImplementationPending[0].paths, ["internal/huntstrategy/learning/leadspace.go"]);

const completedOperationalAction = {
  unix: 130,
  kind: "action",
  action_type: "meta-evolve",
  target: "runner/overseer-source-request-drain.mjs candidate-fixed retirement",
  input: "retire exact requests after validating named source fixes",
  expected_artifact: "moved request files plus retirement receipts",
  memory_write_kind: "none",
};
assert.equal(
  memorySourceFixProposals(root, {
    interventions: [],
    overseerMemory: [],
    feedback: [completedOperationalAction],
  }).length,
  0,
  "an operational feedback action that mutates runtime request state must not become a source-fix proposal merely because its oracle mentions source fixes",
);

assert.equal(
  memorySourceFixProposals(root, {
    interventions: [],
    overseerMemory: [],
    feedback: [{
      ...completedOperationalAction,
      input: "Proposal: add a bounded retirement guard in runner/overseer-source-request-drain.mjs",
    }],
  }).length,
  1,
  "an explicit source proposal in feedback must remain actionable",
);

git(root, ["init"]);
git(root, ["config", "user.email", "appleworm@example.com"]);
git(root, ["config", "user.name", "APPLEWORM"]);
fs.mkdirSync(path.join(root, "internal", "huntstrategy", "learning"), { recursive: true });
fs.writeFileSync(path.join(root, "internal", "huntstrategy", "learning", "leadspace.go"), "package learning\n");
fs.mkdirSync(path.join(root, "cmd", "appleworm-mem"), { recursive: true });
fs.writeFileSync(path.join(root, "cmd", "appleworm-mem", "main.go"), "package main\n");
git(root, ["add", "data/learning/interventions.jsonl", "internal/huntstrategy/learning/leadspace.go"]);
git(root, ["commit", "-m", "baseline"], {
  GIT_AUTHOR_DATE: "1970-01-01T00:00:50Z",
  GIT_COMMITTER_DATE: "1970-01-01T00:00:50Z",
});
fs.writeFileSync(path.join(root, "internal", "huntstrategy", "learning", "leadspace.go"), "package learning\n\n// implemented\n");
git(root, ["add", "internal/huntstrategy/learning/leadspace.go"]);
git(root, ["commit", "-m", "implement source fix"], {
  GIT_AUTHOR_DATE: "1970-01-01T00:03:20Z",
  GIT_COMMITTER_DATE: "1970-01-01T00:03:20Z",
});

git(root, ["add", "cmd/appleworm-mem/main.go"]);
git(root, ["commit", "-m", "implement hunter probe fallback"], {
  GIT_AUTHOR_DATE: "1970-01-01T00:04:30Z",
  GIT_COMMITTER_DATE: "1970-01-01T00:04:30Z",
});

fs.mkdirSync(path.join(root, "runner"), { recursive: true });
fs.writeFileSync(path.join(root, "runner", "overseer.mjs"), "export const fixed = true;\n");
fs.writeFileSync(path.join(root, "runner", "test-overseer-memory-only-guard.mjs"), "export const tested = true;\n");
git(root, ["add", "runner/overseer.mjs", "runner/test-overseer-memory-only-guard.mjs"]);
git(root, ["commit", "-m", "implement overseer guard"], {
  GIT_AUTHOR_DATE: "1970-01-01T00:05:00Z",
  GIT_COMMITTER_DATE: "1970-01-01T00:05:00Z",
});
const overseerGuardCommit = git(root, ["rev-parse", "HEAD"]);
assert.equal(
  memorySourceFixProposals(root, {
    interventions: [{
      unix: 350,
      change: "Structural source-fix target: runner/test-overseer-memory-only-guard.mjs",
    }],
    overseerMemory: [{
      unix: 400,
      result: `LOOP change: commit \`${overseerGuardCommit}\` fixes memory-only-source-fix in runner/overseer.mjs and its regression test.`,
    }],
    feedback: [],
  }).length,
  0,
  "a completed overseer commit must retire proposals for every path actually touched by that commit",
);
assert.equal(
  memorySourceFixProposals(root, {
    interventions: [{
      unix: 420,
      change: "Proposal: commit a fix in runner/overseer.mjs after adding a regression test",
    }],
    overseerMemory: [],
    feedback: [],
  }).length,
  1,
  "an explicit Proposal must remain pending even when it describes a future commit",
);

const pending = memorySourceFixProposals(root);
assert.equal(pending.length, 0, "later source commit touching the path must clear the memory-only proposal");

const metrics = {
  history: {
    memory_source_fix_pending: pending.length,
    memory_source_fix_proposals: pending,
  },
  queue_metrics: { by_kind: {} },
};
const opportunities = capabilityOpportunities(metrics);
assert.equal(opportunities.some((row) => row.kind === "memory-source-implementation"), false, "implemented source fixes must not generate backlog rows");
assert.equal(
  pipelineAlerts({
    ...metrics,
    variants: { statuses: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, needs_diff_leads: [], diffed_leads: [], running: [] },
    queue_consistency: {},
    feedback: {},
    submissions: { package_blockers: [] },
    capability_gates: {},
    escalations: [],
    mlx: {},
    conversion: { window: 0, positive_rate: 0 },
  }).some((line) => /memory source-fix proposals pending implementation/.test(line)),
  false,
  "retired proposals must stop producing a pending-implementation alert",
);

const rows = capabilityOpportunityQueueRows(opportunities);
assert.equal(rows.some((row) => row.target.startsWith("capability-opportunity:memory-source-implementation")), false);

fs.rmSync(root, { recursive: true, force: true });
console.log("ok - test-pipeline-metrics-memory-source");
