#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as QueueKinds from "./queue-kinds.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function issueLabel(");
const end = source.indexOf("\nfunction usageDigest", start);
const findingsStart = source.indexOf("const SELF_AUDIT_PROBLEM_LEVELS");
const findingsEnd = source.indexOf("\nfunction selfAuditIssueSeedUnix", findingsStart);
assert.ok(start >= 0 && end > start, "could not locate overseer visible-issue helpers");
assert.ok(findingsStart >= 0 && findingsEnd > findingsStart, "could not locate structured self-audit helpers");

function loadRecorder(runtimeRoot, issues) {
  const clip = (value, limit) => String(value ?? "").slice(0, limit);
  const recordFeedbackIssue = (issue) => issues.push(issue);
  const pipelineAlertFeedbackFingerprint = (alert) => `pipeline:${alert}`;
  const previousQueueKinds = globalThis.__APPLEWORM_TEST_QUEUE_KINDS;
  globalThis.__APPLEWORM_TEST_QUEUE_KINDS = QueueKinds;
  try {
    return new Function(
      "fs",
      "path",
      "ROOT",
      "clip",
      "recordFeedbackIssue",
      "pipelineAlertFeedbackFingerprint",
      `${source.slice(findingsStart, findingsEnd)}\n${source.slice(start, end)}\nreturn { recordOverseerVisibleIssues };`,
    )(fs, path, runtimeRoot, clip, recordFeedbackIssue, pipelineAlertFeedbackFingerprint)
      .recordOverseerVisibleIssues;
  } finally {
    if (previousQueueKinds === undefined) {
      delete globalThis.__APPLEWORM_TEST_QUEUE_KINDS;
    } else {
      globalThis.__APPLEWORM_TEST_QUEUE_KINDS = previousQueueKinds;
    }
  }
}

function withRuntime(body) {
  const runtimeRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-overseer-self-audit-"));
  fs.mkdirSync(path.join(runtimeRoot, "data"), { recursive: true });
  try {
    body(runtimeRoot);
  } finally {
    fs.rmSync(runtimeRoot, { recursive: true, force: true });
  }
}

withRuntime((runtimeRoot) => {
  fs.writeFileSync(
    path.join(runtimeRoot, "data", "self_audit_findings.json"),
    JSON.stringify([
      {
        level: "OK",
        key: "exploration",
        code: "coverage-flat",
        detail: "coverage 5289 cells (growing)",
        coverage_cells: 5289,
        flat_ticks: 0,
      },
    ]),
  );
  const issues = [];
  const recordOverseerVisibleIssues = loadRecorder(runtimeRoot, issues);
  recordOverseerVisibleIssues({
    audit: "HEALTH WARN | cyc 2\nWARN:exploration coverage cells flat 5288 13 ticks",
    caps: "",
    pipelineMetrics: { alerts: [] },
  });
  assert.equal(issues.length, 0, "structured OK findings must suppress stale summary fallback");
});

withRuntime((runtimeRoot) => {
  const issues = [];
  const recordOverseerVisibleIssues = loadRecorder(runtimeRoot, issues);
  recordOverseerVisibleIssues({
    audit: "HEALTH WARN | cyc 2\nWARN:exploration coverage cells flat 5288 13 ticks",
    caps: "",
    pipelineMetrics: { alerts: [] },
  });
  assert.equal(issues.length, 2, "summary fallback should still record health lines when structured findings are absent");
  assert.ok(issues.some((issue) => issue.source === "self-audit" && /coverage cells flat/.test(issue.detail)));
});
