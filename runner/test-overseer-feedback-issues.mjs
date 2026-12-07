#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
assert.match(
  source,
  /function recordOverseerVisibleIssues\(\{\s*audit,\s*caps,\s*pipelineMetrics,\s*selfAuditFindings = selfAuditStructuredFindings\(\)\s*\}\)/,
  "overseer-visible issue ingestion must use structured self-audit findings",
);
assert.match(
  source,
  /const capLines = String\(caps \|\| ""\)/,
  "structured capability issues ingest only capability probe text",
);
assert.match(
  source,
  /recordOverseerVisibleIssues\(\{\s*audit,\s*caps:\s*capProbe,\s*pipelineMetrics,\s*selfAuditFindings,\s*\}\)/,
  "overseer pass must provide structured self-audit findings separately from cap probe text",
);

const start = source.indexOf("function feedbackIssueStatus(");
const end = source.indexOf("\n// topRecurringErrors", start);
assert.ok(start >= 0 && end > start, "could not locate feedback issue helpers");

const { doctorIssueRecordsFromStatus, doctorResolvedIssueSlackText } = new Function(
  "renderActionCard",
  `${source.slice(start, end)}\nreturn { doctorIssueRecordsFromStatus, doctorResolvedIssueSlackText };`,
)((item) => [
  `${item.emoji} ${item.action} · ${item.surface}`,
  item.status ? `status: ${item.status}` : "",
  item.next ? `next: ${item.next}` : "",
].filter(Boolean).join("\n"));

const issueStatus = {
  active: [
    {
      unix: 10,
      id: "issue-doctor-live_hunter_singleton",
      source: "doctor",
      lead: "appleworm-issue:doctor-live_hunter_singleton",
      target: "live hunter singleton",
      result: "FAIL: 0 pid(s)",
      active_key: "resolution:doctor:live hunter singleton",
      resolved: false,
    },
  ],
  resolved: [
    {
      unix: 11,
      id: "issue-doctor-feedback_pairing_debt",
      source: "doctor",
      lead: "appleworm-issue:doctor-feedback_pairing_debt",
      target: "feedback pairing debt",
      result: "WARN: 2 rows",
      active_key: "resolution:doctor:feedback pairing debt",
      resolved: true,
    },
    {
      unix: 12,
      id: "issue-self-audit-exploration",
      source: "self-audit",
      lead: "appleworm-issue:self-audit-exploration",
      target: "self-audit exploration",
      result: "WARN: coverage flat",
      active_key: "resolution:self-audit:exploration",
      resolved: true,
    },
  ],
};
const ledgerRecords = doctorIssueRecordsFromStatus(issueStatus);
assert.deepEqual(
  doctorIssueRecordsFromStatus(null),
  { active: [], resolved: [] },
  "doctor issue notifier must ignore null feedback issue status instead of crashing overseer",
);
assert.deepEqual(
  ledgerRecords.active.map((r) => [r.id, r.status, r.resolved]),
  [["issue-doctor-live_hunter_singleton", "ACTIVE", false]],
);
assert.deepEqual(
  ledgerRecords.resolved.map((r) => [r.id, r.status, r.resolved]),
  [["issue-doctor-feedback_pairing_debt", "PASS", true]],
);
assert.match(doctorResolvedIssueSlackText(ledgerRecords.resolved), /DOCTOR RESOLVED/);
assert.match(doctorResolvedIssueSlackText(ledgerRecords.resolved), /feedback pairing debt: PASS/);
assert.match(source, /DOCTOR_RESOLVED_NOTIFIED_FILE/, "doctor resolved Slack notifications must be cursor-backed");
assert.match(source, /"feedback", "issues", "-json"/, "doctor recovery notifications must consume structured feedback issue JSON");
assert.match(source, /notifyResolvedDoctorIssues\(feedbackIssueStatus\(limit\)\)/, "feedbackIssues must notify from structured issue status");
assert.doesNotMatch(source, /doctorStatusByIssueTarget/, "overseer must not infer doctor recovery from doctor prose");

// One doctor issue row must produce at most one DOCTOR RESOLVED message. When the
// resolver cannot prove current doctor state, the same row is listed active again;
// that must not reset the cursor, or the next proven pass re-sends the same message.
const cursorFile = "/fake/doctor_resolved_notified.json";
const files = new Map();
const sent = [];
const { notifyResolvedDoctorIssues } = new Function(
  "renderActionCard",
  "slack",
  "fs",
  "writeJsonLockedAtomicSync",
  "DOCTOR_RESOLVED_NOTIFIED_FILE",
  `${source.slice(start, end)}\nreturn { notifyResolvedDoctorIssues };`,
)(
  (item) => `${item.action} · ${item.status}`,
  (msg) => {
    sent.push(msg);
    return true;
  },
  {
    readFileSync(file) {
      if (!files.has(file)) throw new Error(`ENOENT ${file}`);
      return files.get(file);
    },
  },
  (file, value) => files.set(file, JSON.stringify(value)),
  cursorFile,
);
const parityIssue = (unix, resolved) => ({
  unix,
  id: `issue-doctor-appleworm-mem_binary_source_parity-${unix}`,
  source: "doctor",
  lead: "appleworm-issue:doctor-appleworm-mem_binary_source_parity",
  target: "appleworm-mem binary/source parity",
  active_key: "resolution:doctor:appleworm-mem binary/source parity",
  resolved,
});
files.set(cursorFile, JSON.stringify({ version: 1, initialized_unix: 1, resolved: {} }));
notifyResolvedDoctorIssues({ active: [parityIssue(1000, false)], resolved: [] });
notifyResolvedDoctorIssues({ active: [], resolved: [parityIssue(1000, true)] });
assert.equal(sent.length, 1, "first proven resolution of an issue row notifies once");
notifyResolvedDoctorIssues({ active: [parityIssue(1000, false)], resolved: [] });
notifyResolvedDoctorIssues({ active: [], resolved: [parityIssue(1000, true)] });
assert.equal(sent.length, 1, "same issue row re-listed active by an unproven resolver pass must not re-notify");
notifyResolvedDoctorIssues({ active: [parityIssue(3000, false)], resolved: [] });
notifyResolvedDoctorIssues({ active: [], resolved: [parityIssue(3000, true)] });
assert.equal(sent.length, 2, "a newer issue row for the same lane notifies again when it resolves");

console.log("ok - test-overseer-feedback-issues");
