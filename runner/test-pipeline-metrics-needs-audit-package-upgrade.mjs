#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { injectNeedsAuditPackageUpgradeRows, topHuntQueueRows } from "./pipeline-metrics.mjs";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-needs-audit-"));
const dataDir = path.join(tmpDir, "data", "learning");
const submissionsDir = path.join(tmpDir, "submissions");
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(submissionsDir, { recursive: true });

const fixableDir = path.join(submissionsDir, "1783000000-WebKit-fixable");
const unfixableDir = path.join(submissionsDir, "1783000001-WebKit-public");
const missingLowRewardDir = path.join(submissionsDir, "1783000002-WebKit-missing-low");
const missingHighRewardDir = path.join(submissionsDir, "1783000003-WebKit-missing-high");
const sentDir = path.join(submissionsDir, "1783000004-WebKit-sent");
const quarantinedDir = path.join(submissionsDir, "1783000005-WebKit-quarantined");
const holdDir = path.join(submissionsDir, "1783000006-WebKit-hold");
const freshHoldDir = path.join(submissionsDir, "1783000016-WebKit-fresh-hold");
const orphanStaleHoldDir = path.join(submissionsDir, "1783000017-WebKit-orphan-stale-hold");
const operatorStaleHoldDir = path.join(submissionsDir, "1783000018-WebKit-operator-stale-hold");
const externalGatedReviewDir = path.join(submissionsDir, "1783000019-WebKit-external-gated-review");
const quarantinedGhostDir = path.join(submissionsDir, "1783000007-WebKit-quarantined-ghost");
const followupReadyDir = path.join(submissionsDir, "1783000008-WebKit-followup-ready");
const emptyScaffoldDir = path.join(submissionsDir, "1783000009-WebKit-empty-scaffold");
const jsonSuppressedDir = path.join(submissionsDir, "1783000010-WebKit-json-suppressed");
const submitReadyDir = path.join(submissionsDir, "1783000011-WebKit-submit-ready");
const refutedLoopbackDir = path.join(submissionsDir, "1783000012-WebKit-refuted-loopback");
const duplicateSuppressedDir = path.join(submissionsDir, "1783000013-WebKit-duplicate-suppressed");
const duplicateSubmittedDir = path.join(submissionsDir, "1783000014-WebKit-duplicate-submitted");
const nonViableDir = path.join(submissionsDir, "1783000020-WebKit-non-viable");
const malformedStatusDir = path.join(submissionsDir, "1783000015-WebKit-malformed-status");
fs.mkdirSync(fixableDir, { recursive: true });
fs.mkdirSync(unfixableDir, { recursive: true });
fs.mkdirSync(sentDir, { recursive: true });
fs.mkdirSync(quarantinedDir, { recursive: true });
fs.mkdirSync(holdDir, { recursive: true });
fs.mkdirSync(freshHoldDir, { recursive: true });
fs.mkdirSync(path.join(orphanStaleHoldDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(operatorStaleHoldDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(externalGatedReviewDir, "apple"), { recursive: true });
fs.mkdirSync(followupReadyDir, { recursive: true });
fs.mkdirSync(emptyScaffoldDir, { recursive: true });
fs.mkdirSync(jsonSuppressedDir, { recursive: true });
fs.mkdirSync(path.join(submitReadyDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(refutedLoopbackDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(duplicateSuppressedDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(duplicateSubmittedDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(nonViableDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(malformedStatusDir, "apple"), { recursive: true });
fs.mkdirSync(path.join(submissionsDir, "quarantine", path.basename(quarantinedGhostDir)), { recursive: true });

fs.mkdirSync(path.join(fixableDir, "apple"), { recursive: true });
fs.writeFileSync(path.join(fixableDir, "apple", "REPORT.md"), "# Materialized package\n");
fs.writeFileSync(path.join(sentDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "sent", note: "OE submitted" }) + "\n");
fs.writeFileSync(path.join(quarantinedDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "quarantined", note: "moved by audit" }) + "\n");
fs.mkdirSync(path.join(holdDir, "apple"), { recursive: true });
fs.writeFileSync(path.join(holdDir, "apple", "REPORT.md"), "# Stale held package\n");
fs.writeFileSync(path.join(holdDir, "PACKAGE_STATUS.json"), JSON.stringify({
  status: "hold",
  note: "operator hold",
  reason: "missing-artifact",
  blocker_class: "producer-materialization",
  owner: "autonomous",
  next_action: "materialize packaged PoC source",
  updated_unix: Math.floor(Date.now() / 1000) - 8 * 86400,
}) + "\n");
fs.mkdirSync(path.join(freshHoldDir, "apple"), { recursive: true });
fs.writeFileSync(path.join(freshHoldDir, "apple", "REPORT.md"), "# Fresh held package\n");
fs.writeFileSync(path.join(freshHoldDir, "PACKAGE_STATUS.json"), JSON.stringify({
  status: "hold",
  note: "recent operator hold",
  updated_unix: Math.floor(Date.now() / 1000) - 2 * 86400,
}) + "\n");
fs.writeFileSync(path.join(orphanStaleHoldDir, "apple", "REPORT.md"), "# Stale hold without needs_audit row\n");
fs.writeFileSync(path.join(orphanStaleHoldDir, "PACKAGE_STATUS.json"), JSON.stringify({
	status: "hold",
	note: "stale hold must be routed even when needs_audit has no row",
	updated_unix: Math.floor(Date.now() / 1000) - 9 * 86400,
}) + "\n");
fs.writeFileSync(path.join(operatorStaleHoldDir, "apple", "REPORT.md"), "# Operator-owned stale hold\n");
fs.writeFileSync(path.join(operatorStaleHoldDir, "PACKAGE_STATUS.json"), JSON.stringify({
	status: "hold",
	note: "operator owns portal decision; autonomous queue must not reopen it",
	reason: "operator-review",
	blocker_class: "operator-review",
	owner: "operator",
	next_action: "operator portal decision",
	updated_unix: Math.floor(Date.now() / 1000) - 9 * 86400,
}) + "\n");
fs.writeFileSync(path.join(externalGatedReviewDir, "apple", "REPORT.md"), "# External gated review\n");
fs.writeFileSync(path.join(externalGatedReviewDir, "PACKAGE_STATUS.json"), JSON.stringify({
	status: "gated-review",
	note: "external reviewer owns decision",
	reason: "external-review",
	blocker_class: "external-review",
	owner: "external",
	next_action: "wait for external reviewer",
	updated_unix: Math.floor(Date.now() / 1000) - 9 * 86400,
}) + "\n");
fs.writeFileSync(path.join(followupReadyDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "submit-ready-followup", note: "latest OS follow-up" }) + "\n");
fs.writeFileSync(path.join(jsonSuppressedDir, "PACKAGE_STATUS.json"), "Status: draft\n");
fs.writeFileSync(path.join(jsonSuppressedDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "suppressed", note: "json sidecar wins" }) + "\n");
fs.writeFileSync(path.join(submitReadyDir, "apple", "REPORT.md"), "# Ready package\n");
fs.writeFileSync(path.join(submitReadyDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "submit-ready", note: "operator approved" }) + "\n");
fs.writeFileSync(path.join(refutedLoopbackDir, "apple", "REPORT.md"), "# Refuted loopback package\n");
fs.writeFileSync(path.join(malformedStatusDir, "apple", "REPORT.md"), "# Malformed status package\n");
fs.writeFileSync(path.join(malformedStatusDir, "PACKAGE_STATUS.json"), "Status: sent\n");
// Terminal duplicate packages: operator already resolved them against a canonical
// package, so telemetry must not re-open them as repair/upgrade work.
fs.writeFileSync(path.join(duplicateSuppressedDir, "apple", "REPORT.md"), "# Duplicate of canonical package\n");
fs.writeFileSync(
  path.join(duplicateSuppressedDir, "PACKAGE_STATUS.json"),
  JSON.stringify({ status: "duplicate-suppressed", reason: "operator-set", owner: "operator", note: "duplicate of canonical package" }) + "\n"
);
fs.writeFileSync(path.join(duplicateSubmittedDir, "apple", "REPORT.md"), "# Duplicate of sent package\n");
fs.writeFileSync(
  path.join(duplicateSubmittedDir, "PACKAGE_STATUS.json"),
  JSON.stringify({ status: "duplicate-submitted", reason: "operator-set", owner: "operator" }) + "\n"
);
fs.writeFileSync(path.join(nonViableDir, "apple", "REPORT.md"), "# Refuted package\n");
fs.writeFileSync(path.join(nonViableDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "non-viable", reason: "killed-fp-duplicate", owner: "autonomous" }) + "\n");

const needsAudit = [
  {
    unix: 1783000000,
    surface: "WebKit",
    strategy: "uaf-conversion",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: fixableDir,
    note: "fixable package-lint issue, needs repair pass",
  },
  {
    unix: 1783000001,
    surface: "WebKit",
    strategy: "public-variant",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: unfixableDir,
    note: "Public PoC already published, cannot be submitted",
  },
  {
    unix: 1783000002,
    surface: "WebKit",
    strategy: "missing-dir-low",
    reward: 2,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: missingLowRewardDir,
    note: "directory does not exist and reward is below scaffold threshold",
  },
  {
    unix: 1783000003,
    surface: "WebKit",
    strategy: "missing-dir-high",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: missingHighRewardDir,
    note: "directory does not exist but reward meets scaffold threshold",
  },
  {
    unix: 1783000004,
    surface: "WebKit",
    strategy: "already-sent",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: sentDir,
    note: "package already sent",
  },
  {
    unix: 1783000005,
    surface: "WebKit",
    strategy: "quarantined-candidate",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: quarantinedDir,
    note: "package already quarantined after audit",
  },
  {
    unix: 1783000006,
    surface: "WebKit",
    strategy: "held-candidate",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: holdDir,
    note: "explicit hold with blocker",
  },
  {
    unix: 1783000007,
    surface: "WebKit",
    strategy: "quarantined-ghost",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: quarantinedGhostDir,
    note: "active package was moved to quarantine after Gate-4 audit",
  },
  {
    unix: 1783000008,
    surface: "WebKit",
    strategy: "legacy-followup-ready",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: followupReadyDir,
    note: "legacy PACKAGE_STATUS=submit-ready-followup package is already ready for human follow-up review",
  },
  {
    unix: 1783000009,
    surface: "WebKit",
    strategy: "empty-scaffold",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: emptyScaffoldDir,
    note: "directory exists but contains no report, manifest, evidence, or PoC",
  },
  {
    unix: 1783000010,
    surface: "WebKit",
    strategy: "json-suppressed",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: jsonSuppressedDir,
    note: "structured PACKAGE_STATUS.json suppresses despite stale draft txt",
  },
  {
    unix: 1783000013,
    surface: "WebKit",
    strategy: "duplicate-suppressed-terminal",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: duplicateSuppressedDir,
    note: "materialized package the operator closed against the canonical package; status gate must decide, not prose",
  },
  {
    unix: 1783000014,
    surface: "WebKit",
    strategy: "duplicate-submitted-terminal",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: duplicateSubmittedDir,
    note: "materialized package resolved against an already-sent canonical package; status gate must decide, not prose",
  },
  {
    unix: 1783000020,
    surface: "WebKit",
    strategy: "non-viable-terminal",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: nonViableDir,
    note: "materialized package closed by typed non-viable status",
  },
  {
    unix: 1783000015,
    surface: "WebKit",
    strategy: "malformed-status",
    reward: 5,
    reason: "loop pre-screen: reject-before-triage / do-not-package",
    path: malformedStatusDir,
    note: "materialized package has malformed PACKAGE_STATUS.json; telemetry must not treat text as terminal sent",
  },
	{
		unix: 1783000016,
		surface: "WebKit",
		strategy: "fresh-held-candidate",
		reward: 5,
		reason: "operator hold is still inside its timeout window",
		path: freshHoldDir,
		note: "fresh explicit hold must remain quiet",
	},
	{
		unix: 1783000018,
		surface: "WebKit",
		strategy: "operator-stale-hold",
		reward: 5,
		reason: "operator-owned stale package hold must not enter autonomous queue",
		path: operatorStaleHoldDir,
		note: "operator-owned stale hold is human handoff, not autonomous work",
	},
	{
		unix: 1783000019,
		surface: "WebKit",
		strategy: "external-gated-review",
		reward: 5,
		reason: "external gated review must not enter autonomous queue",
		path: externalGatedReviewDir,
		note: "external reviewer owns gated-review package handoff",
	},
	{
		unix: 1783000012,
		surface: "WebKit",
    strategy: "refuted-loopback",
    reward: 5,
    reason: "independent re-challenge REFUTED: disclosed bytes are attacker-supplied loopback",
    path: refutedLoopbackDir,
    note: "materialized package whose evidence fails provenance",
  },
];

fs.writeFileSync(
  path.join(dataDir, "needs_audit.jsonl"),
  needsAudit.map((r) => JSON.stringify(r)).join("\n") + "\n"
);

const queue = [
  { kind: "combined-vicinity", target: "combined-vicinity:0", priority: 120 },
  { kind: "combined-vicinity", target: "combined-vicinity:1", priority: 119 },
  { kind: "combined-vicinity", target: "combined-vicinity:2", priority: 118 },
  { kind: "combined-vicinity", target: "combined-vicinity:3", priority: 117 },
  { kind: "combined-vicinity", target: "combined-vicinity:4", priority: 116 },
  { kind: "combined-vicinity", target: "combined-vicinity:5", priority: 115 },
  { kind: "combined-vicinity", target: "combined-vicinity:6", priority: 114 },
  { kind: "combined-vicinity", target: "combined-vicinity:7", priority: 113 },
  { kind: "combined-vicinity", target: "combined-vicinity:8", priority: 112 },
];

const upgraded = injectNeedsAuditPackageUpgradeRows(queue, tmpDir);
const staleReadyQueue = injectNeedsAuditPackageUpgradeRows(
  [
    {
      kind: "package-upgrade",
      target: submitReadyDir,
      lead_key: "package-upgrade:needs-audit:webkit:stale-ready",
      priority: 150,
      status: "draft",
    },
  ],
  tmpDir
);
assert.ok(
  !staleReadyQueue.some((r) => r.target === submitReadyDir),
  "a preexisting needs_audit upgrade row must be removed after the package becomes submit-ready"
);
const upgradeRows = upgraded.filter((r) => r.kind === "package-upgrade");
assert.equal(upgradeRows.length, 4, "materialized draft/malformed packages and every stale hold should produce package-upgrade queue rows");

const fixableRow = upgradeRows.find((r) => r.target === fixableDir);
assert.ok(fixableRow, "fixable existing dir should produce a package-upgrade row");
assert.equal(fixableRow.kind, "package-upgrade");
assert.equal(fixableRow.priority, 150, "priority should be 100 + min(reward*10, 80) = 150 for reward=5");
assert.equal(fixableRow.lead_key, "package-upgrade:needs-audit:webkit:uaf-conversion");
assert.equal(fixableRow.blocker_reason, "upgrade-review");
assert.equal(fixableRow.status, "draft");
assert.match(fixableRow.why, /Routed from needs_audit/);
assert.match(fixableRow.required_artifact, /package-lint clean/);
assert.match(fixableRow.reject_if, /package-lint remains unfixable/);

const malformedStatusRow = upgradeRows.find((r) => r.target === malformedStatusDir);
assert.ok(malformedStatusRow, "malformed PACKAGE_STATUS.json text must not be accepted as terminal sent");
assert.equal(malformedStatusRow.lead_key, "package-upgrade:needs-audit:webkit:malformed-status");
assert.equal(malformedStatusRow.status, "draft", "malformed package status stays repairable instead of quieting the package");

const staleHoldRow = upgradeRows.find((r) => r.target === holdDir);
assert.ok(staleHoldRow, "a hold older than APPLEWORM_PACKAGE_HOLD_TIMEOUT_DAYS must reopen as package-upgrade work");
assert.equal(staleHoldRow.status, "hold");
assert.equal(staleHoldRow.reason, "missing-artifact", "stale hold queue row must preserve typed PACKAGE_STATUS reason for overseer actuators");
assert.equal(staleHoldRow.blocker_class, "producer-materialization", "stale hold queue row must preserve typed blocker_class for overseer actuators");
assert.equal(staleHoldRow.owner, "autonomous", "stale hold queue row must preserve typed owner for overseer actuators");
assert.equal(staleHoldRow.next_action, "materialize packaged PoC source", "stale hold queue row must preserve typed next_action for overseer actuators");
assert.equal(staleHoldRow.hold_expired, true, "the queue row must preserve why hold no longer suppresses work");
assert.ok(
  topHuntQueueRows([staleHoldRow]).some((r) => r.target === holdDir),
  "the reopened stale hold must survive top-hunt lifecycle filtering"
);
assert.ok(
  !upgradeRows.some((r) => r.target === freshHoldDir),
  "a hold inside APPLEWORM_PACKAGE_HOLD_TIMEOUT_DAYS must remain quiet"
);
assert.ok(
	upgradeRows.some((r) => r.target === orphanStaleHoldDir),
	"a stale hold must reopen even when it has no needs_audit ledger row"
);
assert.ok(
	!upgradeRows.some((r) => r.target === operatorStaleHoldDir),
	"operator-owned stale holds must not be injected into the autonomous package-upgrade queue"
);
assert.ok(
	!upgradeRows.some((r) => r.target === externalGatedReviewDir),
	"external gated-review handoffs must not be injected into the autonomous package-upgrade queue"
);

assert.ok(!fs.existsSync(missingHighRewardDir), "high-reward needs_audit row must not materialize an evidence-empty package");
assert.ok(!fs.existsSync(missingLowRewardDir), "low-reward missing dir should remain absent");
assert.ok(!fs.existsSync(quarantinedGhostDir), "a quarantined package must not be re-scaffolded into the active tree");
assert.ok(
  !upgradeRows.some((r) => r.target === emptyScaffoldDir),
  "an evidence-empty directory must not be treated as a materialized package"
);
assert.ok(
  !upgradeRows.some((r) => r.target === jsonSuppressedDir),
  "PACKAGE_STATUS.json suppressed must override stale draft text status"
);
assert.ok(
  !upgradeRows.some((r) => r.target === refutedLoopbackDir),
  "an evidence-integrity-refuted loopback package must not be routed as fixable upgrade work"
);

assert.ok(
  !upgradeRows.some((r) => r.target === duplicateSuppressedDir),
  "a terminal duplicate-suppressed package must not be routed as package repair/upgrade work"
);
assert.ok(
  !upgradeRows.some((r) => r.target === duplicateSubmittedDir),
  "duplicate-submitted must canonicalize to the terminal duplicate-sent family and stay out of the upgrade lane"
);
assert.ok(!upgradeRows.some((r) => r.target === nonViableDir), "non-viable must remain terminal despite materialized evidence and high reward");
assert.ok(!topHuntQueueRows([{ kind: "package-upgrade", target: nonViableDir, status: "non-viable", priority: 150 }]).length,
  "a stale non-viable package row must not reenter the hunt queue");
const staleDuplicateQueue = injectNeedsAuditPackageUpgradeRows(
  [
    {
      kind: "package-upgrade",
      target: duplicateSuppressedDir,
      lead_key: "package-upgrade:needs-audit:webkit:duplicate-suppressed-terminal",
      priority: 150,
      status: "draft",
    },
  ],
  tmpDir
);
assert.ok(
  !staleDuplicateQueue.some((r) => r.target === duplicateSuppressedDir),
  "a preexisting upgrade row must be dropped once the package is closed as a duplicate"
);

assert.deepEqual(upgraded.slice(0, 8), queue.slice(0, 8), "first 8 rows should be unchanged");
assert.equal(upgraded[8].kind, "package-upgrade", "new row should be inserted after position 8");

const twice = injectNeedsAuditPackageUpgradeRows(upgraded, tmpDir);
assert.equal(
  twice.filter((r) => r.kind === "package-upgrade").length,
  4,
  "running twice should not duplicate the rows"
);

const feedbackPath = path.join(dataDir, "feedback.jsonl");
fs.writeFileSync(feedbackPath, JSON.stringify({
  kind: "observation",
  lead: `submissions/${path.basename(fixableDir)}`,
  failure_class: "submitted-duplicate",
  next_action: "suppress",
  outcome: "rejected",
  unix: 1783000100,
}) + "\n");
assert.ok(
  !injectNeedsAuditPackageUpgradeRows(upgraded, tmpDir).some((r) => r.target === fixableDir),
  "a typed submitted-duplicate suppression must retire a stale needs_audit upgrade row"
);
assert.ok(
  !injectNeedsAuditPackageUpgradeRows([{ kind: "package-upgrade", target: `submissions/${path.basename(fixableDir)}`, lead_key: `submissions/${path.basename(fixableDir)}` }], tmpDir)
    .some((r) => r.target === `submissions/${path.basename(fixableDir)}`),
  "the same suppression must retire a native package-upgrade row"
);
fs.appendFileSync(feedbackPath, JSON.stringify({
  kind: "observation",
  lead: `submissions/${path.basename(fixableDir)}`,
  failure_class: "none",
  next_action: "modify",
  outcome: "parsed",
  resource_delta: true,
  unix: 1783000101,
}) + "\n");
assert.ok(
  injectNeedsAuditPackageUpgradeRows(upgraded, tmpDir).some((r) => r.target === fixableDir),
  "a newer typed resource delta must reopen an otherwise repairable package"
);

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log("ok - test-pipeline-metrics-needs-audit-package-upgrade");
