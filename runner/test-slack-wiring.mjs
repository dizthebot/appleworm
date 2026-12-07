#!/usr/bin/env node
// Tests the Slack review WIRING in hunt-orchestrator.mjs after the action-card rework:
//  - confirmedFindingsSlack is the single in-loop owner of the human finding signal;
//  - the retired triple-post / body-dump / manual-check posters are gone;
//  - findings route through renderActionCard / classifyForReview / appendNeedsAudit;
//  - package readiness route has its own in-loop scanner;
//    and the heartbeat is wired into maybeDigest;
//  - normalizeSlackMentions still renders operator mentions for the 🔴 card.
// (The pure notify.mjs formatters are unit-tested in runner/notify.test.mjs.)
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { packageTypedImpactSatisfied, packageHumanSignoffPresent } from "./package-audit.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

// --- single in-loop owner: confirmedFindingsSlack runs inside the active loop ---
const loopStart = source.indexOf("while (launched < n || active.size > 0)");
const loopWait = source.indexOf("await Promise.race([...active, sleep(REFILL_MS)]);", loopStart);
assert.ok(loopStart >= 0 && loopWait > loopStart, "could not locate runner active loop");
const confirmedCall = source.indexOf("confirmedFindingsSlack();", loopStart);
assert.ok(confirmedCall > loopStart && confirmedCall < loopWait, "confirmedFindingsSlack must run inside the active loop");
const readinessCall = source.indexOf("scanPackageReadinessSlack();", loopStart);
assert.ok(readinessCall > confirmedCall && readinessCall < loopWait, "scanPackageReadinessSlack must run inside the active loop after findings handoff");
assert.ok(source.includes("data/submitted_surfaces_portal_2026_07_10.json"), "package readiness must load portal-submitted denylist");
assert.ok(source.includes("package_readiness_suppressed"), "package readiness must Slack once when a ready package is blocked as submitted/NEG");
assert.ok(source.includes("PACKAGE_STATUS.json"), "package readiness must use explicit PACKAGE_STATUS.json state");
assert.ok(source.includes("PACKAGE_STATUS.json"), "package readiness must prefer structured PACKAGE_STATUS.json state");
assert.ok(source.includes("PACKAGE_READINESS_REMINDER_MS"), "package readiness must have reminder interval");
{
  const start = source.indexOf("function packageReadinessRecord(");
  const end = source.indexOf("function scanPackageReadinessSlack", start);
  assert.ok(start >= 0 && end > start, "could not locate packageReadinessRecord");
  const body = source.slice(start, end);
  assert.ok(!/Decision:\s*SUBMIT|TRIAGE-READY|CONTENT COMPLETE/.test(body), "packageReadinessRecord must not infer status from prose phrases");
 assert.ok(/readPackageStatus\(dir, all\)/.test(body), "packageReadinessRecord must read explicit package status");
 assert.ok(body.includes("blocker_class: statusInfo.blocker_class"), "packageReadinessRecord must preserve PACKAGE_STATUS blocker_class");
 assert.ok(body.includes("statusInfo.note || packageStatusNote"), "packageReadinessRecord must prefer structured PACKAGE_STATUS note");
 assert.ok(/presentation\.action[\s\S]*summary[\s\S]*statusInfo\.next_action \|\| presentation\.next/.test(body), "package readiness hash must include visible action, summary, and next text");
 assert.ok(!body.includes("stablePackageStatusRaw(statusInfo.raw)"), "package readiness hash must not include raw PACKAGE_STATUS.json metadata");
}
{
  const start = source.indexOf("const PACKAGE_STATUS_FILE");
  const end = source.indexOf("function packageReadinessPresentation", start);
  assert.ok(start >= 0 && end > start, "could not locate package status parser helpers");
  const tmp = fs.mkdtempSync(path.join(root, ".tmp-package-status-read-"));
  const validDir = path.join(tmp, "valid-json");
  const malformedDir = path.join(tmp, "malformed-json");
  const duplicateSubmittedDir = path.join(tmp, "duplicate-submitted-json");
  const duplicateSuppressedDir = path.join(tmp, "duplicate-suppressed-json");
  const followUpDir = path.join(tmp, "follow-up-json");
  const addendumDir = path.join(tmp, "addendum-json");
  fs.mkdirSync(validDir, { recursive: true });
  fs.mkdirSync(malformedDir, { recursive: true });
  fs.mkdirSync(duplicateSubmittedDir, { recursive: true });
  fs.mkdirSync(duplicateSuppressedDir, { recursive: true });
  fs.mkdirSync(followUpDir, { recursive: true });
  fs.mkdirSync(addendumDir, { recursive: true });
  fs.writeFileSync(path.join(validDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "hold", note: "operator blocker" }) + "\n");
  fs.writeFileSync(path.join(malformedDir, "PACKAGE_STATUS.json"), "Status: sent\n");
  fs.writeFileSync(path.join(duplicateSubmittedDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "duplicate-submitted" }) + "\n");
  fs.writeFileSync(path.join(duplicateSuppressedDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "duplicate-suppressed" }) + "\n");
  fs.writeFileSync(path.join(followUpDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "follow-up" }) + "\n");
  fs.writeFileSync(path.join(addendumDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "addendum" }) + "\n");
  const context = {
    fs,
    path,
    validDir,
    malformedDir,
    duplicateSubmittedDir,
    duplicateSuppressedDir,
    followUpDir,
    addendumDir,
    validStatus: null,
    malformedStatus: null,
    duplicateSubmittedStatus: null,
    duplicateSuppressedStatus: null,
    followUpStatus: null,
    addendumStatus: null,
  };
  vm.createContext(context);
  vm.runInContext(`${source.slice(start, end)}
validStatus = readPackageStatus(validDir);
malformedStatus = readPackageStatus(malformedDir);
duplicateSubmittedStatus = readPackageStatus(duplicateSubmittedDir);
duplicateSuppressedStatus = readPackageStatus(duplicateSuppressedDir);
followUpStatus = readPackageStatus(followUpDir);
addendumStatus = readPackageStatus(addendumDir);`, context);
  assert.equal(context.validStatus.status, "hold", "package readiness must parse valid PACKAGE_STATUS.json");
  assert.equal(context.malformedStatus.status, "", "text-form PACKAGE_STATUS.json must not be treated as terminal package status");
  assert.equal(context.duplicateSubmittedStatus.status, "duplicate-sent", "duplicate-submitted PACKAGE_STATUS.json must parse as terminal duplicate-sent");
  assert.equal(context.duplicateSuppressedStatus.status, "duplicate-suppressed", "duplicate-suppressed PACKAGE_STATUS.json must parse as terminal");
  assert.equal(context.followUpStatus.status, "follow-up-evidence", "follow-up PACKAGE_STATUS.json must parse as follow-up-evidence");
  assert.equal(context.addendumStatus.status, "addendum-ready", "addendum PACKAGE_STATUS.json must parse as addendum-ready");
  fs.rmSync(tmp, { recursive: true, force: true });
}
{
  const start = source.indexOf("const PACKAGE_STATUS_FILE");
  const end = source.indexOf("function scanPackageReadinessSlack", start);
  assert.ok(start >= 0 && end > start, "could not locate package readiness record helpers");
  const tmp = fs.mkdtempSync(path.join(root, ".tmp-package-readiness-hash-"));
  const pkgDir = path.join(tmp, "1784000009-structured-hold");
  fs.mkdirSync(path.join(pkgDir, "apple"), { recursive: true });
  fs.writeFileSync(path.join(pkgDir, "COMPLETENESS.txt"), "status fixture\n");
  fs.writeFileSync(path.join(pkgDir, "REDTEAM_CHECKLIST.txt"), "");
  fs.writeFileSync(path.join(pkgDir, "apple", "REPORT.md"), "");
  const writeStatus = (extra) => {
    fs.writeFileSync(path.join(pkgDir, "PACKAGE_STATUS.json"), JSON.stringify({
      status: "hold",
      blocker_class: "impact-evidence-absent",
      note: "same visible summary",
      next_action: "same visible next action",
      ...extra,
    }) + "\n");
  };
  writeStatus({
    reason: "first-reason",
    owner: "autonomous",
    updated_unix: 1,
    updated_at: "2026-08-26T00:00:01Z",
    path: "submissions/old/PACKAGE_STATUS.json",
  });
  const context = { crypto, fs, path, ROOT: tmp, pkgDir, firstHash: "", secondHash: "", thirdHash: "", firstSilent: null, packageTypedImpactSatisfied, packageHumanSignoffPresent };
  vm.createContext(context);
  vm.runInContext(`${source.slice(start, end)}
const firstRecord = packageReadinessRecord(pkgDir);
firstHash = firstRecord.hash;
firstSilent = firstRecord.silent;`, context);
  writeStatus({
    reason: "second-reason",
    owner: "operator",
    updated_unix: 2,
    updated_at: "2026-08-26T00:00:02Z",
    path: "submissions/new/PACKAGE_STATUS.json",
    json_path: "submissions/new/PACKAGE_STATUS.json",
  });
  vm.runInContext("secondHash = packageReadinessRecord(pkgDir).hash;", context);
  writeStatus({
    reason: "second-reason",
    owner: "operator",
    updated_unix: 3,
    updated_at: "2026-08-26T00:00:03Z",
    next_action: "changed visible next action",
  });
  vm.runInContext("thirdHash = packageReadinessRecord(pkgDir).hash;", context);
  assert.equal(context.firstSilent, true, "structured hold records must be silent for package-readiness Slack");
  assert.equal(context.secondHash, context.firstHash, "raw-only PACKAGE_STATUS metadata changes must not change package-readiness hash");
  assert.notEqual(context.thirdHash, context.firstHash, "visible next-action changes must still change package-readiness hash");
  fs.rmSync(tmp, { recursive: true, force: true });
}
{
  const start = source.indexOf("function packageHoldHasStructuredReason(");
  const end = source.indexOf("function packageReadinessReminderDue", start);
  assert.ok(start >= 0 && end > start, "could not locate packageReadinessPresentation");
  const body = source.slice(start, end);
  assert.ok(body.includes('"duplicate-cve-review"'), "duplicate/CVE package holds must have a typed presentation");
  assert.ok(/duplicate\/CVE review[\s\S]*silent:\s*true/.test(body), "duplicate/CVE holds must not keep posting package-readiness Slack");
  const context = { duplicatePresentation: null, impactPresentation: null, effectPresentation: null, producerPresentation: null, packageLintPresentation: null, noteHoldPresentation: null, genericHoldPresentation: null };
  vm.createContext(context);
  vm.runInContext(`${body}
duplicatePresentation = packageReadinessPresentation({ status: "duplicate-suppressed" });
impactPresentation = packageReadinessPresentation({ status: "hold", blocker_class: "insufficient-impact", next_action: "impact-upgrade only" });
effectPresentation = packageReadinessPresentation({ status: "hold", blocker_class: "effect-evidence-absent" });
producerPresentation = packageReadinessPresentation({ status: "hold", blocker_class: "producer-materialization", next_action: "materialize producer packet" });
packageLintPresentation = packageReadinessPresentation({ status: "hold", blocker_class: "package-lint" });
noteHoldPresentation = packageReadinessPresentation({ status: "hold", note: "operator recorded exact blocker" });
genericHoldPresentation = packageReadinessPresentation({ status: "hold" });`, context);
  assert.equal(context.duplicatePresentation?.silent, true, "terminal duplicate package statuses must be silent");
  assert.equal(context.impactPresentation?.action, "HOLD - impact upgrade needed", "insufficient-impact holds must not render as curated repackage");
  assert.equal(context.impactPresentation?.next, "impact-upgrade only", "structured impact next_action must be preserved");
  assert.equal(context.impactPresentation?.silent, true, "structured impact holds must be tracked silently instead of paging Slack");
  assert.equal(context.effectPresentation?.action, "HOLD - effect evidence needed", "effect-evidence holds must not render as curated repackage");
  assert.equal(context.effectPresentation?.silent, true, "structured effect holds must be tracked silently instead of paging Slack");
  assert.equal(context.producerPresentation?.action, "HOLD - producer materialization needed", "producer-materialization holds must not render as generic package review");
  assert.equal(context.producerPresentation?.next, "materialize producer packet", "structured producer next_action must be preserved");
  assert.equal(context.producerPresentation?.silent, true, "structured producer holds must be tracked silently instead of paging Slack");
  assert.equal(context.packageLintPresentation?.action, "HOLD - package-lint repair needed", "package-lint holds keep package repair routing");
  assert.equal(context.packageLintPresentation?.silent, true, "structured package-lint holds must be tracked silently instead of paging Slack");
  assert.equal(context.noteHoldPresentation?.silent, true, "note-backed holds must be tracked silently after the operator records the blocker");
  assert.equal(Boolean(context.genericHoldPresentation?.silent), false, "unstructured holds still page Slack for package review");
  const followUpContext = { followUpPresentation: null, addendumPresentation: null };
  vm.createContext(followUpContext);
  vm.runInContext(`${body}
followUpPresentation = packageReadinessPresentation({ status: "follow-up-evidence" });
addendumPresentation = packageReadinessPresentation({ status: "addendum-ready" });`, followUpContext);
  assert.equal(followUpContext.followUpPresentation?.silent, true, "follow-up evidence package statuses must be tracked silently");
  assert.equal(followUpContext.addendumPresentation?.silent, true, "addendum-ready package statuses must be tracked silently");
}
{
  const start = source.indexOf("function hunterCanonicalPackageStatus(");
  const end = source.indexOf("function hunterTerminalPackageStatus", start);
  assert.ok(start >= 0 && end > start, "could not locate hunter canonical package status helper");
  const context = { got: [] };
  vm.createContext(context);
  vm.runInContext(`${source.slice(start, end)}
got = [
  hunterCanonicalPackageStatus("review_ready"),
  hunterCanonicalPackageStatus("duplicate-submitted"),
  hunterCanonicalPackageStatus("quarantine"),
  hunterCanonicalPackageStatus("follow-up"),
  hunterCanonicalPackageStatus("addendum"),
];`, context);
  assert.deepEqual(Array.from(context.got), ["triage-ready", "duplicate-sent", "quarantined", "follow-up-evidence", "addendum-ready"], "hunter yield queue status aliases must mirror the Go package-status canonicalizer");
}
{
  const start = source.indexOf("function packageNeedsRetackle(");
  const end = source.indexOf("function scanRetackleWorthyPackages", start);
  assert.ok(start >= 0 && end > start, "could not locate packageNeedsRetackle");
  const body = source.slice(start, end);
  assert.ok(source.includes("RETACKLE_SUPPRESSED_HOLD_BLOCKERS"), "retackle must have typed hold blocker suppression");
  assert.ok(body.includes("RETACKLE_SUPPRESSED_HOLD_BLOCKERS.has"), "retackle must skip duplicate/CVE review holds");
}
{
  const start = source.indexOf("function writePackageStatusForAudit(");
  const end = source.indexOf("function packageReadinessStatePath", start);
  assert.ok(start >= 0 && end > start, "could not locate writePackageStatusForAudit");
  const body = source.slice(start, end);
  assert.ok(body.includes('"package-status"'), "package status updates must go through appleworm-mem package-status");
  assert.ok(!body.includes("writeFileSync(statusPath"), "package status updates must not overwrite PACKAGE_STATUS.json directly");
}
{
 const summaryStart = source.indexOf("function yieldNextSummary(");
 const summaryEnd = source.indexOf("function chainSummary", summaryStart);
 assert.ok(summaryStart >= 0 && summaryEnd > summaryStart, "could not locate yieldNextSummary");
 assert.ok(source.slice(summaryStart, summaryEnd).includes('"-autonomous"'), "hunter prompt yield queue must hide human-only package-ready handoffs");
 const rowsStart = source.indexOf("function yieldQueueRows(");
 const rowsEnd = source.indexOf("function finiteQueueNumber", rowsStart);
 assert.ok(rowsStart >= 0 && rowsEnd > rowsStart, "could not locate yieldQueueRows");
 assert.ok(source.slice(rowsStart, rowsEnd).includes('"-autonomous"'), "hunter JSON yield leasing must hide human-only package-ready handoffs");
}
{
 const start = source.indexOf("function packageReadinessBlock(");
  const end = source.indexOf("function packageReadinessRecord", start);
  assert.ok(start >= 0 && end > start, "could not locate packageReadinessBlock");
  const body = source.slice(start, end);
  assert.ok(!/DO NOT SUBMIT|DO NOT PACKAGE|do-not-package|reject-before-triage|Decision:\s*HOLD|Verdict:\s*\(NEG\|HOLD\|REJECT\)|package verdict text/.test(body), "packageReadinessBlock must not suppress on ad hoc prose phrases");
  assert.ok(!body.includes("reviewText"), "packageReadinessBlock must not scan report/checklist prose");
  assert.ok(!body.includes("packageReadinessText"), "packageReadinessBlock must match package identity only");
}
{
  const start = source.indexOf("let _packageBlockRules");
  const end = source.indexOf("function packageReadinessRecord", start);
  assert.ok(start >= 0 && end > start, "could not locate package readiness blocker helpers");

  const tmp = fs.mkdtempSync(path.join(root, ".tmp-package-block-"));
  fs.mkdirSync(path.join(tmp, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(tmp, "data", "submitted_surfaces.json"), [
    "xcode-appsandbox-differential # generic submitted strategy token",
    "app-sandbox-nsxpc-input-method-endpoint-registry # exact IMK package identity",
    "",
  ].join("\n"));
  fs.writeFileSync(path.join(tmp, "data", "submitted_surfaces_portal_2026_07_10.json"), "");
  fs.writeFileSync(path.join(tmp, "data", "learning", "suppress.json"), "");

  const context = {
    crypto,
    fs,
    path,
    ROOT: tmp,
    genericBlock: "unset",
    identityBlock: "unset",
  };
  vm.createContext(context);
  vm.runInContext(`${source.slice(start, end)}
genericBlock = packageReadinessBlock({
  package: "1783717421-backupd-com-apple-backupd-sandbox-xpc-genuine-apps",
  path: "submissions/1783717421-backupd-com-apple-backupd-sandbox-xpc-genuine-apps",
  hash: "backupdhash",
});
identityBlock = packageReadinessBlock({
  package: "1782641479-App-Sandbox-NSXPC-input-method-endpoint-registry-i",
  path: "submissions/1782641479-App-Sandbox-NSXPC-input-method-endpoint-registry-i",
  hash: "imkhash",
});`, context);
  assert.equal(context.genericBlock, null, "generic submitted strategy token must not block unrelated submit-ready package");
  assert.equal(context.identityBlock.status, "suppressed:already-submitted", "package identity token should still suppress duplicates");
  assert.equal(context.identityBlock.token, "app-sandbox-nsxpc-input-method-endpoint-registry");
  fs.rmSync(tmp, { recursive: true, force: true });
}
assert.ok(source.includes("PACKAGE BLOCKED — operator NEG/HOLD"), "known NEG/HOLD packages must render a blocking Slack card");
assert.ok(!source.includes("needle.every((token) => hayTokens.includes(token))"), "package blocker must not match loose unordered token sets");

// --- retired posters are gone (no triple-post, no inline report body) ---
for (const gone of [
  "manualCheckFindingsSlack",
  "formatManualCheckAlert",
  "slackFindingFull",
  "MANUAL CHECK NEEDED",
  ":no_entry: SUBMISSION IGNORED",
  ":warning: AUTO-TRIAGE NEG",
  'path.join(draft, "report.txt")', // the old inline-body dump
]) {
  assert.ok(!source.includes(gone), `retired Slack path must be removed: ${gone}`);
}

// --- new routing is present ---
for (const need of [
  "renderActionCard(",
  "classifyForReview(",
  "appendNeedsAudit(",
  "renderHeartbeat(",
  "heartbeatActionable",
  "cardsSinceDigest",
  "autoRejectedSinceDigest",
]) {
  assert.ok(source.includes(need), `expected new wiring: ${need}`);
}

{
  const pacHold = source.indexOf('triage.verdict === "pac-control-flow-crash"');
  const hardNeg = source.indexOf('["null-deref-dos", "oob-read-dos", "wilderness-dos", "abort-dos"].includes(triage.verdict)');
  assert.ok(pacHold >= 0, "PAC control-flow crashes must route to needs_audit HOLD/conversion");
  assert.ok(hardNeg > pacHold, "hard NEG crash routing should happen after PAC HOLD routing");
  assert.ok(!source.includes('"abort-dos", "pac-control-flow-crash"'), "PAC crashes must not be hard-ignored as auto-triage NEG");
}

// --- normalizeSlackMentions still renders operator mentions for the card ---
const start = source.indexOf("const REVIEW_MENTIONS =");
const end = source.indexOf("function slackDeliveryPath", start);
assert.ok(start >= 0 && end > start, "could not locate mention-normalization block");
const context = { process: { env: { APPLEWORM_SLACK_REVIEW_MENTIONS: "U123, <@U456> @U789" } } };
vm.createContext(context);
vm.runInContext(`${source.slice(start, end)}\nnormalized = normalizeSlackMentions(process.env.APPLEWORM_SLACK_REVIEW_MENTIONS);`, context);
assert.equal(context.normalized, "<@U123> <@U456> <@U789>");

assert.match(
  source,
  /function findingSlackQuietPackageStatus\(status = ""\)[\s\S]*HUNTER_TERMINAL_PACKAGE_STATUSES\.has\(status\)/,
  "finding Slack must centralize quiet terminal package statuses",
);
assert.match(
  source,
  /const existingDraft = existingPackageStatusForFinding\(ev\);[\s\S]*findingSlackQuietPackageStatus\(existingDraft\.statusInfo\.status\)[\s\S]*appendIgnoredSubmission\(ev, `terminal PACKAGE_STATUS=\$\{existingDraft\.statusInfo\.status\}; no package mutation or finding Slack card`\);[\s\S]*const \{ dir: draft, audit \} = packageFinding\(ev\);/,
  "confirmed findings must suppress terminal PACKAGE_STATUS before package mutation or review card routing",
);

console.log("ok — test-slack-wiring (hunt-orchestrator.mjs)");
