// Unit tests for runner/notify.mjs — pure formatters + review routing + needs_audit
// ledger. Run: `node runner/notify.test.mjs` (throws / exits non-zero on failure).
import assert from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  renderActionCard,
  renderPackageReadyCard,
  cardVariant,
  classifyForReview,
  topBlockers,
  renderHeartbeat,
  appendNeedsAudit,
  needsAuditPackageFields,
  countJsonlLines,
} from "./notify.mjs";

{
  const huntSource = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
  assert.doesNotMatch(huntSource, /source:\s*"inline-status"/, "package readiness Slack must not infer status from report/checklist prose");
}

// --- renderActionCard: compact, no body, mention + arrow present -------------
{
  const card = renderActionCard({
    emoji: ":red_circle:",
    action: "RED-TEAM NEEDED",
    surface: "helpd HelpData Help Viewer",
    klass: "sandbox-tcc-bypass",
    tier: "B/C",
    reward: 5,
    status: "draft packaged — NOT submitted",
    blockers: ["no runtime artifact (.ips/log)", "needs App-Sandbox codesign proof"],
    next: "review + clear REDTEAM_CHECKLIST.txt, then submit/hold",
    path: "submissions/1783260206-com-apple-helpd-san",
    mentions: "<@U123>",
  });
  assert.match(card, /^:red_circle: RED-TEAM NEEDED · helpd HelpData Help Viewer$/m, "line 1");
  assert.match(card, /class: sandbox-tcc-bypass · tier B\/C · reward 5/, "meta line");
  assert.match(card, /status: draft packaged — NOT submitted/, "status line");
  assert.match(card, /blockers: no runtime artifact \(\.ips\/log\) · needs App-Sandbox codesign proof/, "blockers");
  assert.match(card, /  → submissions\/1783260206-com-apple-helpd-san/, "path arrow");
  assert.match(card, /<@U123>$/, "mention last");
  assert.ok(!/aws_secret|Abstract=|GATE-0 App-Sandbox escape/.test(card), "must NOT contain report body");
}

// --- renderPackageReadyCard: package status transition, no body ---------------
{
  const card = renderPackageReadyCard({
    action: "SUBMIT READY — final human read",
    surface: "com.apple.helpd HelpData.framework Help Viewer",
    status: "submit-ready",
    summary: "Decision: SUBMIT — pending final human read-through",
    next: "open report.txt, then submit or hold",
    path: "submissions/1783260206-com-apple-helpd-HelpData-framework-Help-Viewer-san",
    mentions: "<@U123>",
  });
  assert.match(card, /^:large_green_circle: SUBMIT READY — final human read · com\.apple\.helpd HelpData\.framework Help Viewer$/m);
  assert.match(card, /class: submit-ready/);
  assert.match(card, /status: Decision: SUBMIT — pending final human read-through/);
  assert.match(card, / → submissions\/1783260206-com-apple-helpd-HelpData-framework-Help-Viewer-san/);
  assert.match(card, /<@U123>$/);
  assert.ok(!/aws_secret|Abstract=|Worst-case impact/.test(card), "package-ready card must not dump report body");
}

// blockers cap at 3
{
  const card = renderActionCard({ surface: "x", blockers: ["a", "b", "c", "d", "e"] });
  const line = card.split("\n").find((l) => l.startsWith("blockers:"));
  assert.equal(line, "blockers: a · b · c", "only first 3 blockers shown");
}

// optional fields omitted cleanly (no dangling separators / empty lines)
{
  const card = renderActionCard({ surface: "only" });
  assert.ok(!/\n\n/.test(card), "no empty lines when fields missing");
  assert.ok(!card.includes("undefined") && !card.includes("null"), "no undefined/null leak");
}

// --- cardVariant ------------------------------------------------------------
{
  assert.deepEqual(cardVariant({ conversionPending: true }), { emoji: ":red_circle:", action: "HOLD/UPGRADE — PC/flag/PAC pending" });
  assert.deepEqual(cardVariant({ ready: true }), { emoji: ":large_green_circle:", action: "READY — final sign-off" });
  assert.deepEqual(cardVariant({}), { emoji: ":red_circle:", action: "RED-TEAM NEEDED" });
  // conversionPending wins over ready (do not submit while a rung is unproven)
  assert.equal(cardVariant({ conversionPending: true, ready: true }).action, "HOLD/UPGRADE — PC/flag/PAC pending");
}

// --- classifyForReview ------------------------------------------------------
{
  assert.equal(classifyForReview({}, { missing: ["package-lint: analyst: risk=75 verdict=reject-before-triage; do not package"] }).cardWorthy, false);
  assert.equal(classifyForReview({}, { missing: ["package-lint: yield: do not package; use only as chain component"] }).cardWorthy, false);
  assert.equal(classifyForReview({}, { ready: false, missing: ["report.txt has 5 unfilled EDIT placeholder(s)", "referenced runtime artifact"] }).cardWorthy, false);
  assert.equal(classifyForReview({}, { ready: false, missing: ["package-lint: xcode-poc/Sources/main.swift: Xcode PoC source contains placeholder marker \"scaffold\"; scaffold must not count as App-Sandbox evidence"] }).cardWorthy, false);
  assert.equal(classifyForReview({}, { ready: true, missing: [] }).cardWorthy, true);
  assert.equal(classifyForReview({}, null).cardWorthy, true, "null audit tolerated");
}

// --- topBlockers: collapse EDIT noise, normalize, dedup, cap ----------------
{
  const missing = [
    "report.txt has 5 unfilled EDIT placeholder(s)",
    "report.txt worst-case-impact unwritten",
    "README.txt 2 unfilled EDIT placeholder(s)",
    "referenced runtime artifact (report.txt/EVIDENCE_MANIFEST.txt must name an evidence/*.ips)",
    "codesign-entitlements proof (evidence/codesign_entitlements.txt)",
    "REDTEAM_CHECKLIST.txt has uncleared rejection checks",
  ];
  const b = topBlockers(missing, 3);
  assert.equal(b.length, 3, "capped at 3");
  assert.equal(b.filter((x) => x === "report not filled (EDIT placeholders)").length, 1, "3 EDIT lines collapse to 1");
  assert.ok(b.includes("no runtime artifact (.ips/log)"), "runtime artifact normalized");
  assert.ok(b.includes("needs App-Sandbox codesign proof"), "codesign normalized");
}

// --- renderHeartbeat: no mention, singular/plural ---------------------------
{
  const hb = renderHeartbeat({ cyclesWindow: 8, windowLabel: "60m", cyclesTotal: 42, providerStatus: "providers claude:ok/codex:ok/mlx:advisory", cardsWindow: 0, autoRejectedWindow: 2, auditPileTotal: 14, packageStatus: "submit-ready=1 triage-ready=2 sent=7", healthy: true });
  assert.match(hb, /^:white_circle: APPLEWORM heartbeat · 8 cycles\/60m window · run 42 total · providers claude:ok\/codex:ok\/mlx:advisory · 0 new red-team cards · 2 auto-rejected · audit pile 14 · packages submit-ready=1 triage-ready=2 sent=7 · healthy$/);
  assert.ok(!hb.includes("<@"), "heartbeat must NOT @mention");
  assert.match(renderHeartbeat({ cardsWindow: 1 }), /1 new red-team card /, "singular card");
  assert.match(renderHeartbeat({ capped: true }), /· backend capped$/);
  assert.match(renderHeartbeat({ healthy: false }), /· degraded$/);
}

// --- appendNeedsAudit + countJsonlLines: dedup by (unix,surface,strategy) ----
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-audit-"));
  const file = path.join(dir, "sub", "needs_audit.jsonl");
  const item = { unix: 1783260206, surface: "helpd", strategy: "sandbox-tcc-bypass", reward: 5, reason: "reject-before-triage", note: "x" };
  assert.equal(appendNeedsAudit(item, { file }), 1, "first append → 1");
  assert.equal(appendNeedsAudit(item, { file }), 1, "same key → still 1 (dedup)");
  assert.equal(appendNeedsAudit({ ...item, strategy: "other" }, { file }), 2, "new key → 2");
  assert.equal(countJsonlLines(file), 2, "countJsonlLines matches");
  assert.equal(countJsonlLines(path.join(dir, "missing.jsonl")), 0, "missing file → 0");
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- appendNeedsAudit: `path` must never pin a non-existent package dir -------
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-audit-path-"));
  const file = path.join(dir, "needs_audit.jsonl");
  const realPkg = path.join(dir, "1788376476-real-package");
  fs.mkdirSync(realPkg, { recursive: true });
  const ghost = path.join(dir, "1788819287-never-materialized");

  // FAILING CASE: a package dir that was never materialized would pin the row to a
  // path needsAuditPackageStatus() can only answer "missing-package-status" for,
  // which needsAuditStatusUnresolved() counts as unresolved forever.
  appendNeedsAudit({ unix: 1788819287, surface: "cd9660", strategy: "device-served-parser", reason: "r", path: ghost, note: "n" }, { file });
  // OPPOSITE EDGE: an existing package dir must still be recorded verbatim.
  appendNeedsAudit({ unix: 1788376476, surface: "cd9660", strategy: "rrip", reason: "r", path: realPkg, note: "n" }, { file });
  // A file path (e.g. an .ips) is not a package dir either.
  const ips = path.join(dir, "crash.ips");
  fs.writeFileSync(ips, "{}");
  appendNeedsAudit({ unix: 1788999999, surface: "smbfs", strategy: "xsym", reason: "r", path: ips, note: "" }, { file });

  const rows = fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(rows[0].path, "", "unmaterialized package dir must not be pinned as path");
  assert.match(rows[0].note, /unmaterialized package path: .*1788819287-never-materialized/, "rejected path must be carried in note");
  assert.match(rows[0].note, /\bn\b/, "original note must be preserved");
  assert.equal(rows[1].path, realPkg, "an existing package dir must still be recorded");
  assert.equal(rows[2].path, "", "a file path is not a package dir and must not be pinned");
  assert.match(rows[2].note, /unmaterialized package path: .*crash\.ips/, "rejected file path must be carried in note");

  // needsAuditPackageFields is pure and must tolerate a caller fs without statSync.
  assert.deepEqual(needsAuditPackageFields("", "note"), { path: "", note: "note" });
  assert.equal(needsAuditPackageFields(realPkg, "", {}).path, "", "fs without statSync must fail closed to a blank path");
  fs.rmSync(dir, { recursive: true, force: true });
}

console.log("ok — notify.test.mjs");
