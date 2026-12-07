// Slack notification formatting + review-routing policy for the APPLEWORM loop.
//
// Goal (operator RoE): a human watching Slack must be able to tell AT A GLANCE when
// they have to act. So the loop emits at most ONE compact action card per finding
// (the report body is NEVER pasted inline — it lives in the on-disk package), the
// noisy FYI events (INCOMPLETE / AUTO-TRIAGE NEG / SUBMISSION IGNORED) stop hitting
// Slack and roll into a periodic heartbeat, and a finding the loop's own pre-screen
// rejects goes to a browsable needs_audit ledger (counted, not paged) — GATE 0c: the
// loop's reject verdicts are UNTRUSTED, so the reject pile stays auditable in batch.
//
// Everything here is pure (string in / string out) except appendNeedsAudit /
// countJsonlLines, which touch the filesystem through an injectable `fs` for tests.
// The actual Slack POST stays in the callers (hunt-orchestrator.mjs `slack()` /
// overseer.mjs `slack()`); this module only decides WHAT to say and WHETHER to card.

import fs from "node:fs";
import path from "node:path";

// --- action card -----------------------------------------------------------
// item = { emoji, action, surface, klass, tier, reward, status, blockers[], next, path, mentions }
// Renders a compact card with no report body. @mention belongs on action cards only.
export function renderActionCard(item = {}) {
  const {
    emoji = ":red_circle:",
    action = "REVIEW",
    surface = "?",
    klass = "",
    tier = "",
    reward = null,
    status = "",
    blockers = [],
    next = "",
    path: pkgPath = "",
    mentions = "",
  } = item;

  const meta = [];
  if (klass) meta.push(`class: ${klass}`);
  if (tier) meta.push(`tier ${tier}`);
  if (reward !== null && reward !== undefined && reward !== "") meta.push(`reward ${reward}`);

  const lines = [
    `${emoji} ${action} · ${surface}`,
    meta.join(" · "),
    status ? `status: ${status}` : "",
    blockers.length ? `blockers: ${blockers.slice(0, 3).join(" · ")}` : "",
    next ? `next: ${next}` : "",
    pkgPath ? `  → ${pkgPath}` : "",
    mentions ? String(mentions).trim() : "",
  ];
  return lines.filter((l) => l && l.length).join("\n");
}

export function renderPackageReadyCard(item = {}) {
  return renderActionCard({
    emoji: item.emoji || ":large_green_circle:",
    action: item.action || "PACKAGE READY",
    surface: item.surface || item.package || "?",
    klass: item.status || "",
    status: item.summary || "",
    blockers: item.blockers || [],
    next: item.next || "human review",
    path: item.path || "",
    mentions: item.mentions || "",
  });
}

// cardVariant maps finding state to the card emoji + action verb.
// conversionPending (a runtime artifact exists but PC/flag/PAC is unproven) is a
// HOLD/UPGRADE — do NOT submit, keep climbing. ready (every Gate-4 gap cleared) is
// the rare positive endpoint. Otherwise a fresh draft needs red-team.
export function cardVariant({ conversionPending = false, ready = false } = {}) {
  if (conversionPending) return { emoji: ":red_circle:", action: "HOLD/UPGRADE — PC/flag/PAC pending" };
  if (ready) return { emoji: ":large_green_circle:", action: "READY — final sign-off" };
  return { emoji: ":red_circle:", action: "RED-TEAM NEEDED" };
}

// --- review routing --------------------------------------------------------
// A finding is card-worthy only after the package scaffold is complete enough
// for a human decision. Incomplete packages stay in needs_audit/heartbeat; the
// agent should fill reports, add PoCs, attach runtime artifacts, and fix
// package-lint blockers before paging the operator.
export function classifyForReview(ev, audit) {
  const missing = (audit && Array.isArray(audit.missing)) ? audit.missing : [];
  const hay = missing.join("\n").toLowerCase();
  if (/reject-before-triage|do not package|do-not-package/.test(hay)) {
    return { cardWorthy: false, reason: "loop pre-screen: reject-before-triage / do-not-package" };
  }
  if (audit && audit.ready === false) {
    return { cardWorthy: false, reason: "package incomplete: autonomous package work pending before human red-team" };
  }
  return { cardWorthy: true, reason: "passes pre-screen" };
}

// topBlockers collapses the raw audit.missing list (which is dominated by skeleton
// bookkeeping — every EDIT placeholder is its own entry) into at most `max` distinct
// human-meaningful blockers for the card.
const BLOCKER_MAP = [
  [/runtime artifact/i, "no runtime artifact (.ips/log)"],
  [/codesign|entitlement/i, "needs App-Sandbox codesign proof"],
  [/xcode|app-sandbox project/i, "needs App-Sandbox Xcode PoC"],
  [/poc (source|build)/i, "PoC source/build command missing"],
  [/edit placeholder|worst-case-impact unwritten|readme/i, "report not filled (EDIT placeholders)"],
  [/uncleared rejection|redteam/i, "red-team checklist not cleared"],
  [/evidence_manifest/i, "evidence manifest incomplete"],
];
export function topBlockers(missing = [], max = 3) {
  const out = [];
  const seen = new Set();
  for (const raw of missing) {
    let label = String(raw).replace(/^package-lint:\s*/i, "").trim();
    for (const [re, norm] of BLOCKER_MAP) {
      if (re.test(raw)) { label = norm; break; }
    }
    if (label.length > 90) label = label.slice(0, 87) + "…";
    if (seen.has(label)) continue;
    seen.add(label);
    out.push(label);
    if (out.length >= max) break;
  }
  return out;
}

// --- heartbeat -------------------------------------------------------------
// stats = { cyclesWindow, windowLabel, cyclesTotal, providerStatus, cardsWindow, autoRejectedWindow, auditPileTotal, packageStatus, healthy, capped }
// One quiet line, NO @mention: liveness + how much rejected/queued, so the operator
// knows the loop works without scrolling. Real action still fires its own 🔴 card.
export function renderHeartbeat(stats = {}) {
  const {
    cyclesWindow = 0,
    windowLabel = "",
    cyclesTotal = null,
    providerStatus = "",
 cardsWindow = 0,
 autoRejectedWindow = 0,
 auditPileTotal = 0,
 packageStatus = "",
 healthy = true,
 capped = false,
 } = stats;
  const health = capped ? "backend capped" : healthy ? "healthy" : "degraded";
  const cardWord = cardsWindow === 1 ? "card" : "cards";
  const cyc = windowLabel ? `${cyclesWindow} cycles/${windowLabel} window` : `${cyclesWindow} cycles`;
 const total = Number.isFinite(cyclesTotal) && cyclesTotal > 0 ? ` · run ${cyclesTotal} total` : "";
 const providers = providerStatus ? ` · ${providerStatus}` : "";
 const packages = packageStatus ? ` · packages ${packageStatus}` : "";
 return `:white_circle: APPLEWORM heartbeat · ${cyc}${total}${providers} · ${cardsWindow} new red-team ${cardWord} · ${autoRejectedWindow} auto-rejected · audit pile ${auditPileTotal}${packages} · ${health}`;
}

// --- needs_audit ledger ----------------------------------------------------
function auditKey(item) {
  return `${item.unix || ""}:${item.surface || ""}:${item.strategy || ""}`;
}

// needsAuditPackageFields is the structural guard for the `path` column of a
// needs_audit row. A row may only pin a path that is an EXISTING package
// DIRECTORY. For anything else (a package dir that was never materialized, an
// .ips/file path, a since-renamed dir), needsAuditPackageStatus() in
// internal/huntstrategy/learning/needs_audit.go can only ever answer
// "missing-package-status", which needsAuditStatusUnresolved() counts as
// unresolved forever — permanent audit debt no hunt cycle can clear without
// hand-minting a directory. A blank path instead resolves through the
// finding-side evidence fallback (needsAuditPackageStatusForFinding), so the
// row stays clearable. The rejected path is carried into `note` (prefixed, so
// it survives the 500-char note clamp) and nothing is lost.
export function needsAuditPackageFields(rawPath, rawNote, fsi = fs) {
  const p = String(rawPath || "").trim();
  let isPackageDir = false;
  if (p) {
    try { isPackageDir = !!fsi.statSync(p).isDirectory(); } catch { isPackageDir = false; }
  }
  const note = String(rawNote || "").trim();
  if (isPackageDir) return { path: p, note };
  if (!p) return { path: "", note };
  return { path: "", note: [`unmaterialized package path: ${p}`, note].filter(Boolean).join(" | ") };
}

// appendNeedsAudit records a loop-rejected finding for later batch audit, deduped by
// (unix, surface, strategy). Returns the pile size AFTER the (idempotent) append.
export function appendNeedsAudit(item = {}, { file, fs: fsi = fs } = {}) {
  if (!file) throw new Error("appendNeedsAudit: file required");
  let lines = [];
  try { lines = fsi.readFileSync(file, "utf8").split("\n").filter((l) => l.trim()); } catch {}
  const key = auditKey(item);
  for (const l of lines) {
    try { if (auditKey(JSON.parse(l)) === key) return lines.length; } catch { /* skip */ }
  }
  const pkg = needsAuditPackageFields(item.path, item.note, fsi);
  const row = {
    unix: item.unix || 0,
    surface: item.surface || "",
    strategy: item.strategy || "",
    reward: item.reward,
    reason: item.reason || "",
    path: pkg.path,
    note: pkg.note.slice(0, 500),
  };
  try {
    fsi.mkdirSync(path.dirname(file), { recursive: true });
    fsi.appendFileSync(file, JSON.stringify(row) + "\n");
  } catch { /* best-effort */ }
  return lines.length + 1;
}

export function countJsonlLines(file, { fs: fsi = fs } = {}) {
  try { return fsi.readFileSync(file, "utf8").split("\n").filter((l) => l.trim()).length; } catch { return 0; }
}
