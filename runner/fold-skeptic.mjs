/**
 * fold-skeptic.mjs — dead-ish outcome classifier
 *
 * Provides structured, typed classification of hunt outcomes as wall/dead verdicts.
 * Enforces drift-guard sync with Go's isTerminalChainOutcome via test.
 */

import fs from "node:fs";

export const FOLD_WALL_OUTCOMES = new Set([
  "walled",
  "wall",
  "dead",
  "patched-public",
  "audited-neg",
  "known-neg",
]);

/**
 * Classifies an outcome as a fold wall (wall/dead verdict).
 * Returns true only for typed, structured outcomes that trigger requeue skepticism.
 *
 * Terminal-but-not-wall outcomes (submitted, duplicate, suppressed, rejected, not-viable)
 * are deliberately excluded — they are verdicts, not blockers that require skeptic challenge.
 *
 * @param {string} outcome The outcome string to classify
 * @returns {boolean} True if outcome is a fold wall
 */
export function isFoldWallOutcome(outcome) {
  return FOLD_WALL_OUTCOMES.has(String(outcome || "").trim().toLowerCase());
}

/**
 * Validates wall-completeness against structured typed fields.
 * A wall is "complete-looking" only if ALL of:
 * - non-empty build field
 * - non-empty reason (note OR disproof_class ≠ "unknown" for false-positives)
 *
 * Evidence is deliberately NOT required: feedback.jsonl wall rows are research-loop
 * rejections (appleworm-mem observe's outcome vocabulary never reaches "wall"/"dead" — see
 * normalizeFeedbackWall), not Gate-0 submissions, so they rarely carry an evidence path.
 * Gating completeness on evidence made every feedback-sourced wall "incomplete" and
 * downgraded it on sight instead of ever reaching the skeptic. `options.root`/
 * `options.fileExists` are accepted for call-site compatibility but no longer consulted.
 *
 * Gates on PRESENCE/typed value fields, never substring-matching prose.
 *
 * @param {Object} row Fold outcome row (normalized via normalizeFeedbackWall)
 * @param {Object} options Configuration (root directory, fileExists injected dependency; unused)
 * @param {string} options.root Repo root directory (default ".")
 * @param {Function} options.fileExists File existence checker (default fs.existsSync)
 * @returns {Object} { complete: boolean, missing: string[] }
 */
export function foldWallComplete(row, { root = ".", fileExists = fs.existsSync } = {}) {
  const r = row || {};
  const missing = [];

  // Check build is non-empty
  if (!String(r.build || "").trim()) {
    missing.push("build");
  }

  // Check reason is present (note OR valid disproof_class for false-positives)
  const hasReason = !!String(r.note || "").trim() ||
    (!!String(r.disproof_class || "").trim() && String(r.disproof_class).trim().toLowerCase() !== "unknown");
  if (!hasReason) {
    missing.push("reason");
  }

  return { complete: missing.length === 0, missing };
}

/**
 * Normalizes a raw feedback.jsonl row into the {lead, surface, build, note, evidence,
 * strategy, outcome} shape the rest of this module operates on.
 *
 * feedback.jsonl is the append-only wall log: `appleworm-mem observe`'s -outcome vocabulary
 * (flagged|crashed|leaked|parsed|hold|rejected|timeout|infra_error|killed-fp) is disjoint
 * from the FOLD_WALL_OUTCOMES tokens, so wall/dead verdicts never land in outcomes.jsonl —
 * they land here, shaped as an OutcomeEvent (id/lead/target/boundary/provenance/
 * oracle_result/failure_class/failure_subtype/artifact/action_type/outcome), not the
 * {lead, surface, build, evidence, note} shape this module was originally written against.
 *
 * @param {Object} row Raw feedback.jsonl row
 * @returns {Object} Normalized fold row: {lead, surface, build, note, evidence, strategy, outcome}
 */
export function normalizeFeedbackWall(row) {
  const r = row || {};
  const buildMatch = String(r.provenance || "").match(/(?:^|[;,\s])(?:target_)?build=([^;,\s]+)/);
  return {
    lead: r.lead || r.id || "?",
    surface: r.target || r.boundary || r.lead || "?",
    build: r.build || (buildMatch || [])[1] || "",
    note: r.oracle_result || r.failure_class || r.failure_subtype || r.note || "",
    evidence: r.artifact || r.evidence || "",
    strategy: r.action_type || r.strategy || "",
    outcome: r.outcome,
  };
}

/**
 * Generates a skeptic prompt to challenge a "dead/wall" verdict.
 * Independent red-team job: find ONE concrete bug class, vantage, or attacker input
 * the fold did NOT try and could still live on the surface.
 *
 * GATE 0c: dead verdict is untrusted until broken by a hard win. A real wall needs:
 * (a) bug class attempted, (b) classes NOT attempted, (c) build, (d) concrete reason
 * why a DIFFERENT class cannot live here. If (b) or (d) are unconvincing, wall is BROKEN.
 *
 * @param {Object} row Fold outcome row from outcomes.jsonl
 * @returns {string} Prompt text for skeptic model
 */
export function foldSkepticPrompt(row) {
  const r = row || {};
  return [
    "INDEPENDENT red-team: DEAD verdict NOT make call; your ONLY job is to BREAK it.",
    "Find ONE concrete bug class, vantage, or attacker input the fold did NOT try and could still live",
    "on this surface. GATE 0c: dead verdict is untrusted until broken by a hard win. A real wall",
    "needs (a) bug class attempted, (b) classes NOT attempted, (c) build, (d) concrete",
    "reason why a DIFFERENT class cannot live here. If (b) or (d) are unconvincing, wall is BROKEN.",
    "Only conclude it HOLDS if, after trying hard, a plausible class is genuinely ruled out.",
    "",
    `SURFACE: lead=${r.lead || r.surface || "?"} outcome=${r.outcome || "?"} build=${r.build || "?"}`,
    `strategy=${r.strategy || "?"} evidence=${r.evidence || "(none)"}`,
    `wall reason (verbatim): ${String(r.note || "").slice(0, 1800)}`,
    "",
    "Respond with EXACTLY one line: 'WALL_VERDICT=BROKEN: untried bug class/vantage + next concrete probe' or 'WALL_VERDICT=HOLDS: <why class ruled out on build>'.",
  ].join("\n");
}

/**
 * Parses skeptic's verdict on a wall/dead outcome.
 * Sends prompt to injected runSkeptic function, parses response for WALL_VERDICT line.
 *
 * Fail-open: any error (throw, empty output, unparseable) returns broken=false (wall HOLDS).
 *
 * @param {Object} row Fold outcome row from outcomes.jsonl
 * @param {Object} options Options object
 * @param {Function} options.runSkeptic Injected skeptic runner: (prompt) => string
 * @returns {Object} { broken: boolean, reason: string, untried: string }
 */
export function reChallengeFold(row, { runSkeptic } = {}) {
  try {
    const out = String(runSkeptic(foldSkepticPrompt(row)) || "").trim();
    const m = out.match(/WALL_VERDICT\s*=\s*(BROKEN|HOLDS)\s*:?\s*([\s\S]*)/i);
    if (!m) return { broken: false, reason: "", untried: "" }; // fail-open: no verdict = HOLDS
    const broken = m[1].toUpperCase() === "BROKEN";
    const tail = (m[2] || "").replace(/\s+/g, " ").slice(0, 300).trim();
    return { broken, reason: broken ? "" : tail, untried: broken ? tail : "" };
  } catch (e) {
    // fail-open: skeptic error = wall HOLDS
    return { broken: false, reason: "", untried: "" };
  }
}

/**
 * Records a build-bounded HOLD re-queue when wall survives fold-skeptic challenge.
 * Appends fresh observe row to memory via injected memExec: the wall is superseded
 * by a retry-later verdict, indicating untried methodology.
 *
 * @param {Object} row Fold outcome row (lead, surface, build)
 * @param {string} untried Untried bug class, vantage, or attack vector
 * @param {Object} options Options object
 * @param {Function} options.memExec Injected appleworm-mem executor: (args) => void
 * @param {string} options.currentBuild Current target build
 */
export function downgradeFoldToHold(row, untried, { memExec }) {
  const r = row || {};
  const reason = (untried && String(untried).trim())
    ? String(untried).slice(0, 300)
    : "fold-skeptic: wall re-challenge downgraded to build-bounded HOLD (incomplete wall record)";
  // escalate-reopen re-opens a walled escalation (Status=walled) with the untried method as its
  // next mutation; ReopenEscalation is a safe no-op if that lead is not currently walled. NOTE:
  // observe's -outcome vocabulary has no "retry-later", so an observe row here would be rejected.
  memExec(["escalate-reopen", "-lead", r.lead || r.surface || "?", "-reason", reason]);
}

/**
 * Helper: computes the dedup key for a fold outcome.
 * Key = lead|surface|build; used to track which walls have survived a challenge on a specific build.
 *
 * @param {Object} row Fold outcome row
 * @returns {string} Keyed identifier for the outcome
 */
function foldKey(r) {
  return `${r.lead || r.surface || "?"}|${r.surface || r.lead || "?"}|${String(r.build || "").trim()}`;
}

/**
 * Records that a wall survived a fold-skeptic re-queue on a specific build.
 * Appends a JSONL row to the dedup ledger: on the same build, this wall
 * is not re-challenged (new build re-opens it).
 *
 * @param {Object} row Fold outcome row (lead, surface, build)
 * @param {string} reason Why the wall held (e.g., guard/check name, methodology reason)
 * @param {Object} options Options object
 * @param {string} options.ledgerPath Path to fold_rechallenges.jsonl dedup ledger
 */
export function stampFoldSurvived(row, reason, { ledgerPath, verdict = "holds" }) {
  const rec = {
    lead: row.lead || row.surface || "?",
    surface: row.surface || row.lead || "?",
    build: String(row.build || "").trim(),
    verdict,
    reason: String(reason || "").slice(0, 300),
    unix: Math.floor(Date.now() / 1000),
  };
  fs.appendFileSync(ledgerPath, JSON.stringify(rec) + "\n");
}

/**
 * Checks if a wall has already survived a fold-skeptic re-queue on this build.
 * Returns true iff the dedup ledger already contains a holds row for the same lead|surface|build.
 * New builds automatically re-open the wall for fresh challenge.
 *
 * @param {Object} row Fold outcome row (lead, surface, build)
 * @param {Object} options Options object
 * @param {string} options.ledgerPath Path to fold_rechallenges.jsonl dedup ledger
 * @returns {boolean} True if wall was already challenged (and survived) on this build
 */
export function foldAlreadyRechallenged(row, { ledgerPath }) {
  let txt = "";
  try {
    txt = fs.readFileSync(ledgerPath, "utf8");
  } catch {
    return false; // ledger doesn't exist or not readable
  }
  const key = foldKey(row);
  for (const line of txt.split("\n")) {
    if (!line.trim()) continue;
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      continue; // skip unparseable lines
    }
    if (foldKey(rec) === key) return true; // any prior verdict (holds OR downgraded) dedups this build
  }
  return false;
}

/**
 * Reads the fold-skeptic cursor: a plain integer line count into outcomesPath,
 * mirroring the findings-loop cursor contract (writeCursorFile/initialSlackCursor).
 *
 * @param {string} p Cursor file path
 * @returns {number} Persisted line count, or 0 if unreadable/absent
 */
function readFoldCursor(p) { try { return parseInt(fs.readFileSync(p, "utf8").trim(), 10) || 0; } catch { return 0; } }

/**
 * Persists the fold-skeptic cursor as a plain integer line count.
 *
 * @param {string} p Cursor file path
 * @param {number} n Line count to persist
 */
function writeFoldCursor(p, n) { try { fs.writeFileSync(p, String(n)); } catch {} }

/**
 * Cursor-tailer: reads new lines of outcomesPath since the persisted cursor and, for
 * each fold-wall outcome (isFoldWallOutcome), routes it through the fold-skeptic pipeline
 * (twin of confirmedFindingsSlack's findings-ledger tailer).
 *
 * Per row: skip if !enabled or already re-challenged on this build (foldAlreadyRechallenged);
 * check wall-completeness (foldWallComplete) — incomplete rows are downgraded to a
 * build-bounded HOLD with no skeptic call; complete rows are sent to the skeptic
 * (reChallengeFold) — BROKEN downgrades to HOLD with the untried method, HOLDS stamps the
 * wall as survived (stampFoldSurvived). Malformed JSON lines and terminal-non-wall outcomes
 * are skipped, but the cursor still advances past them.
 *
 * @param {Object} deps Injected dependencies
 * @param {string} deps.outcomesPath Path to outcomes.jsonl
 * @param {string} deps.cursorPath Path to the persisted cursor file
 * @param {string} deps.root Repo root (for evidence-path resolution)
 * @param {string} deps.currentBuild Current target build
 * @param {string} deps.rechallengeLedgerPath Path to fold_rechallenges.jsonl dedup ledger
 * @param {Function} deps.memExec Injected appleworm-mem executor: (args) => void
 * @param {Function} deps.runSkeptic Injected skeptic runner: (prompt) => string
 * @param {boolean} [deps.enabled] Master switch; skip fold-wall rows when false (default true)
 */
export function foldSkepticTick(deps) {
  const { sourcePath, cursorPath, root, rechallengeLedgerPath, memExec, runSkeptic,
    enabled = true, maxPerTick = 3 } = deps;
  if (!enabled) return; // disabled: do not read or advance the cursor (re-enabling resumes cleanly)
  let lines; try { lines = fs.readFileSync(sourcePath, "utf8").split("\n").filter(Boolean); } catch { return; }
  // First run (no cursor yet): baseline the cursor to EOF and skip the existing history, so the first
  // tick never synchronously re-challenges the whole historical wall backlog. Mirrors initialSlackCursor.
  if (!fs.existsSync(cursorPath)) { writeFoldCursor(cursorPath, lines.length); return; }
  let seen = readFoldCursor(cursorPath);
  if (seen > lines.length) seen = lines.length;
  // Per-tick cap: process at most maxPerTick fold-wall rows; leave the rest for the next tick so the
  // overseer poll loop is never blocked by a burst of walls (each reChallengeFold is a blocking spawn).
  let processed = 0, idx = seen;
  for (; idx < lines.length && processed < maxPerTick; idx++) {
    let raw; try { raw = JSON.parse(lines[idx]); } catch { continue; } // skip malformed, cursor still advances
    if (!isFoldWallOutcome(raw.outcome)) continue;
    const row = normalizeFeedbackWall(raw); // feedback.jsonl schema -> {lead,surface,build,note,evidence,...}
    if (foldAlreadyRechallenged(row, { ledgerPath: rechallengeLedgerPath })) continue;
    const chk = foldWallComplete(row, { root });
    if (!chk.complete) {
      const why = `wall record incomplete: missing ${chk.missing.join(", ")}`;
      downgradeFoldToHold(row, why, { memExec });
      stampFoldSurvived(row, why, { ledgerPath: rechallengeLedgerPath, verdict: "downgraded" });
      processed++;
      continue;
    }
    const rc = reChallengeFold(row, { runSkeptic });
    if (rc.broken) {
      downgradeFoldToHold(row, rc.untried, { memExec });
      stampFoldSurvived(row, rc.untried, { ledgerPath: rechallengeLedgerPath, verdict: "downgraded" });
    } else {
      stampFoldSurvived(row, rc.reason, { ledgerPath: rechallengeLedgerPath });
    }
    processed++;
  }
  writeFoldCursor(cursorPath, idx);
}
