// Overseer resolve-loop continuation.
//
// The overseer used to make one change per pass and then sleep a full interval (1 h), so a
// WARN that needed reproduce -> root-cause -> fix -> verify -> next item took several hours of
// wall clock, and 26 source requests sat open while passes idled. The operator directive
// (2026-10-20) is that the overseer chains steps like an interactive session until the WARN or
// error is resolved.
//
// A pass ends with a typed continuation line (OVERSEER-CONTINUATION: {json}). The runner decides
// deterministically whether the next pass starts immediately: only on a measured progress marker
// (overseer-authored commits created during the pass) or, at most `maxStall` times in a row, on a declared in-flight item.
// The chain is bounded by `maxChain`; when it stops, the launcher falls back to the normal interval.
// The decision keys off structured fields only: the parsed JSON line and git SHAs, never prose.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const OVERSEER_CONTINUE_EXIT_CODE = 76;
export const OVERSEER_CONTINUATION_SCHEMA = "appleworm.overseer.continuation/v1";
export const OVERSEER_CONTINUATION_LINE_RE = /^OVERSEER-CONTINUATION:\s*(\{.*\})\s*$/gm;

function cleanString(value, max = 300) {
  return String(value ?? "").replace(/\s+/g, " ").trim().slice(0, max);
}

// Parse the LAST well-formed continuation line. A malformed or missing line returns null, which
// the decision treats as "no declaration" (progress alone can still continue the chain).
export function parseOverseerContinuationLine(text = "") {
  let last = null;
  for (const match of String(text || "").matchAll(OVERSEER_CONTINUATION_LINE_RE)) {
    try {
      const raw = JSON.parse(match[1]);
      if (!raw || typeof raw !== "object" || typeof raw.continue !== "boolean") continue;
      last = {
        continue: raw.continue,
        in_flight: cleanString(raw.in_flight),
        next: cleanString(raw.next, 500),
        resolved: Array.isArray(raw.resolved) ? raw.resolved.map((r) => cleanString(r, 200)).filter(Boolean).slice(0, 20) : [],
      };
    } catch {
      // ignore malformed JSON; an earlier valid line may still stand
    }
  }
  return last;
}

export function decideOverseerContinuation({
  modelRan = false,
  providerFailed = false,
  preHead = "",
  postHead = "",
  // Overseer-authored commits created during the pass on ANY ref. Overseer work is committed on owned
  // branches and landed later, so a runtime HEAD that did not move does not mean no progress.
  progressCommits = 0,
  modelContinuation = null,
  // false when Codex weekly usage is ahead of the pro-rata line (codexBudgetAllowsContinuation): chained passes
  // must not spend the Codex budget the hunter falls back to when its Claude subscription caps.
  budgetOk = true,
  prior = null,
  maxChain = 6,
  maxStall = 1,
} = {}) {
  const chain = Math.max(0, Math.floor(Number(prior?.chain || 0)));
  const stall = Math.max(0, Math.floor(Number(prior?.stall || 0)));
  const headMoved = Boolean(preHead && postHead && preHead !== postHead);
  const stop = (reason) => ({ continue: false, reason, chain: 0, stall: 0, head_moved: headMoved });
  if (!modelRan) return stop("no-model-pass");
  if (providerFailed) return stop("provider-failed");
  if (modelContinuation && modelContinuation.continue === false) return stop("model-declared-done");
  if (chain >= Math.max(0, maxChain)) return stop("chain-bound");
  if (!budgetOk) return stop("codex-budget");
  // Progress = overseer-authored commits created during this pass (any ref). A moved runtime HEAD alone is not
  // progress: an operator fast-forward or another writer can move it mid-pass.
  if (Number(progressCommits) > 0) {
    return { continue: true, reason: "progress-overseer-commits", chain: chain + 1, stall: 0, head_moved: headMoved };
  }
  if (modelContinuation?.continue === true && modelContinuation.in_flight) {
    if (stall >= Math.max(0, maxStall)) return stop("stall-bound");
    return { continue: true, reason: "in-flight-no-commit", chain: chain + 1, stall: stall + 1, head_moved: false };
  }
  return stop("no-progress");
}

export function readOverseerContinuationState(file, { nowUnix = Math.floor(Date.now() / 1000), maxAgeSec = 3 * 3600 } = {}) {
  try {
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!doc || doc.schema !== OVERSEER_CONTINUATION_SCHEMA) return null;
    const age = nowUnix - Number(doc.updated_unix || 0);
    if (!(age >= 0 && age <= maxAgeSec)) return null;
    if (!(Number(doc.chain) > 0)) return null;
    return doc;
  } catch {
    return null;
  }
}

export function writeOverseerContinuationState(file, state) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify({ schema: OVERSEER_CONTINUATION_SCHEMA, ...state }, null, 2)}\n`);
  fs.renameSync(tmp, file);
}

export function clearOverseerContinuationState(file) {
  try { fs.unlinkSync(file); } catch {}
}

export function overseerContinuationStateFor({ decision, modelContinuation, preHead, postHead, resultTail = "", nowUnix = Math.floor(Date.now() / 1000) }) {
  return {
    updated_unix: nowUnix,
    chain: decision.chain,
    stall: decision.stall,
    reason: decision.reason,
    pre_head: preHead || "",
    post_head: postHead || "",
    declared: modelContinuation || null,
    result_tail: String(resultTail || "").slice(-2500),
  };
}

// The brief stays small (the overseer prompt runs at its 80k-char ceiling); the full previous-pass tail is in
// data/learning/overseer_continuation.json.
export function renderOverseerContinuationBrief(state, maxChars = 1500) {
  if (!state) return "";
  const declared = state.declared || {};
  const lines = [
    `This pass continues a resolve-loop chain (pass ${Number(state.chain) + 1} of the chain; previous pass ended ${state.reason}; HEAD ${String(state.pre_head || "").slice(0, 12)} -> ${String(state.post_head || "").slice(0, 12)}).`,
    `Previous pass declared: in_flight=${declared.in_flight || "(none)"}; next=${declared.next || "(none)"}; resolved=${(declared.resolved || []).join(", ") || "(none)"}.`,
    "Finish the in-flight item first (re-run its oracle; if it is already green, record it resolved), then continue with the next highest-EV open item. Do not redo resolved items. Full previous-pass tail: data/learning/overseer_continuation.json.",
    "Previous pass output tail:",
    String(state.result_tail || "(empty)").slice(-600),
  ];
  const text = lines.join("\n");
  return text.length > maxChars ? `${text.slice(0, maxChars)}\n[continuation brief clipped]` : text;
}

export function overseerPassDeadline(startMs, budgetMs, marginMs = 6 * 60 * 1000) {
  const deadlineMs = startMs + Math.max(60 * 1000, budgetMs - marginMs);
  return { unix: Math.floor(deadlineMs / 1000), iso: new Date(deadlineMs).toISOString() };
}

// Codex weekly budget, read from the structured rate_limits event Codex records in its own session rollouts
// (account-wide, so any recent Codex process reports it). 2026-10-20: one high-effort overseer pass used about
// 1-2% of the weekly window; unbounded chains would exhaust the budget the hunter needs when Claude caps.
export function parseCodexRateLimitsLine(line = "") {
  try {
    const doc = JSON.parse(line);
    const payload = doc?.payload || doc;
    const rl = payload?.rate_limits || payload?.info?.rate_limits;
    const primary = rl?.primary;
    const used = Number(primary?.used_percent);
    const windowMinutes = Number(primary?.window_minutes);
    const resetsAt = Number(primary?.resets_at);
    if (!Number.isFinite(used) || !(windowMinutes > 0) || !(resetsAt > 0)) return null;
    return { used_percent: used, window_minutes: windowMinutes, resets_at: resetsAt };
  } catch {
    return null;
  }
}

export function latestCodexRateLimits({ sessionsDir = path.join(os.homedir(), ".codex", "sessions"), nowMs = Date.now(), maxAgeMs = 3 * 3600 * 1000 } = {}) {
  const days = [0, 1].map((back) => {
    const d = new Date(nowMs - back * 86400 * 1000);
    return path.join(sessionsDir, String(d.getFullYear()), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0"));
  });
  const files = [];
  for (const dir of days) {
    let names = [];
    try { names = fs.readdirSync(dir); } catch { continue; }
    for (const name of names) {
      if (!/^rollout-.*\.jsonl$/.test(name)) continue;
      const file = path.join(dir, name);
      try {
        const st = fs.statSync(file);
        if (nowMs - st.mtimeMs <= maxAgeMs) files.push({ file, mtimeMs: st.mtimeMs, size: st.size });
      } catch {}
    }
  }
  files.sort((a, b) => b.mtimeMs - a.mtimeMs);
  for (const { file, size } of files.slice(0, 5)) {
    try {
      const fd = fs.openSync(file, "r");
      const len = Math.min(size, 400000);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, size - len);
      fs.closeSync(fd);
      const lines = buf.toString("utf8").split("\n");
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        if (!lines[i].includes("\"rate_limits\"")) continue;
        const rl = parseCodexRateLimitsLine(lines[i]);
        if (rl) return rl;
      }
    } catch {}
  }
  return null;
}

// Unknown usage never blocks. Otherwise usage may run at most headroomPct points ahead of the elapsed share of
// the window (e.g. at 40% elapsed, continue while used <= 55%).
export function codexBudgetAllowsContinuation(rl, nowMs = Date.now(), headroomPct = 15) {
  if (!rl) return true;
  const windowSec = rl.window_minutes * 60;
  const elapsedPct = Math.min(100, Math.max(0, (100 * (nowMs / 1000 - (rl.resets_at - windowSec))) / windowSec));
  return rl.used_percent <= elapsedPct + headroomPct;
}
