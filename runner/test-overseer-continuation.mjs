#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  OVERSEER_CONTINUATION_SCHEMA,
  clearOverseerContinuationState,
  decideOverseerContinuation,
  overseerContinuationStateFor,
  overseerPassDeadline,
  parseOverseerContinuationLine,
  readOverseerContinuationState,
  renderOverseerContinuationBrief,
  writeOverseerContinuationState,
} from "./overseer-continuation.mjs";

// --- parsing: typed line only, last valid line wins ---
assert.equal(parseOverseerContinuationLine(""), null);
assert.equal(parseOverseerContinuationLine("LOOP change: fixed it, we should continue with the next WARN"), null,
  "prose that says 'continue' must never be read as a continuation declaration");
assert.equal(parseOverseerContinuationLine('OVERSEER-CONTINUATION: {"continue":"yes"}'), null, "continue must be a boolean");
assert.equal(parseOverseerContinuationLine("OVERSEER-CONTINUATION: {not json}"), null);
const parsed = parseOverseerContinuationLine([
  'OVERSEER-CONTINUATION: {"continue":false,"in_flight":"","next":"","resolved":[]}',
  "more output",
  'OVERSEER-CONTINUATION: {"continue":true,"in_flight":"self-audit:variant-demand-missing-builds","next":"node runner/pipeline-metrics.mjs --json","resolved":["source-request:a.md"]}',
  "OVERSEER-CONTINUATION: {broken",
].join("\n"));
assert.equal(parsed.continue, true);
assert.equal(parsed.in_flight, "self-audit:variant-demand-missing-builds");
assert.deepEqual(parsed.resolved, ["source-request:a.md"]);

// --- decision ---
const base = { modelRan: true, preHead: "aaa", postHead: "aaa", prior: null, maxChain: 3, maxStall: 1 };
assert.equal(decideOverseerContinuation({ ...base, modelRan: false }).reason, "no-model-pass");
assert.equal(decideOverseerContinuation({ ...base, progressCommits: 1, providerFailed: true }).reason, "provider-failed");
assert.equal(decideOverseerContinuation({ ...base, progressCommits: 1, modelContinuation: { continue: false } }).continue, false,
  "an explicit continue:false ends the chain even after progress");
let d = decideOverseerContinuation({ ...base, postHead: "bbb" });
assert.deepEqual([d.continue, d.reason], [false, "no-progress"],
  "HEAD moved by a non-overseer writer (operator fast-forward mid-pass) is not progress");
d = decideOverseerContinuation({ ...base, postHead: "bbb", progressCommits: 1 });
assert.deepEqual([d.continue, d.reason, d.chain, d.stall, d.head_moved], [true, "progress-overseer-commits", 1, 0, true],
  "an overseer commit is a progress marker and continues without a declaration");
d = decideOverseerContinuation({ ...base, progressCommits: 1, prior: { chain: 3, stall: 0 } });
assert.deepEqual([d.continue, d.reason, d.chain], [false, "chain-bound", 0], "the chain is bounded");
d = decideOverseerContinuation({ ...base, modelContinuation: { continue: true, in_flight: "warn:x" } });
assert.deepEqual([d.continue, d.reason, d.stall], [true, "in-flight-no-commit", 1], "one declared in-flight pass without a commit is allowed");
d = decideOverseerContinuation({ ...base, modelContinuation: { continue: true, in_flight: "warn:x" }, prior: { chain: 1, stall: 1 } });
assert.deepEqual([d.continue, d.reason], [false, "stall-bound"], "a second consecutive no-commit pass stops the chain");
d = decideOverseerContinuation({ ...base, modelContinuation: { continue: true, in_flight: "" } });
assert.equal(d.reason, "no-progress", "continue:true without an in-flight item and without progress does not continue");
d = decideOverseerContinuation({ ...base, progressCommits: 2 });
assert.deepEqual([d.continue, d.reason, d.head_moved], [true, "progress-overseer-commits", false],
  "commits on an owned overseer branch count as progress even before landing moves HEAD");
d = decideOverseerContinuation({ ...base, progressCommits: 1, prior: { chain: 1, stall: 1 } });
assert.deepEqual([d.continue, d.chain, d.stall], [true, 2, 0], "progress resets the stall counter");

// --- state file ---
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-overseer-continuation-"));
const file = path.join(tmp, "data", "learning", "overseer_continuation.json");
assert.equal(readOverseerContinuationState(file), null, "missing state reads as null");
const now = 1_800_000_000;
const state = overseerContinuationStateFor({
  decision: { chain: 2, stall: 0, reason: "progress-head-moved" },
  modelContinuation: parsed,
  preHead: "aaaaaaaaaaaaaaaa",
  postHead: "bbbbbbbbbbbbbbbb",
  resultTail: "x".repeat(5000),
  nowUnix: now,
});
assert.equal(state.result_tail.length, 2500);
writeOverseerContinuationState(file, state);
const read = readOverseerContinuationState(file, { nowUnix: now + 60 });
assert.equal(read.schema, OVERSEER_CONTINUATION_SCHEMA);
assert.equal(read.chain, 2);
assert.equal(readOverseerContinuationState(file, { nowUnix: now + 4 * 3600 }), null, "stale state is ignored");
writeOverseerContinuationState(file, { ...state, chain: 0 });
assert.equal(readOverseerContinuationState(file, { nowUnix: now + 60 }), null, "a chain of 0 is not a continuation");
clearOverseerContinuationState(file);
assert.equal(fs.existsSync(file), false);
clearOverseerContinuationState(file); // idempotent

// --- brief + deadline ---
const brief = renderOverseerContinuationBrief(read);
assert.match(brief, /self-audit:variant-demand-missing-builds/);
assert.match(brief, /node runner\/pipeline-metrics\.mjs --json/);
assert.ok(renderOverseerContinuationBrief(read, 200).endsWith("[continuation brief clipped]"));
assert.equal(renderOverseerContinuationBrief(null), "");
const dl = overseerPassDeadline(1_000_000, 45 * 60 * 1000);
assert.equal(dl.unix, Math.floor((1_000_000 + 39 * 60 * 1000) / 1000));
assert.equal(overseerPassDeadline(0, 1000).unix, 60, "deadline keeps at least one minute");

console.log("overseer continuation tests: PASS");

// --- Codex weekly budget guard ---
{
  const { codexBudgetAllowsContinuation, latestCodexRateLimits, parseCodexRateLimitsLine } = await import("./overseer-continuation.mjs");
  const line = JSON.stringify({ type: "event_msg", payload: { type: "token_count", rate_limits: { primary: { used_percent: 30, window_minutes: 10080, resets_at: 2_000_000 } } } });
  assert.deepEqual(parseCodexRateLimitsLine(line), { used_percent: 30, window_minutes: 10080, resets_at: 2_000_000 });
  assert.equal(parseCodexRateLimitsLine("not json"), null);
  assert.equal(parseCodexRateLimitsLine(JSON.stringify({ payload: { rate_limits: { primary: { used_percent: 5 } } } })), null, "incomplete limits are unknown");
  const week = 10080 * 60;
  const resetsAt = 2_000_000;
  const at = (elapsedPct) => (resetsAt - week + (elapsedPct / 100) * week) * 1000;
  assert.equal(codexBudgetAllowsContinuation(null, at(50)), true, "unknown usage never blocks");
  assert.equal(codexBudgetAllowsContinuation({ used_percent: 60, window_minutes: 10080, resets_at: resetsAt }, at(50)), true, "within pro-rata + headroom");
  assert.equal(codexBudgetAllowsContinuation({ used_percent: 70, window_minutes: 10080, resets_at: resetsAt }, at(50)), false, "ahead of pro-rata + headroom");
  assert.equal(codexBudgetAllowsContinuation({ used_percent: 14, window_minutes: 10080, resets_at: resetsAt }, at(0.5)), true, "early in the window the headroom applies");
  const dd = decideOverseerContinuation({ modelRan: true, progressCommits: 3, budgetOk: false, maxChain: 6 });
  assert.deepEqual([dd.continue, dd.reason], [false, "codex-budget"], "an over-budget week stops the chain even with progress");

  const sessions = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-codex-sessions-"));
  const nowMs = Date.UTC(2026, 9, 20, 9, 0, 0);
  const d = new Date(nowMs);
  const dir = path.join(sessions, String(d.getFullYear()), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0"));
  fs.mkdirSync(dir, { recursive: true });
  const older = path.join(dir, "rollout-a.jsonl");
  const newer = path.join(dir, "rollout-b.jsonl");
  fs.writeFileSync(older, `${JSON.stringify({ payload: { rate_limits: { primary: { used_percent: 10, window_minutes: 10080, resets_at: 3_000_000 } } } })}\n`);
  fs.writeFileSync(newer, `{"x":1}\n${JSON.stringify({ payload: { rate_limits: { primary: { used_percent: 12, window_minutes: 10080, resets_at: 3_000_000 } } } })}\n{"y":2}\n`);
  fs.utimesSync(older, new Date(nowMs - 600_000), new Date(nowMs - 600_000));
  fs.utimesSync(newer, new Date(nowMs - 60_000), new Date(nowMs - 60_000));
  assert.equal(latestCodexRateLimits({ sessionsDir: sessions, nowMs }).used_percent, 12, "reads the newest rollout's last rate_limits line");
  fs.utimesSync(newer, new Date(nowMs - 5 * 3600_000), new Date(nowMs - 5 * 3600_000));
  fs.utimesSync(older, new Date(nowMs - 5 * 3600_000), new Date(nowMs - 5 * 3600_000));
  assert.equal(latestCodexRateLimits({ sessionsDir: sessions, nowMs }), null, "stale rollouts are unknown, not a reading");
  console.log("overseer codex budget guard tests: PASS");
}
