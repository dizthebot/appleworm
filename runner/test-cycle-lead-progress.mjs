#!/usr/bin/env node
// cycleLeadProgress must count a leased cycle as progress only when it moved the lead's typed
// state. Regression: 2026-10-15 model-benchmark-review was leased 28x in 72h because every
// restated hold/retry-later observation counted as progress, so the no-progress cooldown never armed.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
const source = fs.readFileSync(path.join(root, "hunt-orchestrator.mjs"), "utf8");

const fnSource = (name) => {
  const start = source.indexOf(`\nfunction ${name}(`);
  assert.ok(start >= 0, `${name} present in hunt-orchestrator.mjs`);
  const end = source.indexOf("\nfunction ", start + 1);
  return source.slice(start, end > start ? end : undefined);
};

const load = (ROOT) => new Function("fs", "path", "ROOT", [
  fnSource("normalizedCycleLeadKey"),
  fnSource("recentJsonlRows"),
  fnSource("progressRowUnix"),
  fnSource("progressRowMatchesLead"),
  fnSource("progressStateSignature"),
  fnSource("cycleLeadProgress"),
  fnSource("modelOutcomeForAttempt"),
  "return { cycleLeadProgress, recentJsonlRows, modelOutcomeForAttempt };",
].join("\n"))(fs, path, ROOT);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-cycle-progress-"));
const learning = path.join(tmp, "data", "learning");
fs.mkdirSync(learning, { recursive: true });
const writeRows = (name, rows) => fs.writeFileSync(path.join(learning, name), rows.map((row) => JSON.stringify(row)).join("\n") + "\n");

const lead = "capability-opportunity:model-benchmark-review:model-benchmark:codex";
const held = { kind: "observation", lead, outcome: "hold", failure_class: "none", next_action: "retry-later" };
const cycleStart = 2000;

try {
  // Same typed blocker restated with a fresh evidence path and new prose: no state change.
  writeRows("feedback.jsonl", [
    { ...held, unix: 1000, artifact: "evidence/cycle-1.json", oracle_result: "no third run" },
    { kind: "action", lead, unix: cycleStart, action_type: "meta-evolve" },
    { ...held, unix: cycleStart + 60, lead: `yield:${lead}`, artifact: "evidence/cycle-2.json", oracle_result: "still no third run" },
  ]);
  writeRows("outcomes.jsonl", []);
  writeRows("findings.jsonl", []);
  let fns = load(tmp);
  let progress = fns.cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.feedback_observations, 1, "the in-cycle observation is still counted as written");
  assert.equal(progress.state_changes, 0);
  assert.equal(progress.no_change_rows, 1);
  assert.equal(progress.had_progress, false, "restated blocker must not count as progress");
  const outcome = fns.modelOutcomeForAttempt(progress, false, false, "timeout");
  assert.equal(outcome.outcome, "no-progress");
  assert.equal(outcome.failure_class, "no-state-change");

  // A new typed tuple (resource delta) is progress.
  writeRows("feedback.jsonl", [
    { ...held, unix: 1000 },
    { ...held, unix: cycleStart + 60, next_action: "resource-delta" },
  ]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, true, "changed next_action is a state change");
  assert.equal(progress.state_changes, 1);

  // Alternating between already-recorded states (hold <-> quarantined) is not progress.
  writeRows("feedback.jsonl", [
    { ...held, unix: 900 },
    { ...held, unix: 1000, outcome: "quarantined" },
    { ...held, unix: cycleStart + 60 },
  ]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, false, "returning to an already-recorded state is no change");

  // First observation ever for a lead is progress.
  writeRows("feedback.jsonl", [{ ...held, unix: cycleStart + 60 }]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, true, "first typed state for a lead is progress");

  // Outcome rows: same outcome/surface/strategy/reward is no change; a new reward is a change.
  const oc = { lead, surface: "CoreGraphics", strategy: "apple-cve-variant", outcome: "hold", novel: false, reward: 0 };
  writeRows("feedback.jsonl", []);
  writeRows("outcomes.jsonl", [{ ...oc, unix: 1000, evidence: "a" }, { ...oc, unix: cycleStart + 30, evidence: "b" }]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, false, "identical outcome row is no change");
  writeRows("outcomes.jsonl", [{ ...oc, unix: 1000 }, { ...oc, unix: cycleStart + 30, reward: 0.5 }]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, true, "reward change is a state change");

  // 2026-10-17: a reworded free-text strategy on an otherwise identical outcome row must NOT count as
  // progress (358 distinct strategy strings on the M2 inflated 81% of cycles to "progress").
  writeRows("outcomes.jsonl", [
    { ...oc, unix: 1000, strategy: "apple-cve-variant diff pass one" },
    { ...oc, unix: cycleStart + 30, strategy: "totally different wording, same typed state" },
  ]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, false, "a reworded strategy with identical typed state is no progress");
  // Control: a changed typed method IS a state change.
  writeRows("outcomes.jsonl", [
    { ...oc, unix: 1000, method: "disasm-diff" },
    { ...oc, unix: cycleStart + 30, method: "race-toctou" },
  ]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, true, "a changed typed method is a state change");

  // Any finding row is progress even when every other row restates state.
  writeRows("outcomes.jsonl", []);
  writeRows("feedback.jsonl", [{ ...held, unix: 1000 }, { ...held, unix: cycleStart + 60 }]);
  writeRows("findings.jsonl", [{ lead, unix: cycleStart + 90, kind: "crash" }]);
  progress = load(tmp).cycleLeadProgress(lead, cycleStart);
  assert.equal(progress.had_progress, true, "finding row is progress");
  assert.equal(fns.modelOutcomeForAttempt(progress, false, false, "timeout").failure_class, "none");

  // Bounded tail read: a file larger than the first 2MB window still yields exactly the last rows.
  const big = [];
  for (let i = 0; i < 40000; i += 1) big.push({ unix: i + 1, lead: `lead-${i}`, pad: "x".repeat(60) });
  writeRows("big.jsonl", big);
  assert.ok(fs.statSync(path.join(learning, "big.jsonl")).size > 2 * 1024 * 1024, "fixture exceeds the first tail window");
  const tail = load(tmp).recentJsonlRows("data/learning/big.jsonl", 30000);
  assert.equal(tail.length, 30000, "grows the tail window until maxRows complete rows are present");
  assert.equal(tail[0].unix, 10001);
  assert.equal(tail.at(-1).unix, 40000);
  assert.deepEqual(load(tmp).recentJsonlRows("data/learning/missing.jsonl"), []);

  // No-progress cooldown backs off 2h -> 4h -> 8h per consecutive restated cycle; progress resets
  // it, and provider failures keep the base cooldown without touching the lead streak.
  const recorder = new Function("fs", "path", "ROOT", "RUN_ID", "appendJsonlLockedSync", "positiveInt", [
    fnSource("normalizedCycleLeadKey"),
    fnSource("modelCycleProgressPath"),
    fnSource("noProgressCooldownSec"),
    fnSource("noProgressCooldownNow"),
    fnSource("recentModelCycleProgressRows"),
    fnSource("noProgressStreak"),
    fnSource("recordModelCycleProgress"),
    "return recordModelCycleProgress;",
  ].join("\n"))(fs, path, tmp, "run-test", (file, row) => fs.appendFileSync(file, JSON.stringify(row) + "\n"), (_v, d) => d);
  const cooldownHours = (row) => (row.cooldown_until_unix - row.unix) / 3600;
  const restated = { lead_key: `yield:${lead}`, had_progress: false };
  assert.equal(cooldownHours(recorder(restated)), 2);
  assert.equal(cooldownHours(recorder(restated)), 4);
  assert.equal(cooldownHours(recorder({ ...restated, provider_no_work: true })), 2, "provider failure keeps base cooldown");
  const third = recorder(restated);
  assert.equal(cooldownHours(third), 8, "provider failure does not break the lead streak");
  assert.equal(third.no_progress_streak, 3);
  assert.equal(cooldownHours(recorder(restated)), 8, "backoff caps at 8h");
  assert.equal(recorder({ ...restated, had_progress: true }).cooldown_until_unix, 0);
  assert.equal(cooldownHours(recorder(restated)), 2, "a state change resets the streak");

  console.log("test-cycle-lead-progress: OK");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
