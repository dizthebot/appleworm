#!/usr/bin/env node
// Regression: feedback rows never carry queue_kind (0 of the last 3000 rows), and park lines
// `[yield-cache] skip ...` carried no kind=, so both fell through to the apple-cve prefix guess
// that credits EVERY apple-cve lead to variant-map. Measured on the runtime host:
// by_kind["variant-map"] = {count:16, cycles_since:0, source:"feedback-ledger"} while the hunter
// never leased a variant-map row (the 39875-cups lead was leased as kind=variant-triage), so the
// variant-map lane never looked starved and never won a starvation lease.
//
// Fix under test: the exact lane named by this run's `YIELD ... kind=` line (and an explicit
// kind= on park lines) outranks the name guess.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { recentQueueService } from "./pipeline-metrics.mjs";

const LEAD = "apple-cve-cve-2026-39875-macos-26-6-cups";

function makeRoot(feedbackRows, huntLogLines) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-yieldkind-"));
  fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
  fs.writeFileSync(
    path.join(root, "data", "learning", "feedback.jsonl"),
    feedbackRows.map((r) => JSON.stringify(r)).join("\n") + "\n",
  );
  fs.writeFileSync(path.join(root, "hunt.log"), huntLogLines.join("\n") + "\n");
  return root;
}

function run({ feedbackRows = [], log, queueRows = [] }) {
  const root = makeRoot(feedbackRows, log);
  try {
    return recentQueueService(root, queueRows);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const nowUnix = Math.floor(Date.now() / 1000);
function pair(id, lead, extra = {}) {
  const base = { id, lead, unix: nowUnix, ...extra };
  return [{ ...base, kind: "action" }, { ...base, kind: "observation" }];
}
const yieldLine = (kind, lead = LEAD) => `[claude] cycle 1 YIELD lead=${lead} kind=${kind} stage=triage`;

// 1. hunt.log feedback path: untyped pair after a variant-triage YIELD.
{
  const s = run({
    feedbackRows: pair("fb-1", LEAD),
    log: ["[cycle] ===== hunt cycle 1 =====", yieldLine("variant-triage"), "recorded feedback observation id=fb-1"],
  });
  assert.ok(s.by_kind["variant-triage"], "YIELD kind must be credited");
  assert.equal(s.by_kind["variant-map"], undefined, "log feedback path must not guess variant-map");
}

// 2. feedback-ledger window path (no `recorded feedback` line; timestamp inside the window).
{
  const s = run({
    feedbackRows: pair("fb-2", LEAD),
    log: ["[cycle] ===== hunt cycle 1 =====", yieldLine("variant-triage")],
  });
  assert.ok(s.by_kind["variant-triage"]);
  assert.equal(s.by_kind["variant-map"], undefined, "ledger path must not guess variant-map");
}

// 3. park line with explicit kind= credits that lane, not the prefix guess.
{
  const lead = "apple-cve-cve-2026-112659-safari-27-2-webkit";
  const s = run({
    log: [
      "[cycle] ===== hunt cycle 1 =====",
      `[yield-cache] skip over-cap-pending lead=${lead}; out-of-cycle drain owns artifact=x queued_unix=1 kind=variant-diff`,
    ],
  });
  assert.ok(s.by_kind["variant-diff"], "explicit park kind must be credited");
  assert.equal(s.by_kind["variant-diff"].source, "deliberate-park");
  assert.equal(s.by_kind["variant-map"], undefined);
}

// 4. no YIELD line -> legacy behaviour unchanged (prefix guess).
{
  const s = run({
    feedbackRows: pair("fb-4", LEAD),
    log: ["[cycle] ===== hunt cycle 1 =====", "recorded feedback observation id=fb-4"],
  });
  assert.ok(s.by_kind["variant-map"], "no YIELD line keeps the legacy attribution");
  assert.equal(s.by_kind["variant-triage"], undefined);
}

// 5. explicit queue_kind on the feedback row still beats the YIELD-line kind.
{
  const s = run({
    feedbackRows: pair("fb-5", LEAD, { queue_kind: "cve-miss-review" }),
    log: ["[cycle] ===== hunt cycle 1 =====", yieldLine("variant-triage"), "recorded feedback observation id=fb-5"],
  });
  assert.ok(s.by_kind["cve-miss-review"], "explicit queue_kind must win");
  assert.equal(s.by_kind["variant-map"], undefined);
}

// 6. YIELD line without kind= must not claim a lane: legacy fallback.
{
  const s = run({
    feedbackRows: pair("fb-6", LEAD),
    log: ["[cycle] ===== hunt cycle 1 =====", `[claude] cycle 1 YIELD lead=${LEAD}`, "recorded feedback observation id=fb-6"],
  });
  assert.ok(s.by_kind["variant-map"], "YIELD without an explicit kind is not evidence of a lane");
}

// 7. Producer side: every yield-cache skip line emitted from the yield lease loop (where the row's
// kind is known) ends with ` kind=${kind}` so park attribution never needs the prefix guess.
{
  const src = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
  const skips = src.split("\n").filter((l) => l.includes("console.log(`[yield-cache] skip"));
  assert.ok(skips.length > 0);
  for (const l of skips) assert.ok(/ kind=\$\{kind\}`\);\s*$/.test(l), `skip line lacks kind= suffix: ${l.trim().slice(0, 80)}`);
}

console.log("ok pipeline-metrics queue-service yield-kind attribution");
