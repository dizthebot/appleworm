#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  appendModelTaskRowsForLeadgenEvalReport,
  gradeBenchmarkFindings,
  modelTaskRowsForLeadgenEvalReport,
} from "./leadgen-eval.mjs";

const unix = Math.floor(Date.now() / 1000);
const artifact = "data/learning/leadgen-eval/fixture-backtest.json";

const backtestRows = modelTaskRowsForLeadgenEvalReport({
  cmd: "backtest",
  models: { local: "mlx-fixture" },
  results: [
    { finding: "known-a", class: "airdrop", local_surfaced_it: true, local_lead_count: 6 },
    { finding: "known-b", class: "webkit", local_surfaced_it: false, local_lead_count: 4 },
  ],
}, { unix, artifact });
assert.equal(backtestRows.length, 2);
assert.equal(backtestRows[0].backend, "local-llm");
assert.equal(backtestRows[0].model, "mlx-fixture");
assert.equal(backtestRows[0].task_class, "leadgen:known-finding-backtest");
assert.equal(backtestRows[0].correct, true);
assert.equal(backtestRows[0].false_negative, false);
assert.equal(backtestRows[1].correct, false);
assert.equal(backtestRows[1].false_negative, true);
assert.equal(backtestRows[1].artifact, artifact);

const compareRows = modelTaskRowsForLeadgenEvalReport({
  cmd: "compare",
  class: "file-read/traversal",
  mean_accept_threshold: 12,
  models: { local: "mlx-fixture", cloud: "claude-fixture" },
  local: { count: 3, mean_total: 13 },
  cloud: { count: 3, mean_total: 9 },
}, { unix, artifact: "data/learning/leadgen-eval/fixture-compare.json" });
assert.equal(compareRows.length, 2);
assert.equal(compareRows[0].combo, "local+blind-judge");
assert.equal(compareRows[0].correct, true);
assert.equal(compareRows[1].backend, "frontier");
assert.equal(compareRows[1].model, "claude-fixture");
assert.equal(compareRows[1].correct, false);
assert.equal(compareRows[1].false_negative, false);

const benchmark = {
  name: "fixture-benchmark",
  match_fields: ["surface", "bug_class", "boundary", "root_cause"],
  targets: [
    {
      id: "t1",
      ground_truth: [
        { id: "GT-1", surface: "A", bug_class: "oob-read", boundary: "B", root_cause: "C" },
        { id: "GT-2", surface: "D", bug_class: "sandbox-escape", boundary: "E", root_cause: "F" },
      ],
    },
  ],
};
const benchmarkGrade = gradeBenchmarkFindings([
  { surface: "A", bug_class: "oob-read", boundary: "B", root_cause: "C" },
  { surface: "A", bug_class: "oob-read", boundary: "B", root_cause: "C" },
  { surface: "Z", bug_class: "oob-read", boundary: "B", root_cause: "C" },
], benchmark);
assert.equal(benchmarkGrade.totals.ground_truth, 2);
assert.equal(benchmarkGrade.totals.matched, 1);
assert.equal(benchmarkGrade.totals.missed, 1);
assert.equal(benchmarkGrade.totals.false_positives, 1);
assert.equal(benchmarkGrade.totals.duplicates, 1);
assert.equal(benchmarkGrade.totals.precision, 0.6667);
assert.equal(benchmarkGrade.totals.recall, 0.5);

const benchmarkRows = modelTaskRowsForLeadgenEvalReport({
  cmd: "benchmark",
  benchmark: "fixture-benchmark",
  backend: "deterministic-grader",
  model: "exact-match-v1",
  totals: benchmarkGrade.totals,
}, { unix, artifact: "data/learning/leadgen-eval/fixture-benchmark.json" });
assert.equal(benchmarkRows.length, 1);
assert.equal(benchmarkRows[0].task_class, "leadgen:benchmark:fixture-benchmark");
assert.equal(benchmarkRows[0].combo, "deterministic-grader+synthetic-benchmark");
assert.equal(benchmarkRows[0].correct, false);
assert.equal(benchmarkRows[0].false_negative, true);
assert.equal(benchmarkRows[0].false_positive, true);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-leadgen-eval-ledger-"));
const ledger = path.join(tmp, "model_task_outcomes.jsonl");
assert.equal(appendModelTaskRowsForLeadgenEvalReport({
  cmd: "backtest",
  models: { local: "mlx-fixture" },
  results: [{ finding: "known-a", class: "airdrop", local_surfaced_it: true, local_lead_count: 6 }],
}, { file: ledger, unix, artifact }), 1);
const written = fs.readFileSync(ledger, "utf8").trim().split("\n").map((line) => JSON.parse(line));
assert.equal(written.length, 1);
assert.equal(written[0].artifact, artifact);
assert.equal(fs.existsSync(`${ledger}.lockdir`), false, "leadgen eval model-task lock must be released");

const prior = process.env.APPLEWORM_LEADGEN_EVAL_MODEL_TASK_LEDGER;
process.env.APPLEWORM_LEADGEN_EVAL_MODEL_TASK_LEDGER = "0";
try {
  assert.equal(appendModelTaskRowsForLeadgenEvalReport({
    cmd: "backtest",
    results: [{ local_surfaced_it: false }],
  }, { file: ledger, unix, artifact }), 0);
  assert.equal(fs.readFileSync(ledger, "utf8").trim().split("\n").length, 1);
} finally {
  if (prior == null) delete process.env.APPLEWORM_LEADGEN_EVAL_MODEL_TASK_LEDGER;
  else process.env.APPLEWORM_LEADGEN_EVAL_MODEL_TASK_LEDGER = prior;
}

console.log("ok - leadgen-eval.test.mjs");
