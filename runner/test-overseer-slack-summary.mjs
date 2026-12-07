#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
assert.match(
  source,
  /const result = await withOverseerSourceLease\([\s\S]*?return result;\s*\}\);[\s\S]*?const t = overseerSlackSummary\(result\);/,
  "overseerCycle must return the model result across the source-lease callback boundary before post-pass consumers use it",
);
const start = source.indexOf("function clip(");
const end = source.indexOf("function isUsageCapText", start);
assert.ok(start >= 0 && end > start, "could not locate overseerSlackSummary helper block");

const context = {
  raw: "",
  summary: "",
  ROOT: "/repo",
  sh: (cmd) => {
    if (cmd.includes("hostname")) return "m2-runtime\n";
    if (cmd.includes("git rev-parse")) return "abc123def456\n";
    if (cmd.includes("git status")) return " M runner/overseer.mjs\n?? runner/test-overseer-slack-summary.mjs\n";
    return "";
  },
};
vm.createContext(context);
vm.runInContext(`${source.slice(start, end)}\nsummary = overseerSlackSummary(raw);`, context);

context.raw = `QUARANTINE actions taken: none.

LOOP change + intervene recorded: fixed package refs. Verification passed. OpenAI Codex v0.137.0
--------
workdir: /Users/example/appleworm
provider: openai`;
vm.runInContext("summary = overseerSlackSummary(raw);", context);
assert.equal(
  context.summary,
  `QUARANTINE actions taken: none.
LOOP change + intervene recorded: fixed package refs. Verification passed.`,
);

context.raw = `OpenAI Codex v0.137.0
--------
assistant
NO-CHANGE: doctor healthy; no current loop defect.`;
vm.runInContext("summary = overseerSlackSummary(raw);", context);
assert.equal(context.summary, "NO-CHANGE: doctor healthy; no current loop defect.");

vm.runInContext(
  `posted = overseerChangeSlackText("LOOP change + intervene recorded: fixed guard. Verification passed.");`,
  context,
);
assert.match(context.posted, /Runtime provenance:/);
assert.match(context.posted, /host: m2-runtime/);
assert.match(context.posted, /head: abc123def456/);
assert.match(context.posted, /dirty: M runner\/overseer\.mjs; \?\? runner\/test-overseer-slack-summary\.mjs/);
assert.match(context.posted, /paired adversarial tests/);
