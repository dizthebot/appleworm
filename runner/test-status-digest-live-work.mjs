#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");
const start = source.indexOf("function providerStateFromHuntLog()");
const end = source.indexOf("const YIELD_QUEUE_TIMEOUT_MS", start);
assert.ok(start >= 0 && end > start, "could not locate live process status helpers");
assert.ok(source.includes("Active work:"), "status digest must render live work separately from stale pipeline queues");

const psOutput = [
  "50646 17:19 node runner/hunt-orchestrator.mjs",
  "99033 03:21 /bin/bash scripts/bounded-command.sh --deadline 2700 -- /Users/example/appleworm/bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead apple-cve-cve-2026-43670-macos-26-5-webkit -json",
  "99041 03:21 /Users/example/appleworm/bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead apple-cve-cve-2026-43670-macos-26-5-webkit -json",
  "99100 00:12 /Users/example/appleworm/bin/appleworm-mem yield-plan next -n 40 -json -autonomous",
  '99110 02:59 /Users/example/.local/bin/codex --ask-for-approval never exec --cd /Users/example/appleworm --sandbox danger-full-access --model gpt-6-sol -',
].join("\n");
const context = {
  lines: (s) => String(s || "").split(/\r?\n/).filter(Boolean),
  read: () => "",
  readLogTailLines: () => [],
  path,
  ROOT: "/nonexistent",
  sh: (cmd) => (cmd === "ps" ? psOutput : ""),
  clip: (value, n) => String(value || "").slice(0, n),
};
vm.createContext(context);
vm.runInContext(`${source.slice(start, end)}
globalThis.processState = liveHunterProcessState();
globalThis.digest = lastDigest({ processState, providerState: { line: "", providers: "" } });`, context);

assert.equal(context.processState.active, 1, "live hunter process remains visible");
assert.equal(context.processState.active_work, 4, "raw active work process count remains visible");
assert.equal(context.processState.active_work_items.length, 3, "wrapper and child for same lead must dedupe while queue producers and model workers stay visible");
assert.equal(context.processState.active_work_items[0].execute_kind, "apple-cve-variant-diff");
assert.equal(context.processState.active_work_items[0].lead, "apple-cve-cve-2026-43670-macos-26-5-webkit");
assert.equal(context.processState.active_work_items[1].kind, "yield-plan next");
assert.equal(context.processState.active_work_items[1].lead, "queue n=40");
assert.equal(context.processState.active_work_items[2].kind, "model codex");
assert.equal(context.processState.active_work_items[2].lead, "gpt-6-sol");
assert.equal(context.digest.active_work_items[0].lead, "apple-cve-cve-2026-43670-macos-26-5-webkit");

console.log("ok - test-status-digest-live-work");
