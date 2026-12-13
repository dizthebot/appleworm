#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { formatPromptPayloadLogLine } from "./hunt-prompt-telemetry.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const hunterSource = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

const line = formatPromptPayloadLogLine({
  cycle: 32,
  backend: "codex",
  model: "gpt-5.6-sol",
  mode: "escalation",
  scope: "lead=apple-cve-cve-2025-43341-macos-26-storage",
  chars: 24819,
  estTokens: 6205,
  extra: "reasoning=low",
});

assert.equal(
  line,
  "[prompt] cycle=32 backend=codex model=gpt-5.6-sol mode=escalation lead=apple-cve-cve-2025-43341-macos-26-storage reasoning=low chars=24819 est_tokens=6205",
);
assert.doesNotMatch(line, /storagereasoning=/);

assert.equal(
  formatPromptPayloadLogLine({
    cycle: 3,
    backend: "claude",
    model: "claude-sonnet-5",
    mode: "breadth",
    scope: "focus=type-confusion",
    chars: 1000,
    estTokens: 250,
  }),
  "[prompt] cycle=3 backend=claude model=claude-sonnet-5 mode=breadth focus=type-confusion chars=1000 est_tokens=250",
);

assert.match(hunterSource, /function normalizePromptEffort\(value\)/);
assert.match(hunterSource, /promptEffortFromExtra\(extra\)/);
assert.match(hunterSource, /effort: meta\.effort \|\| promptEffortFromExtra\(extra\)/);
assert.match(hunterSource, /if \(item\.rtkUsed\) args\.push\("-rtk"\)/);
assert.match(hunterSource, /rtkUsed: claudeExec\.rtkProxy/);
assert.match(hunterSource, /const CLAUDE_RTK_PROXY = envFlag\("APPLEWORM_CLAUDE_RTK_PROXY", envFlag\("APPLEWORM_USE_RTK", true\)\)/);
assert.match(hunterSource, /function claudeCommand\(args\)[\s\S]*buildClaudeCommand\([\s\S]*rtkBinResolved\(\)/);

console.log("ok - hunt prompt telemetry formatting");
