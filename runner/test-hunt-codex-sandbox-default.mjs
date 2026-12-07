#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const huntClaude = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
const huntCodex = fs.readFileSync(path.join(root, "runner", "hunt-codex.mjs"), "utf8");

for (const [name, source] of [
  ["hunt-claude", huntClaude],
  ["hunt-codex", huntCodex],
]) {
  assert.match(
    source,
    /process\.env\.APPLEWORM_CODEX_SANDBOX\s*\|\|\s*"danger-full-access"/,
    `${name} must default Codex hunt workers to full access so target tools run outside Codex workspace sandbox`,
  );
  assert.match(
    source,
    /workspace-write sandbox[\s\S]{0,160}Apple boundary under test/,
    `${name} must document why runner sandboxing is not Gate-0 evidence`,
  );
}

assert.match(
  huntClaude,
  /if \(process\.env\.APPLEWORM_CODEX_SANDBOX\) return CODEX_SANDBOX;/,
  "hunt-claude must preserve explicit APPLEWORM_CODEX_SANDBOX override",
);
assert.match(
  huntCodex,
  /if \(process\.env\.APPLEWORM_CODEX_SANDBOX\) return SANDBOX;/,
  "hunt-codex must preserve explicit APPLEWORM_CODEX_SANDBOX override",
);

console.log("ok - test-hunt-codex-sandbox-default");
