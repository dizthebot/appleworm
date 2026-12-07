#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const canonical = path.join(root, "runner", "hunt-orchestrator.mjs");
const compatibility = path.join(root, "runner", "hunt-claude.mjs");

assert.equal(fs.existsSync(canonical), true, "the canonical hunter entrypoint must be hunt-orchestrator.mjs");
assert.equal(fs.existsSync(compatibility), true, "the legacy hunt-claude.mjs entrypoint must remain available");

const wrapperSource = fs.readFileSync(compatibility, "utf8");
const executableLines = wrapperSource
  .split(/\r?\n/)
  .map((line) => line.trim())
  .filter((line) => line && !line.startsWith("//") && !line.startsWith("#!"));
assert.deepEqual(
  executableLines,
  ['await import("./hunt-orchestrator.mjs");'],
  "hunt-claude.mjs must remain a same-process compatibility import with no duplicate orchestration logic",
);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunt-wrapper-"));
fs.writeFileSync(path.join(tmp, "hunt-claude.mjs"), wrapperSource);
fs.writeFileSync(path.join(tmp, "hunt-orchestrator.mjs"), `
process.stdout.write(JSON.stringify({
  argv: process.argv.slice(1),
  marker: process.env.APPLEWORM_WRAPPER_TEST_MARKER,
}));
if (process.env.APPLEWORM_WRAPPER_TEST_EXIT) process.exit(Number(process.env.APPLEWORM_WRAPPER_TEST_EXIT));
`);

const delegated = spawnSync(process.execPath, [path.join(tmp, "hunt-claude.mjs"), "sentinel"], {
  encoding: "utf8",
  env: { ...process.env, APPLEWORM_WRAPPER_TEST_MARKER: "preserved" },
});
assert.equal(delegated.status, 0, delegated.stderr);
assert.deepEqual(JSON.parse(delegated.stdout), {
  argv: [path.join(tmp, "hunt-claude.mjs"), "sentinel"],
  marker: "preserved",
}, "the wrapper must preserve argv and environment in the same Node process");

const exited = spawnSync(process.execPath, [path.join(tmp, "hunt-claude.mjs")], {
  encoding: "utf8",
  env: { ...process.env, APPLEWORM_WRAPPER_TEST_EXIT: "73" },
});
assert.equal(exited.status, 73, "the wrapper must propagate the orchestrator exit status");

const launcher = fs.readFileSync(path.join(root, "scripts", "run-autonomous.sh"), "utf8");
const makefile = fs.readFileSync(path.join(root, "Makefile"), "utf8");
const overseer = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
assert.match(launcher, /exec node runner\/hunt-orchestrator\.mjs/, "the autonomous launcher must execute the canonical entrypoint");
assert.doesNotMatch(launcher, /exec node runner\/hunt-claude\.mjs/, "the autonomous launcher must not execute the compatibility wrapper");
assert.match(makefile, /node runner\/hunt-orchestrator\.mjs/, "Make targets must execute/check the canonical entrypoint");
assert.match(
  overseer,
  /hunt-\(\?:orchestrator\|claude\)\\\.mjs/,
  "overseer liveness classification must recognize the canonical entrypoint and compatibility wrapper",
);

for (const name of fs.readdirSync(path.join(root, "runner")).filter((name) => /^test-.*\.mjs$/.test(name))) {
  if (name === path.basename(import.meta.filename)) continue;
  const source = fs.readFileSync(path.join(root, "runner", name), "utf8");
  assert.doesNotMatch(
    source,
    /readFileSync\([^\n]*hunt-claude\.mjs/,
    `${name} must inspect the canonical orchestrator source instead of the thin wrapper`,
  );
}

console.log("ok - canonical hunt orchestrator and legacy same-process wrapper");
