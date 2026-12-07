#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

const start = source.indexOf("function sourceReloadNeeded(");
const end = source.indexOf("\nfunction currentSourceReloadNeeded", start);
assert.ok(start >= 0 && end > start, "could not locate sourceReloadNeeded() in hunt-orchestrator.mjs");

const sourceReloadNeeded = new Function(`${source.slice(start, end)}\nreturn sourceReloadNeeded;`)();

assert.equal(sourceReloadNeeded(10_000, 10_000), false, "same mtime/process start should not reload");
assert.equal(sourceReloadNeeded(10_500, 10_000), false, "small timestamp skew should not reload");
assert.equal(sourceReloadNeeded(11_001, 10_000), true, "source mtime more than grace after process start should reload");
assert.equal(sourceReloadNeeded(Number.NaN, 10_000), false, "invalid source mtime should not reload");
assert.equal(sourceReloadNeeded(12_000, Number.NaN), false, "invalid process start should not reload");

// Reload rate limit (operator directive 2026-10-20): a source-only change waits for the minimum uptime;
// an explicit deploy marker reloads regardless.
const dStart = source.indexOf("function sourceReloadDeferred(");
const dEnd = source.indexOf("\n}\n", dStart);
assert.ok(dStart >= 0 && dEnd > dStart, "could not locate sourceReloadDeferred() in hunt-orchestrator.mjs");
const sourceReloadDeferred = new Function(`${source.slice(dStart, dEnd + 2)}\nreturn sourceReloadDeferred;`)();
assert.equal(sourceReloadDeferred(10_000 + 60_000, 10_000, 3_600_000), true, "a source change within the minimum uptime is deferred");
assert.equal(sourceReloadDeferred(10_000 + 3_600_000, 10_000, 3_600_000), false, "after the minimum uptime the reload proceeds");
assert.equal(sourceReloadDeferred(10_000 + 60_000, 10_000, 0), false, "a zero minimum uptime disables deferral");
assert.equal(sourceReloadDeferred(Number.NaN, 10_000, 3_600_000), false, "invalid clock never defers");
const currentStart = source.indexOf("function currentSourceReloadNeeded()");
const currentBody = source.slice(currentStart, source.indexOf("\n}\n", currentStart));
assert.ok(
  currentBody.indexOf("sourceReloadNeeded(markerMs, PROCESS_START_MS)") >= 0
    && currentBody.indexOf("sourceReloadNeeded(markerMs, PROCESS_START_MS)") < currentBody.indexOf("sourceReloadDeferred("),
  "an explicit deploy marker must reload before the uptime deferral is consulted",
);

assert.match(source, /SOURCE_RELOAD_FILES[\s\S]*hunt-actionability\.mjs/, "hunter reload guard must watch actionability scheduler imports");
assert.match(source, /SOURCE_RELOAD_FILES[\s\S]*pipeline-metrics\.mjs/, "hunter reload guard must watch pipeline metrics scheduler imports");
assert.match(source, /SOURCE_RELOAD_FILES[\s\S]*headroom\.mjs/, "hunter reload guard must watch headroom proxy env imports");
assert.match(source, /SOURCE_RELOAD_FILES[\s\S]*venice-agent\.mjs/, "hunter reload guard must watch Venice provider logic");
assert.match(source, /Math\.max\(\.\.\.SOURCE_RELOAD_FILES\.map/, "hunter reload guard must reload on newest watched scheduler source");

const loopStart = source.indexOf("while (launched < n || active.size > 0)");
const reloadCall = source.indexOf("currentSourceReloadNeeded()", loopStart);
assert.ok(loopStart >= 0 && reloadCall > loopStart, "hunter source reload guard must run inside the active loop");

const reloadBranchEnd = source.indexOf("if (claudeCapped", reloadCall);
assert.ok(reloadBranchEnd > reloadCall, "could not locate source reload branch end");
const reloadBranch = source.slice(reloadCall, reloadBranchEnd);
assert.match(
  reloadBranch,
  /active\.size > 0[\s\S]*await Promise\.race\(active\)/,
  "hunter source reload must wait for active cycles to reach a boundary before exiting",
);
assert.match(
  reloadBranch,
  /process\.exit\(75\)/,
  "hunter source reload must still exit for launchd activation after active cycles drain",
);
