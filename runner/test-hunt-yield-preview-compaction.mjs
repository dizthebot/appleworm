#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

const start = source.indexOf("function compactPromptInline(");
const end = source.indexOf("\nfunction chainSummary", start);
assert.ok(start >= 0 && end > start, "could not locate yield preview compaction helpers");

function finiteQueueNumber(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function clipPromptText(value, max, label = "prompt-insert") {
  const text = String(value || "");
  if (!Number.isFinite(max) || max <= 0 || text.length <= max) return text;
  return `${text.slice(0, max - 24)} [${label} clipped]`;
}

const helpers = new Function(
  "execText",
  "MEM",
  "MEM_CMD_TIMEOUT_MS",
  "PROMPT_YIELD_MAX",
  "PROMPT_YIELD_N",
  "finiteQueueNumber",
  "clipPromptText",
  `${source.slice(start, end)}\nreturn { compactYieldNextPromptRows, yieldNextSummary };`,
);

const hugeScoutCommand = `set -euo pipefail; ${"echo scout-candidate; ".repeat(500)}`;
const rows = [
  {
    kind: "zero-click-scout",
    lead_key: "zero-click-scout:webkit-gpuprocess-ipc-sandbox-hop",
    status: "contextual-scout",
    priority: 157,
    reward_ceiling_usd: 1000000,
    next_command: hugeScoutCommand,
    required_artifact: "zero_click_scout.md with 2-4 concrete candidates, Apple victim, attacker field, and deterministic oracle",
    reject_if: "generic brainstorming or package-ready verdict",
  },
  {
    kind: "high-reward-lead",
    lead_key: "reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif",
    status: "open",
    priority: 195,
    reward_ceiling_usd: 500000,
    next_command: "./bin/appleworm-mem workspace -lead reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif",
    required_artifact: "SIP-on QuickLook victim-side crash/log/side-effect or exact conversion blocker",
  },
];

{
  const { compactYieldNextPromptRows } = helpers(
    () => { throw new Error("not used"); },
    "appleworm-mem",
    30000,
    5000,
    8,
    finiteQueueNumber,
    clipPromptText,
  );
  const compact = compactYieldNextPromptRows(rows, 8);
  assert.ok(compact.length < 1300, `compact preview too large: ${compact.length}`);
  assert.match(compact, /1\. kind=zero-click-scout/);
  assert.match(compact, /next_len=\d+/);
  assert.match(compact, /\[\d+ chars total\]/);
  assert.match(compact, /2\. kind=high-reward-lead/);
  assert.match(compact, /reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif/);
  assert.ok((compact.match(/echo scout-candidate/g) || []).length < 10, "oversized scout command should not dominate the preview");
}

{
  const calls = [];
  const { yieldNextSummary } = helpers(
    (_bin, args) => {
      calls.push(args);
      return JSON.stringify(rows);
    },
    "appleworm-mem",
    30000,
    5000,
    8,
    finiteQueueNumber,
    clipPromptText,
  );
  const summary = yieldNextSummary(5000, 8);
  assert.deepEqual(calls[0], ["yield-plan", "next", "-n", "8", "-json", "-autonomous"]);
  assert.match(summary, /zero-click-scout:webkit-gpuprocess-ipc-sandbox-hop/);
  assert.match(summary, /reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif/);
  assert.ok(summary.length < 1300, `JSON summary should stay compact: ${summary.length}`);
}

{
  const calls = [];
  const { yieldNextSummary } = helpers(
    (_bin, args) => {
      calls.push(args);
      if (args.includes("-json")) return "not json";
      return "legacy text queue";
    },
    "appleworm-mem",
    30000,
    5000,
    8,
    finiteQueueNumber,
    clipPromptText,
  );
  assert.equal(yieldNextSummary(5000, 8), "legacy text queue");
  assert.deepEqual(calls[0], ["yield-plan", "next", "-n", "8", "-json", "-autonomous"]);
  assert.deepEqual(calls[1], ["yield-plan", "next", "-n", "8", "-autonomous"]);
}

{
  const queueStart = source.indexOf("function yieldQueueRows(");
  const queueEnd = source.indexOf("\nfunction hunterCanonicalPackageStatus", queueStart);
  assert.ok(queueStart >= 0 && queueEnd > queueStart, "could not locate hunter yield queue fetch helpers");
  const queueHelpers = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "finiteQueueNumber",
    "positiveInt",
    "fs",
    "path",
    "ROOT",
    `${source.slice(queueStart, queueEnd)}\nreturn { yieldQueueRows, hunterYieldQueueFetchLimit };`,
  );
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunt-yield-cache-"));
  fs.mkdirSync(path.join(tmpRoot, "data", "learning"), { recursive: true });
  const makeHelpers = (execText) => queueHelpers(
    execText,
    "appleworm-mem",
    30000,
    finiteQueueNumber,
    (value, fallback) => Math.floor(Number.isFinite(Number(value)) && Number(value) > 0 ? Number(value) : fallback),
    fs,
    path,
    tmpRoot,
  );

  const liveCalls = [];
  const liveOnly = makeHelpers((bin, args) => {
    if (bin === "git") return "HEAD\n";
    liveCalls.push(args);
    return JSON.stringify([{ kind: "high-reward-lead", lead_key: "live-row" }]);
  });
  assert.equal(liveOnly.hunterYieldQueueFetchLimit(20), 20);
  liveOnly.yieldQueueRows(20);
  assert.deepEqual(liveCalls[0], ["yield-plan", "next", "-n", "20", "-json", "-autonomous"]);

  fs.writeFileSync(path.join(tmpRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    generated_at: new Date().toISOString(),
    head: "HEAD",
    metrics: {
      yield_queue: Array.from({ length: 12 }, (_, i) => ({ kind: "high-reward-lead", target: `cached-${i + 1}` })),
    },
  }));
  const cachedCalls = [];
  const cachedFirst = makeHelpers((bin, args) => {
    if (bin === "git") return "HEAD\n";
    cachedCalls.push(args);
    return "[]";
  });
  const cachedRows = cachedFirst.yieldQueueRows(20);
  assert.equal(cachedRows.length, 12, "fresh pipeline cache should serve wider queue views without an on-cycle wide fetch");
  assert.deepEqual(cachedCalls, [], "fresh cached wide queue must avoid live yield-plan fetch");

  fs.unlinkSync(path.join(tmpRoot, "data", "learning", "pipeline_latest.json"));
  fs.writeFileSync(path.join(tmpRoot, "data", "learning", "hunter_yield_queue_cache.json"), JSON.stringify({
    generated_unix_ms: Date.now(),
    head: "HEAD",
    rows: Array.from({ length: 8 }, (_, i) => ({ kind: "high-reward-lead", lead_key: "front-" + (i + 1) })),
  }));
  const underfilledCalls = [];
  const underfilled = makeHelpers((bin, args) => {
    if (bin === "git") return "HEAD\n";
    underfilledCalls.push(args);
    return JSON.stringify(Array.from({ length: 20 }, (_, i) => ({
      kind: "variant-triage",
      lead_key: "wide-" + (i + 1),
    })));
  });
  const underfilledRows = underfilled.yieldQueueRows(20);
  assert.equal(underfilledRows.length, 20, "underfilled runner cache must not trap wide selectors on the blocked front");
  assert.deepEqual(underfilledCalls[0], ["yield-plan", "next", "-n", "20", "-json", "-autonomous"]);
}

assert.match(source, /next_mutation: item\.next_command/, "selected yield rows must still preserve the full executable next_command");

console.log("ok - test-hunt-yield-preview-compaction");
