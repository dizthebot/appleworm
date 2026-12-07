#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");

const start = source.indexOf("function statusDisplayQueueSnapshot(");
const end = source.indexOf("\nfunction displayQueueFromRows", start);
assert.ok(start >= 0 && end > start, "could not locate status display queue helper");
const body = source.slice(start, end);
const immediate = body.indexOf("if (embedded.ok || embedded.rows.length)");
const fallback = body.indexOf("yieldQueueSnapshot({ autonomous: true, n, timeout: STATUS_DISPLAY_QUEUE_TIMEOUT_MS })");
assert.ok(immediate >= 0, "stale embedded queue rows must remain visible without waiting on live fallback");
assert.ok(fallback >= 0, "missing-row stale snapshots still need bounded live fallback");
assert.ok(immediate < fallback, "embedded stale display rows must not wait for live yield-plan fallback");
assert.match(body, /source:\s*"pipeline\.yield_queue_display\.stale"/);
assert.ok(source.includes("refreshStalePipelineSnapshotAsync(stale)"), "stale status must schedule a non-blocking pipeline refresh");

const collectStart = source.indexOf("function collect()");
const collectEnd = source.indexOf("\nfunction pipelineSnapshotFreshnessLabel", collectStart);
assert.ok(collectStart >= 0 && collectEnd > collectStart, "could not locate collect helper");
const collectBody = source.slice(collectStart, collectEnd);
assert.match(
  collectBody,
  /const displayRowsAuthoritative = displayQueueSnapshot\.ok \? displayQueueSnapshot\.rows : \[\];/,
  "stale display rows must not become authoritative top-level queue rows",
);
assert.match(
  collectBody,
  /const displaySourceRows = displayRowsAuthoritative\.length \? displayRowsAuthoritative : packageHandoffSnapshot\.rows;/,
  "top-level queue must prefer only authoritative display rows before handoff fallback",
);
assert.doesNotMatch(
  collectBody,
  /const displaySourceRows = displayQueueSnapshot\.rows\.length \? displayQueueSnapshot\.rows : packageHandoffSnapshot\.rows;/,
  "stale display row presence alone must not route top-level queue work",
);

const staleAlertsStart = source.indexOf("function staleSafePipelineAlerts(");
const staleAlertsEnd = source.indexOf("\nfunction pipelineSnapshotFromDisk", staleAlertsStart);
assert.ok(staleAlertsStart >= 0 && staleAlertsEnd > staleAlertsStart, "could not locate stale alert helper");
const { staleSafePipelineAlerts } = new Function(
  `${source.slice(staleAlertsStart, staleAlertsEnd)}\nreturn { staleSafePipelineAlerts };`,
)();
assert.deepEqual(
  staleSafePipelineAlerts([
    "critical-output stale: old package transition",
    "capability opportunity critical-output-stale p220",
    "self-audit WARN [frame]: stale frame",
  ], "age 3000s > 600s"),
  ["pipeline snapshot stale: age 3000s > 600s"],
  "stale pipeline snapshots must not replay stale actionable alerts as fresh routing signals",
);

console.log("ok - test-status-digest-stale-display-fast");
