#!/usr/bin/env node
// Paired adversarial regression for the apple-advisory-freshness ACTUATOR.
//
// RED case (the CVE-2026-65346 miss): the store is behind Apple's index and nothing repairs it.
// The detector alone was never enough -- `apple-cves sync` was a manual command with no caller,
// so the feed sat 22 days / 5 releases stale while self-audit printed CRIT every pass.
//
// Opposite-edge cases that must NOT regress:
//   * a CURRENT feed must not trigger a network sync (no-op, changed=false),
//   * a sync that runs but does not lower the typed missing_count must be reported as
//     still-stale, never as repaired (maker may not be its own checker),
//   * an unreachable index must NOT be reported as repaired and must NOT attempt a sync,
//   * the kill switch and the maintenance window must both suppress it.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const appendStart = source.indexOf("function appendHuntEvent(");
const appendEnd = source.indexOf("\nfunction maybeUnstickStarvedMemcorrupt(", appendStart);
assert.ok(appendStart >= 0 && appendEnd > appendStart, "could not locate appendHuntEvent helper");
const appendBody = source.slice(appendStart, appendEnd);
assert.match(appendBody, /execFileSync\(MEM, args/, "overseer hunt-log appends must go through appleworm-mem");
assert.doesNotMatch(appendBody, /log_hunt_event\.py|APPLEWORM_PYTHON/, "overseer must not use the Python hunt-log append contract");
assert.match(appendBody, /\[\.\.\.new Set\(\[\.\.\.projections, "agent_status"\]/, "overseer appends must refresh agent_status");
const start = source.indexOf("function appleAdvisoryIndexLag(");
const end = source.indexOf("\nfunction appendHuntEvent(", start);
assert.ok(start >= 0 && end > start, "could not locate advisory ingest auto-sync helpers");

function load({ maintenanceActive = false, env = {} } = {}) {
  const clip = (value, limit) => String(value ?? "").slice(0, limit);
  const positiveInt = (value, fallback) => {
    const n = Number.parseInt(String(value ?? ""), 10);
    return Number.isFinite(n) && n > 0 ? n : fallback;
  };
  const maintenanceRestartActive = () => maintenanceActive;
  const runMemCapture = () => {
    throw new Error("default runner must not be used in tests");
  };
  const runVariantTargetSync = () => {
    throw new Error("default runner must not be used in tests");
  };
  const proc = { env: { ...env } };
  return new Function(
    "clip",
    "positiveInt",
    "maintenanceRestartActive",
    "runMemCapture",
    "runVariantTargetSync",
    "process",
    "ADVISORY_LAG_TIMEOUT_MS",
    "ADVISORY_SYNC_TIMEOUT_MS",
    `${source.slice(start, end)}\nreturn { appleAdvisoryIndexLag, advisoryIngestAutoSync, variantTargetMapAutoResolve };`,
  )(clip, positiveInt, maintenanceRestartActive, runMemCapture, runVariantTargetSync, proc, 120000, 600000);
}

function lagJSON({ missing = [], stored = 0, newest = "none", outsideWindow = 0 } = {}) {
  return JSON.stringify({
    missing,
    missing_count: missing.length,
    stored_releases: stored,
    newest_stored_release_date: newest,
    missing_outside_window: outsideWindow,
  });
}

// Scripted oracle: successive index-lag replies plus one sync reply, with a call log.
function scriptRunner(lagReplies, syncReply) {
  const calls = [];
  let lagIdx = 0;
  const run = (args) => {
    calls.push(args.slice(0, 2).join(" "));
    if (args.includes("-product")) calls.push(`product=${args[args.indexOf("-product") + 1]}`);
    if (args[1] === "index-lag") {
      const reply = lagReplies[Math.min(lagIdx, lagReplies.length - 1)];
      lagIdx += 1;
      return reply;
    }
    if (args[1] === "sync") {
      calls.push(`since-days=${args[args.indexOf("-since-days") + 1]}`);
      return syncReply;
    }
    throw new Error(`unexpected subcommand ${args.join(" ")}`);
  };
  return { run, calls };
}

const STALE = lagJSON({
  missing: [
    { title: "macOS Tahoe 26.6.1", age_days: 29.49 },
    { title: "macOS Tahoe 26.6.2", age_days: 18.49 },
  ],
  stored: 103,
  newest: "27 Jul 2026",
});
const CURRENT = lagJSON({ missing: [], stored: 108, newest: "18 Aug 2026" });

// RED -> GREEN: stale feed is detected AND repaired, and the repair is confirmed by re-probing
// the same external oracle rather than by trusting the sync's own exit code.
{
  const { run, calls } = scriptRunner(
    [{ ok: true, output: STALE }, { ok: true, output: CURRENT }],
    { ok: true, output: "{}" },
  );
  const { advisoryIngestAutoSync } = load();
  const res = advisoryIngestAutoSync(run);
  assert.equal(res.changed, true, "stale advisory feed must be repaired");
  assert.match(res.result, /advisory ingest synced/, res.result);
  assert.match(res.result, /missing 2 -> 0/, res.result);
  assert.ok(calls.includes("apple-cves sync"), "sync must actually run on a stale feed");
  assert.ok(calls.includes("product=all"), `default advisory freshness scope must cover iOS/iPadOS/macOS: ${calls.join(",")}`);
  // Derived bound: oldest missing advisory is 29.49d old -> ceil+1 = 31, not the 180d window.
  assert.ok(calls.includes("since-days=31"), `fetch must be bounded by oldest missing age: ${calls.join(",")}`);
}

// PRODUCT SCOPE: the default actuator must be all-product, while an explicit override stays honored.
{
  const { run, calls } = scriptRunner(
    [{ ok: true, output: STALE }, { ok: true, output: CURRENT }],
    { ok: true, output: "{}" },
  );
  const { advisoryIngestAutoSync } = load({ env: { APPLEWORM_ADVISORY_AUTOSYNC_PRODUCT: "iOS" } });
  const res = advisoryIngestAutoSync(run);
  assert.equal(res.changed, true);
  assert.ok(calls.includes("product=iOS"), `explicit advisory product override was not honored: ${calls.join(",")}`);
  assert.ok(!calls.includes("product=all"), `explicit advisory product override leaked default scope: ${calls.join(",")}`);
}

// OPPOSITE EDGE 1: a CURRENT feed must be a silent no-op -- no network sync, no autoWork noise.
{
  const { run, calls } = scriptRunner([{ ok: true, output: CURRENT }], { ok: true, output: "{}" });
  const { advisoryIngestAutoSync } = load();
  const res = advisoryIngestAutoSync(run);
  assert.equal(res.changed, false, "a current feed must not be 'repaired'");
  assert.equal(res.result, "", "a current feed must emit no autoWork row");
  assert.ok(!calls.includes("apple-cves sync"), "a current feed must not trigger a network sync");
}

// BACKFILL AXIS: the within-window edge is clean (missing_count=0) but older advisories sit
// un-backfilled (missing_outside_window>0). The actuator must drain them with an uncapped
// (-since-days 0) sync and credit the drain -- the 208-advisory long-tail miss that looked
// "current" because index-lag only counted the in-window edge.
{
  const BACKLOG = lagJSON({ missing: [], stored: 99, newest: "21 Dec 2026", outsideWindow: 208 });
  const DRAINED = lagJSON({ missing: [], stored: 307, newest: "21 Dec 2026", outsideWindow: 0 });
  const { run, calls } = scriptRunner(
    [{ ok: true, output: BACKLOG }, { ok: true, output: DRAINED }],
    { ok: true, output: "{}" },
  );
  const { advisoryIngestAutoSync } = load();
  const res = advisoryIngestAutoSync(run);
  assert.equal(res.changed, true, "an un-backfilled long tail must be drained");
  assert.match(res.result, /advisory ingest synced/, res.result);
  assert.match(res.result, /backfill-tail 208 -> 0/, res.result);
  assert.ok(calls.includes("since-days=0"), `backfill must use an uncapped -since-days 0 sync: ${calls.join(",")}`);
}

// BACKFILL THROTTLE: when a backfill only partially drains the tail, an immediate second pass
// must NOT re-fire the uncapped sync (anti-hammer) until the throttle interval elapses.
{
  const T208 = lagJSON({ missing: [], stored: 99, newest: "21 Dec 2026", outsideWindow: 208 });
  const T50 = lagJSON({ missing: [], stored: 250, newest: "21 Dec 2026", outsideWindow: 50 });
  const { run, calls } = scriptRunner(
    [{ ok: true, output: T208 }, { ok: true, output: T50 }, { ok: true, output: T50 }],
    { ok: true, output: "{}" },
  );
  const { advisoryIngestAutoSync } = load();
  advisoryIngestAutoSync(run);
  const syncCount1 = calls.filter((c) => c === "apple-cves sync").length;
  assert.ok(calls.includes("since-days=0"), "first pass must backfill the tail");
  const second = advisoryIngestAutoSync(run);
  const syncCount2 = calls.filter((c) => c === "apple-cves sync").length;
  assert.equal(syncCount2, syncCount1, "throttle must suppress an immediate second backfill");
  assert.equal(second.changed, false, "a throttled backfill no-op must report no change");
}

// OPPOSITE EDGE 2: sync ran but the oracle still reports the same lag -> still stale, NOT repaired.
{
  const { run } = scriptRunner(
    [{ ok: true, output: STALE }, { ok: true, output: STALE }],
    { ok: true, output: "{}" },
  );
  const { advisoryIngestAutoSync } = load();
  const res = advisoryIngestAutoSync(run);
  assert.match(res.result, /still stale: missing 2 -> 2/, res.result);
  assert.doesNotMatch(res.result, /advisory ingest synced/, res.result);
}

// OPPOSITE EDGE 3: unreachable index must not claim repair and must not fire a blind sync.
{
  const { run, calls } = scriptRunner([{ ok: false, output: "dial tcp: no route to host" }], { ok: true, output: "{}" });
  const { advisoryIngestAutoSync } = load();
  const res = advisoryIngestAutoSync(run);
  assert.equal(res.changed, false, "an offline oracle is not a repair");
  assert.match(res.result, /index-lag unavailable \(no sync attempted\)/, res.result);
  assert.ok(!calls.includes("apple-cves sync"), "must not sync when the oracle could not be read");
}

// OPPOSITE EDGE 4: a failed sync must be reported as failed, never as changed.
{
  const { run } = scriptRunner([{ ok: true, output: STALE }], { ok: false, output: "fetch 148170: 503" });
  const { advisoryIngestAutoSync } = load();
  const res = advisoryIngestAutoSync(run);
  assert.equal(res.changed, false, "a failed sync is not a repair");
  assert.match(res.result, /advisory sync failed/, res.result);
}

// OPPOSITE EDGE 5: kill switch and maintenance window both suppress the actuator entirely.
{
  const { run, calls } = scriptRunner([{ ok: true, output: STALE }], { ok: true, output: "{}" });
  const off = load({ env: { APPLEWORM_ADVISORY_AUTOSYNC: "0" } });
  assert.equal(off.advisoryIngestAutoSync(run).changed, false, "kill switch must suppress");
  assert.equal(calls.length, 0, "kill switch must not touch the network");

  const maint = load({ maintenanceActive: true });
  assert.equal(maint.advisoryIngestAutoSync(run).changed, false, "maintenance window must suppress");
  assert.equal(calls.length, 0, "maintenance window must not touch the network");
}

// Malformed oracle output is an unavailable oracle, not a green feed.
{
  const { run } = scriptRunner([{ ok: true, output: "<html>proxy error</html>" }], { ok: true, output: "{}" });
  const { appleAdvisoryIndexLag } = load();
  const lag = appleAdvisoryIndexLag(run, "macOS", 180);
  assert.equal(lag.ok, false, "unparseable index-lag output must not read as missing_count=0");
}

// ---------------------------------------------------------------------------
// Second actuator: the advisory-to-stageable-pair half. Unblinding the feed without this
// only GROWS the unstageable set -- ingesting 26.6.1/26.6.2/15.7.9/14.8.9 took the gap from
// 6 to 8 versions. Same maker/checker contract as the ingest actuator.
function targetJSON(versions) {
  return JSON.stringify({ missing: versions.map((v) => ({ version: v })), target_versions: 13 });
}

function targetRunner(checkReplies, resolveReply) {
  const calls = [];
  let idx = 0;
  const run = (args) => {
    const isCheck = args.includes("--check");
    calls.push(isCheck ? "check" : "resolve");
    if (isCheck) {
      const reply = checkReplies[Math.min(idx, checkReplies.length - 1)];
      idx += 1;
      return reply;
    }
    return resolveReply;
  };
  return { run, calls };
}

const TARGETS_STALE = targetJSON(["14.8.9", "15.7.9"]);
const TARGETS_CLEAN = targetJSON([]);

// RED -> GREEN: a target map trailing the advisory feed is resolved and confirmed by re-probe.
{
  const { run, calls } = targetRunner([{ ok: true, output: TARGETS_STALE }, { ok: true, output: TARGETS_CLEAN }], { ok: true, output: "" });
  const { variantTargetMapAutoResolve } = load();
  const res = variantTargetMapAutoResolve(run);
  assert.equal(res.changed, true, "a trailing target map must be resolved");
  assert.match(res.result, /variant target map resolved: missing 2 -> 0/, res.result);
  assert.ok(calls.includes("resolve"), "resolver must actually run");
}

// OPPOSITE EDGE: a complete target map must be a silent no-op with no AppleDB traffic.
{
  const { run, calls } = targetRunner([{ ok: true, output: TARGETS_CLEAN }], { ok: true, output: "" });
  const { variantTargetMapAutoResolve } = load();
  const res = variantTargetMapAutoResolve(run);
  assert.equal(res.changed, false, "a complete target map must not be 'resolved'");
  assert.equal(res.result, "");
  assert.ok(!calls.includes("resolve"), "a complete map must not hit the resolver");
}

// OPPOSITE EDGE: resolver ran but the gap did not shrink -> still trailing, not resolved.
{
  const { run } = targetRunner([{ ok: true, output: TARGETS_STALE }, { ok: true, output: TARGETS_STALE }], { ok: true, output: "" });
  const { variantTargetMapAutoResolve } = load();
  const res = variantTargetMapAutoResolve(run);
  assert.match(res.result, /still trails advisories: missing 2 -> 2/, res.result);
  assert.doesNotMatch(res.result, /variant target map resolved/, res.result);
}

// OPPOSITE EDGE: unreadable probe must not claim a resolve and must not run the resolver.
{
  const { run, calls } = targetRunner([{ ok: false, output: "ModuleNotFoundError" }], { ok: true, output: "" });
  const { variantTargetMapAutoResolve } = load();
  const res = variantTargetMapAutoResolve(run);
  assert.equal(res.changed, false);
  assert.match(res.result, /no resolve attempted/, res.result);
  assert.ok(!calls.includes("resolve"), "must not resolve blind");
}

// OPPOSITE EDGE: kill switch and maintenance window suppress the resolver too.
{
  const { run, calls } = targetRunner([{ ok: true, output: TARGETS_STALE }], { ok: true, output: "" });
  assert.equal(load({ env: { APPLEWORM_VARIANT_TARGET_AUTORESOLVE: "0" } }).variantTargetMapAutoResolve(run).changed, false);
  assert.equal(load({ maintenanceActive: true }).variantTargetMapAutoResolve(run).changed, false);
  assert.equal(calls.length, 0, "suppressed actuator must not touch AppleDB");
}

console.log("PASS runner/test-overseer-advisory-autosync.mjs");
