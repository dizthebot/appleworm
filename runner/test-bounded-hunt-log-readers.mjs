#!/usr/bin/env node
// Readers of the unbounded hunt.log must tail-read it (bounded bytes), never load the whole file.
// Structural proof: with the cap lowered below the fixture size, (a) fs.readFileSync is never called
// on hunt.log, (b) total bytes read stay within the cap budget, (c) a decoy line in the head of the
// file (beyond the cap) is not seen, and (d) outputs equal those from a small fixture holding only
// the tail lines (what the legacy whole-file reader returned when the lines were within the tail).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const CAP = 4 * 1024 * 1024;
process.env.APPLEWORM_LOG_TAIL_MAX_BYTES = String(CAP);
const here = path.dirname(fileURLToPath(import.meta.url));
const pm = await import("./pipeline-metrics.mjs");
const { readLogTailLines } = await import("./log-tail.mjs").catch(() => ({}));

const TAIL = [
  "[runner up] run=r-20260101 codex-timeout/stall=1000/2000ms min-stall-runtime=500ms pid=4242",
  "[digest 30m run=r-20260101 x] 5 completed cycles, active=1, launched=7, providers=claude:ok/codex:ok",
  "[cycle 12 killed: SIGKILL after 5000ms timeout (runtime=5000 idle=100 deferrals=2)]",
  "[provider-state] providers=claude:ok/codex:failing",
].join("\n") + "\n";
const DECOY = [
  "[runner up] run=r-DECOY codex-timeout/stall=1/1ms pid=1",
  "[digest 99m run=r-DECOY x] 999 completed cycles, active=9, launched=9, providers=decoy:ok",
  "[provider-state] providers=decoy:decoy",
  "[cycle 99 killed: SIGKILL after 1ms stall]",
].join("\n") + "\n";
const filler = ("[stderr] filler filler filler filler filler filler filler filler filler\n").repeat(1000);
const FILLER_BYTES = 24 * 1024 * 1024;

const NOW = Math.floor(Date.now() / 1000);
const ev = (run, cycle) => JSON.stringify({ type: "cycle/started", unix: NOW - 5, payload: { run_id: run, cycle } }) + "\n";
const evFiller = JSON.stringify({ type: "noise/x", unix: 1, payload: { pad: "p".repeat(60) } }) + "\n";

function mkroot(parts, withEvents = true) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "bounded-log-"));
  if (withEvents) {
    // data/hunt_events.jsonl is a multi-GB ledger in production: same bounded-read contract (jsonl()).
    fs.mkdirSync(path.join(root, "data"));
    const efd = fs.openSync(path.join(root, "data", "hunt_events.jsonl"), "w");
    if (parts.includes("FILLER")) {
      fs.writeSync(efd, ev("r-DECOY", 1));
      for (let n = 0; n < FILLER_BYTES; n += evFiller.length * 1000) fs.writeSync(efd, evFiller.repeat(1000));
    }
    fs.writeSync(efd, ev("r-20260101", 7));
    fs.closeSync(efd);
  }
  const fd = fs.openSync(path.join(root, "hunt.log"), "w");
  for (const part of parts) {
    if (part === "FILLER") for (let n = 0; n < FILLER_BYTES; n += filler.length) fs.writeSync(fd, filler);
    else fs.writeSync(fd, part);
  }
  fs.closeSync(fd);
  return root;
}

// Spy on whole-file reads and on bytes pulled through readSync.
const realReadFile = fs.readFileSync, realReadSync = fs.readSync;
let wholeFileHuntLogReads = 0, bytesRead = 0;
fs.readFileSync = function (p, ...rest) {
  if (/hunt\.log$|hunt_events\.jsonl$/.test(String(p))) wholeFileHuntLogReads++;
  return realReadFile.call(this, p, ...rest);
};
fs.readSync = function (...args) {
  const n = realReadSync.apply(this, args);
  bytesRead += n;
  return n;
};
function measured(fn) {
  wholeFileHuntLogReads = 0; bytesRead = 0;
  const out = fn();
  return { out, wholeFileHuntLogReads, bytesRead };
}
function assertBounded(m, label) {
  assert.equal(m.wholeFileHuntLogReads, 0, `${label}: hunt.log must not be read with readFileSync`);
  // readers may grow the window toward the cap, never past ~2x cap across expansions
  assert.ok(m.bytesRead <= 2 * CAP + 1024, `${label}: read ${m.bytesRead} bytes, budget ${2 * CAP}`);
}

const big = mkroot([DECOY, "FILLER", TAIL]);
const small = mkroot([TAIL]);
assert.ok(fs.statSync(path.join(big, "hunt.log")).size > 4 * CAP, "fixture is far larger than the cap");

// hunterDigest (pipeline-metrics :5264)
{
  const m = measured(() => pm.hunterDigest(big));
  assertBounded(m, "hunterDigest");
  assert.deepEqual(m.out, pm.hunterDigest(small));
  assert.equal(m.out.run_id, "r-20260101");
  assert.equal(m.out.window_min, 30);
  assert.ok(!m.out.line.includes("DECOY"));
}

// hunterDigest: marker only in the head (beyond the cap) is NOT seen (documented semantic change)
{
  const headOnly = mkroot([DECOY, "FILLER"]);
  const m = measured(() => pm.hunterDigest(headOnly));
  assertBounded(m, "hunterDigest head-only");
  assert.equal(m.out.line, "");
  assert.equal(m.out.window_min, 0);
  fs.rmSync(headOnly, { recursive: true, force: true });
}

// hunterThroughput / hunterTimeHealth (:5386, :5510)
{
  const hunter = pm.hunterDigest(small);
  for (const name of ["hunterThroughput", "hunterTimeHealth"]) {
    assert.equal(typeof pm[name], "function", `${name} is exported for tests`);
    const m = measured(() => pm[name](big, hunter));
    assertBounded(m, name);
    assert.deepEqual(m.out, pm[name](small, hunter), `${name} equals the small-fixture result`);
  }
  const th = pm.hunterTimeHealth(big, hunter);
  assert.ok(JSON.stringify(th).includes("5000"), "tail kill line was parsed");
  assert.ok(!JSON.stringify(th).includes("DECOY") && !JSON.stringify(th).includes('"cycle":99'));
}

// recentQueueService (:7727)
{
  const m = measured(() => pm.recentQueueService(big, []));
  assertBounded(m, "recentQueueService");
  assert.deepEqual(m.out, pm.recentQueueService(small, []));
  assert.ok(fs.statSync(path.join(big, "data", "hunt_events.jsonl")).size > 4 * CAP);
}

// recentLogFileLines used by log telemetry (:4015) goes through the same bounded reader
{
  assert.equal(typeof pm.recentLogFileLines, "function");
  const nowSec = Math.floor(Date.now() / 1000);
  const m = measured(() => pm.recentLogFileLines(big, "hunt.log", 3000, nowSec));
  assertBounded(m, "recentLogFileLines");
  assert.deepEqual(m.out, pm.recentLogFileLines(small, "hunt.log", 3000, nowSec));
  assert.ok(m.out.some((l) => l.startsWith("[provider-state]")));
}

// status-digest (:267, :383): slice the two helpers out of the module like the other digest tests
{
  const source = fs.readFileSync(path.join(here, "status-digest.mjs"), "utf8");
  const a = source.indexOf("function providerStateFromHuntLog(");
  const b = source.indexOf("function liveWorkItemFromProcessLine(", a);
  const c = source.indexOf("function lastDigestLine(");
  const d = source.indexOf("\n}\n", c) + 3;
  assert.ok(a >= 0 && b > a, "providerStateFromHuntLog located");
  assert.ok(c >= 0 && d > c, "lastDigestLine located");
  const { readLogTailLines: tailReader } = await import("./log-tail.mjs");
  const run = (root) => {
    const ctx = { fs, path, ROOT: root, readLogTailLines: tailReader, clip: (s, n) => String(s).slice(0, n), lines: (s) => String(s).split("\n").map((l) => l.trim()).filter(Boolean) };
    vm.createContext(ctx);
    vm.runInContext(`${source.slice(a, b)}\n${source.slice(c, d)}\nglobalThis.out = () => ({ ps: providerStateFromHuntLog(), ld: lastDigestLine() });`, ctx);
    return ctx.out();
  };
  const m = measured(() => run(big));
  assertBounded(m, "status-digest");
  assert.deepEqual(JSON.parse(JSON.stringify(m.out)), JSON.parse(JSON.stringify(run(small))));
  assert.match(m.out.ps.line, /^\[provider-state\] providers=claude:ok\/codex:failing/);
  assert.match(m.out.ld, /^\[digest 30m run=r-20260101/);
}

// Unbounded append-only logs must never be whole-file read in pipeline-metrics (must-fail guard).
{
  const src = fs.readFileSync(path.join(here, "pipeline-metrics.mjs"), "utf8");
  for (const f of ["variant-refresh.log", "variant-refresh.launchd.out", "overseer.out", "mlx-ondemand.out"]) {
    assert.ok(!new RegExp(`lines\\(read\\(root, "logs/${f.replace(/\./g, "\\.")}"\\)\\)`).test(src), `whole-file read of ${f}`);
  }
}

fs.readFileSync = realReadFile; fs.readSync = realReadSync;
for (const r of [big, small]) fs.rmSync(r, { recursive: true, force: true });
console.log("ok test-bounded-hunt-log-readers");
