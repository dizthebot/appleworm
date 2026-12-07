#!/usr/bin/env node
// RED/GREEN: the onboard verdict-portal ingest must (1) run `appleworm-mem verdict ingest-portal`, (2) report only
// when it actually recorded rows, and (3) never throw when the binary is unavailable. This guards the
// host split-brain: without it, the realized-outcome loop can be empty on the runtime host and stay silent.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(repo, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function runVerdictPortalIngest");
const end = source.indexOf("\nfunction researchIntelFreshnessAutoRepair", start);
assert.ok(start >= 0 && end > start, "runVerdictPortalIngest must remain extractable");

function runWith(memImpl) {
  const calls = [];
  const context = {
    mem(args) {
      calls.push(args);
      return memImpl(args);
    },
  };
  vm.createContext(context);
  vm.runInContext(`${source.slice(start, end)}\nresult = runVerdictPortalIngest();`, context);
  return { result: context.result, calls };
}

// Positive: a real ingest reports the count and calls the exact subcommand.
{
  const { result, calls } = runWith(() => "verdict ingest-portal: recorded=73 skipped=43\n");
  assert.equal(JSON.stringify(calls[0]), JSON.stringify(["verdict", "ingest-portal"]), "must call the ingest-portal subcommand");
  assert.match(result, /73 verdict\(s\) ingested/, "must report the recorded count");
}

// No-change: nothing recorded -> empty note (so the overseer log is not spammed every pass).
{
  const { result } = runWith(() => "verdict ingest-portal: recorded=0 skipped=116\n");
  assert.equal(result, "", "recorded=0 must render no note");
}

// Unavailable binary must not throw and must render nothing.
{
  const { result } = runWith(() => "(unavailable)");
  assert.equal(result, "", "an unavailable mem binary must be a silent no-op");
}

// Unexpected/empty output must also be a silent no-op.
{
  const { result } = runWith(() => "");
  assert.equal(result, "");
}

// The overseer must actually invoke it in the reconcile block (not merely define it).
assert.match(source, /runVerdictPortalIngest\(\);/,
  "the reconcile block must call runVerdictPortalIngest()");
assert.match(source, /overseer\] verdict portal ingest:/,
  "a successful ingest must be logged with the overseer prefix");
console.log("overseer verdict-portal-ingest tests passed");
