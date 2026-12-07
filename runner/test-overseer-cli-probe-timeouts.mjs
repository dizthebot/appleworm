#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");

assert.match(
  source,
  /function runCLIProbe\(name, args, allowNonZero = false, timeoutMs = MEM_TIMEOUT_MS\)/,
  "CLI probes must support a per-probe bounded deadline instead of forcing every workload through the generic memory timeout",
);
assert.match(
  source,
  /\["yield-next-json", \["yield-plan", "next", "-json", "-health-probe"\]\]/,
  "yield-next CLI health must validate parsing without running expensive queue producers",
);
assert.match(
  source,
  /\["chain-compose-json", \["chain", "compose", "-json", "-n", "3", "-status", "all", "-health-probe"\]\]/,
  "chain-compose CLI health must validate JSON shape without running the expensive full composition path",
);
assert.match(source, /\["feedback-summary", \["feedback", "summary", "-n", "5", "-health-probe"\]\]/,
  "feedback summary CLI health must avoid scanning the full feedback ledger");
assert.match(source, /\["feedback-ingest-logs-dry-run", \["feedback", "ingest-logs", [^\n]+ "-health-probe"\]\]/,
  "log ingest CLI health must avoid scanning large live logs");
assert.match(
  source,
  /runCLIProbe\(name, args, allowNonZero, timeoutMs\)/,
  "cliFlagHealth must pass each probe's deadline to the runner",
);
assert.match(
  source,
  /CLI_PROBE_LATEST_FILE = path\.join\(ROOT, "data", "learning", "cli_probe_latest\.json"\)/,
  "overseer must persist compact CLI probe state outside the rolling log",
);
assert.match(
  source,
  /writeCLIProbeLatestState\(results\)/,
  "cliFlagHealth must write latest probe state so feedback issue resolution does not depend on log-tail retention",
);
assert.match(
  source,
  /writeJsonLockedAtomicSync\(CLI_PROBE_LATEST_FILE, payload\)/,
  "CLI probe state writes must be atomic and cross-process safe",
);

console.log("ok - test-overseer-cli-probe-timeouts");
