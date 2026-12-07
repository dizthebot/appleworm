#!/usr/bin/env node
// Adversarial pair for the CLI-probe failure taxonomy.
//
// RED (the defect this fixes): `chain list -json -n 3 -status all` completes in 0.378s by hand and
// exits 0 with parseable JSON, yet one spawn ETIMEDOUT under host contention was reported as
// `FAIL chain-list-json` and minted a typed `invalid-command` feedback observation. That routes the
// overseer to "fix the stale flag" for a flag that is not stale, blocks the all-probes-healthy key
// that auto-resolves CLI feedback issues, and is exactly the transient-infra-as-terminal-verdict
// class the rulebook bans.
//
// GREEN: spawn-level contention is typed transient-infra and retried once; only a SECOND
// consecutive deadline miss is a durable defect, and it is typed slow-command with a deadline
// resolver. The opposite edge must still hold: a command that RUNS and answers wrong (non-zero
// exit, empty output, ENOENT) is still an immediate, unretried, unmasked invalid-command FAIL.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");

// --- Structured taxonomy exists and is typed, not substring-matched on error prose -------------
assert.match(
  source,
  /const CLI_PROBE_TRANSIENT_SPAWN_CODES = new Set\(\[([^\]]*)\]\);/,
  "probe failures must be classified from typed spawn errno codes, not from matching the error text",
);
const codes = source.match(/const CLI_PROBE_TRANSIENT_SPAWN_CODES = new Set\(\[([^\]]*)\]\);/)[1];
assert.match(codes, /"ETIMEDOUT"/, "ETIMEDOUT is the exact observed contention signature and must be transient");
assert.doesNotMatch(
  codes,
  /"ENOENT"/,
  "ENOENT means the probed binary is genuinely missing: that is bad routing the overseer must fix, never a retryable transient",
);
assert.match(
  source,
  /function cliProbeFailureClass\(r\)/,
  "a single typed classifier must own the taxonomy so callers cannot re-derive it ad hoc",
);

// --- RED: contention retries once and does NOT mint an invalid-command defect ------------------
assert.match(
  source,
  /if \(!attempt\.ok && attempt\.failureClass === "transient-infra"\) \{[\s\S]*?retried = true;[\s\S]*?cliProbeSleep\(CLI_PROBE_RETRY_BACKOFF_MS\);[\s\S]*?attempt = runCLIProbeOnce\(name, args, allowNonZero, timeoutMs\);/,
  "a transient spawn failure must be retried exactly once with a bounded backoff before any verdict",
);
assert.match(
  source,
  /if \(!attempt\.ok && attempt\.failureClass === "transient-infra"\) \{\s*attempt\.failureClass = "slow-command";/,
  "a SECOND consecutive deadline miss must escalate to the durable slow-command defect, not stay transient forever",
);
assert.match(
  source,
  /if \(!attempt\.ok\) \{\s*recordCLIProbeFailure\(name, args, attempt\.status, attempt\.output, attempt\.failureClass\);/,
  "the feedback recorder must receive the typed class; an unclassified call collapses back to invalid-command",
);
// The retry must be bounded to ONE extra spawn: no loop construct may wrap the retry.
const probeBody = source.slice(
  source.indexOf("function runCLIProbe(name, args, allowNonZero = false"),
  source.indexOf("function writeCLIProbeLatestState"),
);
assert.doesNotMatch(
  probeBody,
  /\b(while|for)\s*\(/,
  "the probe retry must stay a single bounded extra attempt, never an unbounded retry loop",
);

// --- Opposite edge: a genuinely broken command must STILL fail, immediately and untyped-transient
assert.match(
  source,
  /function runCLIProbeOnce\(name, args, allowNonZero, timeoutMs\)/,
  "the single-attempt path must remain separately callable so a real failure is not masked by retry logic",
);
assert.match(
  source,
  /const ok = \(status === 0 \|\| allowNonZero\) && output\.length > 0;/,
  "non-zero exit and empty output must still be failures: the fix must not weaken the success predicate",
);
assert.match(
  source,
  /"-failure-class", slow \? "transient-infra" : "invalid-command",/,
  "only the twice-timed-out slow-command case may report transient-infra; every other failure stays invalid-command",
);
assert.match(
  source,
  /"-next-action", slow \? "retry-later" : "modify",/,
  "slow-command routes to retry-later; a real stale flag must still route to modify",
);
assert.match(
  source,
  /recordFeedbackIssue\(\{[\s\S]*?severity: "FAIL",/,
  "every surviving probe failure must still raise a FAIL feedback issue; the fix must not silence defects",
);

// --- Structured signal is persisted and rendered, so downstream routes on fields not prose ------
assert.match(
  source,
  /failure_class: String\(r\?\.failureClass \|\| ""\),/,
  "persisted probe state must carry the typed class for downstream consumers",
);
assert.match(
  source,
  /retried: Boolean\(r\?\.retried\),/,
  "persisted probe state must record whether contention forced a retry so flapping stays visible",
);
assert.match(
  source,
  /FAIL\[\$\{r\.failureClass \|\| "invalid-command"\}\]/,
  "the rendered probe line must name the typed class so the overseer routes slow-command to the deadline fix",
);

console.log("ok - test-overseer-cli-probe-failure-class");

// --- BEHAVIORAL oracle -------------------------------------------------------------------------
// Source assertions alone would only check the patch against itself. Eval the SHIPPED function
// bodies against a stubbed spawn so the retry/classification is proven by observed behaviour.
const sliceStart = source.indexOf("// Spawn-level errno codes");
const sliceEnd = source.indexOf("function writeCLIProbeLatestState");
assert.ok(sliceStart > 0 && sliceEnd > sliceStart, "probe taxonomy slice must be locatable in overseer.mjs");
const slice = source.slice(sliceStart, sliceEnd);

function loadProbeUnit(spawnImpl) {
  const recorded = [];
  const factory = new Function(
    "spawnSync", "MEM", "ROOT", "MEM_TIMEOUT_MS", "clip", "positiveInt",
    "recordFeedbackIssue", "feedbackIDSeen", "process",
    `${slice}\nreturn { runCLIProbe, cliProbeFailureClass };`,
  );
  const unit = factory(
    spawnImpl,
    "/bin/appleworm-mem",
    "/tmp",
    45000,
    (s, n) => String(s || "").slice(0, n),
    (v, fallback) => fallback,
    (issue) => recorded.push({ kind: "issue", ...issue }),
    () => true, // suppress the paired feedback action/observation spawns in-test
    { env: {} },
  );
  return { ...unit, recorded };
}

const TIMEOUT_RESULT = { error: Object.assign(new Error("spawnSync ETIMEDOUT"), { code: "ETIMEDOUT" }), stdout: "", stderr: "" };
const GOOD_RESULT = { status: 0, stdout: '[{"ok":true}]', stderr: "" };

// 1. The exact observed defect: ONE ETIMEDOUT then success => PASS, retried, zero defects minted.
{
  const calls = [];
  const unit = loadProbeUnit((bin, args) => {
    calls.push(args.join(" "));
    return calls.length === 1 ? TIMEOUT_RESULT : GOOD_RESULT;
  });
  const r = unit.runCLIProbe("chain-list-json", ["chain", "list", "-json", "-n", "3", "-status", "all"]);
  assert.equal(r.ok, true, "a single ETIMEDOUT under contention must not fail a probe whose command runs fine");
  assert.equal(r.retried, true, "the recovering probe must still be marked as having been retried");
  assert.equal(calls.length, 2, "contention must trigger exactly one bounded retry");
  assert.equal(unit.recorded.length, 0, "a recovered transient must mint NO feedback defect");
}

// 2. Durable slowness: ETIMEDOUT twice => FAIL, typed slow-command, defect raised, retry bounded.
{
  const calls = [];
  const unit = loadProbeUnit((bin, args) => { calls.push(args); return TIMEOUT_RESULT; });
  const r = unit.runCLIProbe("chain-list-json", ["chain", "list", "-json"]);
  assert.equal(r.ok, false, "a command that misses its deadline twice must still FAIL");
  assert.equal(r.failureClass, "slow-command", "two consecutive deadline misses are slow-command, not invalid-command");
  assert.equal(calls.length, 2, "the retry must be bounded to exactly one extra spawn");
  assert.equal(unit.recorded.length, 1, "a durable slow probe must raise exactly one feedback issue");
  assert.match(unit.recorded[0].detail, /failure_class=slow-command/, "the issue detail must carry the typed class");
  assert.match(unit.recorded[0].resolver, /-health-probe|per-probe timeoutMs/, "slow-command must route to the deadline fix, not a flag edit");
}

// 3. Opposite edge - a genuinely broken command must still FAIL immediately as invalid-command.
for (const [label, bad] of [
  ["non-zero exit", { status: 2, stdout: "", stderr: "flag provided but not defined: -nope" }],
  ["empty output", { status: 0, stdout: "", stderr: "" }],
  ["missing binary", { error: Object.assign(new Error("spawnSync ENOENT"), { code: "ENOENT" }), stdout: "", stderr: "" }],
]) {
  const calls = [];
  const unit = loadProbeUnit((bin, args) => { calls.push(args); return bad; });
  const r = unit.runCLIProbe("broken-probe", ["bogus", "-nope"]);
  assert.equal(r.ok, false, `${label} must still be a probe failure`);
  assert.equal(r.failureClass, "invalid-command", `${label} is a real defect and must stay invalid-command`);
  assert.equal(r.retried, false, `${label} must NOT be retried: it is deterministic, not contention`);
  assert.equal(calls.length, 1, `${label} must cost exactly one spawn`);
  assert.equal(unit.recorded.length, 1, `${label} must still raise a feedback defect`);
  assert.match(unit.recorded[0].resolver, /stale flag\/command\/env/, `${label} must keep the stale-flag resolver`);
}

// 4. Healthy probe: no retry, no defect, no behaviour change from the fix.
{
  const calls = [];
  const unit = loadProbeUnit((bin, args) => { calls.push(args); return GOOD_RESULT; });
  const r = unit.runCLIProbe("chain-list-json", ["chain", "list", "-json"]);
  assert.equal(r.ok, true);
  assert.equal(r.retried, false, "a healthy probe must never pay for the retry path");
  assert.equal(calls.length, 1, "a healthy probe must still cost exactly one spawn");
  assert.equal(unit.recorded.length, 0);
}

// 5. Classifier taxonomy is exact.
{
  const unit = loadProbeUnit(() => GOOD_RESULT);
  assert.equal(unit.cliProbeFailureClass({ error: { code: "ETIMEDOUT" } }), "transient-infra");
  assert.equal(unit.cliProbeFailureClass({ error: { code: "EAGAIN" } }), "transient-infra");
  assert.equal(unit.cliProbeFailureClass({ signal: "SIGKILL" }), "transient-infra");
  assert.equal(unit.cliProbeFailureClass({ error: { code: "ENOENT" } }), "invalid-command");
  assert.equal(unit.cliProbeFailureClass({ status: 2 }), "invalid-command");
}

console.log("ok - test-overseer-cli-probe-failure-class (behavioral)");
