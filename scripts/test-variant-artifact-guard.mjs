#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-variant-artifact-guard-"));
const script = path.join(root, "scripts", "variant-artifact-guard.mjs");

function completeCoverage(platform) {
  const targets = Array.from({ length: 5 }, (_, i) => ({
    version: `26.${6 - i}`,
    build: `${platform.toUpperCase()}${i}`,
    usable: true,
    kernel_arch_valid: true,
    kernel_reason: "ok",
  }));
  return {
    target_count: 5,
    usable_inputs: 5,
    kernel_inputs: 5,
    expected_pairs: 4,
    ready_pairs: 4,
    cached_pairs: 4,
    kernel_ready_pairs: 4,
    kernel_diffed_pairs: 4,
    kernel_symbolized_pairs: 4,
    kernel_xnu_core_analyzed_pairs: 4,
    kernel_guard_channel_pairs: 4,
    targets,
    pairs: Array.from({ length: 4 }, (_, i) => ({
      old_build: targets[i + 1].build,
      new_build: targets[i].build,
      ready: true,
      cached: true,
      kernel_ready: true,
      kernel_diffed: true,
      kernel_xnu_core_analyzed: true,
      kernel_guard_channel: true,
    })),
  };
}

function metrics(overrides = {}) {
  return {
    generated_at: "2026-07-29T00:00:00Z",
    variants: {
      statuses: { unmapped: 729, "needs-diff": 42 },
      macos_coverage: completeCoverage("macos"),
      ios_coverage: completeCoverage("ios"),
      ipados_coverage: completeCoverage("ipados"),
      ...overrides,
    },
  };
}

function runGuard(metricsObject, name) {
  const metricsPath = path.join(tmp, `${name}.json`);
  const reportPath = path.join(tmp, `${name}-report.json`);
  const markerRoot = path.join(tmp, `${name}-markers`);
  const overallMarker = path.join(markerRoot, ".variant-hunted-complete");
  fs.mkdirSync(markerRoot, { recursive: true });
  fs.writeFileSync(path.join(markerRoot, ".variant-hunted-complete-ios"), "stale\n");
  fs.writeFileSync(overallMarker, "stale\n");
  fs.writeFileSync(metricsPath, `${JSON.stringify(metricsObject, null, 2)}\n`);
  try {
    const stdout = execFileSync("node", [
      script,
      "--metrics", metricsPath,
      "--report", reportPath,
      "--marker-root", markerRoot,
      "--overall-marker", overallMarker,
    ], { cwd: root, encoding: "utf8" });
    return { status: 0, stdout, reportPath, markerRoot, overallMarker };
  } catch (e) {
    return { status: e.status, stdout: String(e.stdout || ""), stderr: String(e.stderr || ""), reportPath, markerRoot, overallMarker };
  }
}

const good = runGuard(metrics(), "good");
assert.equal(good.status, 0, "complete latest-five artifacts must pass even with unmapped CVE backlog");
assert.equal(JSON.parse(fs.readFileSync(good.reportPath, "utf8")).ok, true);
assert.equal(fs.existsSync(good.overallMarker), true);
for (const platform of ["macos", "ios", "ipados"]) {
  assert.equal(fs.existsSync(path.join(good.markerRoot, `.variant-hunted-complete-${platform}`)), true);
}

const brokenIos = completeCoverage("ios");
brokenIos.kernel_inputs = 0;
brokenIos.kernel_ready_pairs = 0;
brokenIos.cached_pairs = 0;
brokenIos.targets = brokenIos.targets.map((target) => ({ ...target, kernel_arch_valid: false, kernel_reason: "missing" }));
brokenIos.kernel_diffed_pairs = 0;
brokenIos.pairs = brokenIos.pairs.map((pair) => ({ ...pair, cached: false, kernel_ready: false, kernel_diffed: false }));
const bad = runGuard(metrics({ ios_coverage: brokenIos }), "bad");
assert.equal(bad.status, 2, "missing mobile kernel/diff artifacts must fail the guard");
const badReport = JSON.parse(fs.readFileSync(bad.reportPath, "utf8"));
assert.equal(badReport.ok, false);
assert.equal(badReport.platforms.ios.ok, false);
assert.equal(fs.existsSync(path.join(bad.markerRoot, ".variant-hunted-complete-ios")), false, "stale iOS marker must be removed on guard failure");
assert.equal(fs.existsSync(bad.overallMarker), false, "stale overall marker must be removed on guard failure");
assert.ok(badReport.platforms.ios.checks.some((check) => check.key === "kernel_inputs" && !check.ok));
assert.ok(badReport.platforms.ios.checks.some((check) => check.key === "cached_pairs" && !check.ok));

// Paired adversarial edge: staged kernelcaches with NO differ artifact must FAIL, and the
// same coverage with artifacts present must still PASS. Before kernel_diffed_pairs existed,
// ten staged macOS builds with zero computed diffs reported ok=true.
const stagedButUndiffed = completeCoverage("macos");
stagedButUndiffed.kernel_diffed_pairs = 0;
stagedButUndiffed.pairs = stagedButUndiffed.pairs.map((pair) => ({ ...pair, kernel_diffed: false }));
const undiffed = runGuard(metrics({ macos_coverage: stagedButUndiffed }), "undiffed");
assert.equal(undiffed.status, 2, "staged kernelcaches with no differ artifact must fail the guard");
const undiffedReport = JSON.parse(fs.readFileSync(undiffed.reportPath, "utf8"));
assert.equal(undiffedReport.platforms.macos.ok, false);
assert.ok(undiffedReport.platforms.macos.checks.some((check) => check.key === "kernel_diffed_pairs" && !check.ok));
// A pair with no artifact is neither analyzed nor proven unanalyzable, so both the
// diff-coverage check and the terminal-state check fail. Nothing about staging may fail.
const analysisChecks = new Set(["kernel_diffed_pairs", "kernel_terminal_pairs"]);
assert.ok(undiffedReport.platforms.macos.checks.every((check) => analysisChecks.has(check.key) || check.ok),
  "only the kernel-analysis checks may fail when staging itself is complete");
assert.ok(undiffedReport.platforms.macos.checks.some((check) => check.key === "kernel_terminal_pairs" && !check.ok));
assert.deepEqual(undiffedReport.platforms.macos.undiffed_kernel_pairs.length, 4);
assert.equal(fs.existsSync(path.join(undiffed.markerRoot, ".variant-hunted-complete-macos")), false);

// Opposite edge: a partially diffed lane must not be rounded up to complete, while a
// legitimately absent lane (expected_pairs 0) must not be punished for having no diffs.
const partial = completeCoverage("macos");
partial.kernel_diffed_pairs = 3;
partial.pairs = partial.pairs.map((pair, i) => ({ ...pair, kernel_diffed: i < 3 }));
assert.equal(runGuard(metrics({ macos_coverage: partial }), "partial").status, 2,
  "3/4 diffed pairs is not complete coverage");

const kextOnly = completeCoverage("macos");
kextOnly.kernel_xnu_core_analyzed_pairs = 0;
kextOnly.pairs = kextOnly.pairs.map((pair) => ({ ...pair, kernel_xnu_core_analyzed: false }));
const noXnu = runGuard(metrics({ macos_coverage: kextOnly }), "no-xnu");
assert.equal(noXnu.status, 2, "kext-only artifacts must not satisfy kernel completeness");
assert.ok(JSON.parse(fs.readFileSync(noXnu.reportPath, "utf8")).platforms.macos.checks
  .some((check) => check.key === "kernel_xnu_core_analyzed_pairs" && !check.ok));

// Paired adversarial edge for the guard channel: a lane that is fully XNU-core-analyzed but
// was diffed by a pre-guard differ build (guard-blind) must FAIL completeness, because it is
// blind to the "improved bounds checking" CVE class. The report must name the guard-blind
// pairs so the producer re-diffs them rather than leaving them falsely covered.
const guardBlind = completeCoverage("macos");
guardBlind.kernel_guard_channel_pairs = 0;
guardBlind.pairs = guardBlind.pairs.map((pair) => ({ ...pair, kernel_guard_channel: false }));
const noGuard = runGuard(metrics({ macos_coverage: guardBlind }), "guard-blind");
assert.equal(noGuard.status, 2, "guard-blind artifacts must not satisfy kernel completeness");
const noGuardReport = JSON.parse(fs.readFileSync(noGuard.reportPath, "utf8"));
assert.ok(noGuardReport.platforms.macos.checks
  .some((check) => check.key === "kernel_guard_channel_pairs" && !check.ok),
  "the guard-channel check must fail on a guard-blind lane");
// The xnu-core check still passes (the lane IS analyzed), isolating the failure to guard coverage.
assert.ok(noGuardReport.platforms.macos.checks
  .some((check) => check.key === "kernel_xnu_core_analyzed_pairs" && check.ok),
  "a guard-blind lane is still XNU-core-analyzed; only the guard check may fail");
assert.deepEqual(noGuardReport.platforms.macos.guard_blind_kernel_pairs.length, 4,
  "all four guard-blind pairs must be named for re-diff");

// Paired adversarial edge for the symbolization contract. Measured 2026-09-02: every
// shipped iOS/iPadOS kernelcache is stripped, so the differ compared two empty symbol sets
// and the guard reported `kernel_diffed_pairs 4/4 ok` over artifacts with zero analyzed
// functions. A pair proven unanalyzable is excluded from the analyzable denominator and
// named in the report -- it may not be counted as a diffed pair, and it may not wedge the
// producer into re-running an analysis that can never succeed.
const stripped = completeCoverage("ios");
stripped.kernel_diffed_pairs = 0;
stripped.kernel_symbolized_pairs = 0;
stripped.kernel_xnu_core_analyzed_pairs = 0;
stripped.kernel_guard_channel_pairs = 0;
stripped.kernel_unsymbolized_pairs = 4;
stripped.kernel_analyzable_pairs = 0;
stripped.pairs = stripped.pairs.map((pair) => ({
  ...pair, kernel_diffed: false, kernel_xnu_core_analyzed: false, kernel_unsymbolized: true,
}));
const strippedRun = runGuard(metrics({ ios_coverage: stripped }), "stripped");
assert.equal(strippedRun.status, 0, "pairs proven unanalyzable must reach a terminal state, not fail forever");
const strippedReport = JSON.parse(fs.readFileSync(strippedRun.reportPath, "utf8"));
assert.equal(strippedReport.platforms.ios.ok, true);
assert.equal(strippedReport.platforms.ios.kernel_unsymbolized_pairs, 4, "the report must state the unanalyzable count");
assert.equal(strippedReport.platforms.ios.kernel_analyzable_pairs, 0);
assert.deepEqual(strippedReport.platforms.ios.unsymbolized_kernel_pairs.length, 4, "the unanalyzable pairs must be named");
assert.ok(strippedReport.platforms.ios.checks.some((check) => check.key === "kernel_diffed_pairs" && check.got === 0 && check.want === 0),
  "a stripped lane must report 0 of 0 analyzable, never 4 of 4 diffed");
assert.equal(
  fs.readFileSync(path.join(strippedRun.markerRoot, ".variant-hunted-complete-ios"), "utf8").includes("kernel_diffed_pairs=0"),
  true,
  "the completeness marker must carry the honest diffed count"
);

// Opposite edge: one unsymbolized pair does not excuse the other three. A lane that is
// only partly stripped must still analyze everything it can.
const partlyStripped = completeCoverage("ios");
partlyStripped.kernel_diffed_pairs = 0;
partlyStripped.kernel_symbolized_pairs = 0;
partlyStripped.kernel_xnu_core_analyzed_pairs = 0;
partlyStripped.kernel_guard_channel_pairs = 0;
partlyStripped.kernel_unsymbolized_pairs = 1;
partlyStripped.kernel_analyzable_pairs = 3;
partlyStripped.pairs = partlyStripped.pairs.map((pair, i) => ({
  ...pair, kernel_diffed: false, kernel_xnu_core_analyzed: false, kernel_unsymbolized: i === 0,
}));
const partlyRun = runGuard(metrics({ ios_coverage: partlyStripped }), "partly-stripped");
assert.equal(partlyRun.status, 2, "one unanalyzable pair must not excuse the analyzable ones");
assert.ok(JSON.parse(fs.readFileSync(partlyRun.reportPath, "utf8")).platforms.ios.checks
  .some((check) => check.key === "kernel_diffed_pairs" && check.want === 3 && !check.ok));

// Real iOS/iPadOS lane edge: shipped mobile kernelcaches are stripped, but the symbol-free
// LC_FILESET_ENTRY extent route still attributes changed kexts. Those pairs are analyzable
// and terminal, yet they can never produce symbol-keyed XNU-core or guard channels. The
// guard must accept fileset attribution as completion for the diff metric while honestly
// scoring XNU-core/guard over only the symbolized denominator.
const filesetOnly = completeCoverage("ios");
filesetOnly.kernel_diffed_pairs = 3;
filesetOnly.kernel_symbolized_pairs = 0;
filesetOnly.kernel_xnu_core_analyzed_pairs = 0;
filesetOnly.kernel_guard_channel_pairs = 0;
filesetOnly.kernel_unsymbolized_pairs = 1;
filesetOnly.kernel_analyzable_pairs = 3;
filesetOnly.pairs = filesetOnly.pairs.map((pair, i) => ({
  ...pair,
  kernel_diffed: i !== 0,
  kernel_xnu_core_analyzed: false,
  kernel_guard_channel: false,
  kernel_unsymbolized: i === 0,
}));
const filesetRun = runGuard(metrics({ ios_coverage: filesetOnly }), "fileset-only");
assert.equal(filesetRun.status, 0, "fileset-attributed stripped pairs must reach terminal completeness");
const filesetReport = JSON.parse(fs.readFileSync(filesetRun.reportPath, "utf8"));
assert.equal(filesetReport.platforms.ios.ok, true);
assert.ok(filesetReport.platforms.ios.checks.some((check) => check.key === "kernel_diffed_pairs" && check.got === 3 && check.want === 3 && check.ok));
assert.ok(filesetReport.platforms.ios.checks.some((check) => check.key === "kernel_xnu_core_analyzed_pairs" && check.got === 0 && check.want === 0 && check.ok));
assert.ok(filesetReport.platforms.ios.checks.some((check) => check.key === "kernel_guard_channel_pairs" && check.got === 0 && check.want === 0 && check.ok));

console.log("ok: variant artifact guard enforces latest-five dyld/kernel/diff completeness");
