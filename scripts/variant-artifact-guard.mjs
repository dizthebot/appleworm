#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

function usage() {
  return [
    "usage: node scripts/variant-artifact-guard.mjs --metrics PATH [--report PATH] [--marker-root DIR] [--overall-marker PATH]",
    "",
    "Checks latest-five variant dyld/kernel/diff artifact completeness for macOS, iOS, and iPadOS.",
  ].join("\n");
}

function argValue(args, name, fallback = "") {
  const idx = args.indexOf(name);
  if (idx === -1) return fallback;
  return args[idx + 1] || fallback;
}

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function readMetrics(metricsPath) {
  if (!metricsPath || metricsPath === "-") {
    return JSON.parse(fs.readFileSync(0, "utf8"));
  }
  return JSON.parse(fs.readFileSync(metricsPath, "utf8"));
}

function coverageNumber(coverage, key) {
  const n = Number(coverage?.[key] || 0);
  return Number.isFinite(n) ? n : 0;
}

function failedChecks(checks) {
  return checks.filter((check) => !check.ok);
}

function platformGuard(metrics, platform, minTargets) {
  const coverage = metrics?.variants?.[`${platform}_coverage`] || {};
  const targetCount = coverageNumber(coverage, "target_count");
  const expectedPairs = coverageNumber(coverage, "expected_pairs");
  const pairFloor = Math.max(0, Math.min(targetCount, minTargets) - 1);
  // Pairs whose kernelcaches ship stripped carry no symbols on either side, so the differ
  // can never analyze them and re-running it forever would only wedge the producer. They
  // are excluded from the diff/XNU-core denominator and reported by name instead, so the
  // JSON states "0 of 0 analyzable, 4 unsymbolized" rather than the previous "4/4 ok" over
  // artifacts containing zero analyzed functions.
  const unsymbolizedPairs = coverageNumber(coverage, "kernel_unsymbolized_pairs");
  const analyzablePairs = Math.max(0, expectedPairs - unsymbolizedPairs);
  // XNU-core call-sequence and guard-channel analysis are symbol-keyed: the LC_FILESET_ENTRY
  // fileset-extent fallback can attribute changed kexts without symbols, but it cannot name
  // anchor regions or disassemble guard sequences. Their honest denominator is the count of
  // pairs that actually carried symbols on both sides, not the broader analyzable pool.
  const symbolizedPairs = coverageNumber(coverage, "kernel_symbolized_pairs");
  const checks = [
    { key: "target_count", got: targetCount, want: minTargets, ok: targetCount >= minTargets },
    { key: "expected_pairs", got: expectedPairs, want: pairFloor, ok: expectedPairs >= pairFloor },
    { key: "usable_inputs", got: coverageNumber(coverage, "usable_inputs"), want: targetCount, ok: coverageNumber(coverage, "usable_inputs") >= targetCount && targetCount >= minTargets },
    { key: "ready_pairs", got: coverageNumber(coverage, "ready_pairs"), want: expectedPairs, ok: coverageNumber(coverage, "ready_pairs") >= expectedPairs && expectedPairs >= pairFloor },
    { key: "cached_pairs", got: coverageNumber(coverage, "cached_pairs"), want: expectedPairs, ok: coverageNumber(coverage, "cached_pairs") >= expectedPairs && expectedPairs >= pairFloor },
    { key: "kernel_inputs", got: coverageNumber(coverage, "kernel_inputs"), want: targetCount, ok: coverageNumber(coverage, "kernel_inputs") >= targetCount && targetCount >= minTargets },
    { key: "kernel_ready_pairs", got: coverageNumber(coverage, "kernel_ready_pairs"), want: expectedPairs, ok: coverageNumber(coverage, "kernel_ready_pairs") >= expectedPairs && expectedPairs >= pairFloor },
    // Staged-but-never-analysed kernelcaches previously passed this guard: `kernel_ready_pairs`
    // only proves both caches exist on disk. Completeness requires a differ artifact per pair.
    { key: "kernel_diffed_pairs", got: coverageNumber(coverage, "kernel_diffed_pairs"), want: analyzablePairs, ok: coverageNumber(coverage, "kernel_diffed_pairs") >= analyzablePairs && expectedPairs >= pairFloor },
    { key: "kernel_xnu_core_analyzed_pairs", got: coverageNumber(coverage, "kernel_xnu_core_analyzed_pairs"), want: symbolizedPairs, ok: coverageNumber(coverage, "kernel_xnu_core_analyzed_pairs") >= symbolizedPairs && expectedPairs >= pairFloor },
    // The guard channel is the only detector for the "improved bounds checking" fix class
    // (the most common Apple kernel CVE wording). A pair last diffed by a pre-guard differ is
    // XNU-core-analyzed but guard-blind, so it would silently pass the check above while being
    // blind to that whole CVE class. Requiring guard coverage over the symbolized denominator
    // forces a re-diff of any guard-blind pair before the platform counts as complete.
    { key: "kernel_guard_channel_pairs", got: coverageNumber(coverage, "kernel_guard_channel_pairs"), want: symbolizedPairs, ok: coverageNumber(coverage, "kernel_guard_channel_pairs") >= symbolizedPairs && expectedPairs >= pairFloor },
    // Every pair must reach a terminal state: analyzed, or probed and proven unanalyzable.
    // A pair that is neither (no artifact, or an artifact predating the symbolization
    // trailer) leaves the platform incomplete.
    { key: "kernel_terminal_pairs", got: coverageNumber(coverage, "kernel_diffed_pairs") + unsymbolizedPairs, want: expectedPairs, ok: coverageNumber(coverage, "kernel_diffed_pairs") + unsymbolizedPairs >= expectedPairs && expectedPairs >= pairFloor },
  ];
  const targets = Array.isArray(coverage.targets) ? coverage.targets : [];
  const pairs = Array.isArray(coverage.pairs) ? coverage.pairs : [];
  return {
    platform,
    ok: failedChecks(checks).length === 0,
    checks,
    kernel_analyzable_pairs: analyzablePairs,
    kernel_unsymbolized_pairs: unsymbolizedPairs,
    missing_inputs: targets
      .filter((target) => !target?.usable)
      .map((target) => `${target.version || "?"}(${target.build || "?"})`),
    missing_kernel_inputs: targets
      .filter((target) => !target?.kernel_arch_valid)
      .map((target) => `${target.version || "?"}(${target.build || "?"}):${target.kernel_reason || "missing"}`),
    uncached_pairs: pairs
      .filter((pair) => !pair?.cached)
      .map((pair) => `${pair.old_build || "?"}__${pair.new_build || "?"}`),
    undiffed_kernel_pairs: pairs
      .filter((pair) => !pair?.kernel_diffed)
      .map((pair) => `${pair.old_build || "?"}__${pair.new_build || "?"}`),
    xnu_core_unanalyzed_pairs: pairs
      .filter((pair) => !pair?.kernel_xnu_core_analyzed)
      .map((pair) => `${pair.old_build || "?"}__${pair.new_build || "?"}`),
    // Pairs that were XNU-core-analyzed but carry no GUARD channel: diffed by a pre-guard
    // differ build and blind to the bounds-check CVE class until re-diffed.
    guard_blind_kernel_pairs: pairs
      .filter((pair) => pair?.kernel_xnu_core_analyzed && !pair?.kernel_guard_channel)
      .map((pair) => `${pair.old_build || "?"}__${pair.new_build || "?"}`),
    unsymbolized_kernel_pairs: pairs
      .filter((pair) => pair?.kernel_unsymbolized)
      .map((pair) => `${pair.old_build || "?"}__${pair.new_build || "?"}`),
  };
}

function writeMarker(markerPath, platform, result, generatedAt, reportPath) {
  fs.mkdirSync(path.dirname(markerPath), { recursive: true });
  const checks = Object.fromEntries(result.checks.map((check) => [check.key, check.got]));
  fs.writeFileSync(markerPath, [
    "complete=true",
    `generated_at=${generatedAt}`,
    `platform=${platform}`,
    `target_count=${checks.target_count || 0}`,
    `expected_pairs=${checks.expected_pairs || 0}`,
    `kernel_diffed_pairs=${checks.kernel_diffed_pairs || 0}`,
    `kernel_unsymbolized_pairs=${result.kernel_unsymbolized_pairs || 0}`,
    reportPath ? `guard_report=${reportPath}` : "",
    "",
  ].filter(Boolean).join("\n"));
}

function removeMarker(markerPath) {
  try {
    fs.unlinkSync(markerPath);
  } catch (e) {
    if (e?.code !== "ENOENT") throw e;
  }
}

const args = process.argv.slice(2);
if (args.includes("-h") || args.includes("--help")) {
  console.log(usage());
  process.exit(0);
}

const metricsPath = argValue(args, "--metrics");
if (!metricsPath) {
  console.error(usage());
  process.exit(64);
}

const platforms = (argValue(args, "--platforms", "macos,ios,ipados") || "")
  .split(",")
  .map((platform) => platform.trim().toLowerCase())
  .filter(Boolean);
const minTargets = positiveInt(argValue(args, "--min-targets", process.env.APPLEWORM_VARIANT_GUARD_MIN_TARGETS || "5"), 5);
const reportPath = argValue(args, "--report");
const markerRoot = argValue(args, "--marker-root");
const overallMarker = argValue(args, "--overall-marker");
const metrics = readMetrics(metricsPath);
const generatedAt = new Date().toISOString();
const report = {
  generated_at: generatedAt,
  min_targets: minTargets,
  ok: false,
  platforms: Object.fromEntries(platforms.map((platform) => [platform, platformGuard(metrics, platform, minTargets)])),
};
report.ok = Object.values(report.platforms).every((result) => result.ok);

if (reportPath) {
  fs.mkdirSync(path.dirname(reportPath), { recursive: true });
  fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
}

if (markerRoot) {
  for (const [platform, result] of Object.entries(report.platforms)) {
    const marker = path.join(markerRoot, `.variant-hunted-complete-${platform}`);
    if (result.ok) writeMarker(marker, platform, result, generatedAt, reportPath ? path.relative(process.cwd(), reportPath) : "");
    else removeMarker(marker);
  }
}

if (overallMarker) {
  if (report.ok) {
    fs.mkdirSync(path.dirname(overallMarker), { recursive: true });
    fs.writeFileSync(overallMarker, [
      "complete=true",
      `generated_at=${generatedAt}`,
      `platforms=${platforms.join(" ")}`,
      reportPath ? `guard_report=${path.relative(process.cwd(), reportPath)}` : "",
      "",
    ].filter(Boolean).join("\n"));
  } else {
    removeMarker(overallMarker);
  }
}

console.log(JSON.stringify(report));
process.exit(report.ok ? 0 : 2);
