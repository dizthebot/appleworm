#!/usr/bin/env node
// Adjacency in data/intel/<platform>_variant_targets.json is append order, not build order.
// These tests pin the derived rule: readiness is scored over pairs that are actually
// diffable, an inverted row is a loud manifest defect, a train boundary is quiet, and a
// genuinely missing input on a VALID pair still reads as missing coverage.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { macosVariantCoverage, pipelineAlerts } from "./pipeline-metrics.mjs";


// Minimal metrics envelope so the alert list under test is the variant-coverage block only.
function alertsFor(coverage) {
  return pipelineAlerts({
    hunter: {},
    local_disabled: false,
    variants: {
      statuses: {},
      products: {},
      evidence: { missing_count: 0, missing: [] },
      macos_coverage: coverage,
      ios_coverage: { pairs: [] },
      ipados_coverage: { pairs: [] },
      running: [],
      last_refresh_unix: Math.floor(Date.now() / 1000),
      unmapped_actionability: {},
      needs_diff_actionability: {},
      needs_diff_leads: [],
      diffed_leads: [],
      terminal_sibling_drift: [],
      top: [],
    },
    yield_queue: [],
    queue_metrics: { by_kind: {}, package_blocker_reasons: {}, expected_artifacts: [] },
    queue_consistency: {},
    submissions: { package_blockers: [] },
    escalations: [],
    capability_gates: {},
    feedback: {},
    mlx: {},
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    conversion: { window: 0, positive_rate: 0 },
  });
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-variant-pair-admissibility-"));
fs.mkdirSync(path.join(tmp, "data", "intel"), { recursive: true });

function writeDyldCache(build) {
  const dir = path.join(tmp, "work", "variant-diff", "old", `${build}__MacOS`);
  fs.mkdirSync(dir, { recursive: true });
  // variantInput's staged fast-path checks the cache looks complete: header + subcaches.
  const header = Buffer.alloc(0x200);
  header.write("dyld_v1  arm64e\0", 0, "utf8");
  const cachePath = path.join(dir, "dyld_shared_cache_arm64e");
  fs.writeFileSync(cachePath, header);
  for (let i = 1; i <= 15; i++) {
    fs.writeFileSync(path.join(dir, `dyld_shared_cache_arm64e.${String(i).padStart(2, "0")}`), header);
  }
  fs.writeFileSync(path.join(dir, "dyld_shared_cache_arm64e.symbols"), header);
  // Provenance-admission sidecar (dyldCacheProvenanceMatches, commit 0a44d58a): the real staging
  // path (scripts/dyld-cache-lib.sh) writes <cache>.appleworm-provenance.json with the build and the
  // cache's actual sha256, and variantInput now refuses any cache without a matching one. Stage it
  // so the fixture exercises the real admission path instead of a pre-provenance cache shape.
  const cacheSha256 = crypto.createHash("sha256").update(fs.readFileSync(cachePath)).digest("hex");
  fs.writeFileSync(`${cachePath}.appleworm-provenance.json`, JSON.stringify({ build, cache_sha256: cacheSha256, source: "test-fixture" }));
}

function setTargets(rows) {
  fs.writeFileSync(path.join(tmp, "data", "intel", "macos_variant_targets.json"), JSON.stringify(rows));
}

for (const build of ["26A5425a", "26A5421a", "26A5416b", "26A5388g", "25G83"]) writeDyldCache(build);
fs.rmSync(path.join(tmp, "work", "variant-diff", "old", "25G83__MacOS"), { recursive: true, force: true });

// --- RED: the live 2026-09-05 manifest shape. A Tahoe row appended above the 27.0 betas
// mints old=26A5425a -> new=25G83: inverted AND cross-train.
setTargets([
  { version: "26.6.2", build: "25G83", title: "macOS 26.6.2" },
  { version: "27.0", build: "26A5425a", title: "macOS 27.0" },
  { version: "27.0", build: "26A5421a", title: "macOS 27.0" },
  { version: "27.0", build: "26A5416b", title: "macOS 27.0" },
  { version: "27.0", build: "26A5388g", title: "macOS 27.0" },
]);

const inverted = macosVariantCoverage(tmp);
assert.equal(inverted.target_count, 5, "the presentation window is still the latest five rows");
assert.equal(
  inverted.expected_pairs,
  3,
  "an inverted adjacency is not missing coverage and must not sit in the readiness denominator"
);
assert.equal(inverted.ready_pairs, 3, "the three same-train pairs are ready");
assert.ok(
  !inverted.pairs.some((p) => p.new_build === "25G83"),
  "the inverted pair must not be rendered as a diffable pair"
);
assert.equal(inverted.inadmissible_pairs.length, 1);
assert.equal(inverted.inadmissible_pairs[0].pair_reason, "inverted-order");
assert.equal(inverted.inadmissible_pairs[0].pair_defect, true);
assert.equal(inverted.inadmissible_pair_defects, 1);

const invertedAlerts = alertsFor(inverted);
assert.ok(
  invertedAlerts.some((a) => /variant manifest pair order defect 1/.test(a) && /inverted-order/.test(a)),
  "an inverted manifest row must raise its own defect alert naming the cause"
);
assert.ok(
  !invertedAlerts.some((a) => /last-five ready pairs/.test(a)),
  "readiness must not be reported red because of a pair that must never be diffed"
);

// --- GREEN / opposite edge 1: the same builds sorted newest-first. The train boundary at
// the bottom of the window is normal and must stay QUIET, not trade one standing alert for
// another.
setTargets([
  { version: "27.0", build: "26A5425a", title: "macOS 27.0" },
  { version: "27.0", build: "26A5421a", title: "macOS 27.0" },
  { version: "27.0", build: "26A5416b", title: "macOS 27.0" },
  { version: "27.0", build: "26A5388g", title: "macOS 27.0" },
  { version: "26.6.2", build: "25G83", title: "macOS 26.6.2" },
]);

const sorted = macosVariantCoverage(tmp);
assert.equal(sorted.expected_pairs, 3, "the cross-train boundary pair is excluded from the denominator");
assert.equal(sorted.ready_pairs, 3);
assert.equal(sorted.actionable_target_count, 4, "only targets participating in an admissible pair need staging");
assert.equal(sorted.actionable_usable_inputs, 4);
assert.equal(sorted.inadmissible_pairs.length, 1);
assert.equal(sorted.inadmissible_pairs[0].pair_reason, "cross-train");
assert.equal(sorted.inadmissible_pairs[0].pair_defect, false, "a train boundary is not a manifest bug");
assert.equal(sorted.inadmissible_pair_defects, 0);

const sortedAlerts = alertsFor(sorted);
assert.ok(
  !sortedAlerts.some((a) => /variant manifest pair order defect/.test(a)),
  "a normal train boundary must not raise a standing manifest-defect alert"
);
assert.ok(
  !sortedAlerts.some((a) => /macOS last-five inputs staged/.test(a)),
  "an unstaged target used only by a cross-train adjacency must not raise a staging alert"
);

// --- MUST-STILL-FAIL: a real gap on an ADMISSIBLE pair still reads as missing coverage.
// Without this the exclusion could be made green by simply dropping every pair.
setTargets([
  { version: "27.0", build: "26A5425a", title: "macOS 27.0" },
  { version: "27.0", build: "26A5421a", title: "macOS 27.0" },
  { version: "27.0", build: "26A5416b", title: "macOS 27.0" },
  { version: "27.0", build: "26A5399z", title: "macOS 27.0 unstaged" },
  { version: "27.0", build: "26A5388g", title: "macOS 27.0" },
]);

const gap = macosVariantCoverage(tmp);
assert.equal(gap.expected_pairs, 4, "all four adjacencies are same-train and correctly ordered");
assert.equal(gap.ready_pairs, 2, "the two pairs touching the unstaged build are genuinely not ready");
assert.equal(gap.actionable_target_count, 5);
assert.equal(gap.actionable_usable_inputs, 4);
assert.equal(gap.inadmissible_pairs.length, 0);

const gapAlerts = alertsFor(gap);
assert.ok(
  gapAlerts.some((a) => /last-five ready pairs 2\/4/.test(a)),
  "a real staging gap on a diffable pair must still alert"
);
assert.ok(
  gapAlerts.some((a) => /last-five inputs staged 4\/5/.test(a)),
  "a real missing input participating in an admissible pair must still raise the staging alert"
);

// --- MUST-STILL-FAIL 2: an unparsable build is a defect, never silently admissible.
setTargets([
  { version: "27.0", build: "not-a-build", title: "macOS bogus" },
  { version: "27.0", build: "26A5425a", title: "macOS 27.0" },
]);
const bogus = macosVariantCoverage(tmp);
assert.equal(bogus.expected_pairs, 0);
assert.equal(bogus.inadmissible_pairs[0].pair_reason, "unparsed-build");
assert.equal(bogus.inadmissible_pairs[0].pair_defect, true);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("variant pair admissibility: ok");
