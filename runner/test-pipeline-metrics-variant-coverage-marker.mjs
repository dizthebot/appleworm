#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { macosVariantCoverage } from "./pipeline-metrics.mjs";

// Build strings here are real-shaped (<darwinMajor><letter><number>) and ordered
// newest-first, because pair readiness is derived from the build itself: an unparsable or
// inverted adjacency is an inadmissible pair and is excluded from the coverage denominator
// (see variantPairAdmissibility in pipeline-metrics.mjs). Placeholder names like "OLD"/"NEW"
// no longer stand in for builds.

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-pipeline-variant-coverage-marker-"));
process.env.HOME = path.join(root, "home");
const refreshSource = fs.readFileSync(new URL("../scripts/variant-refresh.sh", import.meta.url), "utf8");

assert.match(
  refreshSource,
  /data\/learning\/variant-pair-coverage\/\$PLATFORM/,
  "variant refresh must persist pair completion outside ephemeral work",
);
assert.match(
  refreshSource,
  /cp -f "\$marker" "\$legacy_marker"/,
  "variant refresh must retain the legacy work marker for existing consumers",
);
assert.match(
  refreshSource,
  /\/System\/Library\/Components\/\.\*/,
  "variant refresh must extract standalone System Library Components targets",
);
assert.match(
  refreshSource,
  /\/System\/Library\/Sandbox\/Profiles\/\.\*/,
  "variant refresh must extract system sandbox policy targets",
);
assert.match(
  refreshSource,
  /\/usr\/share\/sandbox\/\.\*/,
  "variant refresh must extract shared sandbox policy targets",
);
assert.match(
  refreshSource,
  /COMPONENT_EXTRACT_PATTERN_ID=/,
  "component extraction marker must change when the extraction pattern changes",
);
assert.match(
  refreshSource,
  /\.components_extracted\.\$COMPONENT_EXTRACT_PATTERN_ID/,
  "component extraction marker must be keyed by the extraction pattern id",
);
assert.match(
  refreshSource,
  /-auto-deadline/,
  "variant refresh must derive its overall pair budget from the resolved image set",
);
assert.match(
  refreshSource,
  /APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS:-5400/,
  "variant refresh must keep an outer wall-clock kill for diff processes that ignore context deadlines",
);
assert.match(
  refreshSource,
  /bounded-command\.sh" --deadline "\$DIFF_OUTER_DEADLINE_SECONDS"/,
  "variant refresh must wrap appleworm-mem diff in the shared descendant-killing deadline wrapper",
);
assert.match(
  refreshSource,
  /variant-materialize/,
  "variant refresh must use the Go materializer instead of hiding dyld extraction inside long diffs",
);
const materializeCallAt = refreshSource.lastIndexOf("run_materialization_sweep");
const retentionCallAt = refreshSource.lastIndexOf("run_variant_retention_after_materialize");
const diffLoopAt = refreshSource.lastIndexOf("run_diff_with_outer_deadline");
assert.ok(
  materializeCallAt >= 0 && retentionCallAt > materializeCallAt && diffLoopAt > retentionCallAt,
  "variant refresh must sweep/materialize inputs and run retention before any expensive diff",
);
assert.doesNotMatch(
  refreshSource,
  /APPLEWORM_VARIANT_DIFF_DEADLINE:-1800s/,
  "variant refresh must not pin broad default-image diffs to the old flat 30m budget",
);

fs.mkdirSync(path.join(root, "data", "intel"), { recursive: true });
fs.writeFileSync(
  path.join(root, "data", "intel", "macos_variant_targets.json"),
  JSON.stringify([
    { version: "test-new", build: "25G76", title: "macOS new" },
    { version: "test-old", build: "25G72", title: "macOS old" },
  ]),
);

const extractedDir = path.join(root, "work", "variant-diff", "new", "25G76__MacOS");
const extractedCache = path.join(extractedDir, "dyld_shared_cache_arm64e");
fs.mkdirSync(extractedDir, { recursive: true });
fs.writeFileSync(extractedCache, "cache-bytes");
assert.equal(
  macosVariantCoverage(root).targets[0].usable,
  false,
  "an extracted cache without producer provenance must not be advertised as usable",
);
fs.writeFileSync(
  `${extractedCache}.appleworm-provenance.json`,
  JSON.stringify({
    build: "25G76",
    cache_sha256: crypto.createHash("sha256").update("cache-bytes").digest("hex"),
  }),
);
assert.equal(
  macosVariantCoverage(root).targets[0].usable,
  true,
  "matching build/hash provenance must keep an extracted cache usable",
);
fs.writeFileSync(
  `${extractedCache}.appleworm-provenance.json`,
  JSON.stringify({ build: "25G72", cache_sha256: "0".repeat(64) }),
);
assert.equal(
  macosVariantCoverage(root).targets[0].usable,
  false,
  "foreign build/hash provenance must not make an extracted cache usable",
);
fs.rmSync(path.join(root, "work"), { recursive: true });

const coverageDir = path.join(root, "work", "variant-diff", "coverage");
fs.mkdirSync(coverageDir, { recursive: true });

fs.writeFileSync(
  path.join(coverageDir, "25G72__25G76.json"),
  JSON.stringify({ platform: "ios", old_build: "25G72", new_build: "25G76" }),
);
assert.equal(macosVariantCoverage(root).cached_pairs, 0, "wrong-platform marker must not credit macOS coverage");

fs.writeFileSync(
  path.join(coverageDir, "25G72__25G76.json"),
  JSON.stringify({ platform: "macos", old_build: "25G70", new_build: "25G76" }),
);
assert.equal(macosVariantCoverage(root).cached_pairs, 0, "wrong old_build marker must not credit the pair");

fs.writeFileSync(
  path.join(coverageDir, "25G72__25G76.json"),
  JSON.stringify({ platform: "macos", old_build: "25G72", new_build: "25G76" }),
);
let staleCoverage = macosVariantCoverage(root);
assert.equal(staleCoverage.cached_pairs, 0, "exact marker without current inputs must not credit ready cached coverage");
assert.equal(staleCoverage.stale_cached_pairs, 1, "exact marker without current inputs must stay visible as stale cache");
assert.equal(staleCoverage.pairs[0].cache_artifact, true, "pair still reports the existing cache artifact");
assert.equal(staleCoverage.pairs[0].stale_cached, true, "pair marks cache artifact stale when inputs are missing");

fs.rmSync(path.join(root, "work"), { recursive: true });
const durableCoverageDir = path.join(root, "data", "learning", "variant-pair-coverage", "macos");
fs.mkdirSync(durableCoverageDir, { recursive: true });
fs.writeFileSync(
  path.join(durableCoverageDir, "25G72__25G76.json"),
  JSON.stringify({ platform: "ios", old_build: "25G72", new_build: "25G76" }),
);
assert.equal(macosVariantCoverage(root).cached_pairs, 0, "wrong-platform durable marker must not credit macOS coverage");

fs.writeFileSync(
  path.join(durableCoverageDir, "25G72__25G76.json"),
  JSON.stringify({ platform: "macos", old_build: "25G72", new_build: "25G76" }),
);
assert.equal(
  macosVariantCoverage(root).cached_pairs,
  0,
  "durable exact marker without current inputs must not credit ready cached coverage",
);
staleCoverage = macosVariantCoverage(root);
assert.equal(staleCoverage.stale_cached_pairs, 1, "durable exact marker remains visible as stale cache");

console.log("ok: pipeline metrics credits exact legacy and durable variant coverage markers only");
