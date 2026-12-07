#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { macosVariantCoverage } from "./pipeline-metrics.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-pipeline-dyld-completeness-"));
fs.mkdirSync(path.join(root, "data", "intel"), { recursive: true });
fs.writeFileSync(
  path.join(root, "data", "intel", "macos_variant_targets.json"),
  JSON.stringify([
    { version: "test-new", build: "25G76", title: "macOS incomplete" },
    { version: "test-old", build: "25G72", title: "macOS complete" },
  ]),
);

function writeSplitCache(build, suffixes) {
  const dir = path.join(root, "work", "variant-diff", "new", `${build}__MacOS`);
  const cache = path.join(dir, "dyld_shared_cache_arm64e");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(cache, "header");
  for (const suffix of suffixes) {
    fs.writeFileSync(path.join(dir, `dyld_shared_cache_arm64e${suffix}`), "subcache");
  }
  fs.writeFileSync(
    `${cache}.appleworm-provenance.json`,
    JSON.stringify({
      build,
      cache_sha256: crypto.createHash("sha256").update("header").digest("hex"),
    }),
  );
}

writeSplitCache("25G76", [".07.dyldreadonly", ".10.dylddata", ".11", ".atlas", ".map"]);
writeSplitCache("25G72", [".01", ".02.dylddata", ".07.dyldreadonly", ".map"]);

const coverage = macosVariantCoverage(root);
const incomplete = coverage.targets.find((target) => target.build === "25G76");
const complete = coverage.targets.find((target) => target.build === "25G72");

assert.equal(incomplete.usable, false, "split cache missing .01 must not count as usable");
assert.equal(incomplete.input_source, "missing", "incomplete extracted cache must fall through");
assert.equal(complete.usable, true, "split cache containing .01 must remain usable");
assert.equal(complete.input_source, "extracted-cache");
assert.equal(coverage.usable_inputs, 1);
assert.equal(coverage.ready_pairs, 0, "pair with one incomplete extracted cache must not be ready");

console.log("ok: pipeline metrics rejects incomplete split dyld caches and keeps complete caches");
