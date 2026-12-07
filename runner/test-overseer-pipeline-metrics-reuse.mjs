#!/usr/bin/env node

import assert from "node:assert/strict";
import fs from "node:fs";

const source = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");
const start = source.indexOf("let earlyPipelineMetrics = collectPipelineMetrics");
const end = source.indexOf("const packageZipRepair", start);

assert.ok(start >= 0 && end > start, "overseer pipeline collection block must remain discoverable");
const block = source.slice(start, end);
assert.match(
  block,
  /let pipelineMetrics = earlyPipelineMetrics;/,
  "overseer must reuse the already-collected early pipeline snapshot when no mutation occurred",
);
assert.doesNotMatch(
  block,
  /let pipelineMetrics = collectPipelineMetrics\(/,
  "overseer must not unconditionally run a second full pipeline collection",
);
assert.match(
  block,
  /if \(packageQuarantineMetaBackfill\.changed\) \{\s*pipelineMetrics = collectPipelineMetrics\(/,
  "package metadata mutations must still trigger a fresh pipeline collection",
);

console.log("overseer pipeline metrics reuse test passed");
