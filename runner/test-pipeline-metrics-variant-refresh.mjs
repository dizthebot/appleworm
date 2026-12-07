#!/usr/bin/env node
import assert from "node:assert/strict";
import { summarizeVariantRefreshLine, variantWorkerProcessLine } from "./pipeline-metrics.mjs";

assert.equal(variantWorkerProcessLine("93998 ipsw download ipsw --device iPhone17,1 --version 26.4.1"), true);
assert.equal(variantWorkerProcessLine("812 /bin/bash /repo/scripts/variant-refresh.sh --platform ios"), true);
assert.equal(variantWorkerProcessLine("12786 /usr/bin/claude -p prompt mentions ipsw download and variant-refresh"), false);

const staleMLXFailure = "[2026-07-11T19:48:51] ERROR: MLX restart still failed after variant-refresh; status=down.";

assert.equal(
  summarizeVariantRefreshLine(staleMLXFailure, "down model=unknown"),
  staleMLXFailure,
);

const recovered = summarizeVariantRefreshLine(
  staleMLXFailure,
  "up model=mlx-community/Qwen3-14B-4bit profile=fast port=8899 paused=0",
);
assert.match(recovered, /^MLX recovered after variant-refresh; up model=Qwen3-14B-4bit/);
assert.doesNotMatch(recovered, /ERROR: MLX restart still failed/);

const otherError = "[2026-07-11T19:50:00] ERROR: variant diff cache missing target image.";
assert.equal(summarizeVariantRefreshLine(otherError, "up model=local"), otherError);
