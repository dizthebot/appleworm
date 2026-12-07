#!/usr/bin/env node
import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { isDirectEntrypoint } from "./pipeline-metrics.mjs";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const script = path.join(root, "runner", "pipeline-metrics.mjs");
const scriptURL = pathToFileURL(script).href;

assert.equal(isDirectEntrypoint(scriptURL, "runner/pipeline-metrics.mjs", root), true, "relative CLI path must be recognized");
assert.equal(isDirectEntrypoint(scriptURL, script, root), true, "absolute CLI path must be recognized");
assert.equal(isDirectEntrypoint(scriptURL, "runner/status-digest.mjs", root), false, "module import from a neighboring entrypoint must stay side-effect free");
assert.equal(isDirectEntrypoint(scriptURL, "", root), false, "missing argv[1] must not execute the CLI");

console.log("pipeline-metrics relative CLI regression: PASS");
