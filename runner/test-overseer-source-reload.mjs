#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");

const start = source.indexOf("function sourceReloadNeeded(");
const end = source.indexOf("\nfunction currentSourceReloadNeeded", start);
assert.ok(start >= 0 && end > start, "could not locate sourceReloadNeeded() in overseer.mjs");

const sourceReloadNeeded = new Function(`${source.slice(start, end)}\nreturn sourceReloadNeeded;`)();

assert.equal(sourceReloadNeeded(10_000, 10_000), false, "same mtime/process start should not reload");
assert.equal(sourceReloadNeeded(10_500, 10_000), false, "small timestamp skew should not reload");
assert.equal(sourceReloadNeeded(11_001, 10_000), true, "source mtime more than grace after process start should reload");
assert.equal(sourceReloadNeeded(Number.NaN, 10_000), false, "invalid source mtime should not reload");
assert.equal(sourceReloadNeeded(12_000, Number.NaN), false, "invalid process start should not reload");
