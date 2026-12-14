#!/usr/bin/env node
// Unit test for the single bounded log tail reader (runner/log-tail.mjs).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { readLogTailLines, readLogTailText, logTailMaxBytes } from "./log-tail.mjs";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "log-tail-"));
const f = (name, content) => { const p = path.join(dir, name); fs.writeFileSync(p, content); return p; };

// file smaller than the cap: whole file, nothing dropped
let p = f("small.log", "alpha\nbeta\ngamma\n");
assert.deepEqual(readLogTailLines(p, { maxBytes: 1024 }), ["alpha", "beta", "gamma"]);
assert.equal(readLogTailText(p, { maxBytes: 1024 }), "alpha\nbeta\ngamma\n");

// missing file: empty, never throws
assert.deepEqual(readLogTailLines(path.join(dir, "nope.log"), { maxBytes: 1024 }), []);
assert.equal(readLogTailText(path.join(dir, "nope.log"), { maxBytes: 1024 }), "");

// CRLF: carriage returns are trimmed like the legacy lines() helper
p = f("crlf.log", "one\r\ntwo\r\n\r\nthree\r\n");
assert.deepEqual(readLogTailLines(p, { maxBytes: 1024 }), ["one", "two", "three"]);

// larger than the cap: the partial first line is dropped, whole lines kept
const rows = Array.from({ length: 200 }, (_, i) => `row-${String(i).padStart(4, "0")}-payload`);
p = f("big.log", rows.join("\n") + "\n");
const got = readLogTailLines(p, { maxBytes: 300 });
assert.ok(got.length > 5 && got.length < 200, `bounded tail, got ${got.length}`);
assert.equal(got.at(-1), rows.at(-1));
assert.deepEqual(got, rows.slice(-got.length), "contiguous suffix of whole lines");
assert.ok(rows.includes(got[0]), "first returned line is a whole line, not a partial");
assert.ok(Buffer.byteLength(got.join("\n")) <= 300);

// window that starts exactly on a line boundary keeps that line
const exact = "aaaa\nbbbb\ncccc\n"; // 15 bytes; last 10 bytes = "bbbb\ncccc\n"
p = f("exact.log", exact);
assert.deepEqual(readLogTailLines(p, { maxBytes: 10 }), ["bbbb", "cccc"]);
// window that starts mid-line drops it
assert.deepEqual(readLogTailLines(p, { maxBytes: 11 }), ["bbbb", "cccc"]);
assert.deepEqual(readLogTailLines(p, { maxBytes: 12 }), ["bbbb", "cccc"]);

// multibyte characters split by the window never produce replacement chars in kept lines
p = f("utf8.log", "éééé\nok-line\n");
assert.deepEqual(readLogTailLines(p, { maxBytes: 12 }), ["ok-line"]);

// expansion: grows toward the cap only while `until` is unsatisfied
const marker = "[marker] needle";
const filler = "x".repeat(99) + "\n";
p = f("expand.log", marker + "\n" + filler.repeat(500)); // marker ~50 KB from the end
const hit = readLogTailLines(p, { maxBytes: 1 << 20, startBytes: 1024, until: (ls) => ls.includes(marker) });
assert.ok(hit.includes(marker), "expanded far enough to find the marker");
const capped = readLogTailLines(p, { maxBytes: 4096, startBytes: 1024, until: (ls) => ls.includes(marker) });
assert.ok(!capped.includes(marker), "expansion never exceeds the cap");
// without `until` a single bounded read is done and the marker is not reached
assert.ok(!readLogTailLines(p, { maxBytes: 1 << 20, startBytes: 1024 }).includes(marker));

// env override of the cap, default 64 MiB
assert.equal(logTailMaxBytes({}), 64 * 1024 * 1024);
assert.equal(logTailMaxBytes({ APPLEWORM_LOG_TAIL_MAX_BYTES: "4096" }), 4096);
assert.equal(logTailMaxBytes({ APPLEWORM_LOG_TAIL_MAX_BYTES: "junk" }), 64 * 1024 * 1024);

fs.rmSync(dir, { recursive: true, force: true });
console.log("ok test-log-tail");
