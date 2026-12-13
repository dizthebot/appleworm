#!/usr/bin/env node
// A provider whose last 10 real hunter calls all failed must not read `ok` in the digest just because
// the (different-env) CLI probe says so. Bounded tail read, fixture events only.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");
const start = source.indexOf("function hunterProviderFailures(");
const end = source.indexOf("function lastDigest(", start);
assert.ok(start >= 0 && end > start, "could not locate provider failure helpers");

const context = { fs, path, Buffer, ROOT: "/nonexistent" };
vm.createContext(context);
vm.runInContext(`${source.slice(start, end)}
globalThis.hunterProviderFailures = hunterProviderFailures;
globalThis.applyProviderFailures = applyProviderFailures;`, context);

const NOW = 1_800_000_000;
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "digest-prov-"));
function write(rows, junkHead = "") {
  const file = path.join(dir, "hunt_events.jsonl");
  fs.writeFileSync(file, junkHead + rows.map((r) => JSON.stringify({
    type: "provider_call/completed",
    unix: r.unix,
    payload: { role: r.role || "hunter", provider: r.provider || "claude", status: r.status, failure_class: r.cls, exit_code: r.code },
  })).join("\n") + "\n");
  return file;
}
const fail = (i, extra = {}) => ({ unix: NOW - 60 * i, status: "error", cls: "child-exit", code: 127, ...extra });

// 12 failures -> failing(child-exit/127)
let file = write(Array.from({ length: 12 }, (_, i) => fail(12 - i)));
let res = context.hunterProviderFailures({ file, nowUnix: NOW });
assert.deepEqual({ ...res }, { claude: "child-exit/127" });
assert.equal(context.applyProviderFailures("providers=claude:ok/venice:off/k3:ok", res), "providers=claude:failing(child-exit/127)/venice:off/k3:ok");

// one ok call inside the last 10 -> not failing
file = write([...Array.from({ length: 9 }, (_, i) => fail(20 - i)), { unix: NOW - 30, status: "ok" }]);
assert.deepEqual({ ...context.hunterProviderFailures({ file, nowUnix: NOW }) }, {});

// fewer than 10 calls -> not judged
file = write(Array.from({ length: 9 }, (_, i) => fail(9 - i)));
assert.deepEqual({ ...context.hunterProviderFailures({ file, nowUnix: NOW }) }, {});

// stale (newest failure older than 6h) -> not judged
file = write(Array.from({ length: 10 }, (_, i) => fail(1, { unix: NOW - 7 * 3600 - i })));
assert.deepEqual({ ...context.hunterProviderFailures({ file, nowUnix: NOW }) }, {});

// non-hunter roles ignored; missing file -> {}
file = write(Array.from({ length: 12 }, (_, i) => fail(i + 1, { role: "reviewer" })));
assert.deepEqual({ ...context.hunterProviderFailures({ file, nowUnix: NOW }) }, {});
assert.deepEqual({ ...context.hunterProviderFailures({ file: path.join(dir, "missing.jsonl"), nowUnix: NOW }) }, {});

// bounded tail: a tiny tailBytes drops the partial first line and still parses the rest
file = write(Array.from({ length: 12 }, (_, i) => fail(12 - i)), "x".repeat(5000) + "\n");
res = context.hunterProviderFailures({ file, nowUnix: NOW, tailBytes: 4000 });
assert.deepEqual({ ...res }, { claude: "child-exit/127" });

console.log("status-digest provider failing: PASS");
