#!/usr/bin/env node
// The work order must tell the hunter to record typed requires/grants/grant-rung on observe, with the
// valid values DERIVED from the Go binary's `observe -h` output (never hand-typed in JS).
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseObserveTypedEnums, loadObserveTypedEnums, typedPositionContract } from "./lib/typed-positions.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const usage = `Usage of observe:
  -grant-rung string
    	primitive rung the grant is proven at: rung-aa|rung-bb
  -grants string
    	typed position this lead's primitive grants once exploited: pos-one|pos-two|pos-three
  -requires string
    	typed attacker position this lead must be triggered from: pos-one|pos-two|pos-three
  -root-cause-location string
    	where: a|b
`;
const e = parseObserveTypedEnums(usage);
assert.deepEqual(e.requires, ["pos-one", "pos-two", "pos-three"]);
assert.deepEqual(e.grants, ["pos-one", "pos-two", "pos-three"]);
assert.deepEqual(e.grantRung, ["rung-aa", "rung-bb"]);

let calls = 0;
const stub = () => { calls++; return usage; };
const loaded = loadObserveTypedEnums("/stub/bin", { exec: stub, now: () => 1000 });
loadObserveTypedEnums("/stub/bin", { exec: stub, now: () => 2000 });
assert.equal(calls, 1, "enum lookup is cached");
assert.deepEqual(loaded, e);

const text = typedPositionContract(loaded);
for (const needle of ["-requires", "-grants", "-grant-rung", "-primitive", "-boundary", "pos-one|pos-two|pos-three", "rung-aa|rung-bb"]) {
  assert.ok(text.includes(needle), `contract mentions ${needle}`);
}
// binary failure -> still instructs, pointing at `observe -h` instead of inventing values
const failed = loadObserveTypedEnums("/stub/bin2", { exec: () => { throw new Error("boom"); }, now: () => 1 });
const fallback = typedPositionContract(failed);
assert.match(fallback, /observe -h/);
assert.match(fallback, /-requires/);

const lib = fs.readFileSync(path.join(here, "lib", "typed-positions.mjs"), "utf8");
for (const hand of ["app-sandbox", "uid501", "root-sip", "register-control", "pc-control"]) assert.ok(!lib.includes(hand), `no hand-typed value ${hand}`);
const src = fs.readFileSync(path.join(here, "hunt-orchestrator.mjs"), "utf8");
assert.match(src, /from "\.\/lib\/typed-positions\.mjs"/);
assert.ok((src.match(/\$\{typedPositionContract\(/g) || []).length >= 2, "both escalation and breadth work orders carry the contract");
console.log("test-hunt-typed-positions: ok");
