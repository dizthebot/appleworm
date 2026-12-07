// Run: node runner/win-class-weight.test.mjs
import assert from "node:assert";
import { weightReps, payoutWeightedSpread } from "./win-class-weight.mjs";

assert.strictEqual(weightReps(1.6), 2);
assert.strictEqual(weightReps(1.0), 1);
assert.strictEqual(weightReps(0.5), 1);
assert.strictEqual(weightReps(0.0), 1);
assert.strictEqual(weightReps(99), 3);
assert.strictEqual(weightReps(undefined), 1);
assert.strictEqual(weightReps(NaN), 1);

const classes = ["tcc/sandbox-data", "sandbox-escape", "integer-overflow"];
const factors = { "tcc/sandbox-data": 1.6, "sandbox-escape": 1.55, "integer-overflow": 0.6 };
assert.deepStrictEqual(payoutWeightedSpread(classes, factors), [
  "tcc/sandbox-data", "tcc/sandbox-data", "sandbox-escape", "sandbox-escape", "integer-overflow",
]);
for (const c of classes) assert.ok(payoutWeightedSpread(classes, factors).includes(c), `${c} starved`);
assert.deepStrictEqual(payoutWeightedSpread(classes, { "tcc/sandbox-data": 1.6 }),
  ["tcc/sandbox-data", "tcc/sandbox-data", "sandbox-escape", "integer-overflow"]);
const copy = payoutWeightedSpread(classes, null);
assert.deepStrictEqual(copy, classes);
assert.notStrictEqual(copy, classes);
console.log("ok win-class-weight: weightReps + payoutWeightedSpread, no class starved");
