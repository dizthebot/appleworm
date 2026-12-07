#!/usr/bin/env node
// Regression: the MLX recon excerpt builder must never turn a large match set into
// "no matches".
//
// Defect this pins (measured 2026-09-10): boundedClassContext shelled out through sh(),
// which used execFileSync's default 1 MiB stdout buffer. The widest WIN_CLASS pattern
// (tcc|sandbox|data) emitted 1,065,531 bytes over data/reachable_parsers.tsv + skills +
// memory-snapshot, so the child threw ENOBUFS, sh() swallowed it, and the builder
// returned "No bounded context matches for tcc/sandbox-data." The model then summarized
// an empty corpus, emitting the identical degenerate bullet list on every run:
// 400 rows in data/learning/mlx-recon/tcc_sandbox_data.jsonl, and 86/86 of the scored
// 7-day window failed the mlx-recon oracle as a stale template (pass_rate 0.00, trust
// guarded) while the other nine classes scored 0.38-0.75.
//
// Both edges are checked: a wide class must yield real bounded excerpts, and a class
// that genuinely matches nothing must still report no matches rather than fabricate.

import assert from "node:assert/strict";
import {
  WIN_CLASSES,
  boundedClassContext,
  boundedClassContextByteCap,
} from "./mlx-ondemand.mjs";

const NO_MATCH = /^No bounded context matches for /;
const cap = boundedClassContextByteCap();
assert.ok(cap >= 4096, "byte cap must be a usable size");

// Edge 1 (the repro): every shipped recon class must produce real excerpts. Derived from
// the exported class list, so a newly added wide class is covered without editing this test.
let widest = { cls: null, len: -1 };
for (const cls of WIN_CLASSES) {
  const out = boundedClassContext(cls);
  assert.ok(
    !NO_MATCH.test(out),
    `recon class ${cls} produced no bounded excerpts; an oversized or failed search must not read as "no matches"`
  );
  assert.ok(out.trim().length > 0, `recon class ${cls} produced an empty excerpt corpus`);
  assert.ok(
    Buffer.byteLength(out, "utf8") <= cap + 4096,
    `recon class ${cls} excerpt corpus (${Buffer.byteLength(out, "utf8")}B) exceeds the ${cap}B producer cap`
  );
  if (out.length > widest.len) widest = { cls, len: out.length };
}
assert.ok(widest.cls, "expected at least one recon class");

// Edge 2 (must still fail): a class whose only term matches nothing keeps the honest sentinel.
// Without this, "always return content" would be a passing but wrong fix.
const absent = boundedClassContext("zzqxwvutsrqponm");
assert.ok(
  NO_MATCH.test(absent),
  `a genuinely unmatched class must report no matches, got: ${absent.slice(0, 120)}`
);

// Edge 3: the builder must not be a source-text assertion — it really shelled out.
// A wide class carries rg's file:line prefix from at least two distinct source files.
const sample = boundedClassContext(widest.cls);
const files = new Set(
  sample
    .split("\n")
    .map((l) => l.split(":")[0])
    .filter((f) => f && !f.startsWith("..."))
);
assert.ok(files.size >= 2, `expected excerpts from multiple files, got ${files.size}`);

console.log(
  `ok mlx-ondemand bounded context: ${WIN_CLASSES.length} classes bounded at ${cap}B, ` +
    `widest=${widest.cls} (${widest.len} chars), absent-class sentinel preserved`
);
