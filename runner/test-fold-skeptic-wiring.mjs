import assert from "node:assert/strict";
import fs from "node:fs";

const src = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");

assert.match(src, /import\s*\{[^}]*foldSkepticTick[^}]*\}\s*from\s*["']\.\/fold-skeptic\.mjs["']/, "must import foldSkepticTick");

// Called adjacent BOTH confirmedFindingsSlack() sites (poll tick + startup).
// foldSkepticTick must wired immediately BOTH confirmedFindingsSlack()/ignoredSubmissionsSlack() poll sites.
const adjacent = [...src.matchAll(/confirmedFindingsSlack\(\);\s*\n\s*ignoredSubmissionsSlack\(\);\s*\n\s*try\s*\{\s*foldSkepticTick\(/g)];
assert.ok(adjacent.length >= 2, `foldSkepticTick must wired adjacent both poll sites (found ${adjacent.length})`);

const depsStart = src.indexOf("function foldSkepticDeps()");
const depsEnd = src.indexOf("function memoizePromptInsert", depsStart);
const depsBody = src.slice(depsStart, depsEnd);
assert.match(depsBody, /return\s*\{/, "foldSkepticDeps must return the dependency object consumed by foldSkepticTick");
assert.doesNotMatch(depsBody, /const\s+claims\s*=\s*\{/, "foldSkepticDeps must not silently drop dependencies via an unreturned object");

console.log("ok test-fold-skeptic-wiring.mjs");
