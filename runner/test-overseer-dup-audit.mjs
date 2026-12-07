#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(repo, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function tokSurfaceStrategy");
const end = source.indexOf("\n// --- blast-radius enforcement", start);
assert.ok(start >= 0 && end > start, "dupAudit implementation must remain extractable");

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-dup-audit-"));
fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(root, "data", "learning", "strategy.json"), JSON.stringify({
  submitted: { surface: "ios 23F84 ASOctaneSupport", strategy: "trust-boundary-audit", mean_reward: 5, attempts: 1 },
  sibling: { surface: "ASOctaneSupport", strategy: "memory-safety-oob", mean_reward: 4, attempts: 1 },
  // Component-level ledger token present, arm names a MORE SPECIFIC primitive: the runtime matcher
  // declines the ban on purpose, so this must render NEAR-MISS, never [GATED] and never a bare
  // ungated row that reads as a gate gap.
  nearmiss: { surface: "LaunchServices/TCC", strategy: "sharedfilelistd-casefold-current-build-replay", mean_reward: 3, attempts: 1 },
  // Suppressed at runtime only through the token-sequence pass: the ledger token's '-' separators do
  // not survive a raw substring test against "nehelper CacheManager command8-controlled-boundary".
  seam: { surface: "nehelper CacheManager", strategy: "command8-controlled-boundary", mean_reward: 5, attempts: 1 },
  // No ledger token appears anywhere in this arm: it stays a bare row, i.e. a genuine gate-gap candidate.
  gap: { surface: "CoreAudio HAL", strategy: "setpropertydata-register-control", mean_reward: 2, attempts: 1 },
}));
fs.writeFileSync(path.join(root, "data", "submitted_surfaces.json"), JSON.stringify({
  version: 1,
  kind: "submitted-surfaces",
  entries: [
    { token: "ios 23F84 ASOctaneSupport trust-boundary-audit", reason: "submitted deputy read" },
    { token: "sharedfilelistd", reason: "component-level token: shipped LSSharedFileList recent-items leak" },
  ],
}, null, 2));
fs.writeFileSync(path.join(root, "data", "submitted_surfaces_portal_2026_07_10.json"), JSON.stringify({ version: 1, entries: [] }));
// Leak-ledger token written with '-' separators while the live arm joins surface and strategy with
// ' '. The Go IsSuppressedLead gates this via its token-sequence pass; dupAudit must mirror that or it
// reports a correctly-gated arm as a gate gap.
fs.writeFileSync(path.join(root, "data", "learning", "suppress.json"), JSON.stringify({
  version: 1,
  entries: [{ token: "nehelper-cachemanager-command8-controlled-boundary", reason: "separator-seam leak token" }],
}));

const context = {
  ROOT: root,
  fs,
  path,
  sh(command) {
    const match = command.match(/^cat '([^']+)'/);
    return match ? fs.readFileSync(match[1], "utf8") : "";
  },
};
vm.createContext(context);
vm.runInContext(`${source.slice(start, end)}\nresult = dupAudit();`, context);

assert.match(context.result, /ios 23F84 ASOctaneSupport \/ trust-boundary-audit: mean 5\.00 over 1  \[GATED\]/,
  "structured ledger token must gate the exact submitted arm");
assert.match(context.result, /ASOctaneSupport \/ memory-safety-oob: mean 4\.00 over 1(?:\n|$)/,
  "a distinct memory-safety sibling must remain ungated");
assert.doesNotMatch(context.result, /\"token\"|\"entries\"|\"version\"/,
  "audit prompt must render ledger tokens, not raw JSON syntax");

// --- NEAR-MISS annotation: paired adversarial coverage -------------------------------------------
// RED/GREEN: a component-level token that appears in the arm but does not gate it must be NAMED as a
// near-miss, so the audit stops reading as "gate gap -> add a token".
const nearMissLine = context.result.split("\n").find((l) => l.includes("sharedfilelistd-casefold-current-build-replay"));
assert.ok(nearMissLine, "near-miss arm must still be listed");
assert.match(nearMissLine, /\[NEAR-MISS: ledger token\(s\) 'sharedfilelistd' appear in this arm but name the component/,
  "component-level ledger token present but not gating must render as NEAR-MISS with the token named");
assert.doesNotMatch(nearMissLine, /\[GATED\]/,
  "NEAR-MISS must not claim the runtime gate fired; the arm still banks reward");

// Opposite edge 1: a genuinely gated arm keeps [GATED] and gains no NEAR-MISS noise.
const gatedLine = context.result.split("\n").find((l) => l.includes("trust-boundary-audit"));
assert.match(gatedLine, /\[GATED\]/, "exact submitted arm must stay gated");
assert.doesNotMatch(gatedLine, /NEAR-MISS/, "a gated arm must not also be annotated as a near-miss");

// Opposite edge 2 (must-still-report): an arm no ledger token names stays a bare row, so a real gate
// gap is still visible as one. Annotating everything would be as useless as annotating nothing.
const gapLine = context.result.split("\n").find((l) => l.includes("setpropertydata-register-control"));
assert.ok(gapLine, "gate-gap candidate must still be listed");
assert.doesNotMatch(gapLine, /NEAR-MISS|\[GATED\]/,
  "an arm with no ledger-token overlap must stay an unannotated gate-gap candidate");

// Opposite edge 3: the distinct-primitive sibling on a shipped component must not be annotated either,
// because no ledger token appears in its tokens at all.
const siblingLine = context.result.split("\n").find((l) => l.includes("memory-safety-oob"));
assert.doesNotMatch(siblingLine, /NEAR-MISS|\[GATED\]/,
  "distinct sibling primitive with no token overlap must remain a plain ungated row");

fs.rmSync(root, { recursive: true, force: true });
console.log("overseer dup-audit structured-ledger tests passed");

// --- leak-ledger separator seam: dupAudit must mirror IsSuppressedLead's token-sequence pass -------
const seamLine = context.result.split("\n").find((l) => l.includes("command8-controlled-boundary"));
assert.ok(seamLine, "separator-seam arm must be listed");
assert.match(seamLine, /\[GATED\]/,
  "a leak token that gates at runtime only via token-sequence matching must render as GATED, not as a gate gap");
assert.doesNotMatch(seamLine, /NEAR-MISS/,
  "a runtime-gated arm must not be downgraded to a near-miss annotation");
console.log("overseer dup-audit near-miss + separator-seam tests passed");
