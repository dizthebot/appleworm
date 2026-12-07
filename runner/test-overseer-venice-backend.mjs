#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("async function runPreferredVeniceOverseer(");
const end = source.indexOf("\nasync function runCodexOverseer(", start);
assert.ok(start >= 0 && end > start, "could not locate the preferred Venice overseer dispatcher");

const { runPreferredVeniceOverseer } = new Function(
  `${source.slice(start, end)}\nreturn { runPreferredVeniceOverseer };`,
)();

const providerError = Object.assign(new Error("Venice quota exhausted"), {
  failureKind: "quota-exhausted",
});
const fallbackState = {
  result: "Kimi K3 provider unavailable",
  modelRan: false,
  providerFailed: true,
};
const calls = [];
const afterProviderFailure = await runPreferredVeniceOverseer({
  selected: true,
  available: () => true,
  runVenice: async () => {
    calls.push("venice");
    throw providerError;
  },
  isProviderError: (error) => error === providerError,
  onProviderFailure: (error) => calls.push(`classified:${error.failureKind}`),
  runFallback: async () => {
    calls.push("legacy-fallback");
    return fallbackState;
  },
});
assert.deepEqual(
  calls,
  ["venice", "classified:quota-exhausted", "legacy-fallback"],
  "a classified Venice provider failure must fall through in order to the existing overseer backends",
);
assert.strictEqual(
  afterProviderFailure,
  fallbackState,
  "the legacy fallback's terminal K3 provider-failure state must survive for continuation cooldown",
);

let fallbackCalled = false;
const veniceSuccess = await runPreferredVeniceOverseer({
  selected: true,
  available: () => true,
  runVenice: async () => "venice-result",
  isProviderError: () => false,
  runFallback: async () => {
    fallbackCalled = true;
    return fallbackState;
  },
});
assert.deepEqual(veniceSuccess, {
  result: "venice-result",
  modelRan: true,
  providerFailed: false,
});
assert.equal(fallbackCalled, false, "a successful Venice pass must not run a second overseer backend");

const implementationError = new Error("overseer integration bug");
await assert.rejects(
  runPreferredVeniceOverseer({
    selected: true,
    available: () => true,
    runVenice: async () => { throw implementationError; },
    isProviderError: () => false,
    runFallback: async () => {
      fallbackCalled = true;
      return fallbackState;
    },
  }),
  (error) => error === implementationError,
  "non-provider Venice errors must not be hidden by fallback",
);

const explicitlySelectedLegacy = { result: "codex-result", modelRan: true, providerFailed: false };
assert.strictEqual(
  await runPreferredVeniceOverseer({
    selected: false,
    available: () => true,
    runVenice: async () => { throw new Error("Venice must not run when another backend is selected"); },
    isProviderError: () => false,
    runFallback: async () => explicitlySelectedLegacy,
  }),
  explicitlySelectedLegacy,
  "an explicitly selected existing backend must bypass Venice",
);

const unavailableFallback = { result: "claude-result", modelRan: true, providerFailed: false };
assert.strictEqual(
  await runPreferredVeniceOverseer({
    selected: true,
    available: () => false,
    runVenice: async () => { throw new Error("unavailable Venice must not run"); },
    isProviderError: () => false,
    runFallback: async () => unavailableFallback,
  }),
  unavailableFallback,
  "default Venice selection must fall through when Venice is not configured",
);

console.log("overseer Venice backend dispatch tests passed");
