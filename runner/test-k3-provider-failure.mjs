#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-k3-provider-failure-"));
process.env.APPLEWORM_K3_API_KEY = "test-key";
process.env.APPLEWORM_K3_PROVIDER_STATE_FILE = path.join(tmp, "state.json");

const { K3ProviderError, isK3ProviderError, runK3Agent } = await import("./k3-agent.mjs");

globalThis.fetch = async () => ({
  ok: false,
  status: 429,
  text: async () => JSON.stringify({
    error: {
      type: "exceeded_current_quota_error",
      message: "account suspended due to insufficient balance",
    },
  }),
});

let quotaError;
try {
  await runK3Agent({ prompt: "test", maxTurns: 1, allowedTools: [] });
} catch (error) {
  quotaError = error;
}
assert.ok(quotaError instanceof K3ProviderError, "HTTP provider failures must have a typed error");
assert.equal(quotaError.failureKind, "quota-exhausted");
assert.equal(isK3ProviderError(quotaError), true);
assert.equal(JSON.parse(fs.readFileSync(process.env.APPLEWORM_K3_PROVIDER_STATE_FILE, "utf8")).failureKind, "quota-exhausted");

assert.equal(isK3ProviderError(new Error("programming defect")), false,
  "untyped implementation errors must not be swallowed as provider outages");

const overseerSource = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");
assert.match(overseerSource, /if \(isK3ProviderError\(k3Error\)\) \{/,
  "overseer must contain typed K3 provider exhaustion");
assert.match(overseerSource, /else \{\s*throw k3Error;\s*\}/,
  "overseer must continue surfacing non-provider defects");

console.log("ok - K3 quota failures are typed, circuit-broken, and contained by overseer");
