#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-venice-provider-"));
process.env.APPLEWORM_VENICE_API_KEY = "venice-test-key";
process.env.APPLEWORM_VENICE_PROVIDER_STATE_FILE = path.join(tmp, "state.json");
process.env.APPLEWORM_VENICE_QUOTA_COOLDOWN_MS = "60000";

const venice = await import("./venice-agent.mjs");
const veniceSource = fs.readFileSync(new URL("./venice-agent.mjs", import.meta.url), "utf8");

assert.doesNotMatch(veniceSource, /\/Users\/user/, "provider code must derive the user home instead of hardcoding an operator path");

assert.equal(venice.veniceConfig("light").baseUrl, "https://api.venice.ai/api/v1");
assert.equal(venice.veniceConfig("light").model, "deepseek-v4-1-flash-uncensored");
assert.equal(venice.veniceConfig("heavy").model, "gemma-4-uncensored");
assert.equal(venice.veniceConfig("extra-heavy").model, "qwen-3-8-27b");
assert.equal(venice.veniceProfileForRole("scout"), "light");
assert.equal(venice.veniceProfileForRole("hunter"), "heavy");
assert.equal(venice.veniceProfileForRole("overseer"), "extra-heavy");

let request;
let turn = 0;
globalThis.fetch = async (url, options) => {
  request = { url, options, body: JSON.parse(options.body) };
  turn++;
  return {
    ok: true,
    status: 200,
    text: async () => JSON.stringify({
      choices: [{
        message: turn === 1
          ? { role: "assistant", content: null, tool_calls: [{ id: "call-1", type: "function", function: { name: "Read", arguments: JSON.stringify({ file_path: "config/model-providers.json" }) } }] }
          : { role: "assistant", content: "done" },
      }],
      usage: { prompt_tokens: 3, completion_tokens: 2 },
    }),
  };
};

const result = await venice.runVeniceAgent({
  prompt: "inspect the provider catalog",
  profile: "heavy",
  maxTurns: 2,
  allowedTools: ["Read"],
});
assert.equal(request.url, "https://api.venice.ai/api/v1/chat/completions");
assert.equal(request.options.headers.authorization, "Bearer venice-test-key");
assert.equal(request.body.model, "gemma-4-uncensored");
assert.equal(request.body.messages.at(-1).role, "tool");
assert.match(result.transcript, /\[tool\] Read/);
assert.match(result.transcript, /done/);

globalThis.fetch = async () => ({
  ok: false,
  status: 402,
  text: async () => JSON.stringify({ error: { type: "insufficient_balance", message: "top up" } }),
});
await assert.rejects(
  venice.runVeniceAgent({ prompt: "quota", maxTurns: 1, allowedTools: [] }),
  (error) => venice.isVeniceProviderError(error) && error.failureKind === "quota-exhausted",
);
assert.equal(JSON.parse(fs.readFileSync(process.env.APPLEWORM_VENICE_PROVIDER_STATE_FILE, "utf8")).failureKind, "quota-exhausted");

let calledDuringCooldown = false;
globalThis.fetch = async () => {
  calledDuringCooldown = true;
  throw new Error("must not call during quota cooldown");
};
const health = await venice.probeVeniceHealth();
assert.equal(health.ok, false);
assert.equal(health.cached, true);
assert.equal(calledDuringCooldown, false);

console.log("ok - Venice is a pinned tool-capable OpenAI-compatible provider with profile routing and quota cooldown");
