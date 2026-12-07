#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ensureHeadroomProxy, headroomEnv } from "./headroom.mjs";
import { k3Config, probeK3Health } from "./k3-agent.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const runAutonomous = fs.readFileSync(path.join(root, "scripts", "run-autonomous.sh"), "utf8");
const plist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.headroom.plist"), "utf8");
const anthropicWrapper = path.join(root, "scripts", "headroom-anthropic-wrapper.sh");
const k3Wrapper = path.join(root, "scripts", "headroom-k3-wrapper.sh");
const anthropicWrapperSource = fs.readFileSync(anthropicWrapper, "utf8");
const installLaunchd = fs.readFileSync(path.join(root, "scripts", "install-launchd.sh"), "utf8");
const deployLaunchd = fs.readFileSync(path.join(root, "scripts", "deploy-launchd.sh"), "utf8");
const lockfile = JSON.parse(fs.readFileSync(path.join(root, "runner", "package-lock.json"), "utf8"));

function versionAtLeast(actual, minimum) {
  const actualParts = String(actual).split(".").map((part) => Number(part));
  const minimumParts = String(minimum).split(".").map((part) => Number(part));
  for (let i = 0; i < Math.max(actualParts.length, minimumParts.length); i++) {
    const a = actualParts[i] || 0;
    const b = minimumParts[i] || 0;
    if (a !== b) return a > b;
  }
  return true;
}

const claudeSdkVersion = lockfile.packages?.["node_modules/@anthropic-ai/claude-agent-sdk"]?.version || "";
assert.ok(
  versionAtLeast(claudeSdkVersion, "0.3.280"),
  `Claude Agent SDK ${claudeSdkVersion || "missing"} is below the Claude Code 2.1.280 model compatibility floor`,
);

assert.deepEqual(headroomEnv("anthropic"), {
  ANTHROPIC_BASE_URL: "http://127.0.0.1:8787",
  ENABLE_TOOL_SEARCH: "true",
});
assert.deepEqual(headroomEnv("openai"), { OPENAI_BASE_URL: "http://127.0.0.1:8787/v1" });
assert.deepEqual(headroomEnv("k3"), { APPLEWORM_K3_BASE_URL: "http://127.0.0.1:8789/v1" });
assert.deepEqual(headroomEnv("unknown"), {});
for (const wrapper of [anthropicWrapper, k3Wrapper]) {
  const syntax = spawnSync("zsh", ["-n", wrapper], { encoding: "utf8" });
  assert.equal(syntax.status, 0, `${path.basename(wrapper)} must be valid zsh: ${syntax.stderr || syntax.stdout}`);
}

const server = http.createServer((req, res) => {
  res.writeHead(req.url === "/readyz" ? 200 : 404);
  res.end();
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const savedEnabled = process.env.APPLEWORM_HEADROOM;
const savedUrl = process.env.APPLEWORM_HEADROOM_URL;
try {
  process.env.APPLEWORM_HEADROOM = "1";
  process.env.APPLEWORM_HEADROOM_URL = `http://127.0.0.1:${port}`;
  assert.deepEqual(await ensureHeadroomProxy("anthropic"), {
    ANTHROPIC_BASE_URL: `http://127.0.0.1:${port}`,
    ENABLE_TOOL_SEARCH: "true",
  });
  process.env.APPLEWORM_HEADROOM_K3_URL = `http://127.0.0.1:${port}`;
  assert.deepEqual(await ensureHeadroomProxy("k3"), {
    APPLEWORM_K3_BASE_URL: `http://127.0.0.1:${port}/v1`,
  });
  await new Promise((resolve) => server.close(resolve));
  assert.deepEqual(await ensureHeadroomProxy("openai"), {});
  process.env.APPLEWORM_HEADROOM = "required";
  await assert.rejects(ensureHeadroomProxy("openai"), /proxy unreachable/);
} finally {
  if (savedEnabled === undefined) delete process.env.APPLEWORM_HEADROOM;
  else process.env.APPLEWORM_HEADROOM = savedEnabled;
  if (savedUrl === undefined) delete process.env.APPLEWORM_HEADROOM_URL;
  else process.env.APPLEWORM_HEADROOM_URL = savedUrl;
  if (server.listening) await new Promise((resolve) => server.close(resolve));
}

assert.match(runAutonomous, /APPLEWORM_HEADROOM_MODE:\-cache/);
assert.match(plist, /headroom-anthropic-wrapper\.sh/);
assert.match(anthropicWrapperSource, /ANTHROPIC_API_KEY/);
assert.match(anthropicWrapperSource, /--mode token/);
assert.match(anthropicWrapperSource, /--lossless/);
assert.match(installLaunchd, /com\.appleworm\.headroom\.plist/);
assert.match(deployLaunchd, /com\.appleworm\.headroom\.plist/);

// k3Config must report auth-ready when routed through the local Headroom K3
// proxy even if no explicit API key is set. Merely exporting
// APPLEWORM_HEADROOM_K3_URL is not enough: if the proxy is down, ensureHeadroomProxy
// returns no APPLEWORM_K3_BASE_URL and k3Config must fall back to direct Moonshot
// mode, where an explicit key is required.
{
  const savedKey = process.env.APPLEWORM_K3_API_KEY;
  const savedMoonshot = process.env.MOONSHOT_API_KEY;
  const savedKimi = process.env.KIMI_API_KEY;
  const savedHeadroomK3Url = process.env.APPLEWORM_HEADROOM_K3_URL;
  const savedK3BaseUrl = process.env.APPLEWORM_K3_BASE_URL;
  const savedHeadroomK3Token = process.env.APPLEWORM_HEADROOM_K3_TOKEN;
  try {
    delete process.env.APPLEWORM_K3_API_KEY;
    delete process.env.MOONSHOT_API_KEY;
    delete process.env.KIMI_API_KEY;
    process.env.APPLEWORM_HEADROOM_K3_URL = "http://127.0.0.1:8789";
    delete process.env.APPLEWORM_K3_BASE_URL;
    let cfg = k3Config();
    assert.equal(cfg.baseUrl, "https://api.moonshot.ai/v1", "k3Config should use direct K3 when no proxy base was installed");
    assert.equal(cfg.hasAuth, false, "direct K3 mode should require an explicit key");
    assert.equal(cfg.viaHeadroomK3, false, "a configured proxy URL alone is not a selected proxy route");

    process.env.APPLEWORM_K3_BASE_URL = "http://127.0.0.1:8789/v1";
    process.env.APPLEWORM_HEADROOM_K3_TOKEN = "test-token";
    cfg = k3Config();
    assert.equal(cfg.baseUrl, "http://127.0.0.1:8789/v1", "k3Config should honor the installed headroom K3 proxy base");
    assert.equal(cfg.viaHeadroomK3, true, "headroom K3 proxy detection must accept the /v1 base URL");
    assert.ok(cfg.hasAuth, "k3Config should be auth-ready via selected headroom K3 proxy");
    assert.equal(cfg.apiKey, "test-token", "k3Config should use the headroom K3 token when provided");
  } finally {
    if (savedKey === undefined) delete process.env.APPLEWORM_K3_API_KEY; else process.env.APPLEWORM_K3_API_KEY = savedKey;
    if (savedMoonshot === undefined) delete process.env.MOONSHOT_API_KEY; else process.env.MOONSHOT_API_KEY = savedMoonshot;
    if (savedKimi === undefined) delete process.env.KIMI_API_KEY; else process.env.KIMI_API_KEY = savedKimi;
    if (savedHeadroomK3Url === undefined) delete process.env.APPLEWORM_HEADROOM_K3_URL; else process.env.APPLEWORM_HEADROOM_K3_URL = savedHeadroomK3Url;
    if (savedK3BaseUrl === undefined) delete process.env.APPLEWORM_K3_BASE_URL; else process.env.APPLEWORM_K3_BASE_URL = savedK3BaseUrl;
    if (savedHeadroomK3Token === undefined) delete process.env.APPLEWORM_HEADROOM_K3_TOKEN; else process.env.APPLEWORM_HEADROOM_K3_TOKEN = savedHeadroomK3Token;
  }
}

// The active health probe is what prevents "configured but dead" K3 from
// consuming high-value leases. It must be cheap, bounded, and must not touch the
// network when auth is absent.
{
  const savedKey = process.env.APPLEWORM_K3_API_KEY;
  const savedMoonshot = process.env.MOONSHOT_API_KEY;
  const savedKimi = process.env.KIMI_API_KEY;
  const savedBase = process.env.APPLEWORM_K3_BASE_URL;
  const savedHeadroomK3 = process.env.APPLEWORM_HEADROOM_K3_URL;
  const savedHeadroomK3Token = process.env.APPLEWORM_HEADROOM_K3_TOKEN;
  const savedStateFile = process.env.APPLEWORM_K3_PROVIDER_STATE_FILE;
  const savedFetch = globalThis.fetch;
  let fetchCalls = 0;
  const stateDir = fs.mkdtempSync("/tmp/appleworm-k3-state-");
  try {
    delete process.env.APPLEWORM_K3_API_KEY;
    delete process.env.MOONSHOT_API_KEY;
    delete process.env.KIMI_API_KEY;
    delete process.env.APPLEWORM_K3_BASE_URL;
    globalThis.fetch = async () => {
      fetchCalls++;
      throw new Error("must not fetch without auth");
    };
    let health = await probeK3Health({ timeoutMs: 5 });
    assert.equal(health.ok, false);
    assert.equal(health.reason, "missing-auth");
    assert.equal(fetchCalls, 0, "K3 health probe must not hit network without auth");

    process.env.APPLEWORM_HEADROOM_K3_URL = "http://127.0.0.1:8789";
    process.env.APPLEWORM_K3_BASE_URL = "http://127.0.0.1:8789/v1";
    process.env.APPLEWORM_HEADROOM_K3_TOKEN = "test-token";
    process.env.APPLEWORM_K3_PROVIDER_STATE_FILE = path.join(stateDir, "provider.json");
    globalThis.fetch = async (url, opts) => {
      fetchCalls++;
      assert.equal(String(url), "http://127.0.0.1:8789/v1/chat/completions");
      const body = JSON.parse(String(opts.body || "{}"));
      assert.equal(body.max_tokens, 4, "K3 health probe must stay tiny");
      assert.equal(body.temperature, 1);
      return { ok: true, status: 200, text: async () => '{"choices":[{"message":{"content":"OK"}}]}' };
    };
    health = await probeK3Health({ timeoutMs: 1000 });
    assert.equal(health.ok, true);
    assert.equal(health.viaHeadroomK3, true);
    assert.equal(fetchCalls, 1);

    globalThis.fetch = async () => ({ ok: true, status: 200, text: async () => '{"ok":true}' });
    health = await probeK3Health({ timeoutMs: 1000 });
    assert.equal(health.ok, false);
    assert.equal(health.reason, "missing-message");

    globalThis.fetch = async () => ({ ok: false, status: 401, text: async () => "bad key" });
    health = await probeK3Health({ timeoutMs: 1000 });
    assert.equal(health.ok, false);
    assert.match(health.reason, /http-401/);

    globalThis.fetch = async () => {
      fetchCalls++;
      return {
        ok: false,
        status: 429,
        text: async () => '{"error":{"type":"exceeded_current_quota_error","message":"account suspended due to insufficient balance"}}',
      };
    };
    health = await probeK3Health({ timeoutMs: 1000 });
    assert.equal(health.ok, false);
    assert.equal(health.failureKind, "quota-exhausted");
    const callsAfterQuota = fetchCalls;

    globalThis.fetch = async () => {
      fetchCalls++;
      throw new Error("persistent quota circuit must prevent a restart-style reprobe");
    };
    health = await probeK3Health({ timeoutMs: 1000 });
    assert.equal(health.ok, false);
    assert.equal(health.failureKind, "quota-exhausted");
    assert.equal(health.cached, true);
    assert.equal(fetchCalls, callsAfterQuota);

    fs.rmSync(process.env.APPLEWORM_K3_PROVIDER_STATE_FILE, { force: true });
    globalThis.fetch = async () => {
      fetchCalls++;
      return { ok: false, status: 429, text: async () => '{"error":{"type":"rate_limit_error","message":"try later"}}' };
    };
    health = await probeK3Health({ timeoutMs: 1000 });
    assert.equal(health.failureKind, "transient");
    const callsAfterTransient = fetchCalls;
    await probeK3Health({ timeoutMs: 1000 });
    assert.equal(fetchCalls, callsAfterTransient + 1, "transient 429 must remain eligible for the normal bounded reprobe");
  } finally {
    if (savedKey === undefined) delete process.env.APPLEWORM_K3_API_KEY; else process.env.APPLEWORM_K3_API_KEY = savedKey;
    if (savedMoonshot === undefined) delete process.env.MOONSHOT_API_KEY; else process.env.MOONSHOT_API_KEY = savedMoonshot;
    if (savedKimi === undefined) delete process.env.KIMI_API_KEY; else process.env.KIMI_API_KEY = savedKimi;
    if (savedBase === undefined) delete process.env.APPLEWORM_K3_BASE_URL; else process.env.APPLEWORM_K3_BASE_URL = savedBase;
    if (savedHeadroomK3 === undefined) delete process.env.APPLEWORM_HEADROOM_K3_URL; else process.env.APPLEWORM_HEADROOM_K3_URL = savedHeadroomK3;
    if (savedHeadroomK3Token === undefined) delete process.env.APPLEWORM_HEADROOM_K3_TOKEN; else process.env.APPLEWORM_HEADROOM_K3_TOKEN = savedHeadroomK3Token;
    if (savedStateFile === undefined) delete process.env.APPLEWORM_K3_PROVIDER_STATE_FILE; else process.env.APPLEWORM_K3_PROVIDER_STATE_FILE = savedStateFile;
    globalThis.fetch = savedFetch;
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
}

console.log("ok - test-headroom");
