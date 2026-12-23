#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const MODULE = pathToFileURL(path.join(ROOT, "runner", "codex-model.mjs")).href;

const DEFAULT_CATALOG = {
  models: [
    model("gpt-6-sol", 1, ["low", "medium", "high", "xhigh", "max", "ultra"]),
    model("gpt-6-luna", 2, ["low", "medium", "high", "xhigh", "max"]),
    model("gpt-5.6-sol", 3, ["low", "medium", "high", "xhigh", "max", "ultra"]),
    model("gpt-5.6-terra", 4, ["low", "medium", "high", "xhigh", "max", "ultra"]),
    model("gpt-5.6-luna", 5, ["low", "medium", "high", "xhigh", "max"]),
    model("gpt-5.5", 7, ["low", "medium", "high", "xhigh"]),
    model("gpt-5.3-codex-spark", 26, ["low", "medium", "high", "xhigh"]),
  ],
};

function model(slug, priority, levels, visibility = "list") {
  return {
    slug,
    display_name: slug,
    priority,
    visibility,
    default_reasoning_level: "medium",
    supported_reasoning_levels: levels.map((effort) => ({ effort })),
  };
}

function resetEnv() {
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("APPLEWORM_CODEX_") || key.startsWith("APPLEWORM_OVERSEER_CODEX_")) delete process.env[key];
  }
  delete process.env.ACCEPT_MODELS;
  delete process.env.CATALOG_MODELS;
  delete process.env.CATALOG_FAIL;
  delete process.env.CATALOG_HANG;
}

function fakeCodex(tmp) {
  const bin = path.join(tmp, "fake-codex.mjs");
  fs.writeFileSync(bin, `#!/usr/bin/env node
import fs from "node:fs";
const args = process.argv.slice(2);
fs.appendFileSync(process.env.APPLEWORM_TEST_CODEX_LOG, JSON.stringify(args) + "\\n");
if (args[0] === "debug" && args[1] === "models") {
  if (process.env.CATALOG_FAIL === "1") process.exit(42);
  if (process.env.CATALOG_HANG === "1") {
    // Trap SIGTERM and hold stdout open: emulates a codex probe that ignores execFileSync's default
    // killSignal, so only SIGKILL can reap it. Self-exit after 30s so a regression never leaks a process.
    process.on("SIGTERM", () => {});
    setTimeout(() => process.exit(7), 30000);
  } else {
    console.log(process.env.CATALOG_MODELS || JSON.stringify({ models: [] }));
    process.exit(0);
  }
}
const idx = args.indexOf("--model");
const model = idx >= 0 ? args[idx + 1] : "";
const accepted = String(process.env.ACCEPT_MODELS || "").split(",").map((s) => s.trim()).filter(Boolean);
if (accepted.includes(model)) {
  console.log("OK");
  process.exit(0);
}
console.error("model is not supported using Codex with a ChatGPT account");
process.exit(1);
`);
  fs.chmodSync(bin, 0o755);
  return bin;
}

async function loadFresh(tag) {
  return import(`${MODULE}?${tag}-${Date.now()}-${Math.random()}`);
}

async function runCase(name, fn) {
  resetEnv();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `appleworm-codex-model-${name}-`));
  process.env.APPLEWORM_TEST_CODEX_LOG = path.join(tmp, "codex.log");
  process.env.APPLEWORM_CODEX_BIN = fakeCodex(tmp);
  process.env.APPLEWORM_CODEX_KNOWN_GOOD_MODEL = "gpt-5.5";
  process.env.APPLEWORM_CODEX_MODEL_CACHE = path.join(tmp, "codex-models.cache.json");
  process.env.CATALOG_MODELS = JSON.stringify(DEFAULT_CATALOG);
  try {
    await fn(await loadFresh(name), tmp);
  } finally {
    resetEnv();
    delete process.env.APPLEWORM_TEST_CODEX_LOG;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function loggedArgs(tmp) {
  return fs.readFileSync(path.join(tmp, "codex.log"), "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

// A caller owns stdout: resolver diagnostics must stay on stderr even when
// one model is rejected before the catalog-supported model is selected.
await runCase("diagnostics-preserve-cli-stdout", async () => {
  process.env.APPLEWORM_CODEX_SOL_MODEL = "unsupported-model";
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { resolveCodexRoute } from ${JSON.stringify(MODULE)};
    process.stdout.write(resolveCodexRoute("hunt").model + "\\n");
  `], { env: process.env, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "gpt-6-sol\n", "library diagnostics must not pollute caller stdout");
  assert.match(result.stderr, /unsupported-model not accepted/);
  assert.match(result.stderr, /\[codex-model\] hunt route gpt-6-sol\//);
});

await runCase("critical-sol-from-catalog", async ({ resolveCodexBin, resolveCodexRoute, codexArgsForRoute }, tmp) => {
  assert.equal(resolveCodexBin(), process.env.APPLEWORM_CODEX_BIN);
  const route = resolveCodexRoute("hunt");
  assert.equal(route.class, "critical");
  assert.equal(route.model, "gpt-6-sol");
  assert.equal(route.reasoningEffort, "low");
  assert.equal(route.catalogSource, "codex-debug-models");
  assert.deepEqual(codexArgsForRoute(route), ["-c", 'model_reasoning_effort="low"', "--model", "gpt-6-sol"]);
  assert.deepEqual(loggedArgs(tmp), [["debug", "models"]]);
});

await runCase("cheap-luna-from-catalog", async ({ resolveCodexRoute }) => {
  const route = resolveCodexRoute("scan");
  assert.equal(route.class, "cheap");
  assert.equal(route.model, "gpt-6-luna");
});

await runCase("future-sol-ranks-first", async ({ resolveCodexRoute }) => {
  process.env.CATALOG_MODELS = JSON.stringify({
    models: [
      model("gpt-6.1-luna", 2, ["low"]),
      model("gpt-6.1-sol", 1, ["low"]),
      model("gpt-6-sol", 3, ["low"]),
      model("gpt-5.6-sol", 7, ["low"]),
    ],
  });
  assert.equal(resolveCodexRoute("overseer").model, "gpt-6.1-sol");
});

await runCase("future-luna-ranks-cheap-first", async ({ resolveCodexRoute }) => {
  process.env.CATALOG_MODELS = JSON.stringify({
    models: [
      model("gpt-6.1-sol", 1, ["low"]),
      model("gpt-6.1-luna", 2, ["low"]),
      model("gpt-5.6-terra", 3, ["low"]),
    ],
  });
  assert.equal(resolveCodexRoute("scan").model, "gpt-6.1-luna");
});

await runCase("stale-cache-survives-catalog-failure", async ({ resolveCodexRoute }, tmp) => {
  fs.writeFileSync(process.env.APPLEWORM_CODEX_MODEL_CACHE, JSON.stringify(DEFAULT_CATALOG));
  fs.utimesSync(process.env.APPLEWORM_CODEX_MODEL_CACHE, new Date(0), new Date(0));
  process.env.APPLEWORM_CODEX_MODEL_CACHE_TTL_MS = "0";
  process.env.CATALOG_FAIL = "1";
  const route = resolveCodexRoute("hunt");
  assert.equal(route.model, "gpt-6-sol");
  assert.equal(route.catalogSource, "stale-cache");
  assert.deepEqual(loggedArgs(tmp), [["debug", "models"]]);
});

// A hung `codex debug models` that traps SIGTERM must not freeze the caller: execFileSync is synchronous,
// so without killSignal:"SIGKILL" the timeout cannot reap a SIGTERM-ignoring child and the orchestrator
// event loop hangs (2026-12-23 incident). Run the load in a child with a hard deadline so a regression
// fails fast here instead of hanging the suite.
await runCase("hung-probe-is-sigkilled-not-frozen", async (_mod, tmp) => {
  fs.writeFileSync(process.env.APPLEWORM_CODEX_MODEL_CACHE, JSON.stringify(DEFAULT_CATALOG));
  fs.utimesSync(process.env.APPLEWORM_CODEX_MODEL_CACHE, new Date(0), new Date(0));
  process.env.APPLEWORM_CODEX_MODEL_CACHE_TTL_MS = "0";
  process.env.APPLEWORM_CODEX_MODEL_CATALOG_TIMEOUT_MS = "1500";
  process.env.CATALOG_HANG = "1";
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { resolveCodexRoute } from ${JSON.stringify(MODULE)};
    process.stdout.write(resolveCodexRoute("hunt").catalogSource + "\\n");
  `], { env: process.env, encoding: "utf8", timeout: 8000, killSignal: "SIGKILL" });
  assert.equal(result.status, 0, `hung codex probe must be SIGKILLed and fall back, not freeze: signal=${result.signal} stderr=${result.stderr}`);
  assert.equal(result.stdout.trim(), "stale-cache", "must fall back to the cached catalog after the hung probe is reaped");
});

await runCase("explicit-model-still-probes-when-discovery-off", async ({ resolveCodexRoute }, tmp) => {
  process.env.APPLEWORM_CODEX_MODEL_DISCOVERY = "0";
  process.env.APPLEWORM_CODEX_MODEL = "custom-sol";
  process.env.ACCEPT_MODELS = "custom-sol";
  assert.equal(resolveCodexRoute("hunt").model, "custom-sol");
  assert(loggedArgs(tmp).some((args) => args[0] === "exec" && args.includes("--ignore-rules")));
});

await runCase("legacy-overseer-model-override", async ({ resolveCodexRoute }) => {
  process.env.APPLEWORM_OVERSEER_CODEX_MODEL = "gpt-5.6-terra";
  assert.equal(resolveCodexRoute("overseer").model, "gpt-5.6-terra");
});

await runCase("role-reasoning-falls-back-to-model-default", async ({ resolveCodexRoute }) => {
  process.env.APPLEWORM_CODEX_HUNT_REASONING_EFFORT = "ultra";
  const route = resolveCodexRoute("hunt");
  assert.equal(route.model, "gpt-6-sol");
  assert.equal(route.reasoningEffort, "ultra");

  const scan = resolveCodexRoute("scan");
  assert.equal(scan.model, "gpt-6-luna");
  assert.equal(scan.reasoningEffort, "low");
});

for (const runner of ["hunt-orchestrator.mjs", "hunt-codex.mjs", "llm-scout.mjs", "overseer.mjs"]) {
  const src = fs.readFileSync(path.join(ROOT, "runner", runner), "utf8");
  assert.match(src, /resolveCodexBin/, `${runner} must use the shared Codex binary resolver`);
  assert.doesNotMatch(
    src,
    /process\.env\.APPLEWORM_CODEX_BIN\s*\|\|\s*["']\/Applications\/Codex\.app\/Contents\/Resources\/codex["']/,
    `${runner} must not hard-code the app Codex binary after route probing`,
  );
}

console.log("test-codex-model ok");
