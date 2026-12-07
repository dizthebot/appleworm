#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import { withFileLockSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const LOCK_PATH = process.env.APPLEWORM_AGENTD_LOCK_PATH || path.join(ROOT, "data", "agentd", "agentd.lock");
const LOCK_DIR = path.dirname(LOCK_PATH);
const WORK_DIR = process.env.APPLEWORM_AGENTD_WORK_DIR
  ? path.resolve(ROOT, process.env.APPLEWORM_AGENTD_WORK_DIR)
  : path.join(ROOT, "work", "agentd");
const EVENT_LOG_PATH = process.env.APPLEWORM_AGENTD_EVENT_LOG || "data/hunt_events.jsonl";
const STATUS_OUT_PATH = process.env.APPLEWORM_AGENTD_STATUS_OUT || "data/agent_status.json";
const IGNORE_ENABLED_ENV = process.env.APPLEWORM_AGENTD_IGNORE_ENABLED_ENV === "1";
const DISABLE_DEFAULT_AGENTS = process.env.APPLEWORM_AGENTD_DISABLE_DEFAULT_AGENTS === "1";
const LOCAL_DISABLED = path.join(ROOT, "data", "APPLEWORM_LOCAL_DISABLED");
const LOCAL_ALLOWED = new Set(["off", "sim", "dry-run"]);
const MODES = new Set([
  "off",
  "sim",
  "dry-run",
  "shadow-observe",
  "observe",
  "parity-observe",
  "admit",
  "scout-model",
  "verify-adapter",
  "maintain",
]);

const PARITY_OBSERVERS = new Set([
  "package-steward",
  "escalation-driver",
  "resource-broker",
  "provider-model-broker",
  "coverage-corpus-curator",
  "crash-artifact-auditor",
]);

const DOMAIN_BY_AGENT = {
  "package-steward": "packages",
  "escalation-driver": "escalation",
  "resource-broker": "resources",
  "provider-model-broker": "providers",
  "coverage-corpus-curator": "coverage",
  "crash-artifact-auditor": "audits",
};

const DEFAULT_ENABLED_AGENTS = new Set(["package-steward", "resource-broker"]);

function parseArgs(argv) {
  const opts = { mode: "", once: true };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--mode") opts.mode = argv[++i];
    else if (arg === "--loop") opts.once = false;
    else if (arg === "--once") opts.once = true;
    else if (arg === "--help" || arg === "-h") {
      console.log("usage: node runner/agentd.mjs [--mode off|sim|dry-run|...] [--once|--loop]");
      process.exit(0);
    } else {
      throw new Error(`unknown argument ${arg}`);
    }
  }
  return opts;
}

function requestedMode(cliMode) {
  const envMode = process.env.APPLEWORM_AGENTD_MODE || "";
  if (cliMode) return cliMode;
  if (envMode) return envMode;
  if (process.env.APPLEWORM_AGENTD_ENABLED === "1") return "dry-run";
  return "off";
}

function mem(args, envExtra = {}) {
  const env = { ...process.env, APPLEWORM_AGENTD_LIVE_APPEND: "0", ...envExtra };
  if (process.env.APPLEWORM_MEM_BIN) {
    return execFileSync(process.env.APPLEWORM_MEM_BIN, args, {
      cwd: ROOT,
      env,
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
      timeout: 120000,
    });
  }
  return execFileSync("go", ["run", "./cmd/appleworm-mem", ...args], {
    cwd: ROOT,
    env,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    timeout: 120000,
  });
}

function memAppend(args) {
  const env = { ...process.env, APPLEWORM_AGENTD_LIVE_APPEND: "1" };
  const bin = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
  return execFileSync(bin, args, {
    cwd: ROOT,
    env,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    timeout: 120000,
  });
}

function sha256Hex(input) {
  return createHash("sha256").update(input).digest("hex");
}

function gitRev() {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

function targetBuild() {
  if (process.env.APPLEWORM_AGENTD_TARGET_BUILD) return process.env.APPLEWORM_AGENTD_TARGET_BUILD;
  try {
    const version = execFileSync("sw_vers", ["-productVersion"], { encoding: "utf8" }).trim();
    const build = execFileSync("sw_vers", ["-buildVersion"], { encoding: "utf8" }).trim();
    return `${version}:${build}`;
  } catch {
    return "unknown";
  }
}

function loadRegistry() {
  const registryPath = path.join(ROOT, "config", "agentd-agents.yaml");
  const ruby = process.env.APPLEWORM_RUBY_BIN || "ruby";
  const json = execFileSync(
    ruby,
    ["-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.load_file(ARGV[0]))", registryPath],
    { encoding: "utf8", maxBuffer: 8 * 1024 * 1024, timeout: 30000 },
  );
  const parsed = JSON.parse(json);
  return parsed.agents || {};
}

function registryRev() {
  const parsed = JSON.parse(mem(["agentd", "registry-rev"]));
  if (!parsed.ok) throw new Error(`agentd registry invalid: ${JSON.stringify(parsed.errors)}`);
  return parsed;
}

function agentEnabled(agentId, spec) {
  if (spec.enabled === true) return true;
  if (!IGNORE_ENABLED_ENV && spec.enabled_env && process.env[spec.enabled_env]) return true;
  if (!DISABLE_DEFAULT_AGENTS && DEFAULT_ENABLED_AGENTS.has(agentId)) return true;
  return false;
}

function agentInterval(agentId, spec) {
  const trigger = (spec.triggers || []).find((t) => t.kind === "schedule") || { interval_sec: 1800, jitter_sec: 180 };
  return {
    intervalSec: Math.max(10, trigger.interval_sec || 1800),
    jitterSec: Math.max(0, trigger.jitter_sec || 0),
  };
}

function runAgentCommands(agentId, spec) {
  const allowed = (spec.commands?.allow || []).filter((c) => typeof c === "string" && c.trim() !== "");
  const transcriptParts = [];
  let commandsOk = 0;
  let exitCode = 0;
  let lastParsed = null;

  for (const command of allowed) {
    const start = Date.now();
    transcriptParts.push(`==> ${command}`);
    let output = "";
    try {
      output = execFileSync("/bin/zsh", ["-c", command], {
        cwd: ROOT,
        encoding: "utf8",
        maxBuffer: spec.budget?.max_output_bytes || 8 * 1024 * 1024,
        timeout: (spec.budget?.wall_clock_sec || 300) * 1000,
      });
      commandsOk++;
    } catch (err) {
      output = err.stdout?.toString("utf8") || "";
      const errMsg = err.message || String(err);
      transcriptParts.push(`ERROR: ${errMsg}`);
      exitCode = err.status ?? 1;
      if (err.signal) {
        transcriptParts.push(`SIGNAL: ${err.signal}`);
      }
    }
    transcriptParts.push(output);
    transcriptParts.push(`(took ${Date.now() - start}ms)`);
    transcriptParts.push("");

    if (output.trim()) {
      try {
        lastParsed = JSON.parse(output);
      } catch {
        // not JSON, ignore
      }
    }
  }

  const counters = { commands_ok: commandsOk };
  if (lastParsed !== null) {
    const keys = Object.keys(lastParsed).length;
    counters[`${agentId}_keys`] = keys;
    if (Array.isArray(lastParsed)) {
      counters[`${agentId}_rows`] = lastParsed.length;
    } else if (Array.isArray(lastParsed.hosts)) {
      counters[`${agentId}_rows`] = lastParsed.hosts.length;
    }
  }

  return {
    transcript: transcriptParts.join("\n"),
    counters,
    exitCode,
    commandsOk,
  };
}

function buildObservation({ agentId, spec, taskId, transcript, counters, exitCode }) {
  const domain = DOMAIN_BY_AGENT[agentId];
  const sourceSHA256 = `sha256:${sha256Hex(transcript)}`;
  const command = (spec.commands?.allow || []).join("; ");
  const progressMarker = spec.progress_marker || `${agentId}-live-observation`;

  const provenance = {
    source_root: ROOT,
    source_rev: gitRev(),
    target_build: targetBuild(),
    input_sha256: sourceSHA256,
    artifact_sha256: "PENDING",
    mode: "current",
  };

  return {
    schema: "appleworm.agent.domain_observation/v1",
    domain,
    agent_id: agentId,
    task_id: taskId,
    source: transcript,
    source_kind: "live-command",
    source_sha256: sourceSHA256,
    command,
    exit_code: exitCode,
    present: exitCode === 0,
    changed: true,
    counters,
    progress_marker: progressMarker,
    trace_key: `parity:${domain}`,
    expected_artifact: `${domain} observation appended`,
    provenance,
  };
}

function normalizeBatch(rawPath, agentId, taskId, registryRev) {
  const outDir = path.join(WORK_DIR, agentId);
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const batchPath = path.join(outDir, `batch-${taskId}.json`);

  mem([
    "agentd",
    "normalize-result",
    "-agent-id",
    agentId,
    "-task-id",
    taskId,
    "-registry-rev",
    registryRev,
    "-input",
    rawPath,
    "-output",
    batchPath,
  ]);

  return batchPath;
}

function buildBatch({ agentId, spec, registryRev, transcript, counters, exitCode, runId }) {
  const taskId = `${agentId}:observe:${Date.now()}`;
  const observation = buildObservation({ agentId, spec, taskId, transcript, counters, exitCode });

  const provenance = { ...observation.provenance };

  const raw = {
    schema: "appleworm.agent.result/v1",
    task: {
      task_id: taskId,
      agent_id: agentId,
      run_id: runId || taskId,
      mode: "observe",
      permission_profile: spec.permission_profile || "readonly-local",
      registry_rev: registryRev,
    },
    provenance,
    events: [{ type: "agent/domain_observation", payload: observation }],
  };

  const outDir = path.join(WORK_DIR, agentId);
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const rawPath = path.join(outDir, `raw-${taskId}.json`);
  fs.writeFileSync(rawPath, JSON.stringify(raw, null, 2) + "\n", { mode: 0o600 });

  const batchPath = normalizeBatch(rawPath, agentId, taskId, registryRev);
  return JSON.parse(fs.readFileSync(batchPath, "utf8"));
}

function appendBatchToLog(batch, registryRev) {
  const batchPath = path.join(WORK_DIR, batch.task.agent_id, `batch-${batch.task.task_id}.json`);
  fs.writeFileSync(batchPath, JSON.stringify(batch, null, 2) + "\n", { mode: 0o600 });

  const validation = JSON.parse(
    mem([
      "agentd",
      "validate-result",
      "-kind",
      "batch",
      "-registry-rev",
      registryRev,
      "-idempotency-key",
      batch.idempotency.key,
      "-input",
      batchPath,
    ]),
  );
  if (!validation.ok) {
    throw new Error(`batch invalid for ${batch.task.agent_id}: ${JSON.stringify(validation.errors)}`);
  }

  const append = JSON.parse(
    memAppend([
      "agentd",
      "append-batch",
      "-registry-rev",
      registryRev,
      "-idempotency-key",
      batch.idempotency.key,
      "-input",
      batchPath,
      "-log",
      EVENT_LOG_PATH,
      "-status-out",
      STATUS_OUT_PATH,
    ]),
  );
  if (append.status !== "appended" && append.status !== "duplicate") {
    throw new Error(`append failed for ${batch.task.agent_id}: ${JSON.stringify(append)}`);
  }
  return append;
}

function runParityObservers(registry, registryRev) {
  const results = [];
  for (const [agentId, spec] of Object.entries(registry)) {
    if (!PARITY_OBSERVERS.has(agentId)) continue;
    if (!agentEnabled(agentId, spec)) continue;

    const { transcript, counters, exitCode } = runAgentCommands(agentId, spec);
    const batch = buildBatch({ agentId, spec, registryRev, transcript, counters, exitCode });
    const append = appendBatchToLog(batch, registryRev);
    results.push({
      agent_id: agentId,
      domain: DOMAIN_BY_AGENT[agentId],
      task_id: batch.task.task_id,
      append_status: append.status,
      events_appended: append.events_appended || 0,
    });
  }
  return results;
}

function runSim() {
  const output = execFileSync(process.execPath, [path.join(ROOT, "runner", "agentd-sim.mjs")], {
    cwd: ROOT,
    env: { ...process.env, APPLEWORM_AGENTD_LIVE_APPEND: "0" },
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    timeout: 180000,
  });
  return JSON.parse(output);
}

function assertModeAllowed(mode) {
  if (!MODES.has(mode)) throw new Error(`unknown agentd mode ${mode}`);
  const localDisabled = fs.existsSync(LOCAL_DISABLED);
  const override = process.env.APPLEWORM_AGENTD_LOCAL_LIVE_OVERRIDE === "1";
  if (localDisabled && !LOCAL_ALLOWED.has(mode) && !override) {
    throw new Error(`refusing agentd mode ${mode} on local-disabled checkout; only off, sim, or dry-run are allowed without APPLEWORM_AGENTD_LOCAL_LIVE_OVERRIDE=1`);
  }
  if ((mode === "verify-adapter" || mode === "maintain") && process.env.APPLEWORM_AGENTD_ENABLE_SCOUT_SHELL === "1") {
    throw new Error(`${mode} cannot share a process with scout shell profiles`);
  }
}

function runOnce(mode) {
  const localDisabled = fs.existsSync(LOCAL_DISABLED);
  if (mode === "off") {
    return {
      schema: "appleworm.agentd.supervisor_status/v1",
      ok: true,
      mode,
      local_disabled: localDisabled,
      registry_rev: "",
      enabled_agents: [],
      actions: ["off"],
    };
  }

  return withSingletonLock(mode, () => {
    const registryBundle = registryRev();
    const registry = loadRegistry();
    const status = {
      schema: "appleworm.agentd.supervisor_status/v1",
      ok: true,
      mode,
      local_disabled: localDisabled,
      registry_rev: registryBundle.registry_rev,
      enabled_agents: [],
      actions: [],
    };

    if (mode === "sim") {
      status.actions.push("offline-fixture-replay");
      status.simulation = runSim();
      return status;
    }

    if (mode === "dry-run") {
      status.actions.push("registry-validated");
      status.actions.push("no-live-append");
      return status;
    }

    if (["observe", "parity-observe", "shadow-observe"].includes(mode)) {
      status.actions.push("parity-observers");
      const observerResults = runParityObservers(registry, registryBundle.registry_rev);
      status.enabled_agents = observerResults.map((r) => r.agent_id);
      status.observer_results = observerResults;
      return status;
    }

    status.actions.push("mode-validated-only");
    return status;
  });
}

function acquireSingletonLock(mode) {
  fs.mkdirSync(LOCK_DIR, { recursive: true, mode: 0o700 });
  try {
    return withFileLockSync(LOCK_PATH, () => {
      let fd;
      try {
        fd = fs.openSync(LOCK_PATH, "wx", 0o600);
      } catch (err) {
        if (err.code !== "EEXIST") throw err;
        const staleFd = fs.openSync(LOCK_PATH, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
        let before;
        try {
          before = fs.fstatSync(staleFd);
          if (!before.isFile() || before.nlink !== 1) throw new Error("lock is not a private regular file");
          const buffer = Buffer.alloc(4097);
          const count = fs.readSync(staleFd, buffer, 0, buffer.length, 0);
          if (count > 4096) throw new Error("lock owner record is oversized");
          const owner = JSON.parse(buffer.subarray(0, count).toString("utf8"));
          if (!Number.isSafeInteger(owner?.pid) || owner.pid <= 0) throw new Error("lock owner is unknown");
          try {
            process.kill(owner.pid, 0);
            throw new Error(`lock owner ${owner.pid} is still alive`);
          } catch (probeError) {
            if (probeError.code !== "ESRCH") throw probeError;
          }
        } finally {
          fs.closeSync(staleFd);
        }
        const current = fs.lstatSync(LOCK_PATH);
        if (current.dev !== before.dev || current.ino !== before.ino
            || current.size !== before.size || current.mtimeMs !== before.mtimeMs
            || current.ctimeMs !== before.ctimeMs) throw new Error("lock changed during owner check");
        fs.unlinkSync(LOCK_PATH);
        fd = fs.openSync(LOCK_PATH, "wx", 0o600);
      }
      const owner = JSON.stringify({ pid: process.pid, mode, started_at: new Date().toISOString() }) + "\n";
      let acquired = false;
      let owned;
      try {
        owned = fs.fstatSync(fd);
        fs.writeFileSync(fd, owner);
        fs.fsyncSync(fd);
        acquired = true;
        return { fd, owner };
      } finally {
        if (!acquired) {
          try {
            const current = fs.lstatSync(LOCK_PATH);
            if (owned && current.dev === owned.dev && current.ino === owned.ino) fs.unlinkSync(LOCK_PATH);
          } catch {}
          try { fs.closeSync(fd); } catch {}
        }
      }
    }, { staleMs: Number.MAX_SAFE_INTEGER, timeoutMs: 1000 });
  } catch (err) {
    throw new Error(`agentd singleton lock unavailable at ${LOCK_PATH}: ${err.message}`);
  }
}

function releaseSingletonLock(lock) {
  try {
    withFileLockSync(LOCK_PATH, () => {
      try {
        const owned = fs.fstatSync(lock.fd);
        const currentFd = fs.openSync(LOCK_PATH, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
        try {
          const current = fs.fstatSync(currentFd);
          if (!current.isFile() || current.dev !== owned.dev || current.ino !== owned.ino) return;
          const buffer = Buffer.alloc(Buffer.byteLength(lock.owner) + 1);
          const count = fs.readSync(currentFd, buffer, 0, buffer.length, 0);
          const latest = fs.lstatSync(LOCK_PATH);
          if (buffer.subarray(0, count).toString("utf8") === lock.owner
              && latest.dev === owned.dev && latest.ino === owned.ino) fs.unlinkSync(LOCK_PATH);
        } finally {
          fs.closeSync(currentFd);
        }
      } catch (err) {
        if (err.code !== "ENOENT") throw err;
      }
    }, { staleMs: Number.MAX_SAFE_INTEGER, timeoutMs: 1000 });
  } finally {
    fs.closeSync(lock.fd);
  }
}

function withSingletonLock(mode, fn) {
  const lock = acquireSingletonLock(mode);
  try {
    return fn();
  } finally {
    releaseSingletonLock(lock);
  }
}

async function withSingletonLockAsync(mode, fn) {
  const lock = acquireSingletonLock(mode);
  try {
    return await fn();
  } finally {
    releaseSingletonLock(lock);
  }
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runLoop(mode) {
  const localDisabled = fs.existsSync(LOCAL_DISABLED);
  if (localDisabled && !LOCAL_ALLOWED.has(mode) && process.env.APPLEWORM_AGENTD_LOCAL_LIVE_OVERRIDE !== "1") {
    throw new Error(`refusing agentd loop mode ${mode} on local-disabled checkout`);
  }

  let shutdown = false;
  function onSignal() {
    shutdown = true;
  }
  process.on("SIGTERM", onSignal);
  process.on("SIGINT", onSignal);

  const registryBundle = registryRev();
  const registry = loadRegistry();
  const enabledAgents = Object.entries(registry)
    .filter(([id, spec]) => PARITY_OBSERVERS.has(id) && agentEnabled(id, spec))
    .map(([id, spec]) => ({ id, spec, interval: agentInterval(id, spec) }));

  return withSingletonLockAsync(mode, async () => {
    while (!shutdown) {
      const iterationStart = Date.now();
      for (const { id, spec } of enabledAgents) {
        if (shutdown) break;
        try {
          const { transcript, counters, exitCode } = runAgentCommands(id, spec);
          const batch = buildBatch({ agentId: id, spec, registryRev: registryBundle.registry_rev, transcript, counters, exitCode });
          appendBatchToLog(batch, registryBundle.registry_rev);
        } catch (err) {
          console.error(`agentd: observer ${id} failed: ${err.message}`);
        }
      }

      if (shutdown) break;
      const shortestInterval = enabledAgents.length > 0
        ? Math.min(...enabledAgents.map((a) => a.interval.intervalSec))
        : 60;
      const shortestJitter = enabledAgents.length > 0
        ? Math.min(...enabledAgents.map((a) => a.interval.jitterSec))
        : 0;
      const jitterMs = shortestJitter > 0 ? Math.floor(Math.random() * shortestJitter * 1000) : 0;
      const sleepMsValue = Math.max(1000, shortestInterval * 1000 - (Date.now() - iterationStart) + jitterMs);
      await sleepMs(sleepMsValue);
    }

    return {
      schema: "appleworm.agentd.supervisor_status/v1",
      ok: true,
      mode,
      local_disabled: localDisabled,
      registry_rev: registryBundle.registry_rev,
      enabled_agents: enabledAgents.map((a) => a.id),
      actions: ["loop-exit"],
    };
  });
}

try {
  const opts = parseArgs(process.argv.slice(2));
  const mode = requestedMode(opts.mode);
  assertModeAllowed(mode);

  if (!opts.once && !LOCAL_ALLOWED.has(mode)) {
    runLoop(mode).then((status) => {
      console.log(JSON.stringify(status, null, 2));
      process.exit(0);
    }).catch((err) => {
      console.error(`agentd: ${err.message}`);
      process.exit(1);
    });
  } else {
    console.log(JSON.stringify(runOnce(mode), null, 2));
  }
} catch (err) {
  console.error(`agentd: ${err.message}`);
  process.exit(1);
}
