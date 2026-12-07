#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_FIXTURE = path.join(ROOT, "fixtures", "agentd", "known-cve-rediscovery", "fixture.json");
const DEFAULT_PARITY_FIXTURE = path.join(ROOT, "fixtures", "agentd", "parity-domains", "fixture.json");
const DEFAULT_PLATFORM_FIXTURE = path.join(ROOT, "fixtures", "agentd", "platform-lanes", "fixture.json");

function parseArgs(argv) {
  const opts = {
    fixture: DEFAULT_FIXTURE,
    parityFixture: DEFAULT_PARITY_FIXTURE,
    platformFixture: DEFAULT_PLATFORM_FIXTURE,
    outDir: "",
    taskId: "",
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--fixture") opts.fixture = path.resolve(argv[++i]);
    else if (arg === "--parity-fixture") opts.parityFixture = path.resolve(argv[++i]);
    else if (arg === "--platform-fixture") opts.platformFixture = path.resolve(argv[++i]);
    else if (arg === "--out-dir") opts.outDir = path.resolve(argv[++i]);
    else if (arg === "--task-id") opts.taskId = argv[++i];
    else if (arg === "--help" || arg === "-h") {
      console.log("usage: node runner/agentd-sim.mjs [--fixture path] [--parity-fixture path] [--platform-fixture path] [--out-dir path] [--task-id id]");
      process.exit(0);
    } else {
      throw new Error(`unknown argument ${arg}`);
    }
  }
  return opts;
}

function appendBatch({ batchPath, batch, registryRev, logPath, statusPath }) {
  const validation = parseJSON(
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
    "validate-result",
  );
  if (!validation.ok) throw new Error(`batch invalid: ${JSON.stringify(validation.errors)}`);

  const append = parseJSON(
    mem([
      "agentd",
      "append-batch",
      "-registry-rev",
      registryRev,
      "-idempotency-key",
      batch.idempotency.key,
      "-input",
      batchPath,
      "-log",
      logPath,
      "-status-out",
      statusPath,
    ]),
    "append-batch",
  );
  if (append.status !== "appended") throw new Error(`offline append failed: ${JSON.stringify(append)}`);
  return { validation, append };
}

function mem(args) {
  const env = { ...process.env, APPLEWORM_AGENTD_LIVE_APPEND: "0" };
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

function readJSON(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function parseJSON(text, label) {
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(`${label} did not return JSON: ${err.message}\n${text}`);
  }
}

function assertCondition(condition, detail) {
  if (!condition) throw new Error(detail);
  return { ok: true, detail };
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function runSimulation(opts) {
  const fixture = path.resolve(opts.fixture);
  if (!fs.existsSync(fixture)) throw new Error(`fixture not found: ${fixture}`);
  const parityFixture = path.resolve(opts.parityFixture);
  if (!fs.existsSync(parityFixture)) throw new Error(`parity fixture not found: ${parityFixture}`);
  const platformFixture = path.resolve(opts.platformFixture);
  if (!fs.existsSync(platformFixture)) throw new Error(`platform fixture not found: ${platformFixture}`);
  const outDir = ensureDir(opts.outDir || fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-agentd-sim-")));
  const batchPath = path.join(outDir, "result-batch.json");
  const logPath = path.join(outDir, "hunt_events.jsonl");
  const statusPath = path.join(outDir, "agent_status.json");

  const registry = parseJSON(mem(["agentd", "registry-rev"]), "registry-rev");
  if (!registry.ok) throw new Error(`registry invalid: ${JSON.stringify(registry.errors)}`);
  const taskArgs = opts.taskId ? ["-task-id", opts.taskId] : [];

  mem([
    "agentd",
    "cve-backtest",
    "-agent-id",
    "cve-miss-reviewer",
    ...taskArgs,
    "-registry-rev",
    registry.registry_rev,
    "-input",
    fixture,
    "-output",
    batchPath,
  ]);
  const batch = readJSON(batchPath);

  const { validation, append } = appendBatch({ batchPath, batch, registryRev: registry.registry_rev, logPath, statusPath });

  const parityDomains = ["packages", "escalation", "resources", "providers", "coverage", "audits"];
  const parityTasks = [];
  for (const domain of parityDomains) {
    const parityBatchPath = path.join(outDir, `parity-${domain}.json`);
    mem([
      "agentd",
      "parity-fixture",
      "-domain",
      domain,
      "-registry-rev",
      registry.registry_rev,
      "-input",
      parityFixture,
      "-output",
      parityBatchPath,
    ]);
    const parityBatch = readJSON(parityBatchPath);
    appendBatch({ batchPath: parityBatchPath, batch: parityBatch, registryRev: registry.registry_rev, logPath, statusPath });
    parityTasks.push(parityBatch.task.task_id);
  }

  const platformBatchPath = path.join(outDir, "platform-proof-lanes.json");
  mem([
    "agentd",
    "platform-fixture",
    "-observer",
    "proof-lanes",
    "-registry-rev",
    registry.registry_rev,
    "-input",
    platformFixture,
    "-output",
    platformBatchPath,
  ]);
  const platformBatch = readJSON(platformBatchPath);
  appendBatch({ batchPath: platformBatchPath, batch: platformBatch, registryRev: registry.registry_rev, logPath, statusPath });

  const status = readJSON(statusPath);
  const trace = parseJSON(mem(["agentd", "trace", "-task", batch.task.task_id, "-log", logPath]), "trace");
  const parityTrace = parseJSON(mem(["agentd", "trace", "-task", parityTasks[0], "-log", logPath]), "trace");
  const platformTrace = parseJSON(mem(["agentd", "trace", "-capability", "ios-physical-device", "-log", logPath]), "platform-trace");
  const domainParity = parseJSON(mem(["agentd", "doctor", "-check", "domain-parity", "-log", logPath]), "domain-parity");

  const proposalCount = batch.events.filter((event) => event.type === "agent/proposal").length;
  const demandCount = batch.events.filter((event) => event.type === "capability/demanded").length;
  const assertions = [
    assertCondition(batch.schema === "appleworm.agentd.result_batch/v1", "normalized batch schema is agentd result_batch v1"),
    assertCondition(validation.ok === true, "batch validates before append"),
    assertCondition(append.events_appended === batch.events.length + 1, "append wrote events plus terminal marker"),
    assertCondition(status.schema === "appleworm.agent_status/v1", "agent_status projected from offline log"),
    assertCondition((status.domains?.cves?.backtests_total || 0) > 0, "CVE backtest counters are present"),
    assertCondition(proposalCount > 0, "fixture emitted at least one proposal"),
    assertCondition(demandCount > 0, "fixture emitted at least one capability demand"),
    assertCondition(trace.status === "found" && trace.timeline.length > 0, "trace explains replayed task"),
    assertCondition(parityDomains.every((domain) => status.domains?.[domain]?.present === true), "all P0.5 parity domains are present"),
    assertCondition(domainParity.ok === true && domainParity.checks?.[0]?.status === "pass", "domain parity doctor passes after replay"),
    assertCondition(parityTrace.status === "found" && parityTrace.timeline.some((event) => event.domain === "packages"), "trace explains parity domain observation"),
    assertCondition(status.platforms?.ios?.present === true && status.platforms?.ipados?.present === true && status.platforms?.macos?.present === true, "P0.6 platform summaries are present"),
    assertCondition((status.platforms?.proof_gaps || []).some((gap) => gap.capability_key === "ios-physical-device" && gap.state === "missing"), "iOS physical proof gap is projected"),
    assertCondition((status.domains?.capabilities?.demands || []).some((demand) => demand.capability === "ios-physical-device" && demand.blocking === true), "iOS physical proof gap opens a capability demand"),
    assertCondition(platformTrace.status === "found" && platformTrace.blockers.some((blocker) => blocker.id.includes("ios-physical-device")), "trace explains platform proof capability demand"),
  ];

  return {
    schema: "appleworm.agentd.sim_result/v1",
    ok: true,
    fixture,
    parity_fixture: parityFixture,
    platform_fixture: platformFixture,
    out_dir: outDir,
    registry_rev: registry.registry_rev,
    task_id: batch.task.task_id,
    idempotency_key: batch.idempotency.key,
    result_batch: batchPath,
    offline_log: logPath,
    agent_status: statusPath,
    trace_status: trace.status,
    parity_trace_status: parityTrace.status,
    platform_trace_status: platformTrace.status,
    assertions,
  };
}

try {
  console.log(JSON.stringify(runSimulation(parseArgs(process.argv.slice(2))), null, 2));
} catch (err) {
  console.error(`agentd-sim: ${err.message}`);
  process.exit(1);
}
