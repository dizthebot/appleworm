#!/usr/bin/env node
// APPLEWORM build-change detector.
//
// Records the current host build (sw_vers -buildVersion) and detects when the
// runtime has moved to a newer Apple build. Static-audit campaigns no longer
// hardcode a build; the runner derives it from sw_vers. This detector gives
// the hunter/scheduler a typed signal to re-run campaigns after a software
// update so new builds are targeted automatically.
//
// Usage:
//   node runner/build-change-detector.mjs [--rerun]
//   APPLEWORM_RERUN_ON_BUILD_CHANGE=1 node runner/build-change-detector.mjs

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const STATUS_DIR = path.join(ROOT, "data", "status");
const STATUS_PATH = path.join(STATUS_DIR, "current_build.json");
const CAMPAIGN_DIR = path.join(ROOT, "config", "campaigns");
const RUNNER = path.join(ROOT, "runner", "static-audit-skill-runner.mjs");

function currentBuild() {
  const r = spawnSync("sw_vers", ["-buildVersion"], { encoding: "utf8", timeout: 10000 });
  if (r.status !== 0 || !r.stdout) {
    throw new Error(`sw_vers failed: ${r.stderr || r.stdout || "no output"}`);
  }
  return r.stdout.trim();
}

function loadStatus() {
  if (!existsSync(STATUS_PATH)) return { build: null, detected_at: null };
  try {
    return JSON.parse(readFileSync(STATUS_PATH, "utf8"));
  } catch {
    return { build: null, detected_at: null };
  }
}

function saveStatus(build) {
  mkdirSync(STATUS_DIR, { recursive: true });
  const now = new Date().toISOString();
  writeFileSync(STATUS_PATH, JSON.stringify({ build, detected_at: now, updated_at: now }, null, 2) + "\n");
}

function listAuditCampaigns() {
  if (!existsSync(CAMPAIGN_DIR)) return [];
  const files = [];
  for (const name of readdirSync(CAMPAIGN_DIR)) {
    if (name.endsWith("-audit.yaml")) files.push(path.join(CAMPAIGN_DIR, name));
  }
  return files.sort();
}

function rerunCampaigns() {
  const campaigns = listAuditCampaigns();
  console.log(`[build-change-detector] re-running ${campaigns.length} static-audit campaigns`);
  for (const campaign of campaigns) {
    const r = spawnSync(process.execPath, [RUNNER, "--campaign", campaign], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 300000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (r.status !== 0) {
      console.error(`[build-change-detector] campaign failed: ${path.basename(campaign)}`);
      console.error(r.stderr || r.stdout || "(no output)");
    } else {
      console.log(`[build-change-detector] ok: ${path.basename(campaign)}`);
    }
  }
}

function regressionReplay(build) {
  const script = path.join(ROOT, "scripts", "regression-replay.sh");
  console.log(`[build-change-detector] scheduling regression replay for ${build}`);
  const r = spawnSync("bash", [script, "--build", build, "--platform", "macos"], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 1800000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (r.status !== 0) {
    console.error(`[build-change-detector] regression-replay failed`);
    console.error(r.stderr || r.stdout || "(no output)");
  } else {
    console.log(`[build-change-detector] regression-replay ok`);
  }
}

function main() {
  const rerun = process.argv.includes("--rerun") || process.env.APPLEWORM_RERUN_ON_BUILD_CHANGE === "1";
  const build = currentBuild();
  const status = loadStatus();

  if (status.build === build) {
    console.log(`[build-change-detector] no change: ${build}`);
    return;
  }

  const previous = status.build || "unknown";
  console.log(`[build-change-detector] build changed: ${previous} -> ${build}`);
  saveStatus(build);

  if (rerun) {
    rerunCampaigns();
    regressionReplay(build);
  } else {
    console.log(`[build-change-detector] rerun skipped; pass --rerun or set APPLEWORM_RERUN_ON_BUILD_CHANGE=1`);
  }
}

main();
