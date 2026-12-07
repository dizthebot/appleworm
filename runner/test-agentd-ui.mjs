#!/usr/bin/env node
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-agentd-ui-"));
const statusPath = path.join(tmp, "agent_status.json");
const logPath = path.join(tmp, "hunt_events.jsonl");
fs.writeFileSync(statusPath, JSON.stringify({ schema: "appleworm.agent_status/v1", ui: { readonly: true }, platforms: { macos: { present: false } } }));

function request(url, method = "GET") {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

const child = spawn(process.execPath, [path.join(ROOT, "runner", "agentd-ui.mjs"), "--port", "0", "--status", statusPath, "--log", logPath], {
  cwd: ROOT,
  env: { ...process.env, APPLEWORM_AGENTD_LIVE_APPEND: "0" },
  stdio: ["ignore", "pipe", "pipe"],
});

let stderr = "";
child.stderr.on("data", (chunk) => { stderr += String(chunk); });

const ready = await new Promise((resolve, reject) => {
  let stdout = "";
  const timer = setTimeout(() => reject(new Error(`ui did not start: ${stderr}`)), 30000);
  child.stdout.on("data", (chunk) => {
    stdout += String(chunk);
    const line = stdout.split("\n").find((entry) => entry.trim().startsWith("{"));
    if (line) {
      clearTimeout(timer);
      resolve(JSON.parse(line));
    }
  });
});

try {
  assert.equal(ready.schema, "appleworm.agentd.ui_ready/v1");
  assert.equal(ready.readonly, true);
  assert.match(ready.url, /^http:\/\/127\.0\.0\.1:/);

  const status = await request(`${ready.url}/agent_status.json`);
  assert.equal(status.status, 200);
  assert.equal(status.headers["x-appleworm-agentd-readonly"], "true");
  assert.equal(JSON.parse(status.body).schema, "appleworm.agent_status/v1");

  const denied = await request(`${ready.url}/agent_status.json`, "POST");
  assert.equal(denied.status, 405);
  assert.match(denied.body, /readonly-ui-rejects-mutation/);

  const trace = await request(`${ready.url}/trace?task=missing`);
  assert.equal(trace.status, 200);
  assert.equal(JSON.parse(trace.body).schema, "appleworm.agentd.trace/v1");
} finally {
  if (child.exitCode === null && child.signalCode === null) {
    const exitPromise = once(child, "exit");
    child.kill("SIGTERM");
    const exited = await Promise.race([
      exitPromise.then(() => true),
      new Promise((resolve) => {
        const timer = setTimeout(() => resolve(false), 5000);
        timer.unref();
      }),
    ]);
    if (!exited && child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
      await exitPromise;
    }
  }
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log("agentd-ui-ok");
