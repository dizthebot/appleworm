#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { tokenEfficiency } from "./pipeline-metrics.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-token-efficiency-"));
fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
const now = Math.floor(Date.now() / 1000);
const rows = [
  {
    unix: now - 60,
    lead_key: "lead-a",
    queue_kind: "high-reward-lead",
    mode: "yield-escalation",
    est_tokens: 9000,
    had_progress: false,
    provider_no_work: false,
    cooldown_until_unix: now + 3600,
  },
  {
    unix: now - 50,
    lead_key: "lead-a",
    queue_kind: "high-reward-lead",
    mode: "yield-escalation",
    est_tokens: 8000,
    had_progress: false,
    provider_no_work: true,
    cooldown_until_unix: 0,
  },
  {
    unix: now - 40,
    lead_key: "lead-b",
    queue_kind: "variant-diff",
    mode: "yield-escalation",
    est_tokens: 7000,
    had_progress: true,
    provider_no_work: false,
    cooldown_until_unix: 0,
  },
  {
    unix: now - 9 * 86400,
    lead_key: "old-lead",
    mode: "breadth-forced",
    est_tokens: 50000,
    had_progress: false,
    cooldown_until_unix: 0,
  },
];
fs.writeFileSync(
  path.join(root, "data", "learning", "model_cycle_progress.jsonl"),
  rows.map((row) => JSON.stringify(row)).join("\n") + "\n",
);

const metrics = tokenEfficiency(root);
assert.equal(metrics.rows_24h, 3);
assert.equal(metrics.no_progress_rows_24h, 2);
assert.equal(metrics.tokens_24h, 24000);
assert.equal(metrics.no_progress_tokens_24h, 17000);
assert.equal(metrics.action_no_progress_tokens_24h, 9000);
assert.equal(metrics.action_no_progress_rows_24h, 1);
assert.equal(metrics.action_no_progress_rate_24h, 1 / 3);
assert.equal(metrics.provider_no_work_tokens_24h, 8000);
assert.equal(metrics.provider_no_work_rate_24h, 8000 / 24000);
assert.equal(metrics.lost_tokens_24h, 17000);
assert.equal(metrics.cooled_now, 1);
assert.equal(metrics.by_mode_24h[0].mode, "yield-escalation");
assert.equal(metrics.by_mode_24h[0].action_no_progress_tokens, 9000);
assert.equal(metrics.by_mode_24h[0].provider_no_work_tokens, 8000);
assert.equal(metrics.top_no_progress_leads_24h[0].lead_key, "lead-a");
assert.equal(metrics.top_action_no_progress_leads_24h[0].lead_key, "lead-a");
assert.equal(metrics.top_provider_no_work_leads_24h[0].lead_key, "lead-a");
assert.equal(metrics.loss_buckets_24h[0].kind, "no-progress");
assert.equal(metrics.loss_buckets_24h[1].kind, "provider-no-work");

console.log("ok test-pipeline-metrics-token-efficiency");
