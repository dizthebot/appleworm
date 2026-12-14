#!/usr/bin/env node
// Typed claude-refusal metric + overseer source-request filer. Detection keys ONLY off the typed
// feedback fields failure_class="content-flag" and backend="claude" -- never refusal prose.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  claudeRefusalCallEvents,
  claudeRefusalMetrics,
  claudeRefusalSpikeFinding,
  fileClaudeRefusalSourceRequest,
  renderClaudeRefusalLine,
} from "./pipeline-metrics.mjs";

const ev = (i, o = {}, p = {}) => ({ unix: 1000 + i, type: "provider_call/completed", payload: { role: "hunter", provider: "claude", model: "claude-sonnet-5-5", lead_key: "", status: "ok", failure_class: "none", ...p }, ...o });
const flag = (i, p = {}) => ev(i, {}, { failure_class: "content-flag", ...p });

// metrics: rate, window, per-model denominators, top leads; prose, other providers/roles/types ignored
{
  const rows = [];
  for (let i = 0; i < 20; i++) rows.push(i % 4 === 0 ? flag(i, { lead_key: i % 8 === 0 ? "hot" : `l${i}`, model: i % 8 === 0 ? "claude-opus-5-5" : "claude-sonnet-5-5" }) : ev(i, {}, { note: "flagged content-flag refusal" }));
  rows.push(flag(50, { provider: "codex" }), flag(51, { role: "overseer" }), { unix: 52, type: "provider_call/started", payload: { role: "hunter", provider: "claude", failure_class: "content-flag" } });
  const m = claudeRefusalMetrics(rows, { window: 20 });
  assert.equal(m.window_cycles, 20);
  assert.equal(m.claude_content_flag, 5);
  assert.equal(m.rate, 0.25);
  assert.equal(m.top_leads[0][0], "hot");
  assert.deepEqual(Object.keys(m.by_model).sort(), ["claude-opus-5-5", "claude-sonnet-5-5"]);
  assert.deepEqual(m.by_model["claude-opus-5-5"], { refusals: 3, cycles: m.by_model["claude-opus-5-5"].cycles, rate: 3 / m.by_model["claude-opus-5-5"].cycles });
  assert.match(renderClaudeRefusalLine(m), /claude_content_flag=5/);
  assert.equal(claudeRefusalMetrics([]).rate, 0);
  // window keeps the MOST RECENT calls
  const old = [...Array(30)].map((_, i) => flag(i)).concat([...Array(20)].map((_, i) => ev(100 + i)));
  assert.equal(claudeRefusalMetrics(old, { window: 20 }).claude_content_flag, 0);
}

// finding selection: only WARN/CRIT claude-refusal-spike with a numeric rate
{
  assert.equal(claudeRefusalSpikeFinding([{ level: "OK", key: "claude-refusal-spike", rate: 0.5 }]), null);
  assert.equal(claudeRefusalSpikeFinding([{ level: "WARN", key: "other" }]), null);
  assert.equal(claudeRefusalSpikeFinding("garbage"), null);
  const f = { level: "WARN", key: "claude-refusal-spike", rate: 0.35, window_cycles: 20, claude_content_flag: 7, threshold: 0.15, top_leads: [["hot", 3]], models: ["claude-opus-5-5"] };
  assert.equal(claudeRefusalSpikeFinding([{ level: "OK", key: "x" }, f]), f);
  // default-open (field missing/ledger unreadable) WARN has rate null: still returned, filer says why
  const blind = { level: "WARN", key: "claude-refusal-spike", rate: null, detail: "unreadable" };
  assert.equal(claudeRefusalSpikeFinding([blind]), blind);
}

// filer: writes anchored request once, dedupes within cooldown, re-files after, skips blind findings
{
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "refusal-req-"));
  const f = { level: "WARN", key: "claude-refusal-spike", rate: 0.35, window_cycles: 20, claude_content_flag: 7, threshold: 0.15, top_leads: [["hot", 3]], models: ["claude-opus-5-5", "claude-sonnet-5-5"] };
  const t0 = Date.UTC(2026, 11, 14, 12, 0, 0);
  const r1 = fileClaudeRefusalSourceRequest(root, f, { nowMs: t0, cooldownMs: 6 * 3600e3 });
  assert.equal(r1.filed, true);
  const body = fs.readFileSync(r1.path, "utf8");
  for (const needle of ["runner/lib/hunt-work-order.mjs", "runner/hunt-orchestrator.mjs", "35%", "20", "hot", "claude-opus-5-5", "content-flag"]) assert.ok(body.includes(needle), needle);
  assert.ok(!/\/Users\/|OE1\d{8}/.test(body));
  assert.ok(r1.path.includes(path.join("work", "overseer-source-requests")));
  const r2 = fileClaudeRefusalSourceRequest(root, f, { nowMs: t0 + 3600e3, cooldownMs: 6 * 3600e3 });
  assert.equal(r2.filed, false); assert.equal(r2.reason, "open-request-exists");
  // retired (moved to resolved/) inside cooldown still dedupes
  const resolved = path.join(path.dirname(r1.path), "resolved"); fs.mkdirSync(resolved, { recursive: true });
  fs.renameSync(r1.path, path.join(resolved, path.basename(r1.path)));
  fs.utimesSync(path.join(resolved, path.basename(r1.path)), new Date(t0), new Date(t0));
  assert.equal(fileClaudeRefusalSourceRequest(root, f, { nowMs: t0 + 3600e3, cooldownMs: 6 * 3600e3 }).reason, "cooldown");
  assert.equal(fileClaudeRefusalSourceRequest(root, f, { nowMs: t0 + 7 * 3600e3, cooldownMs: 6 * 3600e3 }).filed, true);
  const blindRoot = fs.mkdtempSync(path.join(os.tmpdir(), "refusal-req-"));
  const rb = fileClaudeRefusalSourceRequest(blindRoot, { level: "WARN", key: "claude-refusal-spike", rate: null }, { nowMs: t0 });
  assert.equal(rb.filed, false); assert.equal(rb.reason, "no-measured-rate");
}
// reader: reads typed events from hunt_events.jsonl via the bounded tail reader, tolerates junk lines
{
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "refusal-ev-"));
  fs.mkdirSync(path.join(root, "data"), { recursive: true });
  const lines = [JSON.stringify({ unix: 1, type: "other", payload: {} }), "{broken", JSON.stringify(flag(2)), JSON.stringify(ev(3))];
  fs.writeFileSync(path.join(root, "data", "hunt_events.jsonl"), lines.join("\n") + "\n");
  const evs = claudeRefusalCallEvents(root);
  assert.equal(evs.length, 2);
  assert.equal(claudeRefusalMetrics(evs).claude_content_flag, 1);
  assert.deepEqual(claudeRefusalCallEvents(path.join(root, "nope")), []);
}
console.log("test-pipeline-metrics-claude-refusal: ok");
