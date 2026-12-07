#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");

function region(startNeedle, endNeedle) {
  const start = source.indexOf(startNeedle);
  assert.ok(start >= 0, `missing start needle ${startNeedle}`);
  const end = source.indexOf(endNeedle, start);
  assert.ok(end > start, `missing end needle ${endNeedle}`);
  return source.slice(start, end);
}

const helperRegion = region("function resourcePostureSummary(", "\nfunction resourceThrottledPromptPreflight(");
const cveRegion = region("function cveIntel(", "\n// recentPackages");
const feedbackRegion = region("function feedbackIssues(", "\n// topRecurringErrors");
const ingestRegion = region("function ingestLogFeedback(", "\n\nfunction packageLintProbeDir");
const usageRegion = region("function usageDigest(", "\nfunction selfAuditHealthSummary");

function buildHarness(env = {}, options = {}) {
  const calls = [];
  const fakeProcess = { env };
  const fakeFs = {
    readFileSync(p) {
      calls.push(`fs:${p}`);
      if (String(p).endsWith("data/learning/findings.jsonl")) {
        return options.findingsLedger ?? '{"id":1}\n{"id":2}\n';
      }
      throw new Error(`unexpected fs read ${p}`);
    },
  };
  const fakeConsole = { log: (msg) => calls.push(`console:${msg}`) };
  function sh(cmd, timeout) {
    calls.push(`sh:${cmd}:${timeout || ""}`);
    if (cmd.includes("intel stats")) {
      return JSON.stringify({
        total_cves: 9,
        apple_specific: 2,
        by_severity: { high: 2, medium: 1 },
        by_category: { memory_corruption: 3, privacy: 1 },
      });
    }
    if (cmd.includes("feedback issues")) return "FEEDBACK ISSUES\nsource=doctor target=payout loop open result=WARN";
    if (cmd.includes("feedback ingest-logs")) return "ingested log feedback: 1 signature(s)";
    if (cmd.includes("hunt cycle")) return "12\n";
    if (cmd.includes("usage cap")) return "3\n";
    if (cmd.includes("routing cycles to codex")) return "1\n";
    return "";
  }
  function mem(args) {
    calls.push(`mem:${args.join(" ")}`);
    if (args[0] === "recall") return options.recallText ?? "confirmed findings: 68";
    if (args[0] === "effect") return "intervention effect: stable";
    if (args[0] === "escalate-list") return "";
    return "";
  }
  function clip(value, limit) {
    const s = String(value || "");
    return s.length > limit ? s.slice(0, limit) : s;
  }
  function filterResolvedFeedbackIssues(text, doctorOutput) {
    calls.push(`filter-doctor:${doctorOutput || ""}`);
    return text;
  }
  function currentDoctorOutput() {
    calls.push("doctor");
    return "[PASS] feedback issues";
  }
  const exports = new Function(
    "path",
    "process",
    "MEM",
    "CVE_SYNC_TIMEOUT_MS",
    "ROOT",
    "sh",
    "mem",
    "clip",
    "filterResolvedFeedbackIssues",
    "currentDoctorOutput",
    "fs",
    "console",
    `${helperRegion}\n${cveRegion}\n${feedbackRegion}\n${ingestRegion}\n${usageRegion}\nreturn { cveIntel, feedbackIssues, ingestLogFeedback, promptMemory, usageDigest };`,
  )(path, fakeProcess, "/repo/bin/appleworm-mem", 90000, "/repo", sh, mem, clip, filterResolvedFeedbackIssues, currentDoctorOutput, fakeFs, fakeConsole);
  return { ...exports, calls };
}

const activePreflight = {
  resource_throttled: true,
  summary: 'mode=vm-heavy pause=false worker_cap=1 counts={"verify_vm":1,"mlx":1} reasons=heavy=1',
};

{
  const h = buildHarness();
  const summary = h.cveIntel(activePreflight);
  assert.match(summary, /^cached total 9 CVEs/, "throttled CVE intel must return cached stats");
  assert.ok(h.calls.some((c) => c.includes("intel stats")), "throttled CVE intel must read cached stats");
  assert.ok(!h.calls.some((c) => c.includes("intel sync")), "throttled CVE intel must not run network sync");
}

{
  const h = buildHarness();
  const summary = h.cveIntel({ resource_throttled: false, summary: "mode=frontier" });
  assert.match(summary, /^total 9 CVEs/, "unthrottled CVE intel should not be labelled cached");
  assert.ok(h.calls.some((c) => c.includes("intel sync")), "unthrottled CVE intel must still refresh upstream data");
}

{
  const h = buildHarness();
  const issues = h.feedbackIssues(activePreflight);
  assert.match(issues, /lightweight local lane/, "throttled feedback issues must advertise lightweight lane");
  assert.ok(h.calls.some((c) => c.includes("feedback issues -n 8")), "throttled feedback issue scan must use a smaller bound");
  assert.ok(!h.calls.includes("doctor"), "throttled feedback issue scan must avoid doctor subprocess");
}

{
  const h = buildHarness();
  const out = h.ingestLogFeedback(activePreflight);
  assert.match(out, /bounded n=800/, "throttled log ingest must report bounded line count");
  assert.ok(h.calls.some((c) => c.includes("feedback ingest-logs") && c.includes("-n 800")), "throttled log ingest must run bounded local ingestion");
}

{
  const h = buildHarness({ APPLEWORM_RESOURCE_THROTTLED_LOG_LINES: "5000" });
  h.ingestLogFeedback(activePreflight);
  assert.ok(h.calls.some((c) => c.includes("-n 1200")), "throttled log ingest env override must be capped");
}

{
  const h = buildHarness();
  assert.equal(h.promptMemory("current memory recall", ["recall"], activePreflight), "confirmed findings: 68");
  assert.ok(h.calls.includes("mem:recall"), "throttled prompt memory must still read local recall");
}

{
  const h = buildHarness();
  const line = h.usageDigest(activePreflight);
  assert.match(line, /68 finding candidate rows\/escalations/, "throttled usage digest must keep finding candidate count");
  assert.ok(h.calls.includes("mem:recall"), "throttled usage digest must still read local recall");
  assert.doesNotMatch(line, /skipped\(resource-throttled preflight\)/, "usage digest must not collapse to old skip marker");
}

{
  const h = buildHarness({}, { recallText: "memory recall available without aggregate count", findingsLedger: "{}\n{}\n{}\n" });
  const line = h.usageDigest(activePreflight);
  assert.match(line, /3 finding candidate rows\/escalations/, "usage digest must fall back to findings.jsonl row count when recall has no count");
  assert.ok(!h.calls.includes("mem:escalate-list"), "usage digest must not count quoted escalation-list rows as finding candidates");
}
