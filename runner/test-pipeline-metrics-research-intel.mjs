#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as metrics from "./pipeline-metrics.mjs";

assert.equal(typeof metrics.researchIntelMetrics, "function");

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-research-intel-metrics-"));
fs.mkdirSync(path.join(root, "data", "intel"), { recursive: true });
fs.mkdirSync(path.join(root, "bin"), { recursive: true });

fs.writeFileSync(path.join(root, "data", "intel", "apple_research_intel.json"), JSON.stringify({
  version: "1",
  updated_at: "2026-08-20T12:00:00Z",
  sources: [
    { id: "public", name: "Public Source", url: "https://example.test", type: "public", trust: "primary", refresh: "stable", tags: ["memory-corruption"] },
    { id: "apple-cve-matrix", name: "Apple CVE Matrix", url: "sqlite://apple-cves", type: "sqlite-feed", trust: "primary-structured", refresh: "after-apple-cves-sync", tags: ["apple-cve"] },
  ],
  cues: [
    { id: "queued-from-state", title: "Queued From State", status: "needs-diff", priority: 95, tags: ["memory-corruption"] },
    { id: "dead-from-state", title: "Dead From State", status: "new", priority: 98, tags: ["memory-corruption"] },
    { id: "machine-cve-cue", title: "Machine CVE Cue", status: "new", priority: 120, tags: ["apple-cve", "patch-diff"] },
  ],
}, null, 2));

fs.writeFileSync(path.join(root, "data", "intel", "apple_research_refresh_ledger.json"), JSON.stringify({
  version: "1",
  updated_at: "2026-08-20T12:00:00Z",
  entries: [
    {
      source_id: "public",
      url: "https://example.test",
      last_fetched: "2026-08-20T12:00:00Z",
      trust: "primary",
      extracted_cues: ["queued-from-state", "dead-from-state"],
      human_approved: true,
    },
    {
      source_id: "apple-cve-matrix",
      url: "sqlite://apple-cves",
      last_fetched: "2026-08-20T12:00:00Z",
      trust: "primary-structured",
      extracted_cues: ["machine-cve-cue"],
      human_approved: false,
      machine_generated: true,
    },
  ],
}, null, 2));

fs.writeFileSync(path.join(root, "data", "intel", "apple_research_state.json"), JSON.stringify({
  updated_at: "2026-08-20T12:00:00Z",
  cues: {
    "queued-from-state": { status: "queued-diff", updated_at: "2026-08-20T12:00:00Z" },
    "dead-from-state": { status: "dead", updated_at: "2026-08-20T12:00:00Z" },
  },
}, null, 2));

const mem = path.join(root, "bin", "appleworm-mem");
fs.writeFileSync(mem, `#!/bin/sh
if [ "$1" = "research-intel" ] && [ "$2" = "summary" ]; then
  printf '%s\\n' 'research-intel: sources=2 cues=3 statuses=map[dead:1 queued-diff:1 new:1]'
  exit 0
fi
printf '%s\\n' '{}'
`);
fs.chmodSync(mem, 0o755);

const got = metrics.researchIntelMetrics(root, mem, []);
assert.equal(got.human_approved_cues, 2, "human-approved cue count must remain separately visible");
assert.equal(got.machine_structured_cues, 1, "primary structured machine CVE cues must be counted");
assert.equal(got.active_approved_cues, 2, "state overlay must suppress dead cues while preserving primary structured machine cues");
assert.equal(got.high_priority_approved_cues, 2, "high-priority counts must include primary structured machine CVE cues");
assert.equal(got.unqueued_high_priority_sample[0]?.id, "machine-cve-cue", "machine CVE cue must be visible in the high-priority sample");
assert.equal(got.unqueued_high_priority_sample[1]?.status, "queued-diff", "sample status must use the effective state overlay");

console.log("ok - test-pipeline-metrics-research-intel");
