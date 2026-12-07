#!/usr/bin/env node
import assert from "node:assert/strict";

import { renderPipelineHtml, renderPipelineSlack } from "./pipeline-metrics.mjs";

const fixture = {
  variants: {
    rows: 2,
    statuses: { "needs-diff": 1, diffed: 1 },
    products: { iOS: 1, macOS: 1 },
    running: [],
    last_refresh_age: "fresh",
    last_refresh_line: "",
    evidence: { missing_count: 0, missing: [] },
    macos_coverage: {},
    top: [{ cve: "CVE-2026-39868", product: "macOS 26.5.2", component: "Kernel", status: "diffed", priority: 110, impact: "" }],
    needs_diff_leads: [{ cve: "CVE-2026-39868", product: "iOS 26.5.2", component: "Kernel", priority: 110, target_images: [], bugzilla_ids: [], impact: "" }],
    diffed_leads: [{ cve: "CVE-2026-39868", product: "macOS 26.5.2", component: "Kernel", priority: 110, evidence: "work/apple-cves/CVE-2026-39868/diff.txt", target_images: [], bugzilla_ids: [], impact: "" }],
  },
  yield_queue: [],
  submissions: { package_blockers: [], dirs: 0, quarantine: 0 },
  escalations: [],
  mlx: { useful_notes_1h: 0, attempts_1h: 0 },
  queue_metrics: { by_kind: {}, package_blocker_reasons: {}, expected_artifacts: [] },
  conversion: { window: 0, positive: 0, novel: 0, artifacts: 0, outcomes: {} },
  alerts: [],
  hunter: {},
  feedback: { warnings: [] },
};

const slack = renderPipelineSlack(fixture);
assert.match(slack, /CVE-2026-39868 iOS 26\.5\.2 Kernel p110/);
assert.match(slack, /CVE-2026-39868 macOS 26\.5\.2 Kernel diffed p110/);

const html = renderPipelineHtml(fixture);
assert.match(html, /CVE-2026-39868 iOS 26\.5\.2 Kernel/);
assert.match(html, /CVE-2026-39868 macOS 26\.5\.2 Kernel/);

console.log("ok: variant metric labels include product/version");
