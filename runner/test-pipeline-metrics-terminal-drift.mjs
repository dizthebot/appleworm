import assert from "node:assert/strict";
import { terminalSiblingDrift } from "./pipeline-metrics.mjs";

const rows = [
  {
    cve_id: "CVE-2026-28972",
    product: "macOS",
    version: "26.5",
    component: "Kernel",
    status: "dead",
  },
  {
    cve_id: "CVE-2026-28972",
    product: "macOS",
    version: "15.7.7",
    component: "Kernel",
    status: "diffed",
    lead_key: "apple-cve-cve-2026-28972-macos-15-7-7-kernel",
  },
  {
    cve_id: "CVE-2026-28972",
    product: "iOS",
    version: "26.5",
    component: "Kernel",
    status: "diffed",
  },
];

const drift = terminalSiblingDrift(rows);
assert.equal(drift.length, 1);
assert.equal(drift[0].cve, "CVE-2026-28972");
assert.equal(drift[0].product, "macOS");
assert.equal(drift[0].component, "Kernel");
assert.equal(drift[0].active, 1);
assert.equal(drift[0].terminal, 1);

assert.deepEqual(terminalSiblingDrift([
  {
    cve_id: "CVE-2026-28819",
    product: "macOS",
    version: "26.5",
    component: "Wi-Fi",
    status: "deferred",
    diff_evidence: "runtime admission is waiting on a typed lab resource",
  },
  {
    cve_id: "CVE-2026-28819",
    product: "macOS",
    version: "15.7.7",
    component: "Wi-Fi",
    status: "needs-diff",
  },
  {
    cve_id: "CVE-2026-43653",
    product: "macOS",
    version: "14.8.7",
    component: "mDNSResponder",
    status: "deferred",
    diff_evidence: "producer unavailable on the current host",
  },
  {
    cve_id: "CVE-2026-43653",
    product: "macOS",
    version: "26.5",
    component: "mDNSResponder",
    status: "needs-diff",
  },
]), []);

console.log("ok: terminal CVE sibling drift detected");
