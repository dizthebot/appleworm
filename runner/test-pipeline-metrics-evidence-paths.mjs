#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { evidencePaths, retiredSourceRequestPath, variantEvidenceAudit } from "./pipeline-metrics.mjs";

assert.deepEqual(
  evidencePaths("see (work/cve-2026-43722-25F80-25F84-diff/ARTIFACT.md): for kernel notes"),
  ["work/cve-2026-43722-25F80-25F84-diff/ARTIFACT.md"],
);

assert.deepEqual(
  evidencePaths("directory evidence staged at work/cve28961_netext/realapp_evidence_25F84/, pending repro"),
  ["work/cve28961_netext/realapp_evidence_25F84"],
);

assert.deepEqual(
  evidencePaths("lead ./work/cve43705/diff/leads/dyld_shared_cache_arm64e.json:__ZN3IPC4... and same ./work/cve43705/diff/leads/dyld_shared_cache_arm64e.json:again"),
  ["work/cve43705/diff/leads/dyld_shared_cache_arm64e.json"],
);

assert.deepEqual(
  evidencePaths("kernel pair work/variant-kernel/25F84|25G72/kernelcache.release.mac16g"),
  [
    "work/variant-kernel/25F84/kernelcache.release.mac16g",
    "work/variant-kernel/25G72/kernelcache.release.mac16g",
  ],
);

assert.deepEqual(
  evidencePaths("inputs work/variant-diff{old,new} + work/variant-kernel={25F84,25G72}; evidence=work/leads/example/evidence/real.md"),
  ["work/leads/example/evidence/real.md"],
  "compact dependency-set notation is prose, not a concrete evidence reference",
);

{
  const audit = variantEvidenceAudit(process.cwd(), [{
    cve_id: "CVE-TEST-INPUTS",
    product: "macOS",
    version: "14.7.5",
    component: "Xsan",
    status: "needs-diff",
    priority: 110,
    diff_evidence: "work/leads/real-evidence.md: mapped target; diff pair work/variant-kernel/NOINPUTA -> work/variant-kernel/NOINPUTB is not staged",
  }]);
  assert.deepEqual(
    audit.missing.map((row) => row.path),
    ["work/leads/real-evidence.md"],
    "missing variant input directories are blockers, not broken evidence references",
  );
}

{
  const audit = variantEvidenceAudit(process.cwd(), [{
    cve_id: "CVE-TEST-COMPACT-INPUTS",
    product: "macOS",
    version: "26.3",
    component: "Notification Center",
    status: "deferred",
    priority: 85,
    diff_evidence: "inputs work/variant-diff{old,new} and work/variant-kernel={25F84,25G72}",
  }]);
  assert.deepEqual(
    audit.missing,
    [],
    "compact pre-diff input sets must not become missing evidence alerts",
  );
}

{
  const audit = variantEvidenceAudit(process.cwd(), [
    {
      cve_id: "CVE-TEST-KERNEL-FILE-INPUT",
      product: "macOS",
      version: "15.4",
      component: "Kernel",
      status: "needs-diff",
      priority: 110,
      diff_evidence: "missing input work/variant-kernel/24E248/kernelcache.release.VirtualMac2,1",
    },
    {
      cve_id: "CVE-TEST-DEFERRED-INPUT",
      product: "macOS",
      version: "14.7.5",
      component: "Kernel",
      status: "deferred",
      priority: 110,
      diff_evidence: "deferred until work/variant-kernel/23H527 is staged",
    },
    {
      cve_id: "CVE-TEST-DEFERRED-ROOT-INPUTS",
      product: "macOS",
      version: "14.5",
      component: "WebKit",
      status: "deferred",
      priority: 115,
      diff_evidence: "deferred until work/variant-diff and work/variant-kernel are staged",
    },
  ]);
  assert.deepEqual(
    audit.missing,
    [],
    "file-shaped and deferred pre-diff variant inputs are dependencies, not broken evidence references",
  );
}

{
  const audit = variantEvidenceAudit(process.cwd(), [{
    cve_id: "CVE-TEST-DIFFED",
    product: "macOS",
    version: "14.7.5",
    component: "Xsan",
    status: "diffed",
    priority: 110,
    diff_evidence: "artifact work/variant-kernel/NOINPUTC/kernelcache.release.mac13g",
  }]);
  assert.deepEqual(
    audit.missing.map((row) => row.path),
    ["work/variant-kernel/NOINPUTC/kernelcache.release.mac13g"],
    "diffed rows must still report missing claimed variant artifacts",
  );
}

{
  const audit = variantEvidenceAudit(process.cwd(), [
    {
      cve_id: "CVE-TEST-DEFERRED-GENERATED-LEAD",
      product: "macOS",
      version: "27",
      component: "AppKit",
      status: "deferred",
      status_substatus: "blocked",
      priority: 70,
      diff_evidence: "work/variant-diff/leads/26A5425a__26A428__arm64e__7e002725.json",
    },
    {
      cve_id: "CVE-TEST-DIFFED-GENERATED-LEAD",
      product: "macOS",
      version: "27",
      component: "AppKit",
      status: "diffed",
      priority: 70,
      diff_evidence: "work/variant-diff/leads/26A5425a__26A428__arm64e__7e002725.json",
    },
  ]);
  assert.deepEqual(
    audit.missing.map((row) => row.cve),
    ["CVE-TEST-DIFFED-GENERATED-LEAD"],
    "pre-diff generated lead paths are dependencies, but diffed rows still require their claimed artifact",
  );
}

{
  const audit = variantEvidenceAudit(process.cwd(), [
    {
      cve_id: "CVE-TEST-PARKED-EVIDENCE",
      product: "macOS",
      version: "27",
      component: "exFAT",
      status: "deferred",
      status_substatus: "evidence-ref-missing",
      status_reason: "missing evidence reference replaced by apple-cves audit; missing_ref_count=1; missing_ref_sha256=deadbeef",
      priority: 65,
      diff_evidence: "mapped target /System/Library/Filesystems/exfat.fs; stale work/leads/gone/evidence/missing.md",
    },
    {
      cve_id: "CVE-TEST-UNRELATED-DEFERRED",
      product: "macOS",
      version: "27",
      component: "exFAT",
      status: "deferred",
      status_substatus: "blocked",
      status_reason: "unrelated deferred state",
      priority: 65,
      diff_evidence: "mapped target /System/Library/Filesystems/exfat.fs; stale work/leads/gone/evidence/missing.md",
    },
  ]);
  assert.deepEqual(
    audit.missing.map((row) => row.cve),
    ["CVE-TEST-UNRELATED-DEFERRED"],
    "typed evidence-ref parks must not keep re-alerting, but unrelated deferred rows still report stale evidence",
  );
}

// Retired overseer source requests: the canonical relocation into resolved/ must
// not read as evidence loss, but a genuinely absent request still must.
{
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-evidence-retired-"));
  const requests = path.join(root, "work", "overseer-source-requests");
  fs.mkdirSync(path.join(requests, "resolved"), { recursive: true });
  fs.writeFileSync(path.join(requests, "resolved", "variant-chain-floor.md"), "retired receipt\n");

  const rows = [
    {
      cve_id: "CVE-TEST-RETIRED-REQUEST",
      product: "macOS",
      version: "26.2",
      component: "Icons",
      status: "deferred",
      priority: 70,
      diff_evidence: "mapped target IconServices; producer request: work/overseer-source-requests/variant-chain-floor.md",
    },
    {
      cve_id: "CVE-TEST-ABSENT-REQUEST",
      product: "macOS",
      version: "26.2",
      component: "Icons",
      status: "deferred",
      priority: 70,
      diff_evidence: "producer request: work/overseer-source-requests/never-filed.md",
    },
    {
      cve_id: "CVE-TEST-ABSENT-RESOLVED-REQUEST",
      product: "macOS",
      version: "26.2",
      component: "Icons",
      status: "deferred",
      priority: 70,
      diff_evidence: "producer request: work/overseer-source-requests/resolved/never-filed.md",
    },
  ];
  const audit = variantEvidenceAudit(root, rows);
  assert.deepEqual(
    audit.missing.map((row) => row.cve),
    ["CVE-TEST-ABSENT-REQUEST", "CVE-TEST-ABSENT-RESOLVED-REQUEST"],
    "a retired request resolves through resolved/, while a request that was never filed still reports missing",
  );
  fs.rmSync(root, { recursive: true, force: true });
}

// The remap is narrow: only a single-segment name directly under the request
// directory relocates, so it can never mask an unrelated missing path.
assert.equal(
  retiredSourceRequestPath("work/overseer-source-requests/a.md"),
  "work/overseer-source-requests/resolved/a.md",
);
assert.equal(
  retiredSourceRequestPath("/abs/root/work/overseer-source-requests/a.md"),
  "/abs/root/work/overseer-source-requests/resolved/a.md",
);
assert.equal(
  retiredSourceRequestPath("work/overseer-source-requests/resolved/a.md"),
  "",
  "an already-resolved path must not be remapped a second time",
);
assert.equal(
  retiredSourceRequestPath("work/overseer-source-requests/nested/a.md"),
  "",
  "a deeper subpath is not the canonical retirement move",
);
assert.equal(retiredSourceRequestPath("work/leads/example/evidence/real.md"), "");

console.log("ok: pipeline evidence path extraction");
