#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { existingPackageForFinding, quarantinedPackageForFinding, crashSignatureFromText, crashSignatureDuplicatePackage } from "./package-dedup.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-package-dedup-"));
try {
  const canonical = path.join(root, "100-canonical");
  fs.mkdirSync(path.join(canonical, "apple"), { recursive: true });
  fs.writeFileSync(path.join(canonical, "apple", "EVIDENCE_MANIFEST.txt"), [
    "Source evidence paths:",
    "- /repo/work/leads/lead-alpha/evidence/first.txt",
    "",
  ].join("\n"));

  const duplicate = existingPackageForFinding(root, {
    lead: "lead-alpha",
    evidence: "/repo/work/leads/lead-alpha/evidence/replay.txt",
  }, path.join(root, "200-new-draft"));
  assert.equal(duplicate, canonical, "same exact lead must reuse its canonical package");

  assert.equal(existingPackageForFinding(root, {
    lead: "lead-alpha-sibling",
    evidence: "/repo/work/leads/lead-alpha-sibling/evidence/replay.txt",
  }, path.join(root, "201-neighbor")), "", "neighboring lead must remain independently packageable");

  const artifactCanonical = path.join(root, "300-existing-artifact-package");
  fs.mkdirSync(path.join(artifactCanonical, "apple"), { recursive: true });
  fs.writeFileSync(path.join(artifactCanonical, "apple", "EVIDENCE_MANIFEST.txt"), [
    "surface=cd9660:rrip_handler_length_trust",
    "strategy=device-served-parser",
    "Copied evidence files:",
    "- evidence/kernel-oob.panic",
    "",
  ].join("\n"));
  assert.equal(existingPackageForFinding(root, {
    lead: "new-lead-key-for-the-same-finding",
    surface: "cd9660:rrip_handler_length_trust",
    strategy: "device-served-parser",
    evidence: "/repo/work/verify-vm-evidence/kernel-oob.panic",
  }, path.join(root, "301-duplicate-artifact")), artifactCanonical,
  "same structured surface, strategy, and exact artifact basename must reuse the canonical package");
  assert.equal(existingPackageForFinding(root, {
    lead: "new-lead-key-for-a-neighboring-finding",
    surface: "cd9660:rrip_handler_length_trust",
    strategy: "device-served-parser",
    evidence: "/repo/work/verify-vm-evidence/different-kernel-oob.panic",
  }, path.join(root, "302-neighboring-artifact")), "",
  "same surface and strategy with a different artifact must remain independently packageable");

  const renamedCanonical = path.join(root, "1788376476-cd9660-rrip-handler-oob-read");
  fs.mkdirSync(path.join(renamedCanonical, "apple", "evidence"), { recursive: true });
  fs.writeFileSync(path.join(renamedCanonical, "PACKAGE_STATUS.json"), JSON.stringify({ status: "triage-ready" }));
  fs.writeFileSync(path.join(renamedCanonical, "apple", "EVIDENCE_MANIFEST.txt"), "renamed canonical manifest\n");
  assert.equal(existingPackageForFinding(root, {
    unix: 1788376476,
    lead: "some-other-lead",
    evidence: "/abs/path/run.txt",
  }, path.join(root, "1788376476-new-draft")), renamedCanonical,
  "finding unix must reuse a renamed canonical package without lead or manifest identity");
  assert.equal(existingPackageForFinding(root, {
    unix: 1788376477,
    lead: "some-other-lead",
    evidence: "/abs/path/run.txt",
  }, path.join(root, "1788376477-new-draft")), "",
  "neighboring finding unix must remain independently packageable");

  // Rename-proof lead channel: a canonical package whose dir was renamed and whose
  // finding unix and strategy both differ from a later impact-upgrade run must still
  // be reachable through PACKAGE_STATUS.json.lead — the only channel that survives all
  // three drifts. Without it the upgrade run mints a second scaffold for the same lead.
  const leadPinned = path.join(root, "1788376476-cd9660-rrip-handler-oob-read-renamed");
  fs.mkdirSync(path.join(leadPinned, "apple"), { recursive: true });
  fs.writeFileSync(path.join(leadPinned, "PACKAGE_STATUS.json"), JSON.stringify({
    status: "hold",
    lead: "cd9660-rrip-handler-oob-read-impact-upgrade",
  }));
  fs.writeFileSync(path.join(leadPinned, "apple", "EVIDENCE_MANIFEST.txt"), [
    "surface=cd9660:rrip_handler_length_trust",
    "strategy=device-served-parser",
    "",
  ].join("\n"));
  assert.equal(existingPackageForFinding(root, {
    unix: 1789069165,
    lead: "cd9660-rrip-handler-oob-read-impact-upgrade",
    surface: "cd9660:rrip_handler_length_trust",
    strategy: "same-size-kalloc-data-adjacency-replay",
    evidence: "/abs/path/upgrade-run.txt",
  }, path.join(root, "1789069165-cd9660-rrip-handler-length-trust-same-size-kalloc-")), leadPinned,
  "renamed canonical must stay lead-addressable across a different finding unix and strategy");
  assert.equal(existingPackageForFinding(root, {
    unix: 1789069166,
    lead: "cd9660-rrip-handler-oob-read-neighboring-lead",
    surface: "cd9660:rrip_handler_length_trust",
    strategy: "same-size-kalloc-data-adjacency-replay",
    evidence: "/abs/path/neighbor-run.txt",
  }, path.join(root, "1789069166-neighbor")), "",
  "a different lead on the same surface must remain independently packageable");

  assert.equal(existingPackageForFinding(root, {
    lead: "lead-alpha",
  }, canonical), "", "planned package must not identify itself as an older canonical package");

  const curated = path.join(root, "1786495996-libc-Symbolication-memgraph-VMUDirectedGraph-edge-");
  fs.mkdirSync(path.join(curated, "apple"), { recursive: true });
  fs.writeFileSync(path.join(curated, "apple", "EVIDENCE_MANIFEST.txt"), "curated manifest with no workspace paths\n");
  assert.equal(existingPackageForFinding(root, {
    lead: "1786495996-libc-symbolication-memgraph-vmudirectedgraph-edge",
  }, path.join(root, "1787246777-new-replay")), curated,
  "curated packages must remain discoverable by exact normalized package basename");

  const quarantined = path.join(root, "quarantine", "1788463653-sideeffect-tcc-documentrevisions-appsandbox-protec");
  fs.mkdirSync(path.join(quarantined, "apple"), { recursive: true });
  fs.writeFileSync(path.join(quarantined, "PACKAGE_STATUS.json"), JSON.stringify({
    status: "hold",
    lead: "documentrevisions-appsandbox-protected-content",
  }));
  fs.writeFileSync(path.join(quarantined, "apple", "EVIDENCE_MANIFEST.txt"), [
    "surface=sideeffect:tcc",
    "strategy=documentrevisions-appsandbox-protected-content",
    "",
  ].join("\n"));
  const plannedQuarantineReplay = path.join(root, "1788463653-sideeffect-tcc-documentrevisions-appsandbox-protec");
  assert.equal(quarantinedPackageForFinding(root, {
    unix: 1788463653,
    lead: "documentrevisions-appsandbox-protected-content",
    surface: "sideeffect:tcc",
    strategy: "documentrevisions-appsandbox-protected-content",
  }, plannedQuarantineReplay), quarantined,
  "an exact quarantined finding must remain a producer tombstone instead of being scaffolded again");
  assert.equal(quarantinedPackageForFinding(root, {
    unix: 1788463654,
    lead: "documentrevisions-appsandbox-protected-content-neighbor",
    surface: "sideeffect:tcc",
    strategy: "documentrevisions-appsandbox-protected-content-neighbor",
  }, path.join(root, "1788463654-sideeffect-tcc-neighbor")), "",
  "a neighboring finding must remain independently packageable despite a quarantine tombstone");

  const panicText = [
    "panic(cpu 4 caller 0xfffffe0012345678): zone bound checks: buffer 0xfffffe001 of length 1024 overflows object",
    "Kernel Extensions in backtrace:",
    "com.apple.filesystems.udf(1.0)[AAA-BBB]@0xfffffe0010000000->0xfffffe001000ffff",
    "",
  ].join("\n");
  const sig = crashSignatureFromText(panicText);
  assert.equal(sig, "com.apple.filesystems.udf|zone bound checks: buffer of length 1024 overflows object",
  "crash signature must normalize addresses and keep the faulting Apple module");
  assert.equal(crashSignatureFromText("panic(cpu 0 caller 0x123): bare panic with no module"), "",
  "a module-less panic must not create an over-broad duplicate signature");

  const crashCanonical = path.join(root, "1790297205-udf-namedstream-canonical");
  fs.mkdirSync(path.join(crashCanonical, "apple", "evidence"), { recursive: true });
  fs.writeFileSync(path.join(crashCanonical, "apple", "evidence", "panic.panic"), panicText);
  assert.equal(crashSignatureDuplicatePackage(root, sig, path.join(root, "1791000000-new-udf-draft")), crashCanonical,
  "matching crash signature must surface the canonical package candidate");
  assert.equal(crashSignatureDuplicatePackage(root, "com.apple.filesystems.udf|different panic class", ""), "",
  "a different normalized crash class must remain independently packageable");
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}

console.log("ok - test-package-dedup");
