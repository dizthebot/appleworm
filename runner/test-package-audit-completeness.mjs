#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { auditPackage, hasPocCommand, packageCompletenessStale, refreshPackageCompleteness } from "./package-audit.mjs";

// Inline backtick command in report prose counts (1791985199-imageio-etc-xpc REPORT.md shape).
assert.equal(hasPocCommand([], "From `apple/poc`, build with `clang -fblocks -O1 -o replay_harness replay_harness.c`.", "", ""), true);
assert.equal(hasPocCommand([], "Run `./replay_harness seed.bin` after building.", "", ""), true);
// Line-start form still counts.
assert.equal(hasPocCommand([], "Build: clang -o poc poc.c", "", ""), true);
// Prose mentioning a language without a quoted command must not count.
assert.equal(hasPocCommand([], "We run the parser through the swift importer and build confidence in the result.", "", ""), false);
assert.equal(hasPocCommand([], "No reproducer source is packaged.", "", ""), false);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-package-audit-"));
try {
  const dir = path.join(tmp, "pkg");
  fs.mkdirSync(path.join(dir, "apple"), { recursive: true });
  fs.writeFileSync(path.join(dir, "apple", "REPORT.md"), "report\n");
  // Absent cache: stale, but refresh must not mint one (packager owns creation).
  assert.equal(packageCompletenessStale(dir).reason, "completeness-missing");
  assert.equal(refreshPackageCompleteness(dir, null, { lintSummary: () => [] }).refreshed, false);
  assert.equal(fs.existsSync(path.join(dir, "COMPLETENESS.txt")), false);
  // Fresh cache: not stale, untouched.
  fs.writeFileSync(path.join(dir, "COMPLETENESS.txt"), "surface=s strategy=t\n");
  const old = new Date(Date.now() - 3600 * 1000);
  fs.utimesSync(path.join(dir, "apple", "REPORT.md"), old, old);
  assert.equal(packageCompletenessStale(dir).stale, false);
  assert.equal(refreshPackageCompleteness(dir, null, { lintSummary: () => [] }).refreshed, false);
  // Payload newer than cache: stale, refreshed, identity preserved.
  fs.utimesSync(path.join(dir, "COMPLETENESS.txt"), old, old);
  fs.writeFileSync(path.join(dir, "apple", "REPORT.md"), "report v2\n");
  const st = packageCompletenessStale(dir);
  assert.equal(st.stale, true);
  assert.equal(st.newest_input, path.join("apple", "REPORT.md"));
  const r = refreshPackageCompleteness(dir, null, { lintSummary: () => [] });
  assert.equal(r.refreshed, true);
  assert.match(fs.readFileSync(path.join(dir, "COMPLETENESS.txt"), "utf8"), /^surface=s strategy=t$/m);
  assert.equal(packageCompletenessStale(dir).stale, false, "refresh must leave a fresh cache");

  // Capture bytes are immutable. A completed run's typed metadata binds them without
  // requiring a marker to be inserted into the original output after the run.
  const evidence = path.join(dir, "apple", "evidence");
  fs.mkdirSync(evidence);
  const output = Buffer.from("distinct consumer readback: value=42\n");
  const outputPath = path.join(evidence, "capture.txt");
  const metadataPath = path.join(evidence, "run.json");
  fs.writeFileSync(outputPath, output);
  const metadata = {
    target_trigger_sent: true,
    status: "completed_no_crash",
    guest_build: "fixture-build",
    run_output_sha256: createHash("sha256").update(output).digest("hex"),
    run_output_bytes: output.length,
  };
  const writeMetadata = (overrides = {}) => fs.writeFileSync(metadataPath, JSON.stringify({ ...metadata, ...overrides }));
  const writeRefs = (refs = ["evidence/capture.txt", "evidence/run.json"]) => fs.writeFileSync(path.join(dir, "apple", "REPORT.md"), refs.join("\n"));
  const audit = () => auditPackage(dir, {}, { lintSummary: () => [] });
  const runtimeMissing = () => audit().missing.some((m) => m.startsWith("referenced runtime artifact"));
  writeMetadata();
  writeRefs();
  assert.equal(runtimeMissing(), false, "hash-linked completed run output is a runtime artifact without marker prose");
  assert.equal(audit().ready, false, "capture presence alone cannot make a package review-ready");
  assert.ok(audit().missing.some((m) => m.startsWith("typed security-impact claim")));
  for (const overrides of [
    { target_trigger_sent: false },
    { target_trigger_sent: "true" },
    { status: "build_failed" },
    { status: "crashed_unverified" },
    { status: undefined },
    { run_output_sha256: "0".repeat(64) },
    { run_output_sha256: { toString: null } },
    { run_output_sha256: [metadata.run_output_sha256] },
    { run_output_sha256: undefined },
    { run_output_bytes: output.length + 1 },
    { run_output_bytes: String(output.length) },
    { run_output_bytes: undefined },
  ]) {
    writeMetadata(overrides);
    assert.equal(runtimeMissing(), true, `invalid metadata must fail: ${JSON.stringify(overrides)}`);
  }
  writeMetadata();
  const largeOutput = Buffer.alloc(2 * 1024 * 1024 + 3, 0x61);
  fs.writeFileSync(outputPath, largeOutput);
  writeMetadata({ run_output_bytes: largeOutput.length, run_output_sha256: createHash("sha256").update(largeOutput).digest("hex") });
  assert.equal(runtimeMissing(), false, "complete large capture bytes are hashed in bounded chunks");
  largeOutput[1024 * 1024] = 0x62;
  fs.writeFileSync(outputPath, largeOutput);
  assert.equal(runtimeMissing(), true, "tampering in a large capture's middle cannot hide behind text previews");
  fs.writeFileSync(outputPath, output);
  writeMetadata();
  fs.writeFileSync(outputPath, Buffer.from("distinct consumer readback: value=43\n"));
  assert.equal(runtimeMissing(), true, "same-size tampering must fail the digest check");
  fs.writeFileSync(outputPath, output);
  writeRefs(["evidence/capture.txt"]);
  assert.equal(runtimeMissing(), true, "unreferenced metadata cannot attest a capture");
  writeRefs(["evidence/run.json"]);
  assert.equal(runtimeMissing(), true, "unreferenced output cannot satisfy the artifact gate");
  writeRefs();
  fs.unlinkSync(outputPath);
  assert.equal(runtimeMissing(), true, "metadata cannot stand in for missing output bytes");
  fs.writeFileSync(outputPath, "");
  writeMetadata({ run_output_bytes: 0, run_output_sha256: createHash("sha256").update("").digest("hex") });
  assert.equal(runtimeMissing(), true, "empty output is not a runtime artifact");
  fs.writeFileSync(outputPath, output);
  const previewBytes = 1024 * 1024;
  fs.writeFileSync(metadataPath, JSON.stringify(metadata).padEnd(previewBytes) + "INVALID-MIDDLE" + " ".repeat(previewBytes));
  assert.equal(runtimeMissing(), true, "metadata must parse from actual bytes, never a head/tail preview");
  writeMetadata();
  const auditChild = () => {
    const child = spawnSync(process.execPath, ["--input-type=module", "-e",
      `import {auditPackage} from ${JSON.stringify(new URL("./package-audit.mjs", import.meta.url).href)}; console.log(JSON.stringify(auditPackage(process.argv[1],{}, {lintSummary:()=>[]}).missing));`, dir],
    { encoding: "utf8", timeout: 5000 });
    assert.equal(child.error, undefined, "nonregular evidence must not block the audit");
    assert.equal(child.status, 0, child.stderr);
    assert.ok(JSON.parse(child.stdout).some((m) => m.startsWith("referenced runtime artifact")));
  };
  fs.unlinkSync(metadataPath);
  execFileSync("mkfifo", [metadataPath]);
  auditChild();
  fs.unlinkSync(metadataPath);
  writeMetadata();
  fs.unlinkSync(outputPath);
  execFileSync("mkfifo", [outputPath]);
  auditChild();
  fs.unlinkSync(outputPath);
  fs.writeFileSync(outputPath, output);
  fs.writeFileSync(metadataPath, "{malformed");
  assert.equal(runtimeMissing(), true, "malformed metadata must fail closed");
  fs.writeFileSync(outputPath, "SIGSEGV faulting thread\n");
  assert.equal(runtimeMissing(), true, "crash prose in a text file remains insufficient");

  // Typed app_sandbox_reach decides the Xcode/codesign requirement; prose class is only a fallback.
  const xcodeMissing = (ev) => auditPackage(dir, ev, { lintSummary: () => [] }).missing.some((m) => m.startsWith("Xcode App-Sandbox project"));
  const writeClaims = (claims) => fs.writeFileSync(path.join(dir, "QA_STATUS.json"), JSON.stringify(claims === null ? {} : { claims }));
  writeClaims({ app_sandbox_reach: false });
  assert.equal(xcodeMissing({ surface: "tcc", strategy: "target-flag:tcc" }), false, "typed false must not demand Xcode project");
  writeClaims({ app_sandbox_reach: true });
  assert.equal(xcodeMissing({ surface: "benign" }), true, "typed true must demand Xcode project even without prose hints");
  writeClaims(null);
  assert.equal(xcodeMissing({ surface: "tcc" }), true, "absent typed claim falls back to prose class");
  assert.equal(xcodeMissing({ surface: "benign" }), false, "absent claim and non-reach prose needs no Xcode project");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log("ok - test-package-audit-completeness");

// PoC source extension set is shared with package-lint via config/poc-source-exts.json (.zsh/.cc/.cpp accepted, non-source rejected).
{
  const { POC_SRC_RE } = await import("./package-audit.mjs");
  for (const f of ["poc/x.zsh", "poc/x.cc", "poc/x.cpp", "poc/x.sh", "poc/x.c"]) assert.equal(POC_SRC_RE.test(f), true, f);
  for (const f of ["poc/x.txt", "poc/x.zshrc", "evidence/run.log"]) assert.equal(POC_SRC_RE.test(f), false, f);
}
