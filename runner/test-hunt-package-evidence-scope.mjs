#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const source = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
function functionSource(name) {
  const start = source.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `missing ${name}`);
  const end = name === "packageFinding" ? source.indexOf("\nconst EVIDENCE_EXT_RE", start) : source.indexOf("\n}", start) + 2;
  return source.slice(start, end);
}
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
fs.mkdirSync(path.join(root, "work"), { recursive: true });
const tmp = fs.mkdtempSync(path.join(root, "work", "test-evidence-scope-"));
try {
  const repo = path.join(tmp, "repo");
  const diagnostics = path.join(tmp, "home", "Library", "Logs", "DiagnosticReports");
  const durable = path.join(repo, "data", "learning", "crash-evidence");
  const allowed = ["work", "submissions", "findings"].map((d) => path.join(repo, d)).concat(diagnostics, durable);
  for (const dir of allowed) fs.mkdirSync(dir, { recursive: true });
  const valid = allowed.map((dir) => {
    const file = path.join(dir, "capture.log");
    fs.writeFileSync(file, "captured fixture output\n");
    return file;
  });
  const foreign = path.join(tmp, "unrelated.txt");
  fs.writeFileSync(foreign, "unrelated bytes\n");
  const scopeFns = source.includes("function findingEvidencePathAllowed(") ? functionSource("findingEvidencePathAllowed") : "";
  const collect = new Function("fs", "path", "crypto", "ROOT", "CRASH_DIRS", "CRASH_EVIDENCE_DIR", [
    source.match(/^const EVIDENCE_EXT_RE = .*$/m)[0],
    "const MAX_INLINE_EVIDENCE_BYTES = 128 * 1024;",
    "const MAX_EVIDENCE_BYTES = 25 * 1024 * 1024;",
    scopeFns,
    ...["looksLikeEvidencePath", "isLeakFinding", "clipInlineEvidence", "citedEvidencePaths", "fileSha256Hex"].map(functionSource),
    "function leadWorkspaceCitedEvidence() { return []; }",
    functionSource("collectFindingEvidence"), "return collectFindingEvidence;",
  ].join("\n"))(fs, path, crypto, repo, [diagnostics], durable);

  assert.deepEqual(collect({ evidence: "/usr/bin/open" }), [], "a stock executable is not capture evidence");
  for (const file of valid) assert.equal(collect({ evidence: file })[0]?.path, file, "configured artifact storage stays admitted");
  assert.deepEqual(collect({ evidence: foreign }), [], "unrelated files outside artifact storage are rejected");
  assert.deepEqual(collect({ evidence: "work/../../unrelated.txt" }), [], "relative traversal cannot escape artifact storage");
  const collision = path.join(repo, "work-other");
  fs.mkdirSync(collision);
  const collisionFile = path.join(collision, "capture.log");
  fs.writeFileSync(collisionFile, "unrelated\n");
  assert.deepEqual(collect({ evidence: collisionFile }), [], "directory name prefixes do not establish containment");
  const link = path.join(repo, "work", "escape.log");
  fs.symlinkSync(foreign, link);
  assert.deepEqual(collect({ evidence: link }), [], "an in-scope symlink cannot attach outside bytes");
  const mixed = { evidence: [foreign, valid[0]] };
  assert.deepEqual(collect(mixed).map((x) => x.path), [valid[0]]);
  assert.equal(mixed.packageIgnoredReason, undefined, "rejecting one path must not hide a valid finding");
  const empty = path.join(repo, "work", "empty");
  fs.mkdirSync(empty);
  assert.deepEqual(collect({ evidence: empty }), [], "an empty directory contains no copyable evidence");
  const escapedOnly = path.join(repo, "work", "escaped-only");
  fs.mkdirSync(escapedOnly);
  fs.symlinkSync(foreign, path.join(escapedOnly, "escape.log"));
  assert.deepEqual(collect({ evidence: escapedOnly }), [], "a directory with only escaped children has no admitted evidence");
  const oversized = path.join(repo, "work", "oversized.log");
  const fd = fs.openSync(oversized, "w");
  fs.ftruncateSync(fd, 25 * 1024 * 1024 + 1);
  fs.closeSync(fd);
  assert.deepEqual(collect({ evidence: oversized }), [], "oversized sources cannot create evidence-free packages");

  const copy = new Function("fs", "path", "ROOT", "CRASH_DIRS", "CRASH_EVIDENCE_DIR", [
    source.match(/^const EVIDENCE_EXT_RE = .*$/m)[0],
    "const MAX_EVIDENCE_BYTES = 25 * 1024 * 1024;",
    scopeFns,
    "function uniqueEvidencePath(dir, name) { return path.join(dir, name); }",
    functionSource("copyFindingEvidence"), "return copyFindingEvidence;",
  ].join("\n"))(fs, path, repo, [diagnostics], durable);
  const dest = path.join(repo, "submissions", "fixture", "apple");
  assert.deepEqual(copy(dest, [{ path: foreign }, { path: link }]), [], "copy rechecks containment for direct callers");
  const copied = copy(dest, [{ path: path.join(repo, "work") }]);
  assert.equal(copied.length, 1, "directory copying excludes escaped children while retaining valid files");
  assert.equal(fs.readFileSync(copied[0], "utf8"), "captured fixture output\n");

  const packageFinding = new Function("fs", "path", "ROOT", "collectFindingEvidence", [
    "function packageDirForFinding() { return path.join(ROOT, 'submissions', 'must-not-create'); }",
    "function quarantinedPackageForFinding() { return ''; }",
    "function existingPackageForFinding() { return ''; }",
    "function appendIgnoredSubmission() {}",
    functionSource("packageFinding"), "return packageFinding;",
  ].join("\n"))(fs, path, repo, collect);
  for (const evidence of ["/usr/bin/open", empty, escapedOnly, oversized]) {
    const ev = { evidence };
    assert.deepEqual(packageFinding(ev), { dir: "", audit: null });
    assert.equal(ev.packageIgnoredReason, "no-admitted-evidence", "no-evidence rejection has a typed reason");
    assert.equal(fs.existsSync(path.join(repo, "submissions", "must-not-create")), false, "no-evidence findings scaffold nothing");
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log("ok - test-hunt-package-evidence-scope");
