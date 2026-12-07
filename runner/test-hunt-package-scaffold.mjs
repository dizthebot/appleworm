#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

{
  const start = source.indexOf("function scaffoldXcodePoc(");
  const end = source.indexOf("function materializeXcodePoc(", start);
  assert.ok(start >= 0 && end > start);
  const scaffold = Function("fs", "path", `return (${source.slice(start, end).trim()})`)(fs, path);
  const dir = fs.mkdtempSync(path.join(path.dirname(fileURLToPath(import.meta.url)), ".package-scaffold-"));
  try {
    scaffold(dir, { surface: "example" });
    for (const relative of ["project.yml", "Sources/main.swift", "BUILD.txt"]) {
      const body = fs.readFileSync(path.join(dir, "xcode-poc", relative), "utf8");
      assert.doesNotMatch(body, /research\.appleworm|\bAPPLEWORM\b/i, `${relative} must not expose internal branding`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function loadNamedFunction(name) {
  const start = source.indexOf(`function ${name}(`);
  assert.notEqual(start, -1, `missing ${name}`);
  const open = source.indexOf("{", start);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === "{") depth++;
    if (source[i] === "}" && --depth === 0) {
      return Function(`return (${source.slice(start, i + 1)})`)();
    }
  }
  assert.fail(`unterminated ${name}`);
}

assert.match(
  source,
  /const findingSummary = packageReportFindingNote\(ev\);[\s\S]*## Root Cause[\s\S]*\$\{findingSummary\}/,
  "Apple-facing report must sanitize internal finding notes before scaffolding",
);
assert.match(
  source,
  /Review summary:[\s\S]*packageReportFindingNote\(ev\)/,
  "Apple-facing evidence manifest must sanitize internal finding notes before scaffolding",
);
assert.doesNotMatch(
  source,
  /lines\.push\(`- \$\{e\.path\} \(\$\{e\.why\}\)`\)/,
  "evidence manifest must not emit raw source evidence paths that package-lint treats as missing package references",
);
assert.match(
  source,
  /else lines\.push\(`- The file \$\{path\.basename\(e\.path\)\} was considered as evidence during packaging of this finding\.`\);/,
  "evidence manifest should identify considered evidence by basename in a complete sentence without exposing raw host paths or leaving a bare-filename fragment",
);
// Apple-facing evidence references must be complete sentences, not bare filenames.
// package-lint's apple-facing-fragment check rejects a line whose whole prose is a
// bare `*.txt`/`*.ips` filename or an `evidence/...` path with no verb; such a line
// makes every auto-scaffolded HOLD package a permanent report-structure blocker that
// autonomous repair can never clear. Guard all three producers (REPORT Evidence Map,
// EVIDENCE_MANIFEST packaged list, README evidence list).
assert.match(
  source,
  /copied\.map\(\(p\) => `The file \\`\$\{path\.basename\(p\)\}\\` records the runtime evidence captured for this finding; EVIDENCE_MANIFEST\.txt maps it to the claim it supports\.`\)\.join\("\\n"\)/,
  "REPORT Evidence Map must describe each file in a complete sentence, not a bare-filename fragment",
);
assert.doesNotMatch(
  source,
  /copied\.map\(\(p\) => path\.basename\(p\)\)\.join\(", "\)/,
  "REPORT Evidence Map must not emit a bare comma-joined filename list that package-lint flags as a fragment",
);
assert.match(
  source,
  /for \(const p of copied\) lines\.push\(`- The packaged file evidence\/\$\{path\.basename\(p\)\} records the runtime evidence for this finding\.`\);/,
  "EVIDENCE_MANIFEST packaged-file list must describe each file in a complete sentence",
);
assert.match(
  source,
  /copied\.map\(\(p\) => "- The packaged file evidence\/" \+ path\.basename\(p\) \+ " records the runtime evidence for this finding\."\)/,
  "README evidence list must describe each file in a complete sentence",
);
assert.match(
  source,
  /target\[_ -\]\?flag\\s\*=\s*\\s\*not\[_ -\]\?applicable/,
  "package note sanitizer must strip target_flag=not_applicable bookkeeping",
);
assert.doesNotMatch(
  source,
  /No Target Flag section emitted:[^\n]*FLAG_NOT_CAPTURED[^\n]*REPORT\.md/,
  "non-captured Target Flag scaffold comment must not emit FLAG_NOT_CAPTURED into REPORT.md",
);
assert.doesNotMatch(
  source,
  /No Target Flag section emitted:[^\n]*not_applicable[^\n]*REPORT\.md/,
  "non-captured Target Flag scaffold comment must not emit not_applicable into REPORT.md",
);
assert.match(
  source,
  /"appsandbox"[\s\S]*"sandboxed"/,
  "evidence sweep generic-token denylist must include App Sandbox strategy words",
);
assert.match(
  source,
  /for \(const raw of \[ev\.evidence, ev\.artifact, ev\.poc, ev\.crash, ev\.ips, ev\.log\]\)/,
  "evidence collection must preserve explicit artifact fields",
);
assert.match(
  source,
  /for \(const m of text\.matchAll\(pathRe\)\) addPath\(m\[1\], "referenced in finding note"\);/,
  "evidence collection must preserve explicit paths referenced by the finding",
);
assert.doesNotMatch(
  source,
  /strategy-matched work directory/,
  "evidence collection must never ambient-sweep work/ by surface or strategy tokens",
);
assert.match(
  source,
  /existingPackageForFinding\(path\.join\(ROOT, "submissions"\), ev, dir\)/,
  "package scaffolding must reuse an exact-lead canonical package before creating a new directory",
);
assert.match(
  source,
  /quarantinedPackageForFinding\(path\.join\(ROOT, "submissions"\), ev, dir\)[\s\S]*return \{ dir: "", audit: null \}/,
  "package scaffolding must treat exact quarantine identity as a producer tombstone before creating a directory",
);
assert.match(
  source,
  /function existingPackageStatusForFinding\(ev = \{\}\)[\s\S]*existingPackageForFinding\(path\.join\(ROOT, "submissions"\), ev, fallback\)[\s\S]*readPackageStatus\(dir\)/,
  "finding Slack must be able to read an existing package status before package mutation",
);
{
  const quietCheck = source.indexOf("const existingDraft = existingPackageStatusForFinding(ev);");
  const packageMutation = source.indexOf("const { dir: draft, audit } = packageFinding(ev);");
  assert.ok(quietCheck > 0 && packageMutation > quietCheck, "terminal package status must be checked before packageFinding mutates files");
}
assert.match(
  source,
  /function packageClaimsFromFinding\(ev\)[\s\S]*app_sandbox_reach[\s\S]*document_revisions_reach[\s\S]*protected_bytes_read/,
  "package scaffolding must derive typed claim fields from the finding event",
);
assert.match(
  source,
  /function writePackageQAStatus\(dir, ev\)[\s\S]*packageClaimsFromFinding\(ev\)[\s\S]*fs\.writeFileSync\(path\.join\(dir, "QA_STATUS\.json"\)/,
  "package scaffolding must persist QA_STATUS.json instead of leaving package-lint on prose fallback",
);
assert.match(
  source,
  /target_flag:\s*flagCaptured\s*\?\s*"captured"\s*:\s*targetFlagNotApplicable\s*\?\s*"not_applicable"\s*:\s*"not_captured"/,
  "uncaptured findings must stay not_captured unless an explicit not_applicable claim is present",
);

const packageClaimsFromFinding = loadNamedFunction("packageClaimsFromFinding");
assert.deepEqual(
  packageClaimsFromFinding({
    surface: "sideeffect:tcc",
    strategy: "documentrevisions-appsandbox-sipon",
    outcome: "leaked",
    note: "App Sandbox denied baseline; distinct victim returned protected bytes from .DocumentRevisions-V100",
    proc: "revisiond",
  }),
  {
    target_flag: "not_captured",
    user_privesc: false,
    app_sandbox_reach: true,
    document_revisions_reach: true,
    protected_bytes_read: true,
    victim_proc: "revisiond",
    distinct_victim: true,
  },
  "typed sidecar claims must preserve the positive package boundary facts",
);
assert.deepEqual(
  packageClaimsFromFinding({
    surface: "network-filesystem-client",
    strategy: "smb-query-directory-nextentry-idboth",
    outcome: "parsed",
    note: "malformed server response rejected by client",
    control_equivalent_behavior: true,
    control_artifact: "evidence/baseline-control.log",
  }),
  {
    target_flag: "not_captured",
    user_privesc: false,
    app_sandbox_reach: false,
    document_revisions_reach: false,
    protected_bytes_read: false,
    victim_proc: "",
    control_equivalent_behavior: true,
    control_artifact: "evidence/baseline-control.log",
  },
  "typed sidecar claims must preserve baseline/control equivalence no-impact facts",
);
assert.deepEqual(
  packageClaimsFromFinding({ surface: "ImageIO", strategy: "variant-diff", outcome: "crashed", note: "distinct victim crash" }),
  {
    target_flag: "not_captured",
    user_privesc: false,
    app_sandbox_reach: false,
    document_revisions_reach: false,
    protected_bytes_read: false,
    victim_proc: "",
  },
  "neighboring memory-safety packages must not inherit sandbox/protected-data claims",
);
assert.deepEqual(
  packageClaimsFromFinding({
    surface: "variant-map",
    strategy: "sandboxed-lssharedfilelist-negative-control",
    outcome: "leaked",
    note: "sandboxed client received LS recent-app paths; target_flag=not_applicable read-only privacy side channel",
  }),
  {
    target_flag: "not_applicable",
    user_privesc: false,
    app_sandbox_reach: true,
    document_revisions_reach: false,
    protected_bytes_read: false,
    victim_proc: "",
  },
  "explicit not_applicable bookkeeping must survive into QA_STATUS so metadata-only packages do not get conversion reminders",
);
assert.equal(
  packageClaimsFromFinding({ surface: "kernel", outcome: "flagged", note: "FLAG_CAPTURED" }).target_flag,
  "captured",
  "a structured flagged outcome must remain captured",
);
assert.equal(
  packageClaimsFromFinding({ surface: "wlan", outcome: "flagged", target_flag: "commpage-kernel", note: "FLAG_CAPTURED" }).target_flag_kind,
  "commpage-kernel",
  "a typed Target Flag family must reach QA_STATUS so package-lint can check it against the victim's privilege domain",
);
assert.equal(
  packageClaimsFromFinding({ surface: "wlan", outcome: "flagged", target_flag: "n/a", note: "FLAG_CAPTURED" }).target_flag_kind,
  undefined,
  "only a real flag family is emitted as target_flag_kind",
);

const reportTemplate = source.slice(
  source.indexOf("const reportMd = `"),
  source.indexOf('fs.writeFileSync(path.join(packagePayloadDir(dir), "REPORT.md")'),
);
const manifestTemplate = source.slice(
  source.indexOf("function renderEvidenceManifest"),
  source.indexOf("const REDTEAM_CHECKLIST"),
);
const readmeTemplate = source.slice(
  source.indexOf("function renderReadmeMd"),
  source.indexOf("function scaffoldXcodePoc"),
);
const staleInternalLanguage = /\b(?:DRAFT|APPLEWORM|autonomous)\b|TO COMPLETE|Gate-4|human red-team|NEVER auto-submitted|internal Target Flag bookkeeping/i;

for (const [name, template] of [
  ["REPORT.md", reportTemplate],
  ["README.txt", readmeTemplate],
  ["EVIDENCE_MANIFEST.txt", manifestTemplate],
]) {
  assert.ok(template.length > 0, `${name} template must be discoverable`);
  assert.doesNotMatch(template, staleInternalLanguage, `${name} template must remain reviewer-facing`);
}

assert.match(
  source,
  /fs\.writeFileSync\(path\.join\(dir, "REDTEAM_CHECKLIST\.txt"\), REDTEAM_CHECKLIST\)/,
  "internal reviewer checklist must remain outside apple/",
);
assert.match(
  source,
  /fs\.writeFileSync\(path\.join\(dir, "COMPLETENESS\.txt"\), audit\.report\)/,
  "internal completeness status must remain outside apple/",
);


// --- claim-to-evidence bijection: the scaffold may not claim a PoC the payload lacks ---
// Regression: submissions/*-NFSv4-1-back-channel-callback-* and the quarantined
// *-ImageIOXPCService-target-flag-commpage-user package were both born package-lint FAIL
// ("claims a packaged PoC/reproducer but apple/ contains no PoC source") because this scaffold
// asserted a reproducer unconditionally.
const packagePoCSourceFile = loadNamedFunction("packagePoCSourceFile");
const packagePoCNarrative = loadNamedFunction("packagePoCNarrative");

for (const name of ["PoC.swift", "poc.c", "repro.py", "run.sh", "harness.mm", "x.cpp"]) {
  assert.equal(packagePoCSourceFile(name), true, `${name} must count as packaged PoC source`);
}
for (const name of ["panic.panic", "crash.ips", "output.txt", "REPORT.md", "PACKAGE_STATUS.json", "PoC.entitlements"]) {
  assert.equal(packagePoCSourceFile(name), false, `${name} must not count as packaged PoC source`);
}

// These are the exact substrings cmd/appleworm-mem/package_lint.go packageClaimedPoCSourceIssues keys on.
const LINT_POC_CLAIMS = ["packaged poc", "package contains a reproducer"];
const noPoc = packagePoCNarrative(false);
const withPoc = packagePoCNarrative(true);
for (const key of ["background", "reproduction", "readmeIntro", "readmeEvidenceLine", "readmeBuild"]) {
  assert.ok(noPoc[key] && withPoc[key], `narrative must define ${key} for both branches`);
  assert.doesNotMatch(noPoc[key], staleInternalLanguage, `evidence-only ${key} must stay reviewer-facing`);
  assert.doesNotMatch(withPoc[key], staleInternalLanguage, `reproducer ${key} must stay reviewer-facing`);
}
for (const claim of LINT_POC_CLAIMS) {
  assert.ok(
    !`${noPoc.background} ${noPoc.reproduction} ${noPoc.readmeIntro} ${noPoc.readmeBuild}`.toLowerCase().includes(claim),
    `evidence-only package must not claim "${claim}"`,
  );
}
// Opposite edge: a package that really carries PoC source must still make the claim.
assert.ok(withPoc.background.toLowerCase().includes("package contains a reproducer"), "reproducer package must still state it contains a reproducer");
assert.ok(withPoc.reproduction.toLowerCase().includes("packaged poc"), "reproducer package must still point at the packaged PoC source");
assert.ok(/no reproducer source is packaged/i.test(noPoc.reproduction), "evidence-only package must say no reproducer is packaged");

// The claim must be derived from the payload, and the PoC must be materialized before prose renders.
assert.match(
  source,
  /function payloadHasPoCSource\(payloadDir\)/,
  "payload PoC presence must be derived by walking the payload dir, not assumed",
);
{
  const body = source.slice(source.indexOf("function packageFinding(ev)"), source.indexOf("function renderEvidenceManifest"));
  const scaffoldAt = body.indexOf("materializeXcodePoc(packagePayloadDir(dir), ev)");
  const narrativeAt = body.indexOf("packagePoCNarrative(payloadHasPoCSource(packagePayloadDir(dir)))");
  const reportAt = body.indexOf("const reportMd =");
  assert.ok(scaffoldAt > -1 && narrativeAt > -1 && reportAt > -1, "packageFinding must scaffold, derive, then render");
  assert.ok(scaffoldAt < narrativeAt, "PoC must be materialized before the PoC-presence check");
  assert.ok(narrativeAt < reportAt, "PoC-presence check must run before Apple-facing prose is rendered");
}
assert.doesNotMatch(
  reportTemplate,
  /This package contains a reproducer and runtime evidence/,
  "REPORT.md template must not hardcode the reproducer claim",
);
assert.doesNotMatch(
  readmeTemplate,
  /packaged PoC source/,
  "README.txt template must not hardcode the packaged-PoC claim",
);

// --- hash-verified evidence citations -------------------------------------------------------
// A packaged audit summary that cites its raw runtime transcript by path + sha256 must carry that
// transcript. Dropping it ships a self-declared summary with nothing behind it.
function functionSource(name) {
  const start = source.indexOf(`function ${name}(`);
  assert.notEqual(start, -1, `missing ${name}`);
  const open = source.indexOf("{", start);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === "{") depth++;
    if (source[i] === "}" && --depth === 0) return source.slice(start, i + 1);
  }
  assert.fail(`unterminated ${name}`);
}
const extRe = source.match(/^const EVIDENCE_EXT_RE = .*$/m);
assert.ok(extRe, "missing EVIDENCE_EXT_RE");
const citedEvidencePaths = Function(
  [extRe[0], functionSource("looksLikeEvidencePath"), functionSource("citedEvidencePaths"), "return citedEvidencePaths;"].join("\n"),
)();
const fileSha256Hex = Function(
  ["const fs = arguments[0];", "const crypto = arguments[1];", functionSource("fileSha256Hex"), "return fileSha256Hex;"].join("\n"),
)(fs, crypto);

const digestA = "a".repeat(64);
const audit = [
  "CAPTURE_DATE=2026-09-08",
  "RUN_OUTPUT=work/verify-vm-evidence/sample_run_output.txt",
  `RUN_OUTPUT_SHA256=${digestA}`,
  "CAPTURED_VALUE=0x67dfbbd12c4a594e",
  "ORPHAN_LOG=work/verify-vm-evidence/orphan.log",
  `UNRELATED_SHA256=${"b".repeat(64)}`,
].join("\n");
const cites = citedEvidencePaths(audit);
assert.deepEqual(
  cites,
  [{ path: "work/verify-vm-evidence/sample_run_output.txt", sha256: digestA }],
  "only a path line with a matching <NAME>_SHA256 assertion is a citation",
);
assert.ok(!cites.some((c) => /orphan/.test(c.path)), "a cited path with no digest assertion must not be attached");
assert.ok(!cites.some((c) => /0x67df/.test(c.path)), "a scalar value line is never a citation");
assert.deepEqual(citedEvidencePaths(`RUN_OUTPUT_SHA256=${digestA}`), [], "a digest with no cited path is not a citation");
assert.deepEqual(citedEvidencePaths(""), [], "empty evidence text yields no citations");

// The digest check is real, not decorative: a file whose bytes differ must not satisfy the citation.
// work/ is untracked runtime state; a clean verify tree (overseer landing) has none.
fs.mkdirSync(path.join(root, "work"), { recursive: true });
const tmpDir = fs.mkdtempSync(path.join(root, "work", "test-cited-evidence-"));
try {
  const tmpFile = path.join(tmpDir, "run_output.txt");
  fs.writeFileSync(tmpFile, "DISTINCT_VICTIM=example pid=1\n");
  const real = crypto.createHash("sha256").update(fs.readFileSync(tmpFile)).digest("hex");
  assert.equal(fileSha256Hex(tmpFile), real, "fileSha256Hex must hash the real bytes");
  assert.notEqual(fileSha256Hex(tmpFile), digestA, "a mismatched digest must not compare equal");
  assert.equal(fileSha256Hex(path.join(tmpDir, "absent.txt")), "", "an absent citation target hashes to nothing");
  assert.equal(fileSha256Hex(tmpDir), "", "a directory is never a citation target");
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

{
  const body = source.slice(source.indexOf("function collectFindingEvidence(ev)"), source.indexOf("function copyFindingEvidence"));
  assert.match(body, /for \(const cite of citedEvidencePaths\(/, "collectFindingEvidence must follow hash-asserted citations");
  assert.match(
    body,
    /if \(fileSha256Hex\(abs\) !== cite\.sha256\) continue;/,
    "a citation must be attached only when the on-disk digest equals the asserted digest",
  );
  assert.match(body, /for \(const item of out\.slice\(\)\)/, "citation follow must iterate a snapshot so it stays one level deep");
  assert.match(body, /if \(body\.includes\(0\)\) continue;/, "binary evidence must never be scanned for citations");
  const followAt = body.indexOf("citedEvidencePaths(");
  const sweepAt = body.indexOf("disabled ambient work directory sweep");
  assert.ok(followAt > -1 && followAt < body.lastIndexOf("return out;"), "citation follow must run before collectFindingEvidence returns");
  assert.ok(sweepAt === -1 || followAt < sweepAt, "citation follow must not resurrect the disabled ambient sweep");
}

console.log("ok - test-hunt-package-scaffold");
