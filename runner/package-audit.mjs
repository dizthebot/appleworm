// Gate-4 package completeness audit, shared by the hunt runner (which writes COMPLETENESS.txt
// when it scaffolds a package) and the overseer (which must re-derive it before trusting it).
// COMPLETENESS.txt is a DERIVED cache of this audit. Any consumer that routes on its MISSING list
// must first call packageCompletenessStale(); a cache older than the payload it describes is not
// evidence (a PoC added after scaffolding left packages held as "missing-poc" with a PoC present).
// This module must stay side-effect free on import.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const DEFAULT_MEM_TIMEOUT_MS = (() => {
  for (const v of [process.env.APPLEWORM_MEM_CMD_TIMEOUT_MS, process.env.APPLEWORM_SYNC_CMD_TIMEOUT_MS]) {
    const n = Number.parseInt(String(v || ""), 10);
    if (Number.isFinite(n) && n > 0) return n;
  }
  return 45000;
})();

export const COMPLETENESS_FILE = "COMPLETENESS.txt";

export function packagePayloadDir(dir) {
  return path.join(dir, "apple");
}

export const POC_SRC_EXTS = JSON.parse(fs.readFileSync(new URL("../config/poc-source-exts.json", import.meta.url), "utf8")).exts;
export const POC_SRC_RE = new RegExp(`(${POC_SRC_EXTS.map((e) => e.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})$`, "i");
const ARTIFACT_FILE_RE = /\.(ips|crash|panic)$/i;
const TEXT_ARTIFACT_FILE_RE = /\.(log|txt|json|plist)$/i;
const ARTIFACT_TEXT_RE = /(EXC_BAD_ACCESS|KERN_INVALID|SIGSEGV|SIGBUS|SIGABRT|EXC_ARM_MTE|\bpanic\b|dtrace|FAR=0x[0-9a-f]|faulting (thread|function)|FLAG_CAPTURED|CAPTURED_SIDE_EFFECT_INLINE|tccutil flag check|User: modified|System: modified)/i;
const CRASH_ARTIFACT_TEXT_RE = /(EXC_|Exception Type|faultingThread|faulting thread|crashReporterKey|procName|panicString|\bpanic\b)/i;
const POC_COMMAND_RE = /(^|\n)\s*(#|\/\/|;|)\s*(build|run|command|compile|repro)[^\n]*(clang|cc|swiftc|xcodebuild|python3?|bash|zsh|sh|make|go build|node|npm|swift)\b/i;
// Inline instruction form: "build with `clang ...`" / "run `python3 poc.py`" mid-sentence.
const POC_INLINE_COMMAND_RE = /\b(?:build|run|compile|reproduce)\b[^\n`]{0,40}`\s*(?:clang|cc|swiftc|xcodebuild|python3?|bash|zsh|sh|make|go build|node|npm|swift|\.\/)/i;
const SHEBANG_RE = /^#!.*\b(python3?|bash|zsh|sh|node|swift)\b/i;
const ARTIFACT_PROBE_BYTES = 1024 * 1024;

export function evidenceRefs(text) {
  const refs = new Set();
  for (const m of String(text || "").matchAll(/\bevidence\/([A-Za-z0-9][A-Za-z0-9._-]*)/g)) {
    refs.add(path.join("evidence", m[1]));
  }
  return [...refs];
}

// A text/log file counts as a runtime artifact ONLY for genuinely text-NATIVE evidence — a
// dtrace probe, a captured side-effect/flag, a tccutil readback. A crash must be a real
// .ips/.crash/.panic: a model can TYPE "SIGSEGV faulting thread" into a notes.txt, so generic
// crash-signature tokens in a .txt no longer satisfy the runtime-artifact requirement (SEV5).
const TEXT_NATIVE_ARTIFACT_RE = /(dtrace|CAPTURED_SIDE_EFFECT_INLINE|tccutil flag check|FLAG_CAPTURED|User: modified|System: modified)/i;

export function evidenceArtifactFile(f) {
  try {
    const st = fs.statSync(f);
    if (!st.isFile()) return false;
    if (ARTIFACT_FILE_RE.test(f)) {
      if (st.size < 32) return false;
      const text = artifactProbeText(f, st);
      return CRASH_ARTIFACT_TEXT_RE.test(text) || ARTIFACT_TEXT_RE.test(text);
    }
    return TEXT_ARTIFACT_FILE_RE.test(f) && TEXT_NATIVE_ARTIFACT_RE.test(artifactProbeText(f, st));
  } catch { return false; }
}

function artifactProbeText(f, st) {
  if (st.size <= 2 * ARTIFACT_PROBE_BYTES) return fs.readFileSync(f, "utf8");
  const fd = fs.openSync(f, "r");
  try {
    const head = Buffer.alloc(ARTIFACT_PROBE_BYTES);
    const tail = Buffer.alloc(ARTIFACT_PROBE_BYTES);
    const headRead = fs.readSync(fd, head, 0, head.length, 0);
    const tailRead = fs.readSync(fd, tail, 0, tail.length, st.size - tail.length);
    return head.subarray(0, headRead).toString("utf8") + "\n" + tail.subarray(0, tailRead).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

// A completed verify-vm run can attest marker-free output without rewriting the
// capture. This proves artifact presence/integrity only; impact and review gates
// remain separate. Failed or unverified crash runs still need their native IPS.
function referencedRunOutputPresent(referencedFiles) {
  for (const metadataFile of referencedFiles.filter((f) => /\.json$/i.test(f))) {
    let metadata;
    let metadataFd;
    try {
      metadataFd = fs.openSync(metadataFile, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
      const st = fs.fstatSync(metadataFd);
      if (!st.isFile() || st.size > ARTIFACT_PROBE_BYTES) continue;
      metadata = JSON.parse(fs.readFileSync(metadataFd, "utf8"));
    } catch { continue; }
    finally { if (metadataFd !== undefined) fs.closeSync(metadataFd); }
    if (metadata?.target_trigger_sent !== true || metadata.status !== "completed_no_crash") continue;
    if (typeof metadata.run_output_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(metadata.run_output_sha256)) continue;
    if (!Number.isSafeInteger(metadata.run_output_bytes) || metadata.run_output_bytes <= 0) continue;
    for (const outputFile of referencedFiles) {
      if (outputFile === metadataFile || !TEXT_ARTIFACT_FILE_RE.test(outputFile)) continue;
      let fd;
      try {
        fd = fs.openSync(outputFile, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
        const st = fs.fstatSync(fd);
        if (!st.isFile() || st.size !== metadata.run_output_bytes) continue;
        const hash = createHash("sha256");
        const buffer = Buffer.alloc(ARTIFACT_PROBE_BYTES);
        let bytes = 0;
        let n;
        while ((n = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
          hash.update(buffer.subarray(0, n));
          bytes += n;
        }
        if (bytes === metadata.run_output_bytes && hash.digest("hex") === metadata.run_output_sha256) return true;
      } catch {
        // Missing or unreadable referenced bytes cannot be attested by metadata.
      } finally {
        if (fd !== undefined) fs.closeSync(fd);
      }
    }
  }
  return false;
}

export function hasPocCommand(pocSrc, report, readme, manifest) {
  const prose = [report, readme, manifest].join("\n");
  if (POC_COMMAND_RE.test(prose) || POC_INLINE_COMMAND_RE.test(prose)) return true;
  for (const f of pocSrc) {
    try {
      const text = fs.readFileSync(f, "utf8").slice(0, 8192);
      if (POC_COMMAND_RE.test(text) || SHEBANG_RE.test(text)) return true;
    } catch {}
  }
  return false;
}

export function isReachClass(ev) {
  const s = `${ev.surface || ""} ${ev.strategy || ""} ${ev.note || ""}`.toLowerCase();
  return /tcc|sandbox|privileg|privesc|escape|path-?traversal|spoof|injection|confused|entitlement|info.?leak|aslr|address.?disclos|stack.?va/.test(s);
}

export function listFilesRec(dir, max = 400) {
  const out = [];
  const walk = (d) => {
    if (out.length >= max) return;
    let ents = [];
    try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else out.push(p);
    }
  };
  walk(dir);
  return out;
}

export const APPLE_FACING_INTERNAL_TEMPLATE_MARKERS = [
  ["DRAFT", /\bDRAFT\b/i],
  ["TO COMPLETE", /\bTO COMPLETE\b/i],
  ["Gate workflow", /\bGate[- ]?\d+[A-Za-z]?\b/i],
  ["APPLEWORM", /\bAPPLEWORM\b/i],
  ["autonomous workflow", /\bautonomous\b/i],
  ["red-team workflow", /\b(?:human\s+)?red[- ]team\b/i],
  ["auto-submit workflow", /\b(?:never|not)\s+auto(?:matically)?[- ]submitted\b/i],
  ["internal bookkeeping", /\binternal\s+(?:template|workflow|bookkeeping|status)\b/i],
  ["scaffold instruction", /\b(?:fill every EDIT|agent must complete|see COMPLETENESS\.txt|load the skills before clearing)\b/i],
];

export function staleAppleFacingTemplateMarkers(text) {
  return APPLE_FACING_INTERNAL_TEMPLATE_MARKERS
    .filter(([, pattern]) => pattern.test(String(text || "")))
    .map(([label]) => label);
}

// auditPackage returns {ready, missing[], report}. A bundle is triage-ready when every required
// element is present and reviewer-facing payload files contain no internal workflow scaffolding.
export function auditPackage(dir, ev = {}, opts = {}) {
const missing = [];
const payloadDir = packagePayloadDir(dir);
const files = listFilesRec(payloadDir);
const rel = (p) => path.relative(payloadDir, p);
const misplacedInternalFiles = files.filter((file) => /^(?:COMPLETENESS\.txt|REDTEAM_CHECKLIST\.txt|PACKAGE_STATUS\.json)$/i.test(path.basename(file)));
if (misplacedInternalFiles.length) missing.push(`internal review/status files inside Apple ZIP: ${misplacedInternalFiles.map(rel).join(", ")}`);
const reportPath = path.join(payloadDir, "REPORT.md");
let report = "";
try { report = fs.readFileSync(reportPath, "utf8"); } catch { missing.push("REPORT.md"); }
if (report) {
const edits = (report.match(/\bEDIT\b/g) || []).length;
if (edits > 0) missing.push(`REPORT.md ${edits} unfilled EDIT placeholder(s)`);
if (/Worst-case impact\s*\n\s*EDIT/i.test(report)) missing.push("REPORT.md worst-case-impact unwritten");
for (const marker of staleAppleFacingTemplateMarkers(report)) missing.push(`REPORT.md contains stale internal template marker: ${marker}`);
}
const readmePath = path.join(payloadDir, "README.txt");
  let readme = "";
  try { readme = fs.readFileSync(readmePath, "utf8"); } catch { missing.push("README.txt"); }
  if (readme) {
    const edits = (readme.match(/\bEDIT\b/g) || []).length;
    if (edits > 0) missing.push(`README.txt ${edits} unfilled EDIT placeholder(s)`);
if (/NONE YET|No evidence files were packaged/i.test(readme)) missing.push("README.txt still missing-evidence placeholder");
for (const marker of staleAppleFacingTemplateMarkers(readme)) missing.push(`README.txt contains stale internal template marker: ${marker}`);
  }
const mdFiles = files.filter((f) => /\.md$/i.test(f) && rel(f) !== "REPORT.md");
if (mdFiles.length) missing.push(`unexpected markdown files in Apple ZIP: ${mdFiles.map(rel).join(", ")}`);
  const redteamPath = path.join(dir, "REDTEAM_CHECKLIST.txt");
  let redteam = "";
  try { redteam = fs.readFileSync(redteamPath, "utf8"); } catch { missing.push("REDTEAM_CHECKLIST.txt"); }
  if (redteam.includes("[ ]")) missing.push("REDTEAM_CHECKLIST.txt has uncleared rejection checks");
const manifestPath = path.join(payloadDir, "EVIDENCE_MANIFEST.txt");
  let manifest = "";
  try { manifest = fs.readFileSync(manifestPath, "utf8"); } catch { missing.push("EVIDENCE_MANIFEST.txt"); }
  if (/NONE (?:COPIED|RECORDED IN FINDING ROW)|No (?:source )?evidence (?:files )?w(?:as|ere) (?:available during packaging|packaged)/i.test(manifest)) missing.push("EVIDENCE_MANIFEST.txt still has missing-evidence placeholder");
  for (const marker of staleAppleFacingTemplateMarkers(manifest)) missing.push(`EVIDENCE_MANIFEST.txt contains stale internal template marker: ${marker}`);
  const ambientSweepMarker = "strategy-matched" + " work directory";
  if (new RegExp(ambientSweepMarker, "i").test(manifest)) missing.push("EVIDENCE_MANIFEST.txt contains uncurated ambient work files");
    const refs = evidenceRefs(report + "\n" + manifest);
const referencedFiles = refs.map((ref) => path.join(payloadDir, ref));
    for (const ref of refs) {
if (!fs.existsSync(path.join(payloadDir, ref))) missing.push(`referenced evidence missing: ${ref}`);
    }
    const refSet = new Set(refs.map((ref) => path.normalize(ref)));
    for (const f of files) {
      const r = rel(f);
      if (r.startsWith(`evidence${path.sep}`) && !refSet.has(path.normalize(r))) missing.push(`unreferenced evidence file: ${r}`);
    }
  const pocSrc = files.filter((f) => POC_SRC_RE.test(f) && !/scaffold|main\.swift$/i.test(rel(f)));
if (pocSrc.length === 0) missing.push(`PoC source (${POC_SRC_EXTS.join("/")}) with build command`);
else if (!hasPocCommand(pocSrc, report, readme, manifest)) missing.push("PoC build/run command (REPORT.md, README.txt, manifest, or source comment)");
const artifact = referencedFiles.some((f) => fs.existsSync(f) && evidenceArtifactFile(f)) || referencedRunOutputPresent(referencedFiles);
if (!artifact) missing.push("referenced runtime artifact (REPORT.md/EVIDENCE_MANIFEST.txt must name evidence/*.ips/.crash/.panic, marker-bearing .log/.txt/.json/.plist, or completed run metadata with hash/byte-count matched referenced output)");
  // Typed signal first: QA_STATUS claims.app_sandbox_reach decides whether the Xcode App-Sandbox
  // project and codesign proof are required. The prose regex is only a fallback when the package
  // carries no typed claim.
  const typedSandboxReach = packageAppSandboxReachClaim(dir);
  if (typedSandboxReach === null ? isReachClass(ev) : typedSandboxReach) {
if (!fs.existsSync(path.join(payloadDir, "xcode-poc", "project.yml"))) missing.push("Xcode App-Sandbox project (xcode-poc/project.yml)");
    if (!files.some((f) => /codesign|entitlements/i.test(rel(f)) && /\.(txt|log)$/i.test(f))) missing.push("codesign-entitlements proof (evidence/codesign_entitlements.txt)");
  }
  const lintIssues = (opts.lintSummary || packageLintSummary)(dir, opts);
  for (const issue of lintIssues) missing.push(`package-lint: ${issue}`);
  if (!packageTypedImpactSatisfied(dir)) {
    missing.push("typed security-impact claim in QA_STATUS.json (target_flag=captured or one of user_privesc/app_sandbox_reach/document_revisions_reach/protected_bytes_read/security_decision_impact=true); without it the package is a chain component, not review-ready");
  }
  const ready = missing.length === 0;
  const lines = [
    `APPLEWORM package completeness — ${ready ? "TRIAGE-READY" : "INCOMPLETE"}`,
    `surface=${ev.surface || ""} strategy=${ev.strategy || ""}`,
    "",
    ready ? "All Gate-4 elements present." : "MISSING (agent must complete before red-team):",
    ...missing.map((m) => `  - ${m}`),
    "",
"Gate-4 set: REPORT.md + README.txt + PoC source + build cmd + runtime artifact (.ips/log) + evidence/ + (sandbox-reach) Xcode App-Sandbox project + codesign-entitlements proof + bijective EVIDENCE_MANIFEST.",
  ];
  return { ready, missing, report: lines.join("\n") + "\n" };
}

export function packageLintSummary(dir, opts = {}) {
  try {
    execFileSync(opts.mem || DEFAULT_MEM, ["package-lint", "-dir", dir], {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: opts.timeoutMs || DEFAULT_MEM_TIMEOUT_MS,
    });
    return [];
  } catch (e) {
    const text = String(e.stdout || e.stderr || e.message || "").trim();
    return text.split("\n").map((l) => l.trim()).filter(Boolean).slice(0, 12);
  }
}

// Returns the typed claims.app_sandbox_reach boolean from QA_STATUS.json, or null when absent.
export function packageAppSandboxReachClaim(dir) {
  try {
    const v = ((JSON.parse(fs.readFileSync(path.join(dir, "QA_STATUS.json"), "utf8")) || {}).claims || {}).app_sandbox_reach;
    return typeof v === "boolean" ? v : null;
  } catch {
    return null;
  }
}

// packageTypedImpactSatisfied mirrors the Go gate packageClaimsSubmitReadySecurityImpact:
// a package has a proven security impact when QA_STATUS.json records target_flag=captured
// or any typed impact boolean set true. A package without one is a chain component, not a
// standalone finding, and must never present as review-ready.
export function packageTypedImpactSatisfied(dir) {
  let claims;
  try {
    claims = (JSON.parse(fs.readFileSync(path.join(dir, "QA_STATUS.json"), "utf8")) || {}).claims || {};
  } catch {
    return false;
  }
  if (String(claims.target_flag || "").trim().toLowerCase() === "captured") return true;
  return [
    claims.user_privesc,
    claims.app_sandbox_reach,
    claims.document_revisions_reach,
    claims.protected_bytes_read,
    claims.security_decision_impact,
  ].some((v) => v === true);
}

// A human red-team sign-off is a line in REDTEAM_CHECKLIST.txt naming an operator and a date.
// Agent-ticked "[x]" boxes are necessary but not sufficient (RoE Gate 3 is a human step): the
// "pending" placeholder and a bare "<...>" do not count.
export const PACKAGE_HUMAN_SIGNOFF_RE = /^\s*HUMAN-SIGNOFF:\s*(?!pending\b|todo\b|<)(\S[^\n]*\d{4}-\d{2}-\d{2}[^\n]*)$/im;
export function packageHumanSignoffPresent(dir) {
  try {
    return PACKAGE_HUMAN_SIGNOFF_RE.test(fs.readFileSync(path.join(dir, "REDTEAM_CHECKLIST.txt"), "utf8"));
  } catch {
    return false;
  }
}

// packageReadinessImpactSignoffDowngrade returns a non-green card to replace a green readiness
// card when the operator-facing gate is not clear: triage-ready requires a typed impact (else it
// is a chain component); submit-ready additionally requires a human red-team sign-off. gate flags
// are tri-state — only an explicit false downgrades, so a caller that did not compute them leaves
// presentation unchanged.
export function packageReadinessImpactSignoffDowngrade(status, gate = {}) {
  const s = String(status || "").trim().toLowerCase();
  if (s === "submit-ready") {
    if (gate.signoff_ok === false) {
      return { action: "SUBMIT BLOCKED - human red-team sign-off missing", emoji: ":yellow_circle:", next: "record a HUMAN-SIGNOFF line (operator handle + date) in REDTEAM_CHECKLIST.txt before submit-ready", silent: true };
    }
    if (gate.impact_ok === false) {
      return { action: "SUBMIT BLOCKED - typed security-impact missing", emoji: ":yellow_circle:", next: "set a typed security-impact claim in QA_STATUS.json or keep the package as a chain component", silent: true };
    }
  } else if (s === "triage-ready") {
    if (gate.impact_ok === false) {
      return { action: "HELD - typed security-impact missing (chain component)", emoji: ":yellow_circle:", next: "prove a typed security impact before the package presents as review-ready", silent: true };
    }
  }
  return null;
}

// Inputs auditPackage reads: every payload file under apple/ plus the root red-team checklist.
function completenessInputs(dir) {
  return [...listFilesRec(packagePayloadDir(dir), 2000), path.join(dir, "REDTEAM_CHECKLIST.txt")];
}

// packageCompletenessStale reports whether COMPLETENESS.txt is absent or older than any audit input.
// Returns { stale, reason, completeness_mtime_ms, newest_input, newest_input_mtime_ms }.
export function packageCompletenessStale(dir) {
  let cmtime = 0;
  try { cmtime = fs.statSync(path.join(dir, COMPLETENESS_FILE)).mtimeMs; } catch {
    return { stale: true, reason: "completeness-missing", completeness_mtime_ms: 0, newest_input: "", newest_input_mtime_ms: 0 };
  }
  let newest = "";
  let newestMs = 0;
  for (const f of completenessInputs(dir)) {
    let st;
    try { st = fs.statSync(f); } catch { continue; }
    if (st.isFile() && st.mtimeMs > newestMs) { newestMs = st.mtimeMs; newest = f; }
  }
  // 1s slack: auditPackage itself writes inputs (QA/status files) moments before COMPLETENESS.txt.
  const stale = newestMs > cmtime + 1000;
  return {
    stale,
    reason: stale ? "payload-newer-than-completeness" : "fresh",
    completeness_mtime_ms: cmtime,
    newest_input: newest ? path.relative(dir, newest) : "",
    newest_input_mtime_ms: newestMs,
  };
}

// Parse the surface/strategy header auditPackage writes so a refresh keeps the same identity.
export function packageCompletenessIdentity(dir) {
  let text = "";
  try { text = fs.readFileSync(path.join(dir, COMPLETENESS_FILE), "utf8"); } catch {}
  const m = text.match(/^surface=(.*?) strategy=(.*)$/m);
  return { surface: m ? m[1].trim() : "", strategy: m ? m[2].trim() : "" };
}

// refreshPackageCompleteness re-runs the audit and rewrites COMPLETENESS.txt when it is stale.
// Returns { refreshed, stale, audit } where audit is null when the cache was already fresh.
export function refreshPackageCompleteness(dir, ev = null, opts = {}) {
  const staleness = packageCompletenessStale(dir);
  if (!staleness.stale && !opts.force) return { refreshed: false, stale: staleness, audit: null };
  // Only re-derive an existing cache; minting COMPLETENESS.txt is the packager's job.
  if (staleness.reason === "completeness-missing" && !opts.force) return { refreshed: false, stale: staleness, audit: null };
  const identity = ev || packageCompletenessIdentity(dir);
  const audit = auditPackage(dir, identity, opts);
  fs.writeFileSync(path.join(dir, COMPLETENESS_FILE), audit.report);
  return { refreshed: true, stale: staleness, audit };
}
