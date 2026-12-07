#!/usr/bin/env node
// Paired adversarial regression for the two producer defects that let a crash finding bypass the
// NEG auto-triage screen and ship a package with a phantom evidence reference.
//
// Each case has a RED half (the exact observed failure) and a MUST-STILL-FAIL half proving the
// neighbouring valid behaviour did not get widened into a fabrication or an ambient sweep.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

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

const reLine = source.match(/const LEAD_WORKSPACE_CITED_EVIDENCE_RE\s*=\s*([\s\S]*?);\n/);
assert.ok(reLine, "missing LEAD_WORKSPACE_CITED_EVIDENCE_RE");
globalThis.LEAD_WORKSPACE_CITED_EVIDENCE_RE = Function(`return (${reLine[1]})`)();
globalThis.fs = fs;
globalThis.path = path;

const crashTriageArtifactPath = loadNamedFunction("crashTriageArtifactPath");
const leadWorkspaceEvidenceDirs = loadNamedFunction("leadWorkspaceEvidenceDirs");
const leadWorkspaceCitedEvidence = loadNamedFunction("leadWorkspaceCitedEvidence");
globalThis.leadWorkspaceEvidenceDirs = leadWorkspaceEvidenceDirs;

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-finding-artifact-"));
globalThis.ROOT = tmp;
const leadEvidence = path.join(tmp, "work", "leads", "research-intel-smb", "evidence");
fs.mkdirSync(leadEvidence, { recursive: true });
const panicRel = "work/leads/research-intel-smb/evidence/victim.panic";
fs.writeFileSync(path.join(tmp, panicRel), "panic(cpu 3 caller ...)\n");
fs.writeFileSync(path.join(leadEvidence, "GATE0-wall-record.md"), "# wall record\n");

// ---- crashTriageArtifactPath ------------------------------------------------------------------
// RED: the canonical ledger row. kind is "crash" (never "CRASHED"), the path is repo-relative, and
// a kernel victim artifact is a .panic. All three were rejected before, so the screen never ran.
assert.equal(
  crashTriageArtifactPath({ kind: "crash", evidence: panicRel }, "CRASH"),
  path.join(tmp, panicRel),
  "canonical kind=crash + repo-relative .panic row must resolve to a triageable artifact",
);
// Legacy absolute .ips must keep resolving.
const absIps = path.join(tmp, "victim.ips");
fs.writeFileSync(absIps, "{}\n");
assert.equal(
  crashTriageArtifactPath({ kind: "crash", evidence: absIps }, "CRASH"),
  absIps,
  "absolute .ips artifact must still resolve",
);
// MUST STILL FAIL: non-crash kinds are not crash-triaged.
assert.equal(crashTriageArtifactPath({ kind: "leak", evidence: panicRel }, "LEAK"), "", "leak row must not crash-triage");
assert.equal(crashTriageArtifactPath({ kind: "flag", evidence: panicRel }, "FLAG"), "", "flag row must not crash-triage");
// MUST STILL FAIL: a non-crash-artifact extension is not fed to triage.
fs.writeFileSync(path.join(leadEvidence, "notes.txt"), "x\n");
assert.equal(
  crashTriageArtifactPath({ kind: "crash", evidence: "work/leads/research-intel-smb/evidence/notes.txt" }, "CRASH"),
  "",
  "a .txt evidence row must not be treated as a crash artifact",
);
// MUST STILL FAIL: a missing artifact fails closed rather than inventing a path.
assert.equal(
  crashTriageArtifactPath({ kind: "crash", evidence: "work/leads/research-intel-smb/evidence/absent.panic" }, "CRASH"),
  "",
  "missing artifact must fail closed",
);
assert.equal(crashTriageArtifactPath({ kind: "crash", evidence: "" }, "CRASH"), "", "empty evidence must fail closed");

// ---- leadWorkspaceCitedEvidence ---------------------------------------------------------------
const collected = [{ path: path.join(tmp, panicRel), why: "finding field" }];
const note = "Impact today = remote recoverable kernel DoS. Wall record (a)-(d) in evidence/GATE0-wall-record.md";
// RED: the workspace-relative citation that package-lint demands must now be attachable.
assert.deepEqual(
  leadWorkspaceCitedEvidence(note, collected),
  [path.join(leadEvidence, "GATE0-wall-record.md")],
  "workspace-relative evidence/ citation must resolve against the finding's own lead evidence dir",
);
// MUST STILL FAIL: a cited file that does not exist is never fabricated into the manifest.
assert.deepEqual(
  leadWorkspaceCitedEvidence("see evidence/never-written.md", collected),
  [],
  "a citation with no file on disk must attach nothing",
);
// MUST STILL FAIL: no lead-workspace artifact means no base dir, so no ambient sweep.
assert.deepEqual(
  leadWorkspaceCitedEvidence(note, [{ path: path.join(tmp, "submissions", "pkg", "apple", "evidence", "x.panic") }]),
  [],
  "a non-lead-workspace artifact must not seed a citation base directory",
);
assert.deepEqual(leadWorkspaceCitedEvidence(note, []), [], "no collected artifacts means no citation resolution");
// MUST STILL FAIL: a bare basename with no evidence/ prefix is not swept in.
assert.deepEqual(
  leadWorkspaceCitedEvidence("mentions GATE0-wall-record.md only by name", collected),
  [],
  "a bare basename must not be attached without the evidence/ citation form",
);
// Base-dir derivation stays restricted to lead workspaces.
assert.deepEqual(leadWorkspaceEvidenceDirs(collected), [path.join(tmp, "work/leads/research-intel-smb/evidence").replace(/\\/g, "/")]);

// ---- the dead predicate must not come back ----------------------------------------------------
// Behavioural RED: the legacy call-site predicate rejected the canonical ledger row on all three of
// its terms, which is why the NEG screen never ran for any crash finding ever banked.
const legacyPredicate = (ev) => {
  const kind = (ev.kind || "?").toUpperCase();
  const ipsPath = (ev.evidence || "").trim();
  return kind === "CRASHED" && ipsPath.startsWith("/") && ipsPath.toLowerCase().endsWith(".ips");
};
assert.equal(legacyPredicate({ kind: "crash", evidence: panicRel }), false, "legacy predicate rejected the canonical row");
assert.doesNotMatch(source, /kind === "CRASHED"/, "the never-emitted CRASHED kind comparison must not return");
assert.match(
  source,
  /const crashArtifact = crashTriageArtifactPath\(ev, kind\);/,
  "the crash auto-triage screen must resolve its artifact through crashTriageArtifactPath",
);
assert.match(
  source,
  /for \(const abs of leadWorkspaceCitedEvidence\(text, out\)\)/,
  "collectFindingEvidence must resolve workspace-relative citations from the finding note",
);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("ok - test-hunt-finding-artifact-resolution");
