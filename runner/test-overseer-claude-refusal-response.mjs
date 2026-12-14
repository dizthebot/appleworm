#!/usr/bin/env node
// Overseer response to the typed claude-refusal-spike self-audit finding: file one anchored source
// request; never pause the backend; never touch refused leads. Extracts the real function from
// overseer.mjs (the file has import-time side effects) and runs it against a temp root.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { claudeRefusalSpikeFinding, fileClaudeRefusalSourceRequest } from "./pipeline-metrics.mjs";

const source = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");
const start = source.indexOf("function respondToClaudeRefusalSpike");
const end = source.indexOf("\n}\n", start);
assert.ok(start > 0 && end > start, "overseer must define respondToClaudeRefusalSpike");
const fnSrc = source.slice(start, end + 3);
assert.ok(!/pause|retire|fold|Pause|appleworm-mem/.test(fnSrc.replace(/never pause|do not pause|NOT pause/gi, "")), "response must not pause backend or touch leads");
assert.ok(/respondToClaudeRefusalSpike\(\)/.test(source.slice(end)), "overseer pass must call respondToClaudeRefusalSpike()");

const root = fs.mkdtempSync(path.join(os.tmpdir(), "ovs-refusal-"));
fs.mkdirSync(path.join(root, "data"), { recursive: true });
const logs = [];
const make = new Function("fs", "path", "ROOT", "claudeRefusalSpikeFinding", "fileClaudeRefusalSourceRequest", "console", `${fnSrc}\nreturn respondToClaudeRefusalSpike;`);
const respond = make(fs, path, root, claudeRefusalSpikeFinding, fileClaudeRefusalSourceRequest, { log: (...a) => logs.push(a.join(" ")) });

// no findings file => quiet no-op
assert.equal(respond().filed, false);
// OK finding => no request
fs.writeFileSync(path.join(root, "data", "self_audit_findings.json"), JSON.stringify([{ level: "OK", key: "claude-refusal-spike", rate: 0.05 }]));
assert.equal(respond().filed, false);
// WARN finding => request filed once, anchored, second pass dedupes
fs.writeFileSync(path.join(root, "data", "self_audit_findings.json"), JSON.stringify([{ level: "WARN", key: "claude-refusal-spike", rate: 0.4, window_cycles: 20, claude_content_flag: 8, threshold: 0.15, top_leads: [["hot", 4]], models: ["claude-opus-5-5"] }]));
const r1 = respond();
assert.equal(r1.filed, true);
assert.ok(fs.readFileSync(r1.path, "utf8").includes("runner/hunt-orchestrator.mjs"));
assert.equal(respond().filed, false);
assert.ok(logs.some((l) => /refusal/i.test(l)));
// blind WARN (rate null) surfaces in the log, files nothing
const root2 = fs.mkdtempSync(path.join(os.tmpdir(), "ovs-refusal-"));
fs.mkdirSync(path.join(root2, "data"), { recursive: true });
fs.writeFileSync(path.join(root2, "data", "self_audit_findings.json"), JSON.stringify([{ level: "WARN", key: "claude-refusal-spike", rate: null, detail: "feedback ledger unreadable" }]));
logs.length = 0;
const respond2 = make(fs, path, root2, claudeRefusalSpikeFinding, fileClaudeRefusalSourceRequest, { log: (...a) => logs.push(a.join(" ")) });
assert.equal(respond2().filed, false);
assert.ok(logs.some((l) => /unreadable|cannot be measured/.test(l)), "blind detector must be surfaced, not silent");
console.log("test-overseer-claude-refusal-response: ok");
