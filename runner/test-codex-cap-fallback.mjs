#!/usr/bin/env node
// Regression: a usage-capped Codex CLI exits non-zero but prints a non-empty transcript (header, prompt
// echo, "ERROR: You've hit your usage limit ... try again at <date>"). The overseer used to return that
// transcript as success, skip the K3/Claude fallback chain and re-probe Codex every ~40 minutes.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "codex-cap-fallback-"));
const capFile = path.join(tmp, "cap.json");
process.env.APPLEWORM_CODEX_CAP_STATE = capFile;
const { codexCapUntilFromText, codexCapUntilFromOutput, recordCodexCap, codexCapState, isCodexCapExitText, settleCodexExec, resolveCodexBin } =
  await import("./codex-model.mjs");

const LIVE = "ERROR: You’ve hit your usage limit. Visit https://chatgpt.com/settings/usage to purchase more credits or try again at Dec 19th, 2026 5:01 AM.";
const now = new Date(2026, 11, 14, 12, 0, 0).getTime();

// parser
assert.equal(codexCapUntilFromText(LIVE, now), new Date(2026, 11, 19, 5, 1, 0).getTime());
assert.equal(codexCapUntilFromText("try again at Jan 2nd 11:30 PM.", now), new Date(2027, 0, 2, 23, 30, 0).getTime(), "no-year date in the past rolls to next year");
assert.equal(codexCapUntilFromText("try again at Dec 20 12:05 AM", now), new Date(2026, 11, 20, 0, 5, 0).getTime());
assert.equal(codexCapUntilFromText("try again at Dec 12th, 2026 5:01 AM", now), 0, "past time -> 0");
assert.equal(codexCapUntilFromText("ERROR: You’ve hit your usage limit. Upgrade to Pro.", now), 0, "no date -> 0");
assert.equal(codexCapUntilFromText("", now), 0);

// The reset time comes from the newest ERROR line, never from a prompt echo that quotes an older cap message.
const echoed = `user\nlast pass log: try again at Dec 15th, 2026 1:00 AM\nold: try again at Dec 1st, 2026 1:00 AM\n${LIVE}\n`;
assert.equal(codexCapUntilFromOutput(echoed, now), new Date(2026, 11, 19, 5, 1, 0).getTime(), "ERROR line beats prompt echo");
assert.equal(codexCapUntilFromOutput("no error line, try again at Dec 20 12:05 AM", now), new Date(2026, 11, 20, 0, 5, 0).getTime(), "falls back to whole text");

// strict detection: ERROR line only, not a prompt echo mentioning the phrase
assert.equal(isCodexCapExitText(`header\n${LIVE}\n`), true);
assert.equal(isCodexCapExitText("user\nplease fix: you've hit your usage limit handling\nassistant done"), false);

// recordCodexCap never shortens
const later = Date.now() + 10 * 86400000;
recordCodexCap(later);
recordCodexCap(Date.now() + 60000);
assert.equal(JSON.parse(fs.readFileSync(capFile, "utf8")).cappedUntil, later);
assert.deepEqual(codexCapState(), { capped: true, until: later });
fs.rmSync(capFile);
assert.equal(codexCapState().capped, false);

// settleCodexExec classification
assert.throws(() => settleCodexExec({ status: 1, stdout: "", stderr: LIVE }, {}), /usage-capped/);
const rec = JSON.parse(fs.readFileSync(capFile, "utf8"));
assert.ok(rec.cappedUntil > Date.now() + 5 * 86400000, "parsed reset time recorded");
fs.rmSync(capFile);
assert.throws(() => settleCodexExec({ status: 1, stdout: "ERROR: usage limit reached", stderr: "" }, { defaultCapMs: 600000 }), /usage-capped/);
const short = JSON.parse(fs.readFileSync(capFile, "utf8")).cappedUntil;
assert.ok(short > Date.now() && short <= Date.now() + 600000, "no parseable time -> short default window");
fs.rmSync(capFile);
assert.equal(settleCodexExec({ status: 0, stdout: "all good", stderr: "" }, {}).out, "all good");
assert.equal(settleCodexExec({ status: 1, stdout: "partial work", stderr: "boom" }, {}).kind, "nonzero-output");
assert.throws(() => settleCodexExec({ status: 1, stdout: "", stderr: "" }, {}), /status=1/);
const timed = settleCodexExec({ status: null, error: Object.assign(new Error("t"), { code: "ETIMEDOUT" }), stdout: "work", stderr: "" }, { timeoutMs: 1000 });
assert.equal(timed.kind, "timeout");
assert.match(timed.out, /work[\s\S]*1000ms budget/);
assert.equal(fs.existsSync(capFile), false, "non-cap paths never write the cap file");

// spawn-level with a fake codex binary resolved through the shared APPLEWORM_CODEX_BIN override
function fake(name, body) {
  const f = path.join(tmp, name);
  fs.writeFileSync(f, `#!/bin/sh\ncat >/dev/null\n${body}\n`, { mode: 0o755 });
  return f;
}
const run = (bin) => spawnSync(bin, ["exec", "-"], { input: "prompt", encoding: "utf8" });
const capBin = fake("codex-capped", `echo "session header"; echo "user"; echo "prompt"; printf '%s\\n' '${LIVE}' >&2; exit 1`);
assert.throws(() => settleCodexExec(run(capBin), {}), /usage-capped/);
assert.equal(JSON.parse(fs.readFileSync(capFile, "utf8")).cappedUntil, new Date(2026, 11, 19, 5, 1, 0).getTime());
fs.rmSync(capFile);
const okBin = fake("codex-ok", `echo "overseer did work"; exit 0`);
assert.equal(settleCodexExec(run(okBin), {}).out, "overseer did work");
assert.equal(fs.existsSync(capFile), false);

// overseer + hunter wire the shared helpers (no private copies)
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ov = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const fn = ov.slice(ov.indexOf("async function runCodexOverseer"), ov.indexOf("async function runK3Overseer"));
assert.match(fn, /settleCodexExec\(/);
assert.match(fn, /codexCapState\(\)/, "capped codex is not spawned on the fallback path either");
const hunt = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
assert.match(hunt, /codexCapUntilFromOutput\(/);
assert.match(hunt, /recordCodexCap\(/);
assert.equal(typeof resolveCodexBin(), "string");
fs.rmSync(tmp, { recursive: true, force: true });
console.log("test-codex-cap-fallback: ok");
