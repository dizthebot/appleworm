#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveUserBinary, binaryCandidates } from "./lib/user-bin.mjs";
import { buildClaudeCommand, createProviderBreaker, HEADLESS_CLAUDE_DISALLOWED_TOOLS, headlessClaudeGuardArgs } from "./lib/provider-spawn.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "provider-spawn-"));
function mkbin(dir, name) {
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(p, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  return p;
}

// 1. HOME points at a nonexistent dir (the 2026-12 incident): claude still resolves via the passwd homedir.
const realHome = path.join(tmp, "owner");
const claude = mkbin(path.join(realHome, ".local/bin"), "claude");
const badEnv = { HOME: "/nonexistent-placeholder-home", PATH: "/nonexistent-bin" };
assert.equal(resolveUserBinary("claude", { env: badEnv, homedir: realHome }), claude);
// ...and the candidate list names every place tried.
const cands = binaryCandidates("claude", { env: badEnv, homedir: realHome, envVar: "APPLEWORM_CLAUDE_BIN" }).map((c) => c.path);
assert.deepEqual(cands, ["/nonexistent-placeholder-home/.local/bin/claude", claude, "/nonexistent-bin/claude"]);

// 2. Resolution order: env override > $HOME > passwd home > PATH; non-executable override falls through.
const override = mkbin(path.join(tmp, "ovr"), "claude");
const homeBin = mkbin(path.join(tmp, "h/.local/bin"), "claude");
const pathBin = mkbin(path.join(tmp, "pathdir"), "claude");
const env = { HOME: path.join(tmp, "h"), PATH: path.join(tmp, "pathdir"), APPLEWORM_CLAUDE_BIN: override };
assert.equal(resolveUserBinary("claude", { env, homedir: realHome, envVar: "APPLEWORM_CLAUDE_BIN" }), override);
env.APPLEWORM_CLAUDE_BIN = path.join(tmp, "missing-claude");
assert.equal(resolveUserBinary("claude", { env, homedir: realHome, envVar: "APPLEWORM_CLAUDE_BIN" }), homeBin);
assert.equal(resolveUserBinary("claude", { env: { PATH: path.join(tmp, "pathdir") }, homedir: "" }), pathBin);
assert.equal(resolveUserBinary("nothing-here", { env, homedir: realHome }), null);
// a directory or non-executable file is not a binary
fs.mkdirSync(path.join(tmp, "dirbin/claude"), { recursive: true });
assert.equal(resolveUserBinary("claude", { env: { PATH: path.join(tmp, "dirbin") }, homedir: "" }), null);

// 3. rtk missing -> direct claude spawn; rtk present -> proxied; claude missing -> no spawn.
const args = ["-p", "x"];
assert.deepEqual(buildClaudeCommand({ args, claudeBin: claude, rtkBin: null, rtkProxy: true }),
  { command: claude, args, rtkProxy: false, rtkFallback: true });
assert.deepEqual(buildClaudeCommand({ args, claudeBin: claude, rtkBin: "/x/rtk", rtkProxy: true }),
  { command: "/x/rtk", args: ["proxy", claude, "-p", "x"], rtkProxy: true, rtkFallback: false });
assert.deepEqual(buildClaudeCommand({ args, claudeBin: claude, rtkBin: null, rtkProxy: false }),
  { command: claude, args, rtkProxy: false, rtkFallback: false });
assert.equal(buildClaudeCommand({ args, claudeBin: null, rtkBin: "/x/rtk", rtkProxy: true }).missing, true);

// 4. Breaker: opens after 5 consecutive 127s, closes on success.
let t = 1_000_000;
const br = createProviderBreaker({ threshold: 5, cooldownMs: 15 * 60 * 1000, now: () => t });
const fail127 = { failureClass: "child-exit", exitCode: 127 };
for (let i = 1; i <= 4; i++) {
  const r = br.record("claude", fail127);
  assert.equal(r.opened, false);
  assert.equal(r.consecutive, i);
  assert.equal(br.isOpen("claude"), false);
}
const opened = br.record("claude", fail127);
assert.equal(opened.opened, true);
assert.equal(opened.consecutive, 5);
assert.equal(br.isOpen("claude"), true);
assert.equal(br.isOpen("codex"), false);
br.record("claude", { ok: true, failureClass: "none", exitCode: 0 });
assert.equal(br.isOpen("claude"), false);
assert.equal(br.snapshot("claude").consecutive, 0);

// A different key or a non-environment failure restarts the count.
for (let i = 0; i < 4; i++) br.record("claude", fail127);
br.record("claude", { failureClass: "child-exit", exitCode: 1 }); // ordinary failure resets
for (let i = 0; i < 4; i++) br.record("claude", fail127);
assert.equal(br.isOpen("claude"), false);
for (let i = 0; i < 4; i++) br.record("claude", { failureClass: "binary-missing", exitCode: 127 });
assert.equal(br.isOpen("claude"), false); // 127 count reset by the key change
assert.equal(br.record("claude", { failureClass: "binary-missing", exitCode: 127 }).opened, true);

// Cooldown expiry -> half-open; one more identical failure re-opens immediately.
t += 15 * 60 * 1000 + 1;
assert.equal(br.isOpen("claude"), false);
assert.equal(br.record("claude", { failureClass: "binary-missing", exitCode: 127 }).opened, true);

// spawn ENOENT/EACCES count as environment failures too.
const br2 = createProviderBreaker({ threshold: 5, cooldownMs: 1000, now: () => t });
for (let i = 0; i < 4; i++) br2.record("claude", { failureClass: "spawn-error", exitCode: null, spawnErrorCode: "ENOENT" });
assert.equal(br2.record("claude", { failureClass: "spawn-error", exitCode: null, spawnErrorCode: "ENOENT" }).opened, true);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("test-provider-spawn: ok");

// 5. Wiring: orchestrator routes via the shared resolver/breaker and the prompt no longer hardcodes a host.
const src = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
assert.match(src, /import \{ resolveUserBinary \} from "\.\/lib\/user-bin\.mjs"/);
assert.match(src, /appendProviderCallEvent\("provider\/circuit_open"/);
assert.match(src, /spawnFailureClass = "binary-missing"/);
assert.match(src, /RUNTIME HOST FACT: this cycle runs in the live runtime checkout \$\{ROOT\} on host \$\{os\.hostname\(\)\}/);
assert.doesNotMatch(src, /cwd is \/Users\/example/);
assert.match(src, /APPLEWORM_TRIAGE_MODEL \|\| "claude-sonnet-5-5"/);
console.log("test-provider-spawn wiring: ok");

// 6. Headless work orders cannot self-schedule: ScheduleWakeup/CronCreate/RemoteTrigger kept `claude -p` alive past
// its work order and re-invoked the model for unleased ticks. Guard precedes the next --option (variadic flag).
assert.deepEqual([...HEADLESS_CLAUDE_DISALLOWED_TOOLS], ["ScheduleWakeup", "CronCreate", "RemoteTrigger"]);
assert.deepEqual(headlessClaudeGuardArgs(), ["--disallowedTools", "ScheduleWakeup,CronCreate,RemoteTrigger"]);
assert.match(src, /"--dangerously-skip-permissions", \.\.\.headlessClaudeGuardArgs\(\), "--model", effModel/);
assert.equal((src.match(/"--model", model, \.\.\.headlessClaudeGuardArgs\(\)\]/g) || []).length, 2);
console.log("test-provider-spawn headless guard: ok");

// 7. The overseer's Agent SDK pass (bypassPermissions) carries the same self-scheduling guard.
const overseerSrc = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");
assert.match(overseerSrc, /import \{ HEADLESS_CLAUDE_DISALLOWED_TOOLS \} from "\.\/lib\/provider-spawn\.mjs"/);
assert.match(overseerSrc, /"Bash\(git push -f \*\)", \.\.\.HEADLESS_CLAUDE_DISALLOWED_TOOLS\]/);
console.log("test-provider-spawn overseer guard: ok");

// 8. Gateway/upstream 5xx in the claude CLI error block is typed upstream-unavailable and opens the breaker.
import { CLAUDE_UPSTREAM_UNAVAILABLE_RE, isEnvironmentFailure } from "./lib/provider-spawn.mjs";
const envTail = 'API Error: 502 event: error\ndata: {"type": "error", "error": {"type": "connection_error", "message": "Failed to connect"}}';
assert.ok(CLAUDE_UPSTREAM_UNAVAILABLE_RE.test(envTail));
assert.ok(!CLAUDE_UPSTREAM_UNAVAILABLE_RE.test("I analysed the parser and found API usage fine; exit 1"));
assert.equal(isEnvironmentFailure({ failureClass: "upstream-unavailable", exitCode: 1 }), true);
assert.equal(isEnvironmentFailure({ failureClass: "child-exit", exitCode: 1 }), false);
const br3 = createProviderBreaker({ threshold: 5, cooldownMs: 1000, now: () => 0 });
let o3; for (let i = 0; i < 5; i++) o3 = br3.record("claude", { failureClass: "upstream-unavailable", exitCode: 1 });
assert.equal(o3.opened, true);
const br4 = createProviderBreaker({ threshold: 5, cooldownMs: 1000, now: () => 0 });
for (let i = 0; i < 5; i++) o3 = br4.record("claude", { failureClass: "child-exit", exitCode: 1 });
assert.equal(o3.opened, false);
console.log("test-provider-spawn upstream-unavailable: ok");
