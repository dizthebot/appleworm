#!/usr/bin/env node
// Hunt-cycle `claude -p` must be a constant launch prompt (prompt-cache stable); the per-cycle payload
// lives in a per-slot work-order file read by the model as its first action.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HUNT_WORK_ORDER_ANCHOR_TOKEN, huntWorkOrderAnchor } from "./hunter-contracts.mjs";
import {
  CLAUDE_CACHE_STABLE_ENV,
  WORK_ORDER_READ_TURNS,
  acquireWorkOrderSlot,
  constantLaunchPrompt,
  stageWorkOrder,
  workOrderPath,
} from "./lib/hunt-work-order.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = fs.mkdtempSync(path.join(os.tmpdir(), "work-order-"));

// 1. Two different payloads for the same slot -> identical -p argument; file holds the exact payload.
const payloadA = `${huntWorkOrderAnchor(true)}\n\nlead=alpha ${"x".repeat(37000)}`;
const payloadB = `${huntWorkOrderAnchor(false)}\n\nfocus=beta ${"y".repeat(1234)}`;
const a = stageWorkOrder(root, 0, payloadA);
assert.ok(a, "staging must succeed");
assert.equal(fs.readFileSync(a.file, "utf8"), payloadA, "file must hold the exact full payload");
const b = stageWorkOrder(root, 0, payloadB);
assert.equal(b.prompt, a.prompt, "same slot => byte-identical launch prompt across cycles");
assert.equal(b.file, a.file);
assert.equal(fs.readFileSync(b.file, "utf8"), payloadB, "second cycle overwrites the slot file with its payload");
assert.equal(a.file, workOrderPath(root, 0));
assert.ok(a.file.startsWith(path.join(root, "data", "work_orders") + path.sep), "file lives under ROOT/data/work_orders");
assert.ok(a.prompt.length < 3000, "launch prompt stays small");

// 2. Content: guard header kept, Read-tool-first instruction, file path named, no payload leakage.
assert.equal(a.prompt.indexOf(HUNT_WORK_ORDER_ANCHOR_TOKEN), 0);
assert.match(a.prompt, /authorized Apple Security Bounty defensive research/);
assert.match(a.prompt, /record the blocker with the typed feedback\/observe tools and move on to the next lead/);
assert.ok(!/EXECUTE NOW|FORBIDDEN RESPONSES|UNATTENDED|not a context reload|bypass/i.test(a.prompt), "no coercive/jailbreak-style framing");
assert.match(a.prompt, /Read tool/);
assert.match(a.prompt, /not Bash\/cat\/head\/sed/);
assert.ok(a.prompt.includes(a.file), "launch prompt names the work-order file");
assert.ok(!a.prompt.includes("lead=alpha"));
assert.equal(constantLaunchPrompt(a.file), a.prompt);

// 3. Slots: concurrent cycles never share a file; released slots are reused.
const inUse = new Set();
const s0 = acquireWorkOrderSlot(inUse);
const s1 = acquireWorkOrderSlot(inUse);
assert.deepEqual([s0, s1], [0, 1]);
assert.notEqual(workOrderPath(root, s0), workOrderPath(root, s1));
inUse.delete(s0);
assert.equal(acquireWorkOrderSlot(inUse), 0, "lowest free slot is reused");

// 4. Unwritable root -> null so the caller falls back to the inline payload.
const blocker = path.join(root, "blocker");
fs.writeFileSync(blocker, "");
assert.equal(stageWorkOrder(blocker, 0, "x"), null);

// 5. Child env + turn budget.
assert.equal(CLAUDE_CACHE_STABLE_ENV.CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS, "1");
assert.equal(WORK_ORDER_READ_TURNS, 1);

// 6. Orchestrator wiring (source-level: the cycle body is not importable).
const src = fs.readFileSync(path.join(here, "hunt-orchestrator.mjs"), "utf8");
assert.match(src, /from "\.\/lib\/hunt-work-order\.mjs"/);
assert.match(src, /const args = \["-p", claudeLaunchPrompt, "--dangerously-skip-permissions", \.\.\.headlessClaudeGuardArgs\(\), "--model", effModel, "--max-turns", String\(maxTurns \+ \(stagedWorkOrder \? WORK_ORDER_READ_TURNS : 0\)\)\]/);
assert.match(src, /stageWorkOrder\(ROOT, workOrderSlot, claudePayload\)/);
assert.match(src, /Object\.assign\(env, CLAUDE_CACHE_STABLE_ENV\)/);
// telemetry stays on the FULL payload, not the stub
assert.match(src, /recordPromptPayload\(i, backendLabel, effModel, promptMode, promptScope, claudePayload\.length,/);
// both skeptic/red-team spawns disable git instructions; the overseer is untouched
assert.equal((src.match(/\{ \.\.\.process\.env, \.\.\.CLAUDE_CACHE_STABLE_ENV \}/g) || []).length, 2);
const overseer = fs.readFileSync(path.join(here, "overseer.mjs"), "utf8");
assert.ok(!overseer.includes("CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS"), "overseer must stay unchanged");
// slot released when the cycle resolves
assert.match(src, /workOrderSlotsInUse\.delete\(workOrderSlot\)/);
// no hardcoded runtime path in the new module
assert.ok(!/\/Users\//.test(fs.readFileSync(path.join(here, "lib", "hunt-work-order.mjs"), "utf8")));

console.log("test-hunt-constant-launch-prompt: ok");
