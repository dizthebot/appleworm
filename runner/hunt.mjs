#!/usr/bin/env node
// APPLEWORM lean hunt loop. Thin glue over the Claude Agent SDK: the intelligence lives in
// the SKILLS (../skills) and the MEMORY (../cmd/appleworm-mem). This file only drives the
// cycle and enforces Gate-0. It replaces the 31-workflow Temporal cathedral.
//
// Run:  node runner/hunt.mjs
// Needs: `npm i` in runner/, a logged-in `claude` or ANTHROPIC_API_KEY, and the memory
//        CLI built (`go build -o bin/appleworm-mem ./cmd/appleworm-mem`).
//
// VERIFY ONCE against your installed @anthropic-ai/claude-agent-sdk version: the option
// names below (permissionMode value, maxBudgetUsd, settingSources, hooks shape) track the
// documented Agent SDK API but can drift between SDK majors. Everything hunt-specific is
// env-overridable; nothing about WHICH bug to chase is hardcoded here.

import { query } from "@anthropic-ai/claude-agent-sdk";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";
import { appendJsonlLockedSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const PROMPT_TRUNCATION_FILE = path.join(ROOT, "data", "learning", "prompt_truncations.jsonl");
function appendPromptTruncation(source, droppedBytes, maxBytes) {
  try {
    appendJsonlLockedSync(PROMPT_TRUNCATION_FILE, {
      unix: Math.floor(Date.now() / 1000),
      source,
      dropped_bytes: droppedBytes,
      max_bytes: maxBytes,
    });
  } catch {}
}
function positiveNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
function positiveInt(value, fallback) {
  return Math.floor(positiveNumber(value, fallback));
}
function nonNegativeInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

const MODEL = process.env.APPLEWORM_MODEL || "claude-opus-5-5";
const MAX_TURNS = positiveInt(process.env.APPLEWORM_MAX_TURNS, 120);
const BUDGET_USD = positiveNumber(process.env.APPLEWORM_BUDGET_USD, 25);
const CYCLES = nonNegativeInt(process.env.APPLEWORM_CYCLES, 0); // 0 = run until interrupted
const PROMPT_MEM_MAX = positiveInt(process.env.APPLEWORM_PROMPT_MEM_MAX, 18000);
const MEM_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MEM_CMD_TIMEOUT_MS, 45000);

// Gate-0: refuse to persist a "finding" unless it carries a runtime artifact. This is the
// moat as a hard enforcement point, independent of whether the agent's prose claims a bug.
const ARTIFACT_RE = /(\.ips\b|EXC_BAD_ACCESS|KERN_INVALID|SIGSEGV|SIGBUS|SIGABRT|EXC_ARM_MTE|\bpanic\b|dtrace|FAR=0x[0-9a-f]|faulting (thread|function)|FLAG_CAPTURED|Target Flag|_COMM_PAGE_ASB_TARGET|tccutil flag check|User: modified|System: modified)/i;
async function gate0(input) {
  const tool = input?.tool_name;
  const fp = input?.tool_input?.file_path || "";
  if ((tool === "Write" || tool === "Edit") && /findings?\//i.test(fp)) {
    const content = input?.tool_input?.content || input?.tool_input?.new_string || "";
    if (!ARTIFACT_RE.test(content)) {
      return {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason:
            "GATE-0: a finding needs a runtime artifact (Target Flag / crash IPS / FAR / dtrace / observed side-effect). Static-only is a HOLD, not a finding.",
        },
      };
    }
  }
  return {};
}

const HUNT_PROMPT = `You are APPLEWORM, an autonomous macOS vulnerability researcher. Your value is pushing harder than a base model, thinking wide, and remembering. Run ONE hunt cycle:

1. Run \`${MEM} recall\` and read the LEARNED HUNTING KNOWLEDGE, strategy memory, and crasher corpus. Apply it.
2. Use the lead-brainstorm skill: derive 3-6 distinct, grounded leads from the live binary diff + corpus + memory. NOTHING hardcoded: derive versions from the release index, targets from the diff, formats from the changed images.
3. Use the known-walls skill: drop any lead that hits a rejected / dead / policy wall (file-metadata is policy-dead; DoS-only is NEG; static-only never ships).
4. Pick the top lead. Use the matching domain skill (image-codec-overflow / video-codec / usd-mesh-bounds / device-served-parser / integer-overflow-alloc / type-confusion-deserialize / crypto-deserialize-underflow / sandbox-tcc-bypass / privileged-sink-gap / path-traversal-file-read / race-toctou / deferred-metadata-trust-inversion / xnu-source-audit / info-leak-aslr / browser-sandbox-chain / webkit-source-hunt / wireless-proximity-chain / gatekeeper-complete-bypass / iokit-userclient-reach / signature-scan) to synthesize a PoC.
5. Use the push-harder skill: do NOT conclude "dead/patched/no-bug" after one try; method-challenge first, iterate to budget.
6. Use the verify-on-target skill: run on the real SIP-on target, judge with Gate-0 (FAR=0 is NULL-deref DoS, not a write; static reach is not reach).
6b. If Apple Target Flags or PAC/PC/code-exec conversion apply, use the apple-target-flags skill and keep pushing the real PoC path until the commpage/TCC flag harness prints FLAG_CAPTURED/PAC/PC proof, or until FLAG_NOT_CAPTURED=hard_wall/PAC_HARD_WALL/PC_HARD_WALL proves the primitive cannot meet the semantics. Conversion can require 100+ shaping/delivery attempts. A one-run or small-budget miss is only FLAG_NOT_CAPTURED=temporary / PAC_BYPASS_NOT_YET / PC_CONTROL_NOT_YET and requires the next mutation; preserve/requeue the lead with its generic Gate-0 artifact instead of discarding it. Record captured flags with \`${MEM} observe -lead <slug> -outcome flagged -evidence <path> -note "FLAG_CAPTURED=..."\`.
7. Write the outcome back: \`${MEM} observe ...\`, on a real crash \`${MEM} promote ...\`, and \`${MEM} learn ...\` the reusable heuristic (mark -validated only with a runtime artifact).

A finding ONLY counts with a runtime artifact. Target Flags beat generic crash/readback evidence when Apple's table supports them. Report what you PROVED at runtime, not what you reasoned from disassembly.`;

async function recall() {
  try {
    const s = execFileSync(MEM, ["recall"], {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: MEM_CMD_TIMEOUT_MS,
    });
    if (!Number.isFinite(PROMPT_MEM_MAX) || PROMPT_MEM_MAX <= 0 || s.length <= PROMPT_MEM_MAX) return s;
    console.warn(`[prompt] hunt.mjs truncated ${s.length - PROMPT_MEM_MAX} bytes at max=${PROMPT_MEM_MAX}`);
    appendPromptTruncation("hunt", s.length - PROMPT_MEM_MAX, PROMPT_MEM_MAX);
    return s.slice(0, PROMPT_MEM_MAX) + `
[truncated ${s.length - PROMPT_MEM_MAX} bytes; run ${MEM} recall for full state]
`;
  } catch { return "(memory unavailable)"; }
}

async function cycle(i) {
  console.log(`\n[appleworm] ===== hunt cycle ${i} =====`);
  console.log("[appleworm] memory before:\n" + (await recall()));
  for await (const msg of query({
    prompt: HUNT_PROMPT,
    options: {
      model: MODEL,
      maxTurns: MAX_TURNS,
      maxBudgetUsd: BUDGET_USD,
      permissionMode: "bypassPermissions", // unattended; no interactive prompts
      settingSources: ["project"],          // discovers ./.claude/skills (symlinked to ../skills)
      allowedTools: ["Read", "Grep", "Glob", "Bash", "WebSearch", "WebFetch"],
      disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)"],
      hooks: { PreToolUse: [{ hooks: [gate0] }] },
      cwd: ROOT,
    },
  })) {
    if (msg?.result) console.log("[appleworm] result:", msg.result);
    else if (msg?.type === "assistant" && msg?.message?.content) {
      for (const c of msg.message.content) if (c?.type === "text") process.stdout.write(c.text);
    }
  }
}

const n = CYCLES > 0 ? CYCLES : Infinity;
for (let i = 1; i <= n; i++) {
  try { await cycle(i); }
  catch (e) { console.error(`[appleworm] cycle ${i} error:`, e?.message || e); }
}
