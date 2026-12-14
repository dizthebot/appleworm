// Constant launch prompt for hunt-cycle Claude spawns (prompt-cache friendly).
//
// `claude -p <payload>` lays the payload out inside the first user message, BEFORE the cache breakpoint.
// A ~37k-char payload that is unique per cycle therefore forces every session to re-write ~50k tokens to
// the prompt cache. Instead the full work order is written to a per-slot file and the `-p` argument is a
// short launch prompt that is byte-identical for every cycle that runs in the same slot.
//
// A "slot" is the lowest free index in a small in-process pool: held for the lifetime of one cycle and
// released when it ends, so concurrent cycles never share a file and sequential cycles reuse the same
// slot (and therefore the same launch prompt).
import fs from "node:fs";
import path from "node:path";
import { HUNT_WORK_ORDER_ANCHOR_TOKEN } from "../hunter-contracts.mjs";

export const WORK_ORDER_DIR_SEGMENTS = ["data", "work_orders"];
// The launch prompt costs exactly one extra tool turn (the Read of the work-order file).
export const WORK_ORDER_READ_TURNS = 1;
// Drops the git-status snapshot (it changes whenever tracked data files change) that Claude Code places
// before the cache breakpoint. Applied to hunt-cycle and skeptic/red-team spawns only.
export const CLAUDE_CACHE_STABLE_ENV = Object.freeze({ CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS: "1" });

export function acquireWorkOrderSlot(inUse) {
  let slot = 0;
  while (inUse.has(slot)) slot++;
  inUse.add(slot);
  return slot;
}

export function workOrderPath(root, slot) {
  return path.join(root, ...WORK_ORDER_DIR_SEGMENTS, `slot-${slot}.md`);
}

// Static opening of the work-order anchor (hunter-contracts.huntWorkOrderAnchor) plus the Read instruction.
// Depends only on the file path, never on the cycle.
export function constantLaunchPrompt(file) {
  return `${HUNT_WORK_ORDER_ANCHOR_TOKEN} — EXECUTE NOW. This message is a work order, not a context reload.
You are an autonomous APPLEWORM hunt cycle running UNATTENDED. No human is present in this session, nobody will read a status summary, and no follow-up message is coming: the work-order file named below is the entire assignment, and it already contains every instruction you need.
FORBIDDEN RESPONSES (each one wastes this cycle's lease and model call): "no task given", "waiting on your ask", "what do you want", an options menu, a status recap, or any question back to the operator. Ending the cycle with zero tool calls is a FAILED cycle, not a polite answer. The operator-chat output style in CLAUDE.md governs interactive operator turns only; it never applies to this work order.
FIRST ACTION, before anything else: use the Read tool on ${file} and read it in full (no offset/limit; if the result is paginated, keep reading until the end). Do NOT use Bash, cat, head or sed for this: Bash tool output is truncated around 30k characters, the file is longer, and a shell hook rewrites cat. That file is the authoritative work order (briefing, assignment, queues, contracts). Execute it immediately and end-to-end: run the first command it names, drive the lead to a runtime artifact or a typed blocker, and close with the required 'appleworm-mem feedback action|observation' memory writes.`;
}

// Writes the full payload atomically and returns the constant launch prompt. Returns null when the file
// cannot be written so the caller falls back to passing the payload inline (old behavior).
export function stageWorkOrder(root, slot, payload) {
  const file = workOrderPath(root, slot);
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, payload);
    fs.renameSync(tmp, file);
    return { file, prompt: constantLaunchPrompt(file) };
  } catch {
    return null;
  }
}
