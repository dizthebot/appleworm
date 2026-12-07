#!/usr/bin/env node
// Claude(Agent SDK)-backed operator-review agent. Final fallback in the
// venice -> codex -> k3 -> claude auto-chain so the hourly operator review still
// COMPLETES when the other backends are capped/cooling (observed: 88h stuck on a
// usage-capped codex) instead of skipping indefinitely. Mirrors the codex/k3
// contract: reads the prompt on stdin, runs a tool-enabled Claude loop, writes the
// transcript to stdout and the final assistant message to --output-last-message.
// Defaults to sonnet (operator directive: use sonnet for execution) and routes
// through the headroom proxy so it coordinates budget with the hunter.
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import { ensureHeadroomProxy } from "./headroom.mjs";
import { decideToolUse } from "./operator-review-policy.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MODEL = process.env.APPLEWORM_OPERATOR_REVIEW_CLAUDE_MODEL || "claude-sonnet-5-5";

let claudeAgentQueryPromise = null;
async function claudeAgentQuery(request) {
  if (!claudeAgentQueryPromise) {
    claudeAgentQueryPromise = import("@anthropic-ai/claude-agent-sdk").then((mod) => {
      if (typeof mod.query !== "function") {
        throw new Error("@anthropic-ai/claude-agent-sdk did not export query()");
      }
      return mod.query;
    });
  }
  const query = await claudeAgentQueryPromise;
  return query(request);
}

function parseArgs(argv) {
  const opts = { cwd: ROOT, lastMessage: "" };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--cd" || arg === "-cd") opts.cwd = argv[++i];
    else if (arg === "--output-last-message") opts.lastMessage = argv[++i];
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  let prompt = "";
  try {
    prompt = fs.readFileSync(0, "utf8");
  } catch (e) {
    console.error(`operator-review-claude: failed to read stdin: ${e.message}`);
    process.exit(1);
  }
  if (!prompt.trim()) {
    console.error("operator-review-claude: empty prompt on stdin");
    process.exit(1);
  }

  Object.assign(process.env, await ensureHeadroomProxy("anthropic"));

  let result = "";
  for await (const m of await claudeAgentQuery({
    prompt,
    options: {
      model: MODEL,
      maxTurns: Number(process.env.APPLEWORM_OPERATOR_REVIEW_CLAUDE_MAX_TURNS) || 40,
      permissionMode: "default",
      settingSources: ["project"],
      allowedTools: ["Read", "Grep", "Glob"],
      canUseTool: async (toolName, input) => decideToolUse(toolName, input, ROOT),
      cwd: opts.cwd,
    },
  })) {
    if (m?.result) {
      result = m.result;
      console.log(m.result);
    }
  }

  if (opts.lastMessage && result) {
    fs.writeFileSync(opts.lastMessage, result + "\n", "utf8");
  }
}

main().catch((e) => {
  console.error(`operator-review-claude: ${e.message || e}`);
  process.exit(1);
});
