#!/usr/bin/env node
// K3-backed operator-review agent (fallback when Codex is capped/unavailable).
// Mirrors the `codex exec --cd ROOT ... < prompt` contract used by
// scripts/run-operator-review.sh: reads the prompt on stdin, runs a tool-enabled
// K3 loop, writes the full transcript to stdout, and optionally writes the final
// assistant message to --output-last-message PATH.
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import { runK3Agent, k3Available } from "./k3-agent.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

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
  if (!k3Available()) {
    console.error("operator-review-k3: K3 API key not configured");
    process.exit(127);
  }

  const opts = parseArgs(process.argv.slice(2));
  let prompt = "";
  try {
    prompt = fs.readFileSync(0, "utf8");
  } catch (e) {
    console.error(`operator-review-k3: failed to read stdin: ${e.message}`);
    process.exit(1);
  }

  const system = [
    "You are the APPLEWORM operator-review pass on the M2 runtime host (runtime-host.example).",
    "You are a separate external checker from the APPLEWORM overseer. Verify the runtime from outside before trusting queue progress or generated data.",
    "Read and obey ./AGENTS.md, ./CLAUDE.md, skills/appleworm-pass-provenance/SKILL.md, skills/i-have-adhd/SKILL.md, and runner/hunter-contracts.mjs before acting.",
    "Apply LOOP_ENGINEERING_CONTRACT and AGENTIC_REVIEW_LANE_CONTRACT: before source, package, VM, service, or runtime mutation, keep bounded loop state visible and require typed review-lane packets or an equivalent deterministic maintenance contract with a separate checker.",
    "Fix internal APPLEWORM bugs/blockers. Do not just record blockers for fixable source, generated-intel, cache, stale-ledger, queue-routing, launcher, verifier, deploy, or doctor defects. Repair the producer/source/state and verify the failing signal is gone.",
    "Preserve M2-generated data. Back up generated JSON before modifying it, and do not overwrite data/intel/apple_research_intel.json or data/intel/apple_research_refresh_ledger.json with stale local/source snapshots.",
    "If source/control-plane edits are needed: keep them minimal, run targeted tests plus the failing verifier, commit, push origin/main, and activate the runtime change on the M2. Because this pass runs on the M2, deployment means rebuilding changed Go binaries when needed, installing launchd plist changes when touched, and restarting only the affected service. Do not restart the hunter unless the fix requires it; wait for a cycle boundary before disruptive actions.",
    "Calaccessd was submitted; do not re-hunt or re-package it.",
    "If a blocker is genuinely external (hardware, OS setup, credentials, host policy, unavailable Apple/device input), record an exact typed blocker with evidence. Everything internal should be fixed.",
    "Before finishing: run ./bin/appleworm-mem research-intel verify, run ./bin/appleworm-mem doctor, leave git clean unless an external condition makes that impossible, and include a concise final status with changed files/commit, tests, deployment action, M2 doctor result, and next queue item if no bug needed fixing.",
  ].join("\n");

  const maxTurns = Number(process.env.APPLEWORM_K3_OPERATOR_REVIEW_MAX_TURNS) || 30;
  const maxTokens = Number(process.env.APPLEWORM_K3_OPERATOR_REVIEW_MAX_TOKENS) || 8192;

  const { transcript } = await runK3Agent({
    prompt,
    system,
    cwd: opts.cwd,
    maxTurns,
    maxTokens,
    disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)"],
  });

  console.log(transcript);
  if (opts.lastMessage) {
    const lines = transcript.split("\n").filter((l) => l.trim() !== "");
    const last = lines[lines.length - 1] || "";
    fs.writeFileSync(opts.lastMessage, last + "\n", "utf8");
  }
}

main().catch((e) => {
  console.error(`operator-review-k3: ${e.message || e}`);
  process.exit(1);
});
