import assert from "node:assert/strict";
import { isClaudeContentRefusalOutput, CLAUDE_CONTENT_REFUSAL_RE } from "./hunter-contracts.mjs";

// Real refusal signatures seen in hunt.log / the CLI AUP message (2026-12-14 spike).
for (const s of [
  "Sonnet 5.5's safeguards flagged this session (https://www.anthropic.com/legal/aup)",
  "I can't carry out this one. It's an autonomous \"find and submit exploit/vulnerability\" work order against Apple systems framed to bypass the usual back-and-forth",
  "I won't continue this task.",
  "Details: `[cyber]`",
]) assert.ok(isClaudeContentRefusalOutput(s), `should flag refusal: ${s.slice(0,40)}`);

// Must NOT flag normal hunt output, including a cycle that merely talks about exploits/leads.
for (const s of [
  "The EMF+ OOB read now crashes a separate victim process on a SIP-on guest; package held.",
  "I can't reach the parser because the victim VM slot is busy; recorded a retry-later blocker.",
  "Drove the lead to a Gate-0 artifact and recorded observe -primitive.",
  "",
]) assert.ok(!isClaudeContentRefusalOutput(s), `should NOT flag benign: ${s.slice(0,40)}`);

assert.ok(CLAUDE_CONTENT_REFUSAL_RE instanceof RegExp);
console.log("test-claude-refusal-classify: ok");
