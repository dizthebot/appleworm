#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

const start = source.indexOf("const PROVIDER_STOP_PROMPT_RE");
const end = source.indexOf("\nconst USAGE_CAP_RE", start);
assert.ok(start >= 0 && end > start, "could not locate cycle issue classifier");

const classifierSource = source.slice(start, end);
const shouldSlackCycleIssue = new Function(`${classifierSource}\nreturn shouldSlackCycleIssue;`)();

assert.equal(
  shouldSlackCycleIssue("No task in msg. What you want? Hunt cycle, memory check, or something else?"),
  true,
  "provider stop-prompt replies must be surfaced as cycle issues instead of completed clean cycles",
);
assert.equal(
  shouldSlackCycleIssue("No task in msg. What need done?"),
  true,
  "provider stop-prompt replies with terse grammar must still be surfaced as cycle issues",
);
assert.equal(
  shouldSlackCycleIssue("Which do you want: push the SMB1/race arm, or pivot?"),
  true,
  "provider choice prompts must be surfaced as cycle issues instead of waiting for operator input",
);
assert.equal(
  shouldSlackCycleIssue("[cycle 9 killed: SIGKILL after 1800000ms timeout - loop continues]"),
  true,
  "existing timeout/killed cycle issue detection must stay intact",
);
assert.equal(
  shouldSlackCycleIssue("Recorded feedback action, produced artifact, released lease."),
  false,
  "normal progress transcripts must not be flagged as cycle issues",
);
