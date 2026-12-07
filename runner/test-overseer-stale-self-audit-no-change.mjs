// Regression for the live overseer crash in logs/overseer.err:
//   ReferenceError: staleSelfAuditLifecycleSignal is not defined
//     at staleSelfAuditNoChangeRejection (runner/overseer.mjs)
// When a model pass declares NO-CHANGE while a self-audit key is stale past SLA,
// the stale gate must produce the STALE-SELF-AUDIT-NO-CHANGE-REJECTED note using
// the real helper selfAuditStaleLifecycleSignal -- not crash the whole cycle.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const source = readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");

function loadFns() {
  const start = source.indexOf("function memoryOnlyChangeAlreadyRejected");
  const end = source.indexOf("function recordMemoryOnlyChangeIssue");
  assert.ok(start > 0 && end > start, "must locate the stale-self-audit helper block");
  // also need selfAuditStaleLifecycleSignal which lives elsewhere in the file
  const sigStart = source.indexOf("function selfAuditStaleLifecycleSignal");
  const sigEnd = source.indexOf("function recordSelfAuditStaleIssues");
  assert.ok(sigStart > 0 && sigEnd > sigStart, "must locate selfAuditStaleLifecycleSignal");
  const body = `${source.slice(sigStart, sigEnd)}\n${source.slice(start, end)}\nreturn { selfAuditStaleLifecycleSignal, staleSelfAuditNoChangeRejection };`;
  // finalDeclaresNoChange is referenced inside staleSelfAuditNoChangeRejection; provide it.
  const fdStart = source.indexOf("function finalDeclaresNoChange");
  const fdEnd = source.indexOf("function finalClaimsSelfChange");
  assert.ok(fdStart > 0 && fdEnd > fdStart, "must locate finalDeclaresNoChange");
  // finalDeclaresNoChange calls overseerSlackSummary, which calls clip.
  const clipStart = source.indexOf("function clip");
  const clipEnd = source.indexOf("function ", clipStart + 1);
  assert.ok(clipStart > 0 && clipEnd > clipStart, "must locate clip");
  const slackStart = source.indexOf("function overseerSlackSummary");
  const slackEnd = source.indexOf("function finalDeclaresNoChange");
  assert.ok(slackStart > 0 && slackEnd > slackStart, "must locate overseerSlackSummary");
  const full = `${source.slice(clipStart, clipEnd)}\n${source.slice(slackStart, slackEnd)}\n${source.slice(fdStart, fdEnd)}\n${body}`;
  return new Function(full)();
}

const { selfAuditStaleLifecycleSignal, staleSelfAuditNoChangeRejection } = loadFns();

const stale = [
  { key: "variant-demand-missing-builds", level: "WARN", age_sec: 80000, fingerprint: "variant-demand-missing-builds" },
];

// GREEN: NO-CHANGE with stale issues returns the rejection note, does not throw.
const note = staleSelfAuditNoChangeRejection("NO-CHANGE: nothing to fix", stale);
assert.match(note, /STALE-SELF-AUDIT-NO-CHANGE-REJECTED/, "stale NO-CHANGE must be rejected");
assert.match(note, /variant-demand-missing-builds/, "note must name the stale key");

// Opposite edge: a real CHANGE result is not rejected even with stale issues.
const okChange = staleSelfAuditNoChangeRejection("Changed runner/overseer.mjs; AUTO-COMMIT-OK: deadbeef", stale);
assert.equal(okChange, "", "a genuine self-change must not be stale-rejected");

// Opposite edge: no stale issues -> NO-CHANGE passes through.
const noStale = staleSelfAuditNoChangeRejection("NO-CHANGE: nothing to fix", []);
assert.equal(noStale, "", "no stale issues means no stale rejection");

// signal helper sanity
assert.equal(selfAuditStaleLifecycleSignal([]), "");
assert.match(selfAuditStaleLifecycleSignal(stale), /variant-demand-missing-builds/);

console.log("test-overseer-stale-self-audit-no-change OK");
