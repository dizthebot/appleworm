#!/usr/bin/env node
// Paired adversarial coverage for the stale blocker-unlock lease guard in
// hunt-orchestrator.mjs (source request 2026-10-15-stale-blocker-unlock-lease.md).
// A cached blocker-unlock row generated BEFORE a structured resolution
// observation must not be leased again. Opposite edges: a re-raised class in a
// queue generated AFTER the resolution, a failure observation, an unstructured
// prose-only "resolved" observation, a different lead, and non-blocker-unlock
// kinds must all stay leasable.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

function slice(startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  assert.ok(start >= 0, `missing ${startMarker}`);
  const end = source.indexOf(endMarker, start);
  assert.ok(end > start, `missing end ${endMarker}`);
  return source.slice(start, end);
}

const helpers = [
  slice("function normalizedCycleLeadKey(", "\nfunction yieldQueueLeaseLeadKey("),
  slice("function yieldQueueFeedbackRowMatchesLead(", "\nfunction yieldQueueFeedbackObservationProgress("),
  slice("function yieldQueueStampGeneratedRows(", "\nfunction yieldQueueCacheSourceUnchanged("),
].join("\n");
const { stamp, resolved } = new Function(
  `${helpers}\nreturn { stamp: yieldQueueStampGeneratedRows, resolved: yieldQueueBlockerUnlockResolvedAfterGeneration };`,
)();

// Wiring: the guard must run inside nextYieldQueueItem before the lease call,
// and every queue source must stamp generation time.
{
  const body = slice("function nextYieldQueueItem(", "\n      const leaseKey = yieldQueueLeaseKey(leaseLeadKey);");
  assert.match(body, /yieldQueueBlockerUnlockResolvedAfterGeneration\(item, leaseLeadKey,/, "nextYieldQueueItem must call the resolved-unlock guard");
  assert.match(source, /rows: yieldQueueStampGeneratedRows\(rows, Number\(snap\.generated_unix_ms/, "runner cache rows must be stamped");
  assert.match(source, /yieldQueueStampGeneratedRows\(rows\.slice\(0, Math\.max\(1, n\)\)\.map\(normalizeCachedYieldQueueRow\), generatedMs\)/, "pipeline snapshot rows must be stamped");
}

const lead = "blocker-unlock:verification-lab";
const genMs = 1792083416000; // cycle-246 cache, before the resolution
const resolution = {
  unix: 1792083572,
  kind: "observation",
  lead,
  outcome: "parsed",
  failure_class: "none",
  resolution_key: "blocker-unlock:verification-lab:17d23a0e83f1dcd2",
  resolved_by: "work/leads/yield_blocker-unlock_verification-lab/evidence/verification-lab-readiness-26A434.md",
};
const [cachedRow] = stamp([{ kind: "blocker-unlock", lead_key: lead }], genMs);
assert.equal(cachedRow.queue_generated_unix_ms, genMs, "stamp records generation time");

// RED-equivalent: the exact observed failure (cached row older than resolution).
assert.ok(resolved(cachedRow, lead, [resolution]), "stale cached blocker-unlock row must be skipped after a structured resolution");
assert.ok(resolved(cachedRow, `yield:${lead}`, [resolution]), "yield: prefix on the lease key must still match");

// Opposite edge: queue regenerated AFTER the resolution re-raises the class.
{
  const [fresh] = stamp([{ kind: "blocker-unlock", lead_key: lead }], resolution.unix * 1000 + 60000);
  assert.equal(resolved(fresh, lead, [resolution]), null, "a newer queue re-raising the class stays leasable");
}
// Opposite edge: failure observation is not a resolution.
assert.equal(resolved(cachedRow, lead, [{ ...resolution, failure_class: "transient-infra" }]), null, "failure observation must not suppress");
// Opposite edge: prose-only success without resolution_key/resolved_by does not count.
assert.equal(resolved(cachedRow, lead, [{ ...resolution, resolution_key: "", resolved_by: "", oracle_result: "resolved" }]), null, "unstructured success must not suppress");
// Opposite edge: action rows are not observations.
assert.equal(resolved(cachedRow, lead, [{ ...resolution, kind: "action" }]), null, "action row must not suppress");
// Opposite edge: another blocker class resolution does not leak across leads.
assert.equal(resolved(cachedRow, lead, [{ ...resolution, lead: "blocker-unlock:build-bump-or-new-mediator" }]), null, "other class must not suppress");
// Opposite edge: non-blocker-unlock kinds are untouched (progress there means keep working).
{
  const [hunt] = stamp([{ kind: "high-reward-lead", lead_key: lead }], genMs);
  assert.equal(resolved(hunt, lead, [resolution]), null, "non blocker-unlock kinds are not suppressed");
}
// Opposite edge: unstamped rows (unknown generation) are never suppressed.
assert.equal(resolved({ kind: "blocker-unlock", lead_key: lead }, lead, [resolution]), null, "unknown generation time must not suppress");
// Stamp does not overwrite an existing generation time and tolerates bad input.
assert.equal(stamp([{ queue_generated_unix_ms: 5 }], 10)[0].queue_generated_unix_ms, 5, "existing stamp preserved");
assert.deepEqual(stamp([{ a: 1 }], NaN), [{ a: 1 }], "invalid generation leaves rows unchanged");

console.log("ok test-yield-cache-resolved-blocker-unlock");
