#!/usr/bin/env node
// Paired adversarial coverage for the stale-snapshot killed-fp lease guard in
// hunt-orchestrator.mjs (source request yield-released-after-killed-fp-c54df2bd.md).
// Observed: ipsw-cross-version-diff:ios:ipswxd-c54df2bd24a078bb got an anchored
// killed-fp row at unix 1792249410 and was leased again ~2 min later from a
// runner-cache snapshot generated before the disproof.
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
  slice("function yieldQueueStampGeneratedRows(", "\nfunction yieldQueueBlockerUnlockResolvedAfterGeneration("),
  slice("function yieldQueueKilledFPAfterGeneration(", "\nfunction yieldQueueCacheSourceUnchanged("),
].join("\n");
const { stamp, killed } = new Function(
  `${helpers}\nreturn { stamp: yieldQueueStampGeneratedRows, killed: yieldQueueKilledFPAfterGeneration };`,
)();

// Wiring: the guard runs inside nextYieldQueueItem before the lease call.
{
  const body = slice("function nextYieldQueueItem(", "\n      const leaseKey = yieldQueueLeaseKey(leaseLeadKey);");
  assert.match(body, /yieldQueueKilledFPAfterGeneration\(item, \[leaseLeadKey, leadKey\], yieldQueueRecentJsonlRows\("data\/learning\/false_positives\.jsonl"/, "nextYieldQueueItem must call the killed-fp snapshot guard");
}

const lead = "ipsw-cross-version-diff:ios:ipswxd-c54df2bd24a078bb";
const fp = { unix: 1792249410, lead, strategy: "variant-diff", disproof_class: "compiler-codegen-phantom", provenance: "23F77" };
const genMs = 1792249300000; // snapshot before the disproof
const [cachedRow] = stamp([{ kind: "variant-diff", lead_key: lead, priority: 131 }], genMs);

// RED-equivalent: the exact observed failure.
assert.ok(killed(cachedRow, [lead], [fp]), "cached row older than an anchored killed-fp must be skipped");
assert.ok(killed(cachedRow, [`yield:${lead}`], [fp]), "yield: lease prefix must still match");
assert.ok(killed(cachedRow, ["other-alias", lead], [fp]), "any of the lead aliases matches");
assert.ok(killed(cachedRow, [lead], [{ ...fp, provenance: "", build: "23F77" }]), "build field also anchors");

// Opposite edges: must stay leasable.
{
  const [fresh] = stamp([{ kind: "variant-diff", lead_key: lead }], fp.unix * 1000 + 60000);
  assert.equal(killed(fresh, [lead], [fp]), null, "queue regenerated after the disproof is the live producer's decision");
}
assert.equal(killed(cachedRow, [lead], [{ ...fp, provenance: "", build: "" }]), null, "unanchored killed-fp suppresses nothing");
assert.equal(killed(cachedRow, [lead], [{ ...fp, lead: "ipsw-cross-version-diff:ios:ipswxd-other" }]), null, "other lead's disproof must not leak");
assert.equal(killed(cachedRow, [lead], [{ ...fp, unix: 1792249000 }]), null, "disproof older than snapshot was already seen by the producer");
assert.equal(killed({ kind: "variant-diff", lead_key: lead }, [lead], [fp]), null, "unstamped rows are never suppressed");
assert.equal(killed(cachedRow, [], [fp]), null, "no lead key, no suppression");

console.log("ok test-yield-cache-killed-fp-after-generation");
