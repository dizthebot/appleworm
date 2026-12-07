import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  BLAST_RADIUS_QUARANTINE_DIR,
  blastRadiusPreservedName,
  protectedSourceDiffersFromRef,
  preserveProtectedSourceBeforeRevert,
} from "./blast-radius-preserve.mjs";
import {
  OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS,
  hunterBlastRadiusShouldRevert,
  overseerSourceLeaseActive,
  overseerSourceLeaseGraceMs,
  withOverseerSourceLease,
} from "./overseer-source-lease.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-blast-radius-"));
const quarantineDir = path.join(root, BLAST_RADIUS_QUARANTINE_DIR);

function write(rel, body) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, body);
  return abs;
}

// The overseer must create the marker for the complete asynchronous self-change
// window and remove it afterward. Merely having a correct lease reader is not enough.
{
  const marker = path.join(root, "data", "APPLEWORM_OVERSEER_SOURCE_LEASE_LIFECYCLE");
  let activeInside = false;
  const value = await withOverseerSourceLease(marker, async () => {
    activeInside = overseerSourceLeaseActive(marker);
    await Promise.resolve();
    return "completed";
  });
  assert.equal(activeInside, true, "lease must be active while overseer source work runs");
  assert.equal(value, "completed", "lease wrapper must preserve the operation result");
  assert.equal(fs.existsSync(marker), false, "successful source work must release the lease");

  await assert.rejects(
    withOverseerSourceLease(marker, async () => {
      assert.equal(overseerSourceLeaseActive(marker), true, "failing source work must still run under the lease");
      throw new Error("validation failed");
    }),
    /validation failed/,
  );
  assert.equal(fs.existsSync(marker), false, "failed source work must release the lease in finally");

  const overseerSource = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");
  const leaseStart = overseerSource.indexOf("await withOverseerSourceLease(OVERSEER_SOURCE_LEASE_MARKER");
  // Locate the model-execution call by its SHAPE (async iteration over a *query helper),
  // not by one frozen callee name. The literal "for await (const m of query(" silently
  // stopped matching when the callee was renamed to claudeAgentQuery(), leaving this
  // ordering guard permanently red on an unchanged, correct lease. Each anchor is asserted
  // separately so a future rename reports what could not be located instead of an
  // unexplained ordering failure.
  const modelMatch = /for await \(const \w+ of (?:await )?\w*[Qq]uery\(/.exec(overseerSource);
  assert.ok(leaseStart >= 0, "overseer must wrap source work in withOverseerSourceLease(OVERSEER_SOURCE_LEASE_MARKER");
  assert.ok(modelMatch, "could not locate the overseer model-execution call (async iteration over a *query( helper); update this anchor if the call shape changed");
  const modelStart = modelMatch.index;
  const validationEnd = overseerSource.indexOf("appendOverseerWorkMemory(pipelineMetrics, result);", modelStart);
  assert.ok(validationEnd > modelStart, "could not locate appendOverseerWorkMemory(pipelineMetrics, result) after model execution");
  const leaseEnd = overseerSource.indexOf("\n  });", validationEnd);
  assert.ok(leaseStart < modelStart, "overseer must acquire the lease before model execution");
  assert.ok(leaseEnd > validationEnd, "lease must cover post-model source validation and commit enforcement");
}

function quarantinedFiles() {
  try {
    return fs.readdirSync(quarantineDir).sort();
  } catch {
    return [];
  }
}

// A path can be dirty when the guard takes its initial snapshot, then become clean when a
// concurrent overseer/source-relay commit lands before the destructive checkout. The guard must
// revalidate the bytes at the last responsible moment instead of attributing the stale snapshot
// to the hunt child.
{
  const rel = "cmd/appleworm-mem/package_lint.go";
  const committed = "COMMITTED CONCURRENT BYTES\n";
  write(rel, committed);
  assert.equal(
    protectedSourceDiffersFromRef(root, rel, { readRef: () => committed }),
    false,
    "a path cleaned by a concurrent commit must not be reverted or reported",
  );

  write(rel, "REAL HUNTER DIRTY BYTES\n");
  assert.equal(
    protectedSourceDiffersFromRef(root, rel, { readRef: () => committed }),
    true,
    "a genuinely dirty protected path must remain eligible for containment",
  );
}

// ===================================================================================
// PART 1 — lease grace default (root cause of the reverts)
// ===================================================================================

// ---- FAILURE REPRO ----------------------------------------------------------------
// `Number("")` is 0, not NaN. With APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC unset — the
// default and only real-world configuration — the grace computed to 0 ms, and
// overseerSourceLeaseActive() rejects a non-positive window, so a marker written one
// millisecond earlier evaluated INACTIVE. The overseer source lease never worked.
{
  assert.equal(
    overseerSourceLeaseGraceMs({}),
    OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS,
    "UNSET grace env must fall back to the default window, not 0",
  );
  assert.equal(
    overseerSourceLeaseGraceMs({ APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC: "" }),
    OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS,
    "EMPTY grace env must fall back to the default window, not 0",
  );
  assert.equal(
    overseerSourceLeaseGraceMs({ APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC: "   " }),
    OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS,
    "WHITESPACE grace env must fall back to the default window, not 0",
  );

  // End-to-end: a fresh marker read through the default-derived grace must be ACTIVE.
  const marker = write("data/APPLEWORM_OVERSEER_SOURCE_LEASE", "acquired\n");
  assert.equal(
    overseerSourceLeaseActive(marker, { staleAfterMs: overseerSourceLeaseGraceMs({}) }),
    true,
    "a fresh lease marker must be ACTIVE under the default grace",
  );
}

// ---- OPPOSITE EDGE ----------------------------------------------------------------
// The lease must still FAIL CLOSED: an explicit operator value is honoured, a stale
// marker lapses, and a missing marker never protects anything. A grace fix must not
// turn into a permanently-open guard.
{
  assert.equal(
    overseerSourceLeaseGraceMs({ APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC: "900" }),
    900_000,
    "an explicit numeric grace must still be honoured exactly",
  );
  assert.equal(
    overseerSourceLeaseGraceMs({ APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC: "0" }),
    0,
    "an explicit 0 must stay 0 so an operator can deliberately disable the lease",
  );
  assert.equal(
    overseerSourceLeaseGraceMs({ APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC: "bogus" }),
    OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS,
    "a non-numeric grace must fall back to the default, not NaN",
  );

  const marker = path.join(root, "data/APPLEWORM_OVERSEER_SOURCE_LEASE");
  const nowMs = Date.now();
  assert.equal(
    overseerSourceLeaseActive(marker, { nowMs: nowMs + OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS + 60_000, staleAfterMs: overseerSourceLeaseGraceMs({}) }),
    false,
    "a lapsed lease must re-arm the guard",
  );
  assert.equal(
    overseerSourceLeaseActive(marker, { staleAfterMs: overseerSourceLeaseGraceMs({ APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC: "0" }) }),
    false,
    "an explicitly disabled lease must never protect",
  );
  assert.equal(
    overseerSourceLeaseActive(path.join(root, "data/MISSING"), { staleAfterMs: overseerSourceLeaseGraceMs({}) }),
    false,
    "a missing marker must never protect",
  );
}

// ===================================================================================
// PART 2 — non-destructive revert (defence in depth for any guard misfire)
// ===================================================================================

// ---- FAILURE REPRO ----------------------------------------------------------------
// The exact 2026-07-31T04:51Z loss: a tracked protected file carries overseer work that
// differs from HEAD and the guard runs an irreversible `git checkout HEAD --`. Before the
// fix nothing preserved tracked bytes, so the work was unrecoverable.
{
  const rel = "runner/hunt-orchestrator.mjs";
  const working = "MERGED FORK RECOVERY BYTES\n";
  write(rel, working);

  const preserved = preserveProtectedSourceBeforeRevert(root, rel, {
    readRef: () => "ORIGINAL HEAD BYTES\n",
    nowMs: Date.UTC(2026, 6, 31, 4, 51, 0),
  });

  assert.ok(preserved, "tracked protected edit must be preserved before revert");
  const abs = path.join(root, preserved);
  assert.equal(
    fs.readFileSync(abs, "utf8"),
    working,
    "preserved copy must hold the EXACT pre-revert bytes, byte-for-byte",
  );
  assert.equal(path.basename(abs), blastRadiusPreservedName(rel, "2026-07-31T04-51-00-000Z"));
  assert.ok(!path.basename(abs).includes("/"), "preserved name must be flat, not a nested path");
  assert.equal(quarantinedFiles().length, 1);
}

// ---- OPPOSITE EDGE ----------------------------------------------------------------
// A guard run must NOT manufacture quarantine noise when there is genuinely nothing to
// lose, otherwise the recoverable-work signal drowns and operators stop reading it.

// (a) working copy already identical to the restore ref (staged-only / mode-only change)
{
  const rel = "scripts/self_audit.py";
  const same = "IDENTICAL TO HEAD\n";
  write(rel, same);
  const preserved = preserveProtectedSourceBeforeRevert(root, rel, {
    readRef: () => same,
    nowMs: Date.UTC(2026, 6, 31, 5, 0, 0),
  });
  assert.equal(preserved, null, "no-op revert must not write a quarantine copy");
  assert.equal(quarantinedFiles().length, 1, "quarantine dir must be unchanged for a no-op revert");
}

// (b) path absent from the working tree (already deleted) -> nothing to preserve, no throw
{
  const preserved = preserveProtectedSourceBeforeRevert(root, "runner/does-not-exist.mjs", {
    readRef: () => "whatever",
    nowMs: Date.UTC(2026, 6, 31, 5, 1, 0),
  });
  assert.equal(preserved, null, "absent path must preserve nothing and must not throw");
  assert.equal(quarantinedFiles().length, 1);
}

// (c) ref unreadable (path untracked at that ref) -> preserve anyway, never drop bytes
{
  const rel = "runner/brand-new.mjs";
  const working = "UNTRACKED-AT-HEAD BYTES\n";
  write(rel, working);
  const preserved = preserveProtectedSourceBeforeRevert(root, rel, {
    readRef: () => { throw new Error("fatal: path does not exist in HEAD"); },
    nowMs: Date.UTC(2026, 6, 31, 5, 2, 0),
  });
  assert.ok(preserved, "unreadable ref must fail SAFE (preserve), never silently drop bytes");
  assert.equal(fs.readFileSync(path.join(root, preserved), "utf8"), working);
  assert.equal(quarantinedFiles().length, 2);
}

// ---- WIRING ------------------------------------------------------------------------
// The preservation must run BEFORE the checkout in the live guard, not after. Ordering is
// the whole point: preserving after the revert saves the restored bytes, not the work.
{
  const src = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
  const preserveAt = src.indexOf("const preserved = preserveProtectedSourceBeforeRevert(f");
  const checkoutAt = src.indexOf('execFileSync("git", ["checkout", restoreRef, "--", f]');
  assert.ok(preserveAt > 0, "guard must call preserveProtectedSourceBeforeRevert on tracked paths");
  assert.ok(checkoutAt > 0, "guard must still perform the containment checkout");
  assert.ok(preserveAt < checkoutAt, "preservation must be ordered BEFORE the irreversible checkout");
}

// Validation gate: healthy edits must survive. Reverting protected paths that did not break
// anything destroyed real work (a hand-added macOS variant target disappeared from
// data/intel/macos_variant_targets.json), so a passing validation must suppress the revert.
{
  const files = ["data/intel/macos_variant_targets.json"];

  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files, validationFailed: false }),
    false,
    "APPLEWORM validating clean must KEEP protected edits, never revert them",
  );

  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files, validationFailed: true }),
    true,
    "APPLEWORM broken by the edit must still revert",
  );

  // Unevaluated must KEEP, not revert. Only positive evidence of breakage justifies
  // destroying work; defaulting the unevaluated case to revert would silently preserve
  // the old destructive behaviour for any caller that forgets to wire validation up.
  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files, validationFailed: null }),
    false,
    "unevaluated validation must KEEP the edits, never revert on no evidence",
  );

  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files }),
    false,
    "a caller that never passes validationFailed must KEEP the edits",
  );

  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files, validationFailed: undefined }),
    false,
    "explicit undefined must KEEP the edits",
  );

  // Guard against a truthy non-true value being read as breakage.
  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files, validationFailed: "yes" }),
    false,
    "only a strict boolean true counts as proven breakage",
  );

  // The existing suppressors must keep winning even when APPLEWORM is broken, otherwise a deploy or a
  // held overseer lease could race the guard.
  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files, validationFailed: true, maintenanceRestartActive: true }),
    false,
    "deploy maintenance must still suppress the revert",
  );
  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: files, validationFailed: true, overseerSourceLeaseHeld: true }),
    false,
    "a held overseer source lease must still suppress the revert",
  );

  assert.equal(
    hunterBlastRadiusShouldRevert({ changedProtectedFiles: [], validationFailed: true }),
    false,
    "no changed protected files means nothing to revert",
  );
}

fs.rmSync(root, { recursive: true, force: true });
console.log("blast-radius-preserve + lease-grace + validation-gate: OK");
