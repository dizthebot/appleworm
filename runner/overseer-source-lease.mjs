// Overseer source lease.
//
// The hunter blast-radius guard reverts every dirty protected path against HEAD.
// It keys on "path is protected AND changed", not on WHO changed it, so it cannot
// tell a hunt child's in-cycle edit from the overseer's own in-flight repair.
// Without a lease it silently clobbers overseer source edits seconds after they
// land, then files them as hunter protected-source-edit telemetry, so the same
// root cause is rediscovered every pass and self-changes never reach a commit.
//
// The lease is an explicit, time-boxed hold taken by the overseer/self-improvement
// pass. It FAILS CLOSED: a missing, unreadable, or stale marker leaves the guard
// fully armed, so a forgotten lease cannot permanently disable blast-radius
// protection.
import fs from "node:fs";
import path from "node:path";

export const OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS = 2_700_000; // 45 minutes

export function overseerSourceLeaseGraceMs(env = process.env) {
  // `Number("")` is 0, not NaN. The previous guard only rejected NaN and negatives, so an
  // UNSET or empty APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC — the default and only real-world
  // configuration — yielded a 0 ms grace. overseerSourceLeaseActive() rejects a non-positive
  // window, so the lease evaluated false for a marker written one millisecond earlier: the
  // overseer source lease NEVER worked on the default path, and
  // OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS was dead code. That is the root cause of the
  // recurring `appleworm-issue:hunter-protected-source-edit` rows, of overseer self-changes being
  // reverted mid-pass and re-diagnosed every cycle, and of overseer work never reaching a
  // commit. Read the raw value and fall back to the default for anything that is not an
  // explicit, finite, non-negative number.
  const raw = String(env.APPLEWORM_OVERSEER_SOURCE_LEASE_GRACE_SEC ?? "").trim();
  if (raw === "") return OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS;
  const seconds = Number(raw);
  if (!Number.isFinite(seconds) || seconds < 0) return OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS;
  return seconds * 1000;
}

export function overseerSourceLeaseActive(markerPath, {
  nowMs = Date.now(),
  staleAfterMs = OVERSEER_SOURCE_LEASE_DEFAULT_GRACE_MS,
} = {}) {
  if (!markerPath) return false;
  if (!Number.isFinite(staleAfterMs) || staleAfterMs <= 0) return false;
  try {
    const marker = fs.statSync(markerPath);
    const age = nowMs - marker.mtimeMs;
    return age >= 0 ? age <= staleAfterMs : true;
  } catch {
    return false;
  }
}

// Single decision point for the guard: revert only when there is something
// protected to revert, no maintenance restart window is open, and the overseer
// does not hold the source lease.
export function hunterBlastRadiusShouldRevert({
  changedProtectedFiles = [],
  maintenanceRestartActive = false,
  overseerSourceLeaseHeld = false,
  // Only a POSITIVE finding that APPLEWORM is broken justifies destroying work:
  //   true                -> validation ran and APPLEWORM is broken -> revert
  //   false               -> validation ran and APPLEWORM is intact -> KEEP
  //   null / not supplied -> never evaluated, so there is NO evidence of breakage -> KEEP
  // The unevaluated case deliberately keeps rather than reverts. Defaulting it to
  // revert would preserve the old destructive behaviour for any caller that forgets
  // to wire validation up, which is exactly how a hand-added macOS variant target
  // came to vanish from data/intel/macos_variant_targets.json. Callers that want a
  // revert must now prove breakage; see applewormValidationFailed() in hunt-orchestrator.mjs,
  // which fails closed by reporting true when the validator itself errors.
  validationFailed = null,
} = {}) {
  if (!Array.isArray(changedProtectedFiles) || changedProtectedFiles.length === 0) return false;
  if (maintenanceRestartActive) return false;
  if (overseerSourceLeaseHeld) return false;
  return validationFailed === true;
}

export function acquireOverseerSourceLease(markerPath, { nowMs = Date.now() } = {}) {
  fs.mkdirSync(path.dirname(markerPath), { recursive: true });
  fs.writeFileSync(markerPath, `acquired_unix=${Math.floor(nowMs / 1000)}\n`);
  return markerPath;
}

export function releaseOverseerSourceLease(markerPath) {
  try {
    fs.rmSync(markerPath, { force: true });
    return true;
  } catch {
    return false;
  }
}

export async function withOverseerSourceLease(markerPath, operation) {
  acquireOverseerSourceLease(markerPath);
  try {
    return await operation();
  } finally {
    releaseOverseerSourceLease(markerPath);
  }
}
