import fs from "node:fs";

export function deployDrainLeaseActive(markerPath, {
  nowMs = Date.now(),
  staleAfterMs = 120_000,
} = {}) {
  try {
    const marker = fs.statSync(markerPath);
    return Number.isFinite(staleAfterMs)
      && staleAfterMs >= 0
      && nowMs - marker.mtimeMs <= staleAfterMs;
  } catch {
    return false;
  }
}
