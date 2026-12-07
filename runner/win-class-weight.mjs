// Payout-weighted focus spread. The Go lead-ranking already weights leads by
// learning.VerdictRealizedFactor (hot_targets.go, coverage.go), but the JS worker round-robin that
// chooses WHICH class each worker focuses on was a flat spread, blind to realized payout. This
// weights the default spread so classes Apple actually pays for recur more often, WITHOUT starving
// any class (every class keeps >=1 slot). The 2026-11-11 reward-loop closure made
// VerdictRealizedFactor a live signal; this closes it into class allocation too. Pure + testable;
// factors come from `appleworm-mem class-factors -json`.

// weightReps maps a VerdictRealizedFactor (bounded ~[0.5, 1.6]) to round-robin repetitions:
// round(1.6)=2 for a paid class, round(1.0)=1 for a neutral class; never below 1, capped at 3.
export function weightReps(factor) {
  let reps = Math.round(Number(factor));
  if (!Number.isFinite(reps) || reps < 1) reps = 1;
  if (reps > 3) reps = 3;
  return reps;
}

// payoutWeightedSpread expands `classes` so each appears weightReps(factor) times, preserving
// first-occurrence order. A missing factor is neutral (1x). With no factors it returns a copy of
// the input unchanged (graceful fallback).
export function payoutWeightedSpread(classes, factors) {
  if (!Array.isArray(classes)) return [];
  if (!factors || typeof factors !== "object") return classes.slice();
  const out = [];
  for (const c of classes) {
    const reps = weightReps(factors[c] === undefined ? 1 : factors[c]);
    for (let k = 0; k < reps; k++) out.push(c);
  }
  return out.length ? out : classes.slice();
}
