# 2026-10-14 XBOW Chain Lessons

## External Anchor

XBOW's Chrome full-chain write-up describes a six-day campaign split into
parallel lanes: broad search, V8 corruption, V8 sandbox escape, renderer
sandbox escape, and integration. The useful APPLEWORM lesson is the orchestration
shape, not the Chrome-specific exploit.

The recurring bug shape was an invariant trusted as stable but still attacker
mutable:

- a deoptimization literal treated a mutable number as immutable,
- a transferred image buffer was still mutable through a surviving view,
- a crash handler treated a suspended renderer as frozen.

The chain also survived a duplicate collision because the middle stage had a
clean hand-off and a replacement route.

## APPLEWORM Translation

High-value APPLEWORM escalation rows need machine-readable stage contracts, not only
free-text notes. A stage contract records:

- the assumed invariant,
- the attacker-controlled mutability source,
- the primitive the stage produces,
- the next consumer that can use the primitive,
- an optional backup route.

This lets parallel workers build or replace one stage without re-deriving the
whole chain and makes duplicate/collision recovery explicit. It also gives the
hunter prompt a compact invariant-breaker reminder without changing ranking,
Gate 0, Target Flag, or package readiness semantics.

Implementation anchor: `internal/huntstrategy/learning.ExploitStageContract`.
