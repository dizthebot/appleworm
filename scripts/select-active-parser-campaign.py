#!/usr/bin/env python3
"""Select the active non-retired structure-preserving parser campaign.

Reads config/campaigns/*.json, ignores retired specs, prefers the newest
non-retired parser-jackalope/parser-afl campaign, and prints its id.
If no active campaign exists, exits 1 so launchd throttles instead of
launching a coverage-blind run.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(os.environ.get("APPLEWORM_ROOT", Path(__file__).resolve().parents[1]))
CAMPAIGNS = ROOT / "config" / "campaigns"

def score(spec):
    s = 0
    steering = spec.get("steering") or {}
    if steering.get("disasm_anchored"):
        s += 100
    if steering.get("structure_preserving"):
        s += 50
    if steering.get("coverage_guided"):
        s += 25
    # Prefer campaigns with live reach evidence / existing leads
    if (spec.get("reach_evidence") or "").strip():
        s += 10
    return s

def main():
    best = None
    best_score = -1
    for path in sorted(CAMPAIGNS.glob("*.json")):
        try:
            spec = json.loads(path.read_text())
        except Exception:
            continue
        if spec.get("retired"):
            continue
        method = spec.get("method", "")
        if method not in ("parser-jackalope", "parser-afl"):
            continue
        # Must have steering contract
        steering = spec.get("steering") or {}
        if not steering.get("structure_preserving") or not steering.get("disasm_anchored"):
            continue
        s = score(spec)
        if s > best_score:
            best_score = s
            best = spec
    if not best:
        print("no-active-parser-campaign", file=sys.stderr)
        sys.exit(1)
    print(best["id"])

if __name__ == "__main__":
    main()
