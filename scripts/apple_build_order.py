#!/usr/bin/env python3
"""Canonical Apple build ordering -- one rule, one implementation, every Python consumer.

An Apple build string is ``<darwinMajor><trainLetter><sequence><suffix>``: 25G83, 26A5425a.
Within ONE train (same major + letter) Apple numbers PRERELEASE seeds in a reserved 5xxx
band and ships the release from the low band, so a seed's sequence is numerically LARGER
than the release that comes AFTER it. Ordering a train by sequence alone therefore inverts
every seed -> release adjacency, which is the most valuable variant pair there is.

Evidence, read off the shipped ledger data/intel/macos_variant_targets.json (2026-09-17,
18 rows): every 5xxx sequence is served from a prerelease ``...Seed`` CDN train
(26A5425a / 26A5421a / 26A5416b / 26A5388g -> 2026SummerSeed) and every other sequence from
a shipping ``...FCS`` train (26A428 -> 2026FallFCS, 25G83 -> 2026SummerFCS, 25D2140 ->
2026WinterFCS). 25D2140 is the discriminator proving the band is 5xxx specifically and not
"four or more digits"; scripts/appledb-resolve-ipsw.py::train_rank already relies on the
same published Seed/FCS split from the other direction.

Measured cost of the missing rule (2026-09-17): the 27.0 adjacency 26A5425a -> 26A428 --
the seed-to-release diff carrying every fix Apple landed for the 27.0 GM -- was scored
``inverted-order`` by runner/pipeline-metrics.mjs, dropped out of the variant readiness
denominator, and raised a standing alert whose only advice was to re-sort the manifest,
which would have inverted the real pair. scripts/test-appledb-manifest-order.py assertion 8
was red against the live manifest at the same time.

Three copies of this comparison had drifted apart before this module existed:
scripts/appledb-resolve-ipsw.py (build_sort_key + manifest_sort_key),
scripts/variant-transactional-rollback-leads.py, and runner/pipeline-metrics.mjs
(compareAppleBuild, the one JS copy, pinned to this rule by
runner/test-pipeline-metrics-variant-pair-admissibility.mjs over the same shipped ledger).
"""

from __future__ import annotations

import re

BUILD_RE = re.compile(r"^([0-9]+)([A-Z])([0-9]+)([a-z]*)$")


def is_seed_sequence(sequence: str) -> bool:
    """True when a train's sequence number lies in Apple's reserved prerelease 5xxx band."""
    seq = str(sequence or "")
    return len(seq) >= 4 and seq[0] == "5"


def parse_build(build: str):
    """Parse a build string, or return None when it is not an Apple build."""
    m = BUILD_RE.match(str(build or "").strip())
    if not m:
        return None
    return {
        "major": int(m.group(1)),
        "letter": m.group(2),
        "sequence": int(m.group(3)),
        "suffix": m.group(4),
        "seed": is_seed_sequence(m.group(3)),
    }


def manifest_sort_key(build: str):
    """Total order ACROSS trains, newest LAST.

    Key: (parseable, major, letter, released?, sequence, suffix). ``released?`` sits above
    the sequence so a train's seeds sort below its shipping build regardless of how much
    larger the seed sequence is. An unparseable build sorts first so it can never displace
    a real row from the newest position.
    """
    p = parse_build(build)
    if not p:
        return (0, 0, "", 0, 0, "")
    return (1, p["major"], p["letter"], 0 if p["seed"] else 1, p["sequence"], p["suffix"])


def train_sort_key(build: str):
    """Order candidate builds of ONE version, where the darwin major is constant.

    Same rule as manifest_sort_key minus the major, plus the raw build string as a final
    deterministic tiebreak. An unparseable build sorts LAST in a max() selection so a
    malformed candidate can never win one.
    """
    p = parse_build(build)
    if not p:
        return (0, "", 0, 0, "", str(build or ""))
    return (1, p["letter"], 0 if p["seed"] else 1, p["sequence"], p["suffix"], str(build))
