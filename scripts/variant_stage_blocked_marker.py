#!/usr/bin/env python3
"""Write the typed "this staging lane was blocked by host resources" marker.

Shared producer for scripts/variant-stage.sh and scripts/variant-kernel-stage.sh. Both used to
`exit 0` when a disk/memory floor stopped them, so scripts/variant-autostage.sh logged `OK` for a
pass that staged nothing, and the condition never reached doctor, self-audit, or the overseer
prompt. The marker is the structured signal those gates key off (AGENTS.md: structured signals,
not substring matching of a log file).

Input is the tab-separated blocked ledger the stager appends to: version<TAB>build<TAB>reason.
Every value in the output is derived from that ledger or from the caller's environment; nothing
about builds, platforms, or floors is hardcoded here.
"""
import json
import os
import sys
import time


def main(argv):
    if len(argv) != 3:
        print("usage: variant_stage_blocked_marker.py <blocked-ledger> <marker-json>",
              file=sys.stderr)
        return 2
    src, dst = argv[1], argv[2]
    builds, reasons = [], []
    with open(src) as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 3 or not parts[1]:
                continue
            builds.append({"version": parts[0], "build": parts[1], "reason": parts[2]})
            if parts[2] not in reasons:
                reasons.append(parts[2])
    if not builds:
        # Nothing blocked means no marker: an empty marker would keep the audit red forever.
        try:
            os.unlink(dst)
        except FileNotFoundError:
            pass
        return 0

    def as_int(name):
        try:
            return int(os.environ.get(name) or 0)
        except ValueError:
            return 0

    free_gb = as_int("APPLEWORM_BLOCK_FREE_GB")
    floor_gb = as_int("APPLEWORM_BLOCK_FLOOR_GB")
    doc = {
        "schema_version": 1,
        "lane": os.environ.get("APPLEWORM_BLOCK_LANE", ""),
        "platform": os.environ.get("APPLEWORM_BLOCK_PLATFORM", ""),
        "generated_unix": int(time.time()),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "free_gb": free_gb,
        "floor_gb": floor_gb,
        "deficit_gb": max(0, floor_gb - free_gb),
        "reasons": reasons,
        "blocked_count": len(builds),
        "blocked_builds": builds,
        "log": os.environ.get("APPLEWORM_BLOCK_LOG", ""),
    }
    tmp = dst + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, dst)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
