#!/usr/bin/env python3
"""Regression test for the advisory half of the needs-diff high-signal rule.

AGENTS.md/CLAUDE.md define high-signal as "advisory top-queue, priority >= 90", and the
defer evidence promises a deferred cue "re-open[s] on next advisory". Only the priority
half was implemented, so `26-6-media-parser-memory-corruption` (ImageIO/AudioToolbox/
VideoToolbox parser memory corruption) was deferred on 2026-08-07 for priority 88 and
stayed deferred straight through the 26.6.1 and 26.6.2 ImageIO advisories -- one of which
carried CVE-2026-65346.
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FAILURES = []


def check(name, cond, detail=""):
    if cond:
        print("  ok   %s" % name)
    else:
        print("  FAIL %s %s" % (name, detail))
        FAILURES.append(name)


def load_enforcer(root):
    os.environ["APPLEWORM_ROOT"] = root
    spec = importlib.util.spec_from_file_location(
        "enforcer_under_test_%d" % time.time_ns(),
        os.path.join(ROOT, "scripts", "enforce_needs_diff_timeout.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_store(root, rows):
    """rows: (cve_id, component, advisory_url, release_name, release_date)"""
    os.makedirs(os.path.join(root, "data", "intel"), exist_ok=True)
    db = os.path.join(root, "data", "intel", "cve.db")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE apple_cve_matrix (cve_id TEXT, component TEXT, advisory_url TEXT,"
                " release_name TEXT, release_date TEXT)")
    con.executemany("INSERT INTO apple_cve_matrix VALUES (?,?,?,?,?)", rows)
    con.commit()
    con.close()
    return db


def main():
    with tempfile.TemporaryDirectory() as tmp:
        # The real advisory that carried the miss.
        make_store(tmp, [
            ("CVE-2026-65346", "ImageIO", "https://support.apple.com/en-us/148281",
             "macOS Tahoe 26.6.2", "17 Aug 2026"),
            ("CVE-2026-11111", "Kernel", "https://support.apple.com/en-us/148281",
             "macOS Tahoe 26.6.2", "17 Aug 2026"),
        ])
        enf = load_enforcer(tmp)

        index, newest = enf.advisory_component_index()
        check("component index is built from the typed component column",
              "imageio" in index and "kernel" in index, sorted(index))
        check("newest advisory date parsed from Apple display text", newest > 0, newest)

        # The cue as it actually was: priority 88, tagged imageio.
        cue = {
            "id": "26-6-media-parser-memory-corruption",
            "priority": 88,
            "tags": ["parser", "imageio", "audio", "video", "texture", "memory-corruption"],
        }
        deferred_on = int(time.mktime(time.strptime("2026-08-07", "%Y-%m-%d")))
        hits = enf.cue_advisory_hits(cue, index, deferred_on)
        check("priority-88 cue IS advisory top-queue", bool(hits), hits)
        check("the hit names the CVE that was missed",
              any(h["cve"] == "CVE-2026-65346" for h in hits), hits)

        # A cue tagged for nothing Apple patched must NOT be promoted -- otherwise the
        # signal degenerates into "promote everything" and the gate stops discriminating.
        unrelated = {"id": "x", "priority": 50, "tags": ["bluetooth", "usb"]}
        check("unrelated cue is not promoted",
              not enf.cue_advisory_hits(unrelated, index, deferred_on))

        # An advisory OLDER than the deferral must not re-open: a deferral is only undone
        # by news, never by the same evidence that produced it.
        after = int(time.mktime(time.strptime("2026-09-01", "%Y-%m-%d")))
        check("advisory older than the deferral does not re-open",
              not enf.cue_advisory_hits(cue, index, after))

        # Structured-signal rule: the join is tag <-> typed component column, so a cue
        # whose PROSE mentions ImageIO but whose tags do not must not be promoted.
        prose_only = {
            "id": "y", "priority": 50, "tags": ["bluetooth"],
            "title": "ImageIO parser memory corruption",
            "component": "ImageIO / CoreGraphics",
        }
        check("prose mention alone does not promote (no substring matching)",
              not enf.cue_advisory_hits(prose_only, index, deferred_on))

        # Multi-component rows split on the schema's own separators.
        with tempfile.TemporaryDirectory() as tmp2:
            make_store(tmp2, [("CVE-1", "ImageIO / CoreGraphics, Foundation",
                               "u", "macOS Tahoe 26.6.2", "17 Aug 2026")])
            enf2 = load_enforcer(tmp2)
            idx2, _ = enf2.advisory_component_index()
            check("multi-component rows split into every token",
                  {"imageio", "coregraphics", "foundation"} <= set(idx2), sorted(idx2))

        # Missing store degrades to the priority-only rule instead of crashing.
        with tempfile.TemporaryDirectory() as tmp3:
            enf3 = load_enforcer(tmp3)
            idx3, newest3 = enf3.advisory_component_index()
            check("absent advisory store degrades cleanly", idx3 == {} and newest3 == 0)

    # The cue lane must not inherit the CLI's -n 12 default.
    src = open(os.path.join(ROOT, "scripts", "enforce_needs_diff_timeout.py")).read()
    check("needs-diff cue query is unbounded",
          "research-intel leads -status needs-diff -n 0 -json" in src)
    check("re-open pass sources every cue, not just needs-diff ones",
          "research-intel leads -status all -n 0 -json" in src)

    if FAILURES:
        print("\nFAILED: %s" % ", ".join(FAILURES))
        return 1
    print("\nall advisory-trigger checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
