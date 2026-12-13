#!/usr/bin/env python3
"""Regression: the open-source scrub placeholder home must not appear in runtime sources.

An early-December scrub replaced the operator home with a placeholder in tracked files, which
hardcoded nonexistent paths into runtime code (e.g. headroom wrappers crash-looping with exit 127).
Runtime code must derive paths (script location, $HOME / account home, PATH lookup), never embed the
placeholder. The policy (placeholder + exclusions) is shared with self_audit's
runtime-placeholder-paths check via scripts/scrub_path_policy.py.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scrub_path_policy  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class NoScrubPathsTest(unittest.TestCase):
    def test_no_placeholder_home_in_runtime_sources(self):
        rc, hits = scrub_path_policy.runtime_placeholder_hits(ROOT)
        self.assertIn(rc, (0, 1), "git grep failed")
        self.assertEqual(hits, [], "placeholder home found in runtime sources:\n" + "\n".join(hits))


if __name__ == "__main__":
    unittest.main()
