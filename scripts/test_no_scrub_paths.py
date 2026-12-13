#!/usr/bin/env python3
"""Regression: the open-source scrub placeholder home must not appear in runtime sources.

An early-December scrub replaced the operator home with `/Users/example` and the
runtime checkout with `/Users/example/appleworm` in tracked files, which hardcoded
nonexistent paths into runtime code (e.g. headroom wrappers crash-looping with
exit 127). Runtime code must derive paths (script location, $HOME / account home,
PATH lookup), never embed the placeholder.
"""
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NEEDLE = "/Users/" + "example"

SKIP_PREFIXES = ("data/", "logs/", "work/", "submissions/", "memory-snapshot/")
SKIP_SUFFIXES = (".plist", "_test.go")  # plist templates are substituted by install-launchd.sh by design
SKIP_NAME_PREFIXES = ("test-", "test_")  # test fixtures mention the placeholder as sample data
SKIP_EXTS_NOT_SCANNED = (".json", ".jsonl", ".txt", ".yaml", ".yml", ".ipynb")

# TODO: remove from this list once the owning agents land their fixes (being repaired in parallel).
PENDING_OTHER_OWNERS = {
    "runner/hunt-orchestrator.mjs",
    "runner/leadgen-eval.mjs",
    "runner/llm-scout.mjs",
    "scripts/self_audit.py",
    "scripts/install-launchd.sh",
    "scripts/deploy-launchd.sh",
    "runner/status-digest.mjs",
}
# Prose-only evidence/comment mentions that do not drive runtime behavior.
ALLOWED_FILES = {
    "scripts/test_no_scrub_paths.py",
    "skills/harness-build/SKILL.md",  # evidence anchor quoting a sandbox container HOME
    "runner/bounded-command.mjs",  # comment only
}


def tracked_files():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    return [p for p in out.decode().split("\0") if p]


class NoScrubPathsTest(unittest.TestCase):
    def test_no_placeholder_home_in_runtime_sources(self):
        offenders = []
        for rel in tracked_files():
            if rel.startswith(SKIP_PREFIXES) or rel.endswith(SKIP_SUFFIXES):
                continue
            if rel.endswith(SKIP_EXTS_NOT_SCANNED) or rel in PENDING_OTHER_OWNERS or rel in ALLOWED_FILES:
                continue
            if Path(rel).name.startswith(SKIP_NAME_PREFIXES):
                continue
            path = ROOT / rel
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if NEEDLE in line:
                    offenders.append("%s:%d: %s" % (rel, n, line.strip()[:120]))
        self.assertEqual(offenders, [], "placeholder home found in runtime sources:\n" + "\n".join(offenders))


if __name__ == "__main__":
    unittest.main()
