"""Single source of truth for the open-source scrub-placeholder policy.

The scrub replaced the operator home with a placeholder in tracked files; runtime code must
derive HOME/ROOT at runtime instead. self_audit.py (runtime-placeholder-paths) and
test_no_scrub_paths.py both import this module; do not re-type the exclusions elsewhere.
"""
import subprocess

# Built at runtime so this module does not match its own search.
PLACEHOLDER_HOME = "/Users/" + "example"
SKIP_DIRS = {"docs", "data", "testdata"}
SKIP_FILES = {"scripts/install-launchd.sh"}  # legitimately holds the placeholder substitution list


def path_excluded(path):
    """True for paths that may legitimately mention the placeholder (docs, tests, templates)."""
    parts = path.split("/")
    base = parts[-1]
    if path in SKIP_FILES or base.endswith(".md") or any(x in SKIP_DIRS for x in parts[:-1]):
        return True
    if base.endswith("_test.go") or base.endswith(".test.mjs"):
        return True
    if base.startswith("test_") and base.endswith(".py"):
        return True
    if base.startswith("test-") and base.endswith((".mjs", ".sh")):
        return True
    # launchd templates: install-launchd.sh substitutes these
    return len(parts) == 2 and parts[0] == "scripts" and base.startswith("com.appleworm.") and base.endswith(".plist")


def _run(argv, timeout=30):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout or ""
    except Exception as e:
        return 127, str(e)


def runtime_placeholder_hits(root, runner=None):
    """Return (rc, sorted tracked runtime files containing the placeholder). rc 0/1 = git grep ok."""
    rc, out = (runner or _run)(["git", "-C", str(root), "grep", "-lIF", PLACEHOLDER_HOME])
    if rc not in (0, 1):
        return rc, []
    return rc, sorted(p.strip() for p in out.splitlines() if p.strip() and not path_excluded(p.strip()))
