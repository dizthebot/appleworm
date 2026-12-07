#!/usr/bin/env python3
"""Manifest rows must land in build order, because consumers pair ADJACENT rows.

RED case is the measured 2026-09-05 regression: an older-train advisory row resolved while
the host ran a newer beta train and a positional prepend put it at index 0.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
spec = importlib.util.spec_from_file_location("appledb_resolve_ipsw", os.path.join(ROOT, "scripts", "appledb-resolve-ipsw.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

BETAS = [
    {"title": "macOS 27.0 26A5425a", "version": "27.0", "build": "26A5425a"},
    {"title": "macOS 27.0 26A5421a", "version": "27.0", "build": "26A5421a"},
    {"title": "macOS 27.0 26A5388g", "version": "27.0", "build": "26A5388g"},
    {"title": "macOS Tahoe", "version": "26.6.1", "build": "25G76"},
]


def order(rows):
    return [r["build"] for r in rows]


def persist(rows, version, build, position="sorted"):
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        with open(path, "w") as fh:
            json.dump(rows, fh)
        mod.persist(path, version, build, "https://example.invalid/x.ipsw", position)
        with open(path) as fh:
            return json.load(fh)
    finally:
        os.unlink(path)


# 1. The measured regression: an OLDER-train row must not land at index 0.
out = persist(list(BETAS), "26.6.2", "25G83")
assert order(out) == ["26A5425a", "26A5421a", "26A5388g", "25G83", "25G76"], order(out)
assert out[0]["build"] != "25G83", "an older-train row must never displace the newest build"

# 2. Opposite edge: a genuinely NEWER build still lands first.
out = persist(list(BETAS), "27.0", "26A5430b")
assert order(out)[0] == "26A5430b", order(out)

# 3. Opposite edge: the oldest build lands last, not somewhere in the middle.
out = persist(list(BETAS), "26.5", "25F71")
assert order(out)[-1] == "25F71", order(out)

# 4. Every adjacent pair of the resulting manifest is correctly ordered (newest first).
keys = [mod.manifest_sort_key(b) for b in order(persist(list(BETAS), "26.6.2", "25G83"))]
assert all(keys[i] > keys[i + 1] for i in range(len(keys) - 1)), keys

# 5. MUST-STILL-FAIL: an explicit `prepend` still prepends. The fix derives position from
# the build; it does not silently rewrite a caller that asked for literal placement.
out = persist(list(BETAS), "26.6.2", "25G83", position="prepend")
assert order(out)[0] == "25G83", order(out)

# 6. MUST-STILL-FAIL: an unparseable existing row is skipped as an anchor, never treated as
# the newest build, so it cannot push every later insert to the end of the file.
rows = [{"title": "bogus", "version": "x", "build": "not-a-build"}] + list(BETAS)
out = persist(rows, "27.0", "26A5430b")
assert order(out) == ["not-a-build", "26A5430b", "26A5425a", "26A5421a", "26A5388g", "25G76"], order(out)

# 7. An existing row is still updated in place, never duplicated by the new ordering path.
out = persist(list(BETAS), "27.0", "26A5421a")
assert order(out) == order(BETAS), order(out)
assert out[1]["ipsw_url"] == "https://example.invalid/x.ipsw"

# 8. The shipped manifest itself is ordered. This is the live-state assertion: it goes red
# again the moment a producer or a hand edit reintroduces an inverted adjacency.
with open(os.path.join(ROOT, "data", "intel", "macos_variant_targets.json")) as fh:
    shipped = json.load(fh)
skeys = [mod.manifest_sort_key(str(r.get("build", ""))) for r in shipped if isinstance(r, dict)]
skeys = [k for k in skeys if k[0]]
bad = [i for i in range(len(skeys) - 1) if skeys[i] <= skeys[i + 1]]
assert not bad, "data/intel/macos_variant_targets.json is not newest-build-first at index %s" % bad

print("ok: variant target manifest rows land and stay in build order")
