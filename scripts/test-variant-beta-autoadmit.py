#!/usr/bin/env python3
"""Adversarial tests for scripts/variant-beta-autoadmit.py.

The AppleDB producer and the resolve/persist step are stubbed, so nothing here touches
the network. Each GREEN case is paired with its opposite edge and a must-still-NOT-admit
case: an autoadmit that re-admits an already-shipped seed, or admits a beta that is not
actually ahead of the manifest, would feed redundant multi-GB downloads into the stager
and churn disk for no new diff -- worse than admitting nothing. The ordering miss this
module exists to prevent (a new beta TRAIN silently never discovered) is the first case.
"""

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "variant_beta_autoadmit", os.path.join(ROOT, "scripts", "variant-beta-autoadmit.py")
)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

FAILED = []


def check(name, cond, detail=""):
    status = "ok" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        FAILED.append(name)


def run_main(candidates, manifest_builds, admit_result=(True, "")):
    """Run main() with the producer + persist step stubbed; return (rc, result_dict, admit_calls)."""
    admit_calls = []

    def fake_query(os_name, timeout=240):
        return list(candidates)

    def fake_admit(version, build, manifest):
        admit_calls.append((version, build))
        return admit_result

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump([{"version": "x", "build": b, "ipsw_url": "u"} for b in manifest_builds], fh)
        manifest_path = fh.name

    orig_query, orig_admit = mod.query_appledb_beta, mod.admit
    mod.query_appledb_beta = fake_query
    mod.admit = fake_admit
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mod.main(["--platform", "macos", "--manifest", manifest_path, "--json"])
        result = json.loads(buf.getvalue().strip().splitlines()[-1])
    finally:
        mod.query_appledb_beta, mod.admit = orig_query, orig_admit
        os.unlink(manifest_path)
    return rc, result, admit_calls


# --- decide(): the exact ordering semantics that caused the 26B miss ----------------
# GREEN: a new TRAIN (letter B) is ahead of a manifest that only knows the A train.
should, reason = mod.decide("26B5101f", ["26A434", "26A428"])
check("decide: new beta train ahead -> admit", should and reason == "admit-newest-beta", reason)

# Opposite edge: that same beta already sits in the manifest -> idempotent no-op.
should, _ = mod.decide("26B5101f", ["26B5101f", "26A434"])
check("decide: beta already present -> no-op", not should)

# Must-still-NOT-admit: the train SHIPPED. A shipping build (released band) sorts above
# its own 5xxx seed, so the now-superseded seed must not be re-admitted.
should, reason = mod.decide("26B5101f", ["26B80", "26A434"])
check("decide: seed behind shipped build -> no-op", not should and reason == "newest-beta-not-ahead-of-manifest", reason)

# Next train's beta (letter C) is ahead of a shipped B train -> admit.
should, _ = mod.decide("26C5001a", ["26B80", "26A434"])
check("decide: next-train beta ahead of shipped train -> admit", should)

# No candidate at all (producer gave nothing) -> no-op, typed reason.
should, reason = mod.decide(None, ["26A434"])
check("decide: no candidate -> no-op", not should and reason == "no-beta-candidates", reason)

# Empty manifest + a beta -> admit (bootstrap).
should, _ = mod.decide("26B5101f", [])
check("decide: empty manifest -> admit", should)


# --- newest_beta(): leading-edge selection across trains ----------------------------
nb = mod.newest_beta([("27.0", "26A5425a"), ("27.2", "26B5101f"), ("26.6", "25G5065a")])
check("newest_beta: picks newest train seed", nb == ("27.2", "26B5101f"), str(nb))

# A shipped build in the pool must outrank a seed of the same train.
nb = mod.newest_beta([("27.2", "26B5101f"), ("27.2", "26B80")])
check("newest_beta: shipped build outranks own seed", nb == ("27.2", "26B80"), str(nb))

# Unparseable candidates are ignored, not selected.
nb = mod.newest_beta([("junk", "not-a-build"), ("27.2", "26B5101f")])
check("newest_beta: ignores unparseable", nb == ("27.2", "26B5101f"), str(nb))

nb = mod.newest_beta([])
check("newest_beta: empty -> None", nb is None)


# --- query_appledb_beta(): BOTH AppleDB schemas (the dict schema regressed on M2) ----
class _FakeResolver:
    def __init__(self, rows):
        self._rows = rows

    def appledb_query(self, scope):
        return self._rows


def with_resolver(rows):
    orig = mod._load_resolver
    mod._load_resolver = lambda: _FakeResolver(rows)
    try:
        return mod.query_appledb_beta()
    finally:
        mod._load_resolver = orig


# New schema-versioned rows (ipsw >=3.1, what M2 emits): version+build are explicit fields.
pairs = with_resolver([{"version": "27.2", "build": "26B5101f", "links": [{"url": "x"}]}])
check("query: new-schema row -> (version,build)", ("27.2", "26B5101f") in pairs, str(pairs))

# Old top-level-list rows (older ipsw): build lives only in the restore-image filename.
pairs = with_resolver([{"links": [{"url": "https://cdn/UniversalMac_27.2_26B5101f_Restore.ipsw"}]}])
check("query: old-schema url -> parsed build", ("27.2", "26B5101f") in pairs, str(pairs))

# Non-dict junk in the row list must be skipped, not crash.
pairs = with_resolver(["not-a-dict", {"version": "27.2", "build": "26B5101f", "links": [{"url": "x"}]}])
check("query: skips non-dict rows", pairs == [("27.2", "26B5101f")], str(pairs))

# Producer unavailable -> [].
_orig = mod._load_resolver
mod._load_resolver = lambda: None
try:
    check("query: resolver unavailable -> []", mod.query_appledb_beta() == [])
finally:
    mod._load_resolver = _orig


# --- main(): admit path, idempotency, producer outage, persist failure --------------
# GREEN: new beta train, not in manifest -> admits exactly once (bounded).
rc, result, calls = run_main([("27.2", "26B5101f")], ["26A434", "26A428"])
check("main: admits leading-edge beta", rc == 0 and result["admitted"] and result["admitted_build"] == "26B5101f", json.dumps(result))
check("main: admits at most once (bounded)", len(calls) == 1, str(calls))

# Idempotent: newest beta already present -> no admit call at all.
rc, result, calls = run_main([("27.2", "26B5101f")], ["26B5101f", "26A434"])
check("main: idempotent when already present", rc == 0 and not result["admitted"] and calls == [], json.dumps(result))

# Producer outage (empty candidates) -> clean no-op, never aborts the autostage pass.
rc, result, calls = run_main([], ["26A434"])
check("main: producer outage -> rc0 no-op", rc == 0 and not result["admitted"] and calls == [], json.dumps(result))

# Must-still-fail: the persist step errors -> main surfaces non-zero (not a silent success).
rc, result, calls = run_main([("27.2", "26B5101f")], ["26A434"], admit_result=(False, "appledb 404"))
check("main: persist failure -> rc1", rc == 1 and not result["admitted"] and "resolve-persist-failed" in result["reason"], json.dumps(result))


if FAILED:
    print(f"\n{len(FAILED)} FAILED: {FAILED}")
    sys.exit(1)
print("\nall variant-beta-autoadmit tests passed")
