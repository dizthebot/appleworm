#!/usr/bin/env python3
"""Autonomously admit the newest Apple BETA build into the variant-diff manifest.

Root cause (2026-10-05): data/intel/<platform>_variant_targets.json was hand-curated
and advisory-driven, so when a new beta TRAIN shipped (macOS 27.2 seed 26B5101f)
nothing discovered it. The shipping -> newest-beta diff pair -- which carries every
fix Apple has landed but NOT yet released, plus any new attack surface introduced in
the beta -- silently went missing even though every downstream producer
(variant-stage, variant-refresh, tart-restore-stage) already handles beta builds.
The gap was only the discovery step: nobody turned "a newer beta exists on Apple's
CDN" into "a manifest row the stager can consume".

This closes that loop. Each autostage pass it:
  1. queries AppleDB beta scope for the platform,
  2. ranks candidates with the canonical apple_build_order (one ordering rule, shared
     with appledb-resolve-ipsw.py / variant metrics),
  3. admits the single leading-edge beta -- via the shared appledb-resolve-ipsw.py
     producer so URL/sha256/provenance come from one place -- iff it sorts AHEAD of
     everything already in the manifest.

Design constraints:
  * Bounded: admits at most ONE build per run (the newest beta). Disk is governed
    downstream by variant-stage's free-disk floor and tart-restore-stage's reclaim;
    this step never downloads bytes itself.
  * Idempotent: a no-op once the newest beta is the manifest's newest row, and a
    no-op once that train SHIPS (a shipping build sorts above its own seeds, so an
    already-released seed is never re-admitted).
  * Non-fatal: an unavailable AppleDB producer or unparsable payload returns a
    clean no-op (exit 0) so it can never abort an autostage pass.
  * Structured: emits a typed JSON record (admit decision + reason), never a prose
    log a gate would have to substring-match.

Only macOS is wired into autostage today because appledb-resolve-ipsw.py is macOS
scoped; the --platform seam is here so iOS/iPadOS can be added when their resolver
producer exists.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from apple_build_order import manifest_sort_key, parse_build  # canonical, shared ranker

# Build string sits in the restore-image filename tail: <...>_<version>_<build>_Restore.ipsw
# (UniversalMac_27.2_26B5101f_Restore.ipsw, iPhone..._26.1_..._Restore.ipsw). Version and
# build both start with a digit; build is the darwin build string.
_IPSW_RE = re.compile(r"_([0-9][0-9.]*)_([0-9][0-9A-Za-z]*)_Restore\.ipsw")

PLATFORM_OS = {"macos": "macOS", "ios": "iOS", "ipados": "iPadOS"}


def _load_resolver():
    """Lazily import the hyphenated appledb-resolve-ipsw.py producer. It owns the shared
    fetch+normalize that handles BOTH AppleDB schemas -- the old top-level list AND the new
    schema-versioned `{releases:[{artifacts:[...]}]}` object that ipsw >=3.1 emits -- plus
    --urls and the --no-update retry. Returns None if it cannot be loaded (treated as a
    producer outage upstream, never a crash of the autostage pass)."""
    import importlib.util as ilu
    try:
        spec = ilu.spec_from_file_location(
            "appledb_resolve_ipsw", str(ROOT / "scripts" / "appledb-resolve-ipsw.py"))
        m = ilu.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except Exception as exc:
        print(f"beta-autoadmit: cannot load appledb-resolve producer: {exc}", file=sys.stderr)
        return None


def query_appledb_beta(os_name: str = "macOS") -> list[tuple[str, str]]:
    """Return [(version, build), ...] AppleDB publishes in beta scope, or [] on any producer
    failure. Reuses appledb-resolve-ipsw.py::appledb_query so the fetch, schema normalization,
    and retry live in ONE place (macOS scope, matching that producer)."""
    resolver = _load_resolver()
    if resolver is None:
        return []
    try:
        rows = resolver.appledb_query("beta")
    except Exception as exc:
        print(f"beta-autoadmit: AppleDB producer error: {exc}", file=sys.stderr)
        return []
    found: dict[tuple[str, str], bool] = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        version = str(row.get("version") or "").strip()
        build = str(row.get("build") or "").strip()
        if not build:
            # Old top-level-list schema carries the build only in the restore-image filename.
            for link in row.get("links", []) or []:
                m = _IPSW_RE.search((link or {}).get("url", "") or "")
                if m:
                    version = version or m.group(1)
                    build = m.group(2)
                    break
        if build and parse_build(build):
            found[(version, build)] = True
    return list(found.keys())


def newest_beta(candidates: list[tuple[str, str]]) -> tuple[str, str] | None:
    """The single leading-edge beta across all trains (newest by apple_build_order)."""
    parseable = [(v, b) for (v, b) in candidates if parse_build(b)]
    if not parseable:
        return None
    return max(parseable, key=lambda vb: manifest_sort_key(vb[1]))


def manifest_builds(manifest: Path) -> list[str]:
    try:
        data = json.loads(manifest.read_text())
    except (FileNotFoundError, json.JSONDecodeError, ValueError):
        return []
    return [row.get("build", "") for row in data if isinstance(row, dict) and row.get("build")]


def decide(newest_build: str | None, present_builds: list[str]) -> tuple[bool, str]:
    """Pure admit decision. Admit iff the newest beta sorts strictly ahead of every
    build already in the manifest (so a seed whose train already shipped, or a beta
    already admitted, is never re-admitted)."""
    if not newest_build:
        return (False, "no-beta-candidates")
    if newest_build in present_builds:
        return (False, "newest-beta-already-in-manifest")
    if present_builds and manifest_sort_key(newest_build) <= max(manifest_sort_key(b) for b in present_builds):
        return (False, "newest-beta-not-ahead-of-manifest")
    return (True, "admit-newest-beta")


def admit(version: str, build: str, manifest: Path) -> tuple[bool, str]:
    """Persist the row through the shared appledb-resolve-ipsw.py producer."""
    cmd = [sys.executable, str(ROOT / "scripts" / "appledb-resolve-ipsw.py"),
           "--version", version, "--build", build, "--prefer", "beta",
           "--manifest", str(manifest), "--position", "sorted"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        return (False, (proc.stderr or proc.stdout or "resolve-persist-failed").strip()[:200])
    return (True, "")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--platform", default="macos", choices=sorted(PLATFORM_OS))
    ap.add_argument("--manifest", help="override manifest path (default data/intel/<platform>_variant_targets.json)")
    ap.add_argument("--dry-run", action="store_true", help="decide only; do not persist")
    ap.add_argument("--json", action="store_true", help="emit the typed JSON record")
    args = ap.parse_args(argv)

    manifest = Path(args.manifest) if args.manifest else ROOT / "data" / "intel" / f"{args.platform}_variant_targets.json"
    result = {
        "platform": args.platform,
        "manifest": str(manifest),
        "newest_beta": None,
        "manifest_newest": None,
        "admitted": False,
        "admitted_build": None,
        "reason": "",
    }

    nb = newest_beta(query_appledb_beta(PLATFORM_OS[args.platform]))
    result["newest_beta"] = f"{nb[0]}/{nb[1]}" if nb else None

    present = manifest_builds(manifest)
    result["manifest_newest"] = max(present, key=manifest_sort_key) if present else None

    should, reason = decide(nb[1] if nb else None, present)
    result["reason"] = reason

    if should and not args.dry_run:
        ok, err = admit(nb[0], nb[1], manifest)
        if ok:
            result["admitted"] = True
            result["admitted_build"] = nb[1]
        else:
            result["reason"] = f"resolve-persist-failed: {err}"
            _emit(result, args)
            return 1
    elif should and args.dry_run:
        result["admitted_build"] = nb[1]
        result["reason"] = "would-admit-newest-beta (dry-run)"

    _emit(result, args)
    return 0


def _emit(result: dict, args) -> None:
    if args.json:
        print(json.dumps(result))
        return
    if result["admitted"]:
        print(f"beta-autoadmit[{result['platform']}]: ADMITTED {result['admitted_build']} "
              f"(manifest newest was {result['manifest_newest']})")
    else:
        print(f"beta-autoadmit[{result['platform']}]: no-op ({result['reason']}); "
              f"newest_beta={result['newest_beta']} manifest_newest={result['manifest_newest']}")


if __name__ == "__main__":
    sys.exit(main())
