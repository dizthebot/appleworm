#!/usr/bin/env python3
from __future__ import annotations

"""APPLEWORM variant-cache maintenance: retention + APFS clone dedupe.

This script is meant to run after variant-stage/variant-refresh has produced
extracted dyld/kernel caches. It does three safe, non-destructive things:

1. Retention: delete extracted cache directories whose build is no longer in the
   active variant-targets list (data/intel/<platform>_variant_targets.json).
   Only the managed platform root is inspected: ``work/variant-diff/{old,new}``
   and ``work/variant-kernel`` for macOS, with the ``-ios`` / ``-ipados`` roots
   for mobile.

2. Raw IPSW retention: delete redundant raw restore images. A raw restore image
   is redundant only when the build is no longer active, or when the variant lane
   already has durable dyld components and kernelcache inputs for that build.
   This keeps mobile IPSWs long enough for the kernel stage instead of deleting
   them immediately after dyld staging.

3. Dedupe: find byte-identical files across the retained cache roots and replace
   duplicates with APFS clone copies (clonefile), reclaiming block usage without
   deleting any paths.

All mutations are logged; use --dry-run to preview.
"""
import argparse
import calendar
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from typing import Iterable, List, Set, Tuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
HASH_CHUNK_BYTES = 8 * 1024 * 1024
DEDUPE_STATE_VERSION = 1
PRESSURE_PROTECTED_CURRENT_DEMAND_RAW_PER_PLATFORM = 2
# Once pressure prune starts it keeps going to floor + this fraction of the floor, rounded down to whole GiB,
# so the next write cannot re-trigger it. Floors under 10 GiB therefore get no margin.
PRESSURE_MARGIN_FRACTION = 0.10
PRESSURE_MARGIN_UNIT_BYTES = 1024 ** 3
# Cold-cache eviction never touches a directory written inside this window: the stager walks the whole
# manifest, so evicting fresh extraction output would only make it restage the same build.
PRESSURE_FRESH_GRACE_SEC = 6 * 3600
# Cold candidate tiers, ascending: builds no pair names, builds named only by parked rows, then kernelcache
# dirs (small, but a lost one costs a whole IPSW download).
PRESSURE_TIER_UNREFERENCED = -3
PRESSURE_TIER_PARKED = -2
PRESSURE_TIER_COLD_KERNEL = -1
DYLD_PROVENANCE_SUFFIX = ".appleworm-provenance.json"
BUILD_TOKEN = re.compile(r"^([0-9]{2}[A-Z])([0-9]+)([A-Z]?)$")
# Directories a dry run already "removed", so later stages judge the post-eviction tree.
PLANNED_REMOVALS: set[pathlib.Path] = set()
_PINNED_RESTORE_BUILDS: Set[str] | None = None

# APFS clonefile via libc
_libc_handle = None


def get_libc():
    global _libc_handle
    if _libc_handle is None:
        ctypes = __import__("ctypes")
        _libc_handle = ctypes.CDLL("/usr/lib/libc.dylib", use_errno=True)
        _libc_handle.clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
        _libc_handle.clonefile.restype = ctypes.c_int
    return _libc_handle


def clonefile(src: pathlib.Path, dst: pathlib.Path) -> None:
    """Clone src to dst using APFS clonefile. dst must not exist."""
    libc = get_libc()
    rc = libc.clonefile(str(src).encode("utf-8"),
                        str(dst).encode("utf-8"), 0)
    if rc != 0:
        ctypes = __import__("ctypes")
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno), f"clonefile {src} -> {dst}")


def log(msg: str) -> None:
    print(f"[{time.strftime('%Y-%m-%dT%H:%M:%S')}] {msg}", flush=True)


def hash_file(path: pathlib.Path) -> str:
    """Hash a cache file without allocating its full multi-gigabyte contents."""
    digest = hashlib.md5()
    with path.open("rb") as stream:
        while chunk := stream.read(HASH_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def targets_manifest_path(platform: str) -> pathlib.Path:
    """The platform's variant targets manifest (the last-five coverage contract); one definition for every reader."""
    return ROOT / "data" / "intel" / f"{platform}_variant_targets.json"


def active_builds_for_platform(platform: str) -> Set[str]:
    path = targets_manifest_path(platform)
    if not path.exists():
        log(f"WARN: missing variant targets {path}; skipping retention for {platform}")
        return set()
    builds = set()
    for entry in json.loads(path.read_text()):
        b = entry.get("build")
        if b:
            builds.add(b.upper())
    return builds


def build_from_dirname(name: str) -> str | None:
    """Parse build from cache dir names like '25E253__MacOS', '23F84__iPhone17,1', or '25F84'."""
    m = re.match(r"([0-9]{2}[A-Z][0-9A-Z]+)__", name, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    m = re.match(r"([0-9]{2}[A-Z][0-9A-Z]+)$", name, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    return None


def retention_roots(platform: str) -> List[pathlib.Path]:
    platform = platform.strip().lower()
    if platform == "macos":
        candidates = [ROOT / "work" / "variant-diff", ROOT / "work" / "variant-kernel"]
    elif platform in {"ios", "ipados"}:
        candidates = [
            ROOT / "work" / f"variant-diff-{platform}",
            ROOT / "work" / f"variant-kernel-{platform}",
        ]
    else:
        candidates = []
    return [p for p in candidates if p.exists()]


def owner_home() -> pathlib.Path:
    configured = os.environ.get("APPLEWORM_OWNER_HOME", "").strip()
    if configured:
        return pathlib.Path(os.path.expandvars(os.path.expanduser(configured)))
    parts = ROOT.resolve().parts
    for i, part in enumerate(parts[:-1]):
        if part == "Users" and i + 1 < len(parts):
            return pathlib.Path(*parts[: i + 2])
    return pathlib.Path.home()


def default_ipsw_user_lookup(path: pathlib.Path) -> List[int]:
    """PIDs of live processes that use `path`: named in their argv or holding it open.

    Raises LookupError when the check itself cannot be completed (tool missing or erroring) so the
    caller fails SAFE and keeps the file. A Packer build holds its IPSW only as a `-var ipsw_path=`
    argv entry for the first minutes, so argv matching is required in addition to lsof.
    """
    me = os.getpid()
    pids: Set[int] = set()
    try:
        ps = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise LookupError(f"ps failed: {e}")
    if ps.returncode != 0:
        raise LookupError(f"ps rc={ps.returncode}")
    needle = str(path)
    for line in ps.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        if int(parts[0]) != me and needle in parts[1]:
            pids.add(int(parts[0]))
    try:
        lsof = subprocess.run(["lsof", "-t", "--", needle], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise LookupError(f"lsof failed: {e}")
    if lsof.returncode not in (0, 1):
        raise LookupError(f"lsof rc={lsof.returncode}")
    for tok in lsof.stdout.split():
        if tok.isdigit() and int(tok) != me:
            pids.add(int(tok))
    return sorted(pids)


# Injectable for tests: callable(path) -> list[int] of PIDs using the file, or raises LookupError.
IPSW_USER_LOOKUP = default_ipsw_user_lookup


def ipsw_in_use_skip(ipsw: pathlib.Path) -> bool:
    """True (and logs a typed line) when the IPSW must NOT be deleted right now."""
    try:
        pids = IPSW_USER_LOOKUP(ipsw)
    except Exception as e:  # fail SAFE: an unverifiable in-use check keeps the file
        log(f"RETAIN-IPSW-SKIP: {ipsw} reason=in-use-check-failed error={e}")
        return True
    if pids:
        joined = ",".join(str(p) for p in pids)
        log(f"RETAIN-IPSW-SKIP: {ipsw} reason=in-use pid={joined}")
        return True
    return False


def raw_ipsw_roots(platform: str) -> List[pathlib.Path]:
    """Return raw restore-image directories APPLEWORM stages into the APPLEWORM owner's home."""
    platform = platform.strip().lower()
    home = owner_home()
    if platform == "macos":
        return [home / "ipsw-macos"]
    elif platform == "ios":
        return [home / "ipsw-ios"]
    elif platform == "ipados":
        return [home / "ipsw-ipados"]
    return []


def build_from_ipsw_dirname(name: str) -> str | None:
    """Parse build from raw IPSW dir names like '27.0', '26.6', '26.5.2'."""
    # These directories are version labels (e.g. 27.0, 26.6). The build string
    # lives inside, in the restore-image filename. We treat the whole directory
    # as a candidate and let the caller inspect its contents.
    m = re.match(r"([0-9]+(\.[0-9]+)+)", name)
    if m:
        return m.group(1)
    return None


def ipsw_files_in_dir(path: pathlib.Path) -> List[pathlib.Path]:
    """Return raw .ipsw files under a version directory."""
    return [p for p in path.rglob("*") if p.is_file() and p.suffix.lower() == ".ipsw" and p not in PLANNED_REMOVALS]


def ipsw_build_from_filename(path: pathlib.Path) -> str | None:
    """Extract build from filenames like UniversalMac_27.2_26B5101f_Restore.ipsw."""
    m = re.search(r"_([0-9][0-9A-Z][0-9A-Z]+[A-Z]?)_Restore\.ipsw", path.name, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    return None


def raw_ipsw_for_build(platform: str, build: str) -> pathlib.Path | None:
    build = str(build or "").strip().upper()
    if not build:
        return None
    for root in raw_ipsw_roots(platform):
        if not root.exists():
            continue
        for ipsw in ipsw_files_in_dir(root):
            if ipsw_build_from_filename(ipsw) == build:
                return ipsw
    return None


def tree_size(path: pathlib.Path) -> int:
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for f in path.rglob("*"):
        if not f.is_file():
            continue
        try:
            total += f.stat().st_size
        except OSError:
            pass
    return total


def dyld_cache_looks_complete(cache: pathlib.Path) -> bool:
    try:
        if not cache.is_file() or cache.stat().st_size <= 0:
            return False
    except OSError:
        return False
    has_subcache = False
    for sub in cache.parent.glob(cache.name + ".*"):
        if not sub.is_file():
            continue
        name = sub.name
        if name in {cache.name + ".a2s", cache.name + ".appleworm-provenance.json"}:
            continue
        if name.startswith(cache.name + ".01"):
            return True
        has_subcache = True
    return not has_subcache


def component_tree_looks_staged(path: pathlib.Path) -> bool:
    if not path.is_dir():
        return False
    for child in path.rglob("*"):
        if child.is_file() and not child.name.startswith(".components_extracted"):
            return True
    return False


def app_bundle_tree_looks_staged(path: pathlib.Path) -> bool:
    if not path.is_dir():
        return False
    for marker in path.glob(".app_bundles_extracted.*"):
        if marker.is_file():
            return True
    return False


def dyld_components_look_staged(platform: str, directory: pathlib.Path) -> bool:
    components = directory / "components"
    if not component_tree_looks_staged(components):
        return False
    if platform.strip().lower() == "macos" and not app_bundle_tree_looks_staged(components):
        return False
    return True


def kernel_root(platform: str) -> pathlib.Path:
    normalized = platform.strip().lower()
    if normalized == "macos":
        return ROOT / "work" / "variant-kernel"
    return ROOT / "work" / f"variant-kernel-{normalized}"


def kernelcache_matches_platform(path: pathlib.Path, platform: str = "") -> bool:
    normalized_platform = str(platform or "").strip().lower()
    normalized_path = "/".join(path.parts[-4:])
    if normalized_platform == "ios":
        return "iPad" not in normalized_path
    if normalized_platform == "ipados":
        return "iPhone" not in normalized_path
    if normalized_platform == "macos":
        return "iPhone" not in normalized_path and "iPad" not in normalized_path
    return True


def kernelcache_looks_staged(path: pathlib.Path, platform: str = "") -> bool:
    if not path.is_dir():
        return False
    for child in path.rglob("*"):
        if not child.is_file():
            continue
        name = child.name
        if name == "kernel.live" or name.endswith(".kc") or name.startswith("kernelcache.release"):
            if not kernelcache_matches_platform(child, platform):
                continue
            try:
                if child.stat().st_size > 0:
                    return True
            except OSError:
                continue
    return False


def extracted_variant_dirs(platform: str, build: str) -> List[pathlib.Path]:
    build = build.upper()
    out: List[pathlib.Path] = []
    for root in retention_roots(platform):
        if not root.name.startswith("variant-diff"):
            continue
        for parent in build_dir_parents(root):
            if not parent.exists():
                continue
            for child in parent.iterdir():
                if child.is_dir() and build_from_dirname(child.name) == build and child not in PLANNED_REMOVALS:
                    out.append(child)
    return out


def build_has_durable_dyld_cache(platform: str, build: str) -> bool:
    for directory in extracted_variant_dirs(platform, build):
        if dyld_cache_looks_complete(directory / "dyld_shared_cache_arm64e"):
            return True
    return False


def build_has_durable_dyld_components(platform: str, build: str) -> bool:
    complete_dirs: list[pathlib.Path] = []
    for directory in extracted_variant_dirs(platform, build):
        if dyld_cache_looks_complete(directory / "dyld_shared_cache_arm64e"):
            complete_dirs.append(directory)
    if not complete_dirs:
        return False
    return all(dyld_components_look_staged(platform, directory) for directory in complete_dirs)


def build_has_durable_kernelcache(platform: str, build: str) -> bool:
    return kernelcache_looks_staged(kernel_root(platform) / build.upper(), platform)


def build_has_durable_variant_inputs(platform: str, build: str) -> bool:
    return build_has_durable_dyld_components(platform, build) and build_has_durable_kernelcache(platform, build)


def current_demand_missing_builds(demand: dict | None) -> Set[str]:
    if not isinstance(demand, dict):
        return set()
    builds: Set[str] = set()
    for row in demand.get("missing_builds") or []:
        if not isinstance(row, dict):
            continue
        build = str(row.get("build") or "").strip().upper()
        if build:
            builds.add(build)
    return builds


def demand_int(row: dict, key: str) -> int:
    try:
        return int(row.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def demand_build_stats(demand: dict | None) -> tuple[dict[str, int], dict[str, int]]:
    priority_by_build: dict[str, int] = {}
    rows_by_build: dict[str, int] = {}
    if not isinstance(demand, dict):
        return priority_by_build, rows_by_build
    for row in demand.get("missing_builds", []) or []:
        if not isinstance(row, dict):
            continue
        build = str(row.get("build") or "").strip().upper()
        if not build:
            continue
        priority_by_build[build] = max(priority_by_build.get(build, 0), demand_int(row, "max_priority"))
        rows_by_build[build] = max(rows_by_build.get(build, 0), demand_int(row, "rows"))
    return priority_by_build, rows_by_build


def current_demand_staged_builds(demand: dict | None) -> Set[str]:
    if not isinstance(demand, dict):
        return set()
    return {str(b).strip().upper() for b in (demand.get("staged_builds") or []) if str(b).strip()}


def raw_ipsw_prune_candidates(platforms: Iterable[str], demand: dict | None = None) -> list[tuple[int, str, str, pathlib.Path, str]]:
    candidates: list[tuple[int, str, str, pathlib.Path, str]] = []
    missing_builds = current_demand_missing_builds(demand)
    pinned = pinned_restore_builds()
    base_builds = tart_base_builds()
    for platform in platforms:
        platform = platform.strip().lower()
        active = active_builds_for_platform(platform)
        if not active:
            continue
        for root in raw_ipsw_roots(platform):
            if not root.exists():
                continue
            for ipsw in ipsw_files_in_dir(root):
                build = ipsw_build_from_filename(ipsw)
                if build is None or build in pinned:
                    continue
                reason = ""
                if build in base_builds:
                    reason = "tart-base-exists-redundant"
                elif build not in active:
                    reason = "not-in-active-targets"
                elif build in missing_builds:
                    continue
                elif build_has_durable_variant_inputs(platform, build):
                    reason = "durable-dyld-components-and-kernelcache"
                if not reason:
                    continue
                try:
                    size = ipsw.stat().st_size
                except OSError:
                    continue
                candidates.append((size, platform, build, ipsw, reason))
    candidates.sort(key=lambda item: (-item[0], item[1], item[2], str(item[3])))
    return candidates


def protected_raw_ipsw_summary(platforms: Iterable[str], demand: dict | None = None, limit: int = 8) -> str:
    if demand is None:
        demand = {}
    priority_by_build, rows_by_build = demand_build_stats(demand)

    rows: list[tuple[int, int, int, str, str, pathlib.Path, str]] = []
    for platform in platforms:
        platform = platform.strip().lower()
        active = active_builds_for_platform(platform)
        if not active:
            continue
        for root in raw_ipsw_roots(platform):
            if not root.exists():
                continue
            for ipsw in ipsw_files_in_dir(root):
                build = ipsw_build_from_filename(ipsw)
                if build is None or build not in active:
                    continue
                missing = []
                if not build_has_durable_dyld_components(platform, build):
                    missing.append("dyld-components")
                if not build_has_durable_kernelcache(platform, build):
                    missing.append("kernelcache")
                if not missing:
                    continue
                try:
                    size = ipsw.stat().st_size
                except OSError:
                    continue
                rows.append((
                    priority_by_build.get(build, 0),
                    rows_by_build.get(build, 0),
                    size,
                    platform,
                    build,
                    ipsw,
                    "+".join(missing),
                ))
    rows.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3], item[4], str(item[5])))
    return "; ".join(
        f"{ipsw} platform={platform} build={build} missing={missing} priority={priority} rows={count} size={size / (1024 ** 3):.1f}GB"
        for priority, count, size, platform, build, ipsw, missing in rows[:limit]
    )


def raw_ipsw_pressure_candidates(
    platforms: Iterable[str],
    demand: dict | None,
    protect_top_per_platform: int = PRESSURE_PROTECTED_CURRENT_DEMAND_RAW_PER_PLATFORM,
) -> list[tuple[int, int, int, str, pathlib.Path, str]]:
    if not isinstance(demand, dict):
        return []
    priority_by_build, rows_by_build = demand_build_stats(demand)
    missing_builds = current_demand_missing_builds(demand)
    pinned = pinned_restore_builds()
    demand_observed = isinstance(demand.get("missing_builds"), list)
    candidates: list[tuple[int, int, int, str, pathlib.Path, str]] = []
    protect_count = max(0, int(protect_top_per_platform or 0))
    for platform in platforms:
        platform = platform.strip().lower()
        active = active_builds_for_platform(platform)
        if not active:
            continue
        rows: list[tuple[int, int, int, str, pathlib.Path, str]] = []
        for root in raw_ipsw_roots(platform):
            if not root.exists():
                continue
            for ipsw in ipsw_files_in_dir(root):
                build = ipsw_build_from_filename(ipsw)
                if build is None or build in pinned or build not in active:
                    continue
                if build in missing_builds:
                    if not build_has_durable_variant_inputs(platform, build):
                        continue
                    reason = f"current-demand-pressure build={build} durable-dyld-components-and-kernelcache"
                elif demand_observed:
                    if not build_has_durable_variant_inputs(platform, build):
                        continue
                    reason = f"active-no-current-demand-pressure build={build} durable-dyld-components-and-kernelcache"
                else:
                    continue
                try:
                    size = ipsw.stat().st_size
                except OSError:
                    continue
                rows.append((
                    priority_by_build.get(build, 0),
                    rows_by_build.get(build, 0),
                    size,
                    platform,
                    ipsw,
                    reason,
                ))
        rows.sort(key=lambda item: (-item[0], -item[1], str(item[4])))
        candidates.extend(rows[protect_count:])
    candidates.sort(key=lambda item: (item[0], item[1], -item[2], item[3], str(item[4])))
    return candidates


def do_raw_ipsw_retention(platforms: Iterable[str], dry_run: bool, demand: dict | None = None) -> int:
    """Prune raw IPSW files that are no longer needed.

    Rule:
    - Any platform: delete raw IPSWs for builds not in the active target list.
    - Active builds: keep the raw IPSW until dyld components and kernelcache are
      both durably staged, then delete the raw download.
    """
    if demand is None:
        demand = load_variant_demand()
    freed_bytes = 0
    for size, platform, build, ipsw, reason in raw_ipsw_prune_candidates(platforms, demand):
        log(f"RETAIN-IPSW: {ipsw} platform={platform} build={build} reason={reason} size={size}")
        if ipsw_in_use_skip(ipsw):
            continue
        if not dry_run:
            try:
                ipsw.unlink()
                freed_bytes += size
            except Exception as e:
                log(f"ERROR removing {ipsw}: {e}")
        else:
            freed_bytes += size
    log(f"RETAIN-IPSW {'would free' if dry_run else 'freed'} {freed_bytes} bytes")
    return freed_bytes


def build_dir_parents(root: pathlib.Path) -> List[pathlib.Path]:
    if root.name.startswith("variant-diff"):
        parents: List[pathlib.Path] = []
        for child in root.iterdir():
            if not child.is_dir():
                continue
            if child.name in {"old", "new"} or re.match(r"^(old|new|dsc)_[0-9A-Z]", child.name, re.IGNORECASE):
                parents.append(child)
        return parents
    if root.name.startswith("variant-kernel"):
        return [root]
    return []


def do_retention(platforms: Iterable[str], dry_run: bool) -> int:
    freed_bytes = 0
    for platform in platforms:
        active = active_builds_for_platform(platform)
        if not active:
            continue
        for root in retention_roots(platform):
            for subdir in build_dir_parents(root):
                for child in subdir.iterdir():
                    if not child.is_dir():
                        continue
                    b = build_from_dirname(child.name)
                    if b is None:
                        continue
                    if b in active:
                        continue
                    size = tree_size(child)
                    log(f"RETAIN: {child} build={b} not in active {active} size={size}")
                    if not dry_run:
                        if remove_tree_claimed(child):
                            freed_bytes += size
                        else:
                            log(f"ERROR removing {child}: claim/remove failed")
                    else:
                        freed_bytes += size
    log(f"RETAIN {'would free' if dry_run else 'freed'} {freed_bytes} bytes")
    return freed_bytes


def load_variant_demand() -> dict:
    appleworm_mem = ROOT / "bin" / "appleworm-mem"
    if not appleworm_mem.exists():
        log(f"WARN: missing {appleworm_mem}; pressure prune has no demand model")
        return {}
    try:
        raw = subprocess.check_output(
            [str(appleworm_mem), "apple-cves", "variant-demand", "-json"],
            cwd=ROOT,
            text=True,
            timeout=180,
        )
        payload = json.loads(raw)
        return payload if isinstance(payload, dict) else {}
    except Exception as exc:
        log(f"WARN: variant-demand unavailable for pressure prune: {exc}")
        return {}


def current_free_bytes(root: pathlib.Path) -> int:
    return shutil.disk_usage(root).free


def remove_tree_claimed(path: pathlib.Path) -> bool:
    """Claim a cache directory by rename before deleting it.

    Variant staging can recreate the original build path while the reaper is
    pruning. Renaming first ensures any new producer output lands in a fresh
    directory instead of racing a recursive delete.
    """
    path = pathlib.Path(path)
    tombstone = path.with_name(
        f".reap-{path.name}.{os.getpid()}.{int(time.time() * 1000)}"
    )
    try:
        path.rename(tombstone)
    except FileNotFoundError:
        return True
    except OSError as exc:
        log(f"ERROR claim-pruning {path}: {exc}")
        return False

    for attempt in range(3):
        try:
            shutil.rmtree(tombstone)
            return True
        except FileNotFoundError:
            return True
        except Exception as exc:
            if attempt == 2:
                log(f"ERROR removing claimed cache {tombstone}: {exc}")
                shutil.rmtree(tombstone, ignore_errors=True)
                return not tombstone.exists()
            time.sleep(0.2 * (attempt + 1))
    return False


def host_build_version() -> str:
    """Build of the live host; its caches and restore image are never pressure-evicted."""
    try:
        return subprocess.check_output(["sw_vers", "-buildVersion"], text=True, timeout=10).strip().upper()
    except Exception:
        return ""


def tart_base_builds() -> Set[str]:
    """Builds that already have a Tart base; their raw restore IPSWs are redundant (re-downloadable) and reclaimable."""
    tart_bin = shutil.which("tart") or next((p for p in ("/opt/homebrew/bin/tart", "/usr/local/bin/tart") if os.path.exists(p)), "")
    if not tart_bin:
        log("WARN: `tart` not found; Tart base builds unknown, base-redundant raw IPSWs not reclaimed")
        return set()
    try:
        out = subprocess.check_output([tart_bin, "list"], text=True, timeout=30, stderr=subprocess.DEVNULL)
    except Exception as exc:
        log(f"WARN: `tart list` failed; Tart base builds unknown: {exc}")
        return set()
    # Live `tart list` is the single source of truth for which bases exist (config/lab-resources.yaml drifts).
    return {m.group(1).upper() for m in re.finditer(r"\bmacos-[0-9][0-9.]*-([0-9A-Za-z]+)-sip(?:on|off)\b", out)} - {""}


def pinned_restore_builds() -> Set[str]:
    global _PINNED_RESTORE_BUILDS
    if _PINNED_RESTORE_BUILDS is None:
        _PINNED_RESTORE_BUILDS = {host_build_version()} - {""}
    return _PINNED_RESTORE_BUILDS


def load_persisted_demand() -> tuple[list[tuple[str, str, str]], dict[str, str]] | None:
    """Persisted (lead_key, old_build, new_build) pairs plus each lead's matrix status, read-only.

    None means the typed store is unreadable; callers then keep the legacy protection instead of guessing."""
    store = ROOT / "data" / "intel" / "cve.db"
    if not store.exists():
        return None
    try:
        import sqlite3

        con = sqlite3.connect(f"{store.as_uri()}?mode=ro", uri=True, timeout=5)
        try:
            pairs = [
                (str(lead), str(old).strip().upper(), str(new).strip().upper())
                for lead, old, new in con.execute("SELECT lead_key, old_build, new_build FROM apple_cve_variant_demand")
            ]
            status: dict[str, str] = {}
            for lead, state in con.execute("SELECT lead_key, status FROM apple_cve_matrix WHERE lead_key != ''"):
                if status.get(str(lead)) != "needs-diff":
                    status[str(lead)] = str(state).strip().lower()
        finally:
            con.close()
    except Exception as exc:
        log(f"WARN: persisted variant demand unreadable for pressure prune: {exc}")
        return None
    return pairs, status


def open_demand_model(demand: dict | None) -> dict[str, Set[str]] | None:
    """Which builds a consumer still needs, from typed rows only (never prose).

    open        both sides of every pair owned by a needs-diff matrix row (a lead missing from the matrix fails
                open, exactly like the demand report)
    partner     the resident side of a pair whose other side is a missing, actionable demand
    referenced  every build any pair names, whatever its row status
    Pairs owned only by covered/dead/deferred/... rows protect nothing. None = model unavailable (fail closed)."""
    if not isinstance(demand, dict) or "missing_builds" not in demand or "derived_pairs" not in demand:
        return None
    stored = load_persisted_demand()
    if stored is None:
        return None
    persisted, status_by_lead = stored
    missing = current_demand_missing_builds(demand)
    actionable = {
        str(lead)
        for row in (demand.get("missing_builds") or [])
        if isinstance(row, dict)
        for lead in (row.get("lead_keys") or [])
    }
    pairs = [
        (str(p.get("lead_key") or ""), str(p.get("old_build") or "").strip().upper(), str(p.get("new_build") or "").strip().upper())
        for p in (demand.get("derived_pairs") or [])
        if isinstance(p, dict)
    ] + persisted
    model: dict[str, Set[str]] = {"open": set(), "partner": set(), "referenced": set()}
    for lead, old, new in pairs:
        if not old or not new:
            continue
        model["referenced"].update((old, new))
        if status_by_lead.get(lead, "needs-diff") == "needs-diff":
            model["open"].update((old, new))
        elif lead in actionable and (old in missing) != (new in missing):
            model["partner"].add(new if old in missing else old)
    # Resident-build cap: when the Go demand report carried a kept-set
    # (APPLEWORM_VARIANT_DEMAND_OPEN_CAP_N>0), it is the single authority for
    # what stays resident. Intersect every protected set with it so a build the
    # cap shed stops being protected here even though a persisted pair still
    # names it -- otherwise the persisted-pair union silently re-adds it and the
    # reaper never reclaims it. Empty/absent kept-set = cap off = no filtering.
    cap_kept = {str(b).strip().upper() for b in (demand.get("open_cap_kept_builds") or [])}
    if cap_kept:
        for _k in ("open", "partner", "referenced"):
            model[_k] = {b for b in model[_k] if b in cap_kept}
    return model


PRESSURE_PROTECTED_LAST_N_TARGETS = 5


def last_n_target_builds(platform: str, n: int = PRESSURE_PROTECTED_LAST_N_TARGETS) -> Set[str]:
    """The newest n manifest targets (manifest order is newest first): the pipeline's last-five coverage contract."""
    path = targets_manifest_path(platform)
    try:
        rows = json.loads(path.read_text())
    except (OSError, ValueError):
        return set()
    builds = [str(r.get("build") or "").strip().upper() for r in rows if isinstance(r, dict)]
    return {b for b in builds if b}.intersection(builds[:n]) if builds else set()


def over_cap_intent_builds() -> Set[str]:
    """Both sides of every queued over-cap variant-diff intent (artifact key `<old>__<new>__<arch>__<hash>.json`)."""
    builds: Set[str] = set()
    path = ROOT / "work" / "variant-diff" / "over-cap-intents.jsonl"
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return builds
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        for key in ("old_build", "new_build"):
            build = str(row.get(key) or "").strip().upper()
            if build:
                builds.add(build)
        parts = pathlib.Path(str(row.get("artifact") or "")).name.split("__")
        if len(parts) >= 4:
            builds.update(p.strip().upper() for p in parts[:2] if p.strip())
    return builds


def demand_protected_builds(demand: dict) -> Set[str]:
    """Every build the variant-demand report or a queued over-cap intent still needs, whatever its stage.

    staged_builds + missing_builds are every actionable demand build; derived_pairs names both sides of each pair."""
    builds = set(current_demand_staged_builds(demand)) | current_demand_missing_builds(demand)
    for pair in demand.get("derived_pairs") or []:
        if isinstance(pair, dict):
            for key in ("old_build", "new_build"):
                build = str(pair.get(key) or "").strip().upper()
                if build:
                    builds.add(build)
    return builds | over_cap_intent_builds()


def demand_report_readable(demand: dict | None) -> bool:
    return (
        isinstance(demand, dict)
        and "missing_builds" in demand
        and "staged_builds" in demand
        and demand.get("manifest_readable", True) is not False
    )


def last_diff_use_by_build() -> dict[str, int]:
    """Newest recorded diff use per build, from the typed coverage ledgers (old_build/new_build/generated_at)."""
    used: dict[str, int] = {}
    for path in sorted((ROOT / "work").glob("variant-diff*/coverage/*.json")):
        try:
            row = json.loads(path.read_text())
            stamp = int(path.stat().st_mtime)
        except (OSError, ValueError):
            continue
        if not isinstance(row, dict):
            continue
        try:
            stamp = calendar.timegm(time.strptime(str(row.get("generated_at") or "")[:19], "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            pass
        for key in ("old_build", "new_build"):
            build = str(row.get(key) or "").strip().upper()
            if build:
                used[build] = max(used.get(build, 0), stamp)
    return used


def newest_builds_per_train(builds: Iterable[str]) -> Set[str]:
    """Newest build of each train (25G, 26A, ...); a shipping build outranks a beta (letter suffix) of its train."""
    best: dict[str, tuple[tuple[int, int], str]] = {}
    for build in builds:
        m = BUILD_TOKEN.match(build)
        if m is None:
            continue
        rank = (0 if m.group(3) else 1, int(m.group(2)))
        if m.group(1) not in best or rank > best[m.group(1)][0]:
            best[m.group(1)] = (rank, build)
    return {build for _rank, build in best.values()}


def newest_build_per_major(builds: Iterable[str]) -> Set[str]:
    """Newest build of each major (23x, 24x, ...): highest train letter, then build number; shipping outranks beta."""
    best: dict[str, tuple[tuple[int, str, int], str]] = {}
    for build in builds:
        m = BUILD_TOKEN.match(build)
        if m is None:
            continue
        major = m.group(1)[:2]
        rank = (0 if m.group(3) else 1, m.group(1)[2], int(m.group(2)))
        if major not in best or rank > best[major][0]:
            best[major] = (rank, build)
    return {build for _rank, build in best.values()}


def tree_size_and_mtime(path: pathlib.Path) -> tuple[int, float]:
    size, newest = 0, 0.0
    for f in path.rglob("*"):
        if not f.is_file():
            continue
        try:
            st = f.stat()
        except OSError:
            continue
        size += st.st_size
        newest = max(newest, st.st_mtime)
    return size, newest


def clone_groups() -> tuple[dict[str, str], dict[str, Set[str]]]:
    """APFS clone groups the dedupe ledgers record as still current: path -> group id, group id -> member paths."""
    parent: dict[str, str] = {}

    def find(path: str) -> str:
        while parent.setdefault(path, path) != path:
            parent[path] = parent[parent[path]]
            path = parent[path]
        return path

    for state in sorted((ROOT / "work").glob("variant-cache-dedupe-state-*.json")):
        for target, record in load_dedupe_state(state).items():
            if isinstance(record, dict) and clone_record_is_current(pathlib.Path(target), record):
                parent[find(target)] = find(str(record["canonical"]))
    members: dict[str, Set[str]] = defaultdict(set)
    for path in list(parent):
        members[find(path)].add(path)
    return {path: find(path) for path in parent}, members


def physical_reclaim_bytes(child: pathlib.Path, groups: tuple[dict[str, str], dict[str, Set[str]]]) -> tuple[int, int]:
    """(logical bytes, bytes removing child really returns): a file sharing APFS blocks with a surviving clone frees nothing."""
    group_of, members = groups
    inside = str(child) + os.sep
    planned = tuple(str(p) + os.sep for p in PLANNED_REMOVALS)
    logical = reclaim = 0
    counted: Set[str] = set()
    for f in child.rglob("*"):
        if not f.is_file():
            continue
        try:
            size = f.stat().st_size
        except OSError:
            continue
        logical += size
        group = group_of.get(str(f))
        if group is None:
            reclaim += size
        elif group not in counted:
            counted.add(group)
            if not any(not m.startswith(inside) and not m.startswith(planned) and os.path.lexists(m) for m in members[group]):
                reclaim += size
    return logical, reclaim


def copy_is_self_sufficient(platform: str, copy: pathlib.Path) -> bool:
    """A build copy that alone satisfies every consumer: complete dyld cache, provenance sidecar, staged components."""
    cache = copy / "dyld_shared_cache_arm64e"
    return (
        dyld_cache_looks_complete(cache)
        and cache.with_name(cache.name + DYLD_PROVENANCE_SUFFIX).is_file()
        and dyld_components_look_staged(platform, copy)
    )


def redundant_duplicate_candidates(platforms: Iterable[str], demand: dict) -> list[tuple[int, int, int, str, pathlib.Path, str]]:
    """Extra dyld-carrying old/ + new/ copies of a build that another self-sufficient copy already covers.

    Consumers resolve a build's cache label-agnostically (old/ or new/), so the extra copies only cost disk."""
    priority_by_build, _rows_by_build = demand_build_stats(demand)
    candidates: list[tuple[int, int, int, str, pathlib.Path, str]] = []
    for platform in platforms:
        copies_by_build: defaultdict[str, List[pathlib.Path]] = defaultdict(list)
        for root in retention_roots(platform):
            if not root.name.startswith("variant-diff"):
                continue
            for parent in build_dir_parents(root):
                for child in parent.iterdir():
                    build = build_from_dirname(child.name)
                    if build is None or not child.is_dir() or child in PLANNED_REMOVALS or build in priority_by_build:
                        continue
                    if (child / "dyld_shared_cache_arm64e").exists():
                        copies_by_build[build].append(child)
        for build, copies in copies_by_build.items():
            keepers = sorted(
                (c for c in copies if copy_is_self_sufficient(platform, c)),
                key=lambda c: (c.parent.name.startswith("old"), str(c)),
            )
            if len(copies) < 2 or not keepers:
                continue
            for copy in copies:
                if copy != keepers[0]:
                    candidates.append((0, 0, tree_size(copy), str(copy), copy, f"redundant-duplicate-copy keep={keepers[0]}"))
    candidates.sort(key=lambda item: (-item[2], item[3]))
    return candidates


def pressure_prune_candidates(
    platforms: Iterable[str],
    demand: dict,
    model: dict | None = None,
) -> list[tuple[int, int, int, str, pathlib.Path, str]]:
    """Directories pressure prune may evict, coldest first.

    Without a model (typed store unreadable) the legacy rule applies: every demand-staged build is protected,
    which on a fully staged host protects everything. With a model only builds a consumer still needs are
    protected: open/partner demand, the live host build and the newest build of each train. Everything else is
    cold and goes unreferenced first, then parked-only, oldest last diff use first, then larger first."""
    staged = current_demand_staged_builds(demand)
    priority_by_build, rows_by_build = demand_build_stats(demand)
    last_use = last_diff_use_by_build() if model is not None else {}
    host = host_build_version() if model is not None else ""
    protected = (demand_protected_builds(demand) | pinned_restore_builds()) if model is not None else set()
    now = time.time()

    candidates: list[tuple[int, int, int, str, pathlib.Path, str]] = []
    seen: set[pathlib.Path] = set()
    for platform in platforms:
        active = active_builds_for_platform(platform)
        resident: list[tuple[pathlib.Path, pathlib.Path, str]] = []
        for root in retention_roots(platform):
            for parent in build_dir_parents(root):
                for child in parent.iterdir():
                    if not child.is_dir() or child in seen or child in PLANNED_REMOVALS:
                        continue
                    seen.add(child)
                    build = build_from_dirname(child.name)
                    if build is not None:
                        resident.append((root, child, build))
        resident_builds = [build for _root, _child, build in resident]
        newest: Set[str] = set()
        if model is not None:
            if targets_manifest_path(platform).is_file():
                newest = newest_builds_per_train(resident_builds) | last_n_target_builds(platform)
            else:
                # No manifest means no last-five coverage contract for this platform (2026-12-14: no iOS/iPadOS
                # targets producer exists). Per-train anchors then protect every resident point release forever,
                # so keep one anchor per major; builds typed demand names stay protected by the checks below.
                newest = newest_build_per_major(resident_builds)
        for root, child, build in resident:
            priority = priority_by_build.get(build, -1)
            if model is None and build in staged:
                continue
            if model is not None and priority < 0 and (
                build == host or build in newest or build in protected or build in model["open"] or build in model["partner"]
            ):
                continue
            size, newest_mtime = tree_size_and_mtime(child)
            if size <= 0:
                continue
            if priority >= 0:
                raw = raw_ipsw_for_build(platform, build)
                # Kernel roots never hold a dyld cache; judge them by their own artifact.
                # Otherwise pressure prune can evict demanded kernelcaches and pin the
                # same raw IPSW as missing=kernelcache forever.
                if root.name.startswith("variant-kernel"):
                    incomplete = not kernelcache_looks_staged(child, platform)
                else:
                    incomplete = not dyld_cache_looks_complete(child / "dyld_shared_cache_arm64e")
                if raw is not None and incomplete:
                    rows = rows_by_build.get(build, 0)
                    reason = f"reconstructable-current-demand-incomplete-cache raw_ipsw={raw}"
                    candidates.append((priority, rows, size, str(child), child, reason))
                continue
            if model is None:
                if build in active:
                    continue
                # Sort absent current demand first, then larger dirs.
                candidates.append((priority, rows_by_build.get(build, 0), size, str(child), child, "absent-from-current-demand"))
                continue
            try:
                if now - max(newest_mtime, child.stat().st_mtime) < PRESSURE_FRESH_GRACE_SEC:
                    continue
            except OSError:
                continue
            used = int(last_use.get(build, 0))
            parked = build in model["referenced"]
            if root.name.startswith("variant-kernel"):
                tier = PRESSURE_TIER_COLD_KERNEL
            else:
                tier = PRESSURE_TIER_PARKED if parked else PRESSURE_TIER_UNREFERENCED
            state = "parked-rows-only" if parked else "unreferenced"
            candidates.append((tier, used, size, str(child), child, f"cold-no-open-demand {state} last_diff_use={used or 'never'}"))
    candidates.sort(key=lambda item: (item[0], item[1], -item[2], item[3]))
    return candidates


def current_demand_partial_cache_summary(platforms: Iterable[str], demand: dict, limit: int = 6) -> str:
    priority_by_build, rows_by_build = demand_build_stats(demand)

    rows: list[tuple[int, int, int, str]] = []
    seen: set[pathlib.Path] = set()
    for platform in platforms:
        for root in retention_roots(platform):
            for parent in build_dir_parents(root):
                for child in parent.iterdir():
                    if not child.is_dir() or child in seen:
                        continue
                    seen.add(child)
                    build = build_from_dirname(child.name)
                    if build is None or build not in priority_by_build:
                        continue
                    try:
                        size = sum(f.stat().st_size for f in child.rglob("*") if f.is_file())
                    except OSError:
                        size = 0
                    rows.append((priority_by_build[build], rows_by_build.get(build, 0), size, str(child)))
    rows.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3]))
    return "; ".join(
        f"{path} priority={priority} rows={count} size={size / (1024 ** 3):.1f}GB"
        for priority, count, size, path in rows[:limit]
    )


def do_pressure_prune(platforms: Iterable[str], dry_run: bool, floor_gb: float) -> int:
    if floor_gb <= 0:
        return 0
    PLANNED_REMOVALS.clear()
    floor_bytes = int(floor_gb * (1024 ** 3))
    free_now = current_free_bytes(ROOT)
    if free_now >= floor_bytes:
        log(f"PRESSURE: free {free_now} already >= floor {floor_bytes}; no prune")
        return 0
    # Hysteresis: once pruning starts, keep going to floor + margin so the next write does not re-trigger it.
    unit = max(1, PRESSURE_MARGIN_UNIT_BYTES)
    target_free = floor_bytes + int(floor_bytes * PRESSURE_MARGIN_FRACTION) // unit * unit

    demand = load_variant_demand()
    if not demand_report_readable(demand):
        log("PRESSURE: variant-demand report unreadable; refusing to evict anything")
        return 0
    model = open_demand_model(demand)
    if model is None:
        log("PRESSURE: open-demand model unavailable; keeping legacy staged-build protection")
    else:
        log(
            f"PRESSURE: open-demand builds={len(model['open'])} partner builds={len(model['partner'])}; "
            "evicting cold caches with no open demand"
        )
    freed_bytes = 0
    groups: tuple[dict[str, str], dict[str, Set[str]]] | None = None

    def evict_dir(child: pathlib.Path, reason: str, fallback_size: int, force: bool) -> int | None:
        """Bytes really returned by removing child, or None when it was left in place."""
        nonlocal groups
        if groups is None:
            groups = clone_groups()
        try:
            logical, reclaim = physical_reclaim_bytes(child, groups)
        except OSError:
            logical = reclaim = fallback_size
        if logical <= 0 or (reclaim <= 0 and not force):
            return None
        log(f"PRESSURE: {child} {reason} size={logical} reclaim={reclaim} free={free_now} target={target_free}")
        if dry_run:
            PLANNED_REMOVALS.add(child)
        elif not remove_tree_claimed(child):
            log(f"ERROR pressure-pruning {child}: claim/remove failed")
            return None
        return reclaim

    def evict_all(candidates: list, force: bool = False) -> None:
        nonlocal free_now, freed_bytes
        pending = list(candidates)
        while pending and free_now < target_free:
            skipped = []
            for candidate in pending:
                if free_now >= target_free:
                    break
                child = candidate[4]
                if child in PLANNED_REMOVALS or not child.exists():
                    continue
                reclaim = evict_dir(child, candidate[5], candidate[2], force)
                if reclaim is None:
                    skipped.append(candidate)
                    continue
                freed_bytes += reclaim
                free_now += reclaim
            if len(skipped) == len(pending):
                # Nothing moved. Dirs whose blocks a surviving clone still holds free nothing one by one, but
                # removing the whole clone group does; force them once before giving up.
                if force or not skipped:
                    break
                force = True
            pending = skipped

    if model is not None:
        # Collapse duplicate copies first so the raw IPSW stages below judge the post-collapse tree.
        evict_all(redundant_duplicate_candidates(platforms, demand), force=True)

    for size, platform, build, ipsw, reason in raw_ipsw_prune_candidates(platforms, demand):
        if free_now >= target_free:
            break
        log(f"PRESSURE-IPSW: {ipsw} platform={platform} build={build} {reason} size={size} free={free_now} target={target_free}")
        if ipsw_in_use_skip(ipsw):
            continue
        if dry_run:
            PLANNED_REMOVALS.add(ipsw)
        else:
            try:
                ipsw.unlink()
            except Exception as e:
                log(f"ERROR pressure-pruning raw IPSW {ipsw}: {e}")
                continue
        freed_bytes += size
        free_now += size

    if free_now >= target_free:
        log(f"PRESSURE {'would free' if dry_run else 'freed'} {freed_bytes} bytes")
        return freed_bytes

    for priority, rows, size, _name, ipsw, reason in raw_ipsw_pressure_candidates(platforms, demand):
        if free_now >= target_free:
            break
        log(f"PRESSURE-IPSW: {ipsw} {reason} priority={priority} rows={rows} size={size} free={free_now} target={target_free}")
        if ipsw_in_use_skip(ipsw):
            continue
        if dry_run:
            PLANNED_REMOVALS.add(ipsw)
        else:
            try:
                ipsw.unlink()
            except Exception as e:
                log(f"ERROR pressure-pruning current-demand raw IPSW {ipsw}: {e}")
                continue
        freed_bytes += size
        free_now += size

    if free_now >= target_free:
        log(f"PRESSURE {'would free' if dry_run else 'freed'} {freed_bytes} bytes")
        return freed_bytes

    protected_raw = protected_raw_ipsw_summary(platforms, demand)
    if protected_raw:
        log(
            "PRESSURE-IPSW: no redundant raw IPSWs; "
            f"protected current-demand raw IPSWs: {protected_raw}"
        )
    candidates = pressure_prune_candidates(platforms, demand, model)
    if not candidates:
        protected = current_demand_partial_cache_summary(platforms, demand)
        if protected:
            log(
                "PRESSURE: no absent-from-current-demand variant caches to prune; "
                f"protected current-demand partial caches: {protected}"
            )
    evict_all(candidates)
    log(f"PRESSURE {'would free' if dry_run else 'freed'} {freed_bytes} bytes")
    return freed_bytes


def dedupe_roots(platforms: Iterable[str]) -> List[pathlib.Path]:
    candidates = []
    for platform in platforms:
        normalized = platform.strip().lower()
        candidates.extend(retention_roots(normalized))
        if normalized == "macos":
            candidates.append(ROOT / "work" / "dsc-extract")
    return list(dict.fromkeys(path for path in candidates if path.exists()))


def file_identity(path: pathlib.Path) -> dict[str, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return {
        "device": stat.st_dev,
        "inode": stat.st_ino,
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "ctime_ns": stat.st_ctime_ns,
    }


def load_dedupe_state(state_path: pathlib.Path | None) -> dict[str, dict]:
    if state_path is None or not state_path.exists():
        return {}
    try:
        payload = json.loads(state_path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    if payload.get("version") != DEDUPE_STATE_VERSION or not isinstance(payload.get("clones"), dict):
        return {}
    return payload["clones"]


def clone_record_is_current(path: pathlib.Path, record: dict) -> bool:
    canonical_raw = record.get("canonical")
    if not isinstance(canonical_raw, str):
        return False
    canonical = pathlib.Path(canonical_raw)
    if canonical.is_symlink() or path.is_symlink():
        return False
    return (
        record.get("canonical_identity") == file_identity(canonical)
        and record.get("target_identity") == file_identity(path)
    )


def write_dedupe_state(state_path: pathlib.Path, clones: dict[str, dict]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = state_path.with_name(f".{state_path.name}.{os.getpid()}.tmp")
    try:
        temp_path.write_text(json.dumps({"version": DEDUPE_STATE_VERSION, "clones": clones}, sort_keys=True) + "\n")
        os.replace(temp_path, state_path)
    finally:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


def dedupe_state_path(platforms: Iterable[str]) -> pathlib.Path:
    names = sorted({platform.strip().lower() for platform in platforms if platform.strip()})
    suffix = "-".join(re.sub(r"[^a-z0-9]+", "-", name).strip("-") for name in names) or "none"
    return ROOT / "work" / f"variant-cache-dedupe-state-{suffix}.json"


def do_dedupe(
    roots: List[pathlib.Path],
    dry_run: bool,
    state_path: pathlib.Path | None = None,
) -> Tuple[int, int]:
    prior_clones = load_dedupe_state(state_path)
    current_clones = {}
    skipped_known_clones = 0
    size_map: defaultdict[int, List[pathlib.Path]] = defaultdict(list)
    log("DEDUPE: indexing files...")
    for root in roots:
        for path in root.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            record = prior_clones.get(str(path))
            if isinstance(record, dict) and clone_record_is_current(path, record):
                current_clones[str(path)] = record
                skipped_known_clones += 1
                continue
            try:
                st = path.stat()
            except OSError:
                continue
            if st.st_size < 1024 * 1024:  # only >=1 MB
                continue
            size_map[st.st_size].append(path)

    cloned_bytes = 0
    cloned_files = 0
    for size, paths in size_map.items():
        if len(paths) < 2:
            continue
        hashes: defaultdict[str, List[pathlib.Path]] = defaultdict(list)
        for p in paths:
            try:
                h = hash_file(p)
            except Exception:
                continue
            hashes[h].append(p)
        for h, group in hashes.items():
            if len(group) < 2:
                continue
            # skip hardlinks (same inode on same device)
            inodes = {}
            dedup_group = []
            for p in group:
                try:
                    st = p.stat()
                    key = (st.st_dev, st.st_ino)
                    if key in inodes:
                        continue
                    inodes[key] = p
                    dedup_group.append(p)
                except OSError:
                    continue
            if len(dedup_group) < 2:
                continue
            canonical = min(dedup_group, key=lambda x: str(x))
            for p in dedup_group:
                if p == canonical:
                    continue
                log(f"DEDUPE: clone {canonical} -> {p} (size={size})")
                if not dry_run:
                    backup = p.with_suffix(p.suffix + ".dedup-backup")
                    try:
                        os.replace(p, backup)
                        clonefile(canonical, p)
                        os.remove(backup)
                        cloned_bytes += size
                        cloned_files += 1
                        current_clones[str(p)] = {
                            "canonical": str(canonical),
                            "canonical_identity": file_identity(canonical),
                            "target_identity": file_identity(p),
                        }
                    except Exception as e:
                        log(f"ERROR cloning {canonical} -> {p}: {e}")
                        # restore backup if possible
                        if backup.exists():
                            try:
                                os.replace(backup, p)
                            except Exception as e2:
                                log(f"ERROR restoring backup for {p}: {e2}")
                else:
                    cloned_bytes += size
                    cloned_files += 1
    if state_path is not None and not dry_run:
        write_dedupe_state(state_path, current_clones)
    log(
        f"DEDUPE {'would reclaim' if dry_run else 'reclaimed'} {cloned_bytes} bytes across {cloned_files} files; "
        f"unchanged_clones={skipped_known_clones}"
    )
    return cloned_bytes, cloned_files


def main(argv=None):
    p = argparse.ArgumentParser(description="APPLEWORM variant cache maintenance")
    p.add_argument("--retain", action="store_true", help="prune cache dirs for builds not in active variant targets")
    p.add_argument("--dedupe", action="store_true", help="replace duplicate files with APFS clones")
    p.add_argument("--pressure-prune-gb", type=float, default=0.0, help="evict non-staged extracted caches until this free-space floor is met")
    p.add_argument("--platforms", default="macos,ios,ipados", help="comma-separated platforms for retention and dedupe")
    p.add_argument("--dry-run", action="store_true", help="log actions without mutating disk")
    args = p.parse_args(argv)

    if not args.retain and not args.dedupe and args.pressure_prune_gb <= 0:
        p.error("specify --retain, --dedupe, and/or --pressure-prune-gb")

    platforms = [x.strip() for x in args.platforms.split(",") if x.strip()]

    total_freed = 0
    if args.retain:
        total_freed += do_retention(platforms, args.dry_run)
        total_freed += do_raw_ipsw_retention(platforms, args.dry_run)
    if args.pressure_prune_gb > 0:
        total_freed += do_pressure_prune(platforms, args.dry_run, args.pressure_prune_gb)
    if args.dedupe:
        reclaimed, files = do_dedupe(
            dedupe_roots(platforms),
            args.dry_run,
            dedupe_state_path(platforms),
        )
        total_freed += reclaimed
    log(f"TOTAL {'would free' if args.dry_run else 'freed'} {total_freed} bytes ({total_freed / (1024**3):.2f} GiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
