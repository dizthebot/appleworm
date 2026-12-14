#!/usr/bin/env python3
"""Autonomous consumer for typed lab-base demand: build at most ONE absent exact-build victim base.

Producer scripts/tart-cve-victim-stage.sh and the demand queue
(`appleworm-mem lab-resources -base-demand -json`, built from typed failure_subtype=lab-base-absent
rows) both already existed; nothing connected them, so every historical-victim base was launched
by hand with nohup. This is the missing consumer. One invocation:

  1. reconciles the outcome of the build it launched last time (stage blocker JSON -> typed state),
  2. checks the global gates (stage/refresh locks, verify-vm waiters, VM slots),
  3. picks the highest-ranked macOS build that is eligible and has disk headroom,
  4. starts the stage script detached in its own session (it outlives the invoking launchd job),
  5. writes one typed log line and exits.

Gates and backoff are structured: lock/waiter state is asked of the stage script itself
(`--busy-check`, so the lock paths have one definition), the VM count comes from `tart list`, the
disk floors from config/runtime.yaml (the same resources.min_free_gb_* the host reaper honours),
and retry policy keys off the blocker JSON `class` the stage script writes, never log text.
Platform and version are never derived from lead text: the demand row's build is validated against
the build-id grammar, the version comes from the curated restore manifest, else from the AppleDB
resolver (`appledb-resolve-ipsw.py --resolve-version`), which only knows macOS restore images.

This script never deletes anything. Disk pressure means skip.

A `*-setup-screen-drift` blocker (Setup Assistant showed a screen the Packer template does not handle)
is operator-gated like any durable one, but the template sha256 is recorded with the failure and the
gate is lifted automatically (REARM) once scripts/tart-sipon-ipsw.pkr.hcl differs from that recording.

Typed log verbs: LAUNCH, SKIP reason=..., BACKOFF, OPERATOR_GATED, REARM.
State: data/tart_victim_demand_state.json (gitignored). `--reset <build>` clears an operator gate.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.abspath(os.environ.get("APPLEWORM_ROOT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
MEM = os.environ.get("APPLEWORM_MEM_BIN") or os.environ.get("APPLEWORM_MEM") or os.path.join(ROOT, "bin", "appleworm-mem")
STAGE = os.environ.get("APPLEWORM_TART_VICTIM_STAGE") or os.path.join(ROOT, "scripts", "tart-cve-victim-stage.sh")
RESOLVER = os.environ.get("APPLEWORM_APPLEDB_RESOLVER") or os.path.join(ROOT, "scripts", "appledb-resolve-ipsw.py")
TARGETS = os.environ.get("APPLEWORM_MACOS_VARIANT_TARGETS") or os.path.join(ROOT, "data", "intel", "macos_variant_targets.json")
DEST_ROOT = os.environ.get("APPLEWORM_MACOS_IPSW_ROOT") or os.path.join(os.path.expanduser("~"), "ipsw-macos")
RUNTIME_CFG = os.environ.get("APPLEWORM_RUNTIME_CONFIG") or os.path.join(ROOT, "config", "runtime.yaml")
TEMPLATE = os.environ.get("APPLEWORM_TART_SIPON_TEMPLATE") or os.path.join(ROOT, "scripts", "tart-sipon-ipsw.pkr.hcl")
BLOCKER = os.path.join(ROOT, "work", "tart-cve-victim-stage.blocker.json")
STATE_PATH = os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_STATE") or os.path.join(ROOT, "data", "tart_victim_demand_state.json")
LOG_PATH = os.path.join(ROOT, "logs", "tart-victim-demand-builder.log")
DATA_VOLUME = os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_DATA_VOLUME", "/System/Volumes/Data")

# Typed blocker classes (written by tart-cve-victim-stage.sh) that are host-side and worth retrying.
# Everything else is durable and goes to the operator. `victim-disk-floor` is a pure resource gate.
TRANSIENT_CLASS_SUFFIXES = ("-vnc-stall", "-interrupted")
TRANSIENT_CLASSES = frozenset({"victim-disk-floor"})
# Durable, but fixed by a Packer template edit: re-armed automatically when the template sha256 changes.
TEMPLATE_REARM_SUFFIX = "-setup-screen-drift"

BACKOFF_BASE_SEC = int(os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_BACKOFF_BASE_SEC", "1800"))
BACKOFF_MAX_SEC = int(os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_BACKOFF_MAX_SEC", "21600"))
MAX_TRANSIENT_FAILURES = int(os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_MAX_TRANSIENT_FAILURES", "4"))
RESOLVE_RETRY_SEC = int(os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_RESOLVE_RETRY_SEC", "21600"))
RESOLVE_TIMEOUT_SEC = int(os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_RESOLVE_TIMEOUT_SEC", "180"))
# Apple allows 2 concurrent macOS VMs; the new build's packer VM is one, so at most 1 may already run.
MAX_OTHER_RUNNING_VMS = int(os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_MAX_OTHER_VMS", "1"))
# Single named override for the disk floor. Default derives from config/runtime.yaml:
# resources.min_free_gb_soft when the restore IPSW still has to be downloaded, min_free_gb_hard
# when the IPSW is already staged (only guest growth remains).
FLOOR_OVERRIDE_GB = os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_MIN_FREE_GB", "")

# Apple build identifiers: 2-digit train, one letter, build number, optional beta suffix letter.
BUILD_ID_RE = re.compile(r"^[0-9]{2}[A-Z][0-9]{1,5}[a-z]?$")


def now_unix() -> int:
    override = os.environ.get("APPLEWORM_TART_VICTIM_DEMAND_NOW", "")
    return int(override) if override.isdigit() else int(time.time())


def log_line(verb: str, **fields) -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    parts = " ".join(f"{k}={v}" for k, v in fields.items() if v not in ("", None))
    line = f"[{time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(now_unix()))}] {verb} {parts}".rstrip()
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    print(line)


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save_state(state: dict) -> None:
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    tmp = f"{STATE_PATH}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, STATE_PATH)


def run(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def pid_is_stage(pid) -> bool:
    try:
        pid = int(pid)
        os.kill(pid, 0)
    except (TypeError, ValueError, OSError):
        return False
    try:
        out = run(["ps", "-p", str(pid), "-o", "command="], timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return os.path.basename(STAGE) in out


def is_transient(cls: str) -> bool:
    return cls in TRANSIENT_CLASSES or cls.endswith(TRANSIENT_CLASS_SUFFIXES)


def template_sha256() -> str:
    """sha256 of the SIP-on Packer template bytes, or "" when unreadable."""
    try:
        with open(TEMPLATE, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return ""


def backoff_sec(failures: int) -> int:
    return min(BACKOFF_MAX_SEC, BACKOFF_BASE_SEC * (2 ** max(0, failures - 1)))


# --- demand ------------------------------------------------------------------
def read_demand():
    """Return (rows, error). Rows are the typed LabBaseDemand JSON objects."""
    try:
        proc = run([MEM, "lab-resources", "-base-demand", "-json"], timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"{type(exc).__name__}"
    if proc.returncode != 0:
        return None, f"rc={proc.returncode}"
    try:
        rows = json.loads(proc.stdout or "[]")
    except ValueError:
        return None, "unparsable-json"
    return (rows if isinstance(rows, list) else []), ""


def group_candidates(rows):
    """Collapse typed rows to one candidate per exact build; count rows that cannot be acted on.

    Returns (candidates ranked best-first, non_actionable {typed reason: count}).
    """
    by_build = {}
    non_actionable = {}

    def reject(reason):
        non_actionable[reason] = non_actionable.get(reason, 0) + 1

    for row in rows:
        if not isinstance(row, dict) or not row.get("typed"):
            reject("row-untyped")
            continue
        platform = str(row.get("platform") or "").strip().lower()
        if platform and platform != "macos":
            reject("platform-not-macos")
            continue
        build = str(row.get("build") or "").strip()
        if not build:
            reject("build-missing")
            continue
        if not BUILD_ID_RE.match(build):
            # e.g. '27.2/26B118' or '27.2_26B118': the lead writer stored version+build in the
            # typed build field. The clean row for the same build, if any, still counts.
            reject("build-malformed")
            continue
        cand = by_build.setdefault(build.lower(), {"build": build, "leads": set(), "latest_unix": 0})
        cand["leads"].update(str(x) for x in (row.get("leads") or []))
        cand["latest_unix"] = max(cand["latest_unix"], int(row.get("latest_unix") or 0))
    ranked = sorted(
        by_build.values(),
        key=lambda c: (-len(c["leads"]), -c["latest_unix"], c["build"]),
    )
    for cand in ranked:
        cand["lead_count"] = len(cand["leads"])
        del cand["leads"]
    return ranked, non_actionable


# --- gates -------------------------------------------------------------------
def busy_check():
    """Ask the stage script (owner of the lock/waiter paths) whether a stage/refresh/verify-vm is active."""
    if not os.path.isfile(STAGE):
        return "stage-script-missing"
    try:
        proc = run(["bash", STAGE, "--busy-check"], timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return "busy-check-failed"
    if proc.returncode == 10:
        return "stage-or-refresh-in-flight"
    if proc.returncode == 11:
        return "verify-vm-waiter"
    if proc.returncode != 0:
        return "busy-check-failed"
    return ""


def running_vm_count():
    try:
        proc = run(["tart", "list", "--format", "json"], timeout=60)
        rows = json.loads(proc.stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    if proc.returncode != 0 or not isinstance(rows, list):
        return None
    return sum(
        1
        for r in rows
        if isinstance(r, dict) and str(r.get("State", r.get("state", ""))).lower() == "running"
    )


def free_gb():
    try:
        out = run(["df", "-g", DATA_VOLUME], timeout=30).stdout.strip().splitlines()
        return int(out[-1].split()[3])
    except (OSError, subprocess.TimeoutExpired, IndexError, ValueError):
        return None


def disk_floors():
    """(full_floor_gb, staged_floor_gb) from the override or config/runtime.yaml, else None."""
    if FLOOR_OVERRIDE_GB.isdigit():
        floor = int(FLOOR_OVERRIDE_GB)
        return floor, floor
    try:
        spec = importlib.util.spec_from_file_location(
            "host_reaper_cfg", os.path.join(os.path.dirname(os.path.abspath(__file__)), "host_reaper.py")
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        soft = float(mod._yaml_value(RUNTIME_CFG, "resources", "min_free_gb_soft"))
        hard = float(mod._yaml_value(RUNTIME_CFG, "resources", "min_free_gb_hard"))
    except Exception:
        return None
    return int(soft), int(hard)


def ipsw_staged(version: str, build: str) -> bool:
    name = f"UniversalMac_{version}_{build}_Restore.ipsw"
    return any(os.path.isfile(os.path.join(d, name)) for d in (DEST_ROOT, os.path.join(DEST_ROOT, version), os.path.join(DEST_ROOT, build)))


# --- version -----------------------------------------------------------------
def manifest_version(build: str) -> str:
    rows = load_json(TARGETS, [])
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and str(row.get("build", "")).strip().lower() == build.lower():
            return str(row.get("version", "")).strip()
    return ""


def resolve_version_via_appledb(build: str) -> str:
    try:
        proc = run(
            ["python3", RESOLVER, "--build", build, "--resolve-version", "--manifest", TARGETS, "--position", "sorted"],
            timeout=RESOLVE_TIMEOUT_SEC,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode != 0:
        return ""
    pair = proc.stdout.split("\t", 1)[0].strip()
    version, _, got_build = pair.partition("/")
    return version if got_build.lower() == build.lower() else ""


# --- reconcile ---------------------------------------------------------------
def reconcile(state: dict, in_demand: set, now: int):
    """Fold the outcome of previously launched builds into typed state. Returns log events."""
    events = []
    builds = state.setdefault("builds", {})
    for key in list(builds):
        entry = builds[key]
        if entry.get("state") == "operator_gated" and str(entry.get("blocker_class") or "").endswith(TEMPLATE_REARM_SUFFIX):
            recorded, current = str(entry.get("template_sha256") or ""), template_sha256()
            if recorded and current and recorded != current:
                for field in ("gate_reason", "gated_unix"):
                    entry.pop(field, None)
                entry.update(state="backoff", next_retry_unix=now, failures=0)
                events.append(("REARM", dict(build=entry["build"], reason="template-changed", blocker_class=entry.get("blocker_class"))))
                continue
        if entry.get("state") != "launched":
            if key not in in_demand and entry.get("state") != "operator_gated":
                del builds[key]
            continue
        if pid_is_stage(entry.get("pid")):
            continue
        blocker = load_json(BLOCKER, {})
        launch_unix = int(entry.get("launch_unix") or 0)
        if (
            str(blocker.get("target_build", "")).strip().lower() == entry["build"].lower()
            and int(blocker.get("unix") or 0) >= launch_unix
        ):
            cls = str(blocker.get("class") or "unknown")
            entry["blocker_class"] = cls
            entry["next_action"] = str(blocker.get("next_action") or "")
            entry["reason"] = str(blocker.get("reason") or "")[:300]
            entry["failures"] = int(entry.get("failures") or 0) + 1
            # The template the failed build actually ran with (captured at launch), else the current one.
            sha = str(entry.get("launch_template_sha256") or "") or template_sha256()
            if sha:
                entry["template_sha256"] = sha
            else:
                entry.pop("template_sha256", None)
            if is_transient(cls) and entry["failures"] < MAX_TRANSIENT_FAILURES:
                wait = backoff_sec(entry["failures"])
                entry.update(state="backoff", next_retry_unix=now + wait)
                events.append(("BACKOFF", dict(build=entry["build"], blocker_class=cls, failures=entry["failures"], retry_in_sec=wait)))
            else:
                entry.update(state="operator_gated", gated_unix=now)
                if is_transient(cls):
                    entry["gate_reason"] = "transient-retries-exhausted"
                else:
                    entry["gate_reason"] = "durable-blocker"
                events.append(("OPERATOR_GATED", dict(build=entry["build"], blocker_class=cls, gate_reason=entry["gate_reason"], next_action=entry["next_action"])))
        elif entry["build"].lower() in in_demand:
            # Exited with no blocker and the guest is still absent: stage deferred (lock/waiter race).
            wait = backoff_sec(1)
            entry.update(state="backoff", blocker_class="exited-without-blocker", next_retry_unix=now + wait)
            events.append(("BACKOFF", dict(build=entry["build"], blocker_class="exited-without-blocker", failures=int(entry.get("failures") or 0), retry_in_sec=wait)))
        else:
            del builds[key]  # registered: demand is satisfied
    return events


# --- main --------------------------------------------------------------------
def decide(state: dict, now: int, dry_run: bool):
    """Return (verb, fields). Mutates state on LAUNCH."""
    rows, err = read_demand()
    if rows is None:
        return "SKIP", dict(reason="demand-unreadable", detail=err), None
    candidates, non_actionable = group_candidates(rows)
    in_demand = {c["build"].lower() for c in candidates}
    events = reconcile(state, in_demand, now)
    for verb, fields in events:
        log_line(verb, **fields)
    builds = state["builds"]
    demand_meta = {"open": len(candidates), "non_actionable": non_actionable}
    extra = dict(demand_open=len(candidates), non_actionable=",".join(f"{k}:{v}" for k, v in sorted(non_actionable.items())))

    def skip(reason, **kw):
        return "SKIP", dict(reason=reason, **kw, **extra), demand_meta

    if not candidates:
        return skip("no-demand")
    if any(e.get("state") == "launched" for e in builds.values()):
        return skip("in-flight", builds=",".join(k for k, e in builds.items() if e.get("state") == "launched"))
    busy = busy_check()
    if busy:
        return skip(busy)
    running = running_vm_count()
    if running is None:
        return skip("tart-unavailable")
    if running > MAX_OTHER_RUNNING_VMS:
        return skip("vm-slots-full", running_vms=running)
    floors = disk_floors()
    free = free_gb()
    if floors is None:
        return skip("disk-floor-unreadable")
    if free is None:
        return skip("disk-unreadable")

    gated, waiting, resolve_budget, row_skips = [], [], 1, {}
    for cand in candidates:
        build = cand["build"]
        entry = builds.get(build)
        if entry and entry.get("state") == "operator_gated":
            gated.append(build)
            continue
        if entry and entry.get("state") == "backoff" and now < int(entry.get("next_retry_unix") or 0):
            waiting.append(build)
            continue
        version = manifest_version(build)
        if not version:
            cache = state.setdefault("resolve", {}).get(build.lower(), {})
            if now - int(cache.get("failed_unix") or 0) < RESOLVE_RETRY_SEC:
                row_skips["version-unresolvable"] = row_skips.get("version-unresolvable", 0) + 1
                continue
            if resolve_budget <= 0:
                row_skips["resolve-deferred"] = row_skips.get("resolve-deferred", 0) + 1
                continue
            resolve_budget -= 1
            version = resolve_version_via_appledb(build)
            if not version:
                state["resolve"][build.lower()] = {"failed_unix": now}
                row_skips["version-unresolvable"] = row_skips.get("version-unresolvable", 0) + 1
                continue
        need = floors[1] if ipsw_staged(version, build) else floors[0]
        if free < need:
            row_skips["disk-floor"] = row_skips.get("disk-floor", 0) + 1
            extra.update(free_gb=free, need_gb=need)
            continue
        if dry_run:
            return "LAUNCH", dict(build=build, version=version, dry_run=1, lead_count=cand["lead_count"], **extra), demand_meta
        attempts = int((entry or {}).get("launches") or 0) + 1
        out_path = os.path.join(ROOT, "logs", f"tart-cve-victim-stage.{build}.out")
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        out = open(out_path, "ab")
        env = dict(os.environ, APPLEWORM_ROOT=ROOT)
        child = subprocess.Popen(
            ["bash", STAGE, "--version", version, "--build", build],
            stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
            cwd=ROOT, env=env, start_new_session=True,
        )
        out.close()
        builds[build] = dict(
            (entry or {}), build=build, version=version, state="launched", pid=child.pid,
            launch_unix=now, launches=attempts, launch_template_sha256=template_sha256(), failures=int((entry or {}).get("failures") or 0),
        )
        return "LAUNCH", dict(build=build, version=version, pid=child.pid, lead_count=cand["lead_count"], launches=attempts, **extra), demand_meta

    reason = "operator-gated" if gated and not waiting and not row_skips else (
        "backoff" if waiting and not gated and not row_skips else "no-eligible-build")
    if row_skips and len(row_skips) == 1 and not gated and not waiting:
        reason = next(iter(row_skips))
    return skip(
        reason,
        operator_gated=",".join(gated), backoff=",".join(waiting),
        row_skips=",".join(f"{k}:{v}" for k, v in sorted(row_skips.items())),
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="decide and print, launch and write nothing")
    ap.add_argument("--reset", metavar="BUILD", help="clear the attempt/operator-gate state for one build")
    args = ap.parse_args(argv)

    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    lock = open(f"{STATE_PATH}.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log_line("SKIP", reason="builder-busy")
        return 0

    now = now_unix()
    state = load_json(STATE_PATH, {})
    if not isinstance(state.get("builds"), dict):
        state = {"builds": {}}
    if args.reset:
        removed = [k for k in state["builds"] if k.lower() == args.reset.lower()]
        for k in removed:
            del state["builds"][k]
        state.get("resolve", {}).pop(args.reset.lower(), None)
        save_state(state)
        log_line("RESET", build=args.reset, cleared=len(removed))
        return 0

    verb, fields, meta = decide(state, now, args.dry_run)
    log_line(verb, **fields)
    if args.dry_run:
        return 0
    summary = state.setdefault("demand", {})
    summary["last_invocation_unix"] = now
    summary["last_verb"] = verb
    summary["last_skip_reason"] = fields.get("reason", "") if verb == "SKIP" else ""
    if meta is not None:
        summary["open"] = meta["open"]
        summary["non_actionable"] = meta["non_actionable"]
        progressing = verb == "LAUNCH" or fields.get("reason") == "in-flight" or meta["open"] == 0
        if progressing:
            summary["blocked_since_unix"] = None
        elif not summary.get("blocked_since_unix"):
            summary["blocked_since_unix"] = now
    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
