#!/usr/bin/env python3
"""Archive and compact APPLEWORM managed fuzzing campaign artifacts."""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(os.environ.get("APPLEWORM_ROOT", Path(__file__).resolve().parents[1])).resolve()


def env_float(name, default):
    try:
        v = float(os.environ.get(name, default))
        return v if v > 0 else default
    except Exception:
        return default


PROCESS_SCAN_TIMEOUT = env_float("APPLEWORM_CAMPAIGN_HYGIENE_PROCESS_SCAN_TIMEOUT", 5)
CAMPAIGN_HYGIENE_PS_PROBES = os.environ.get("APPLEWORM_CAMPAIGN_HYGIENE_PS_PROBES", "0").strip().lower() in ("1", "true", "yes", "on")


def rel(root, path):
    p = Path(path)
    return p if p.is_absolute() else root / p


def ps_probes_enabled():
    return CAMPAIGN_HYGIENE_PS_PROBES


def bounded_command_output(argv, timeout=5):
    proc = None
    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        out, _ = proc.communicate(timeout=timeout)
        return out or ""
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        return ""
    except Exception:
        return ""


def load_spec(root, campaign_id):
    path = root / "config" / "campaigns" / ("%s.json" % campaign_id)
    with path.open() as f:
        spec = json.load(f)
    spec["_spec_path"] = str(path)
    return spec


def dir_size_gb(path):
    p = Path(path)
    if not p.exists():
        return 0.0
    proc = subprocess.run(["du", "-sk", str(p)], capture_output=True, text=True)
    if proc.returncode == 0 and proc.stdout.split():
        return int(proc.stdout.split()[0]) / (1024 ** 2)
    total = 0
    for root, _, files in os.walk(p):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except OSError:
                pass
    return total / (1024 ** 3)


def count_files(path):
    p = Path(path)
    if not p.exists():
        return 0
    return sum(1 for item in p.rglob("*") if item.is_file())


def has_interesting(path):
    p = Path(path)
    if not p.exists():
        return False
    if p.is_file():
        return p.stat().st_size > 0
    for item in p.rglob("*"):
        if item.is_file() and item.stat().st_size > 0:
            return True
    return False


def archive_preserved(root, spec, reason):
    work_dir = rel(root, spec["work_dir"])
    policy = spec.get("cleanup_policy", {})
    archive_root = rel(root, policy.get("archive_dir", "work/campaign-archives/%s" % spec["id"]))
    preserve = policy.get("preserve_globs", [])
    matches = []
    for pattern in preserve:
        for item in work_dir.glob(pattern):
            if has_interesting(item):
                matches.append(item)
    if not matches:
        return None
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    dst = archive_root / ("%s-%s" % (stamp, reason))
    dst.mkdir(parents=True, exist_ok=True)
    for item in matches:
        target = dst / item.relative_to(work_dir)
        if item.is_dir():
            shutil.copytree(item, target, dirs_exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
    return dst


def prune_archives(root, spec):
    policy = spec.get("cleanup_policy", {})
    keep = int(policy.get("keep_archives", 5))
    archive_root = rel(root, policy.get("archive_dir", "work/campaign-archives/%s" % spec["id"]))
    if keep <= 0 or not archive_root.exists():
        return []
    dirs = sorted([p for p in archive_root.iterdir() if p.is_dir()], key=lambda p: p.name)
    removed = []
    for old in dirs[:-keep]:
        shutil.rmtree(old, ignore_errors=True)
        removed.append(str(old))
    return removed


def afl_active(out_dir):
    needle = str(out_dir)
    pgrep_out = bounded_command_output(["pgrep", "-fl", "afl-fuzz"], timeout=PROCESS_SCAN_TIMEOUT)
    if any("afl-fuzz" in line and needle in line for line in pgrep_out.splitlines()):
        return True
    if not ps_probes_enabled():
        return False
    ps_out = bounded_command_output(["ps", "-axo", "command="], timeout=PROCESS_SCAN_TIMEOUT)
    return any("afl-fuzz" in line and needle in line for line in ps_out.splitlines())


def run_cmin(root, spec, queue_dir, minimized_dir):
    policy = spec.get("cleanup_policy", {})
    timeout = int(policy.get("cmin_timeout_sec", 600))
    afl_cmin = shutil.which(os.environ.get("APPLEWORM_AFL_CMIN_BIN", "afl-cmin"))
    if not afl_cmin:
        return {"ok": False, "reason": "afl-cmin missing"}
    instrumentation = spec.get("instrumentation", "frida")
    mode_args = ["-O"] if instrumentation == "frida" else []
    if instrumentation == "frida" and spec.get("frida_runtime"):
        os.environ["AFL_PATH"] = str(rel(root, spec["frida_runtime"]))
    tmp = minimized_dir.with_suffix(".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    cmd = [
        afl_cmin,
        *mode_args,
        "-i",
        str(queue_dir),
        "-o",
        str(tmp),
        "--",
        str(rel(root, spec["harness"])),
        "@@",
    ]
    proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        return {"ok": False, "reason": (proc.stdout + proc.stderr)[-800:]}
    shutil.rmtree(minimized_dir, ignore_errors=True)
    tmp.replace(minimized_dir)
    return {"ok": True, "files": count_files(minimized_dir), "size_gb": dir_size_gb(minimized_dir)}


def hygiene(root, campaign_id, compact=False, force=False, archive=False):
    spec = load_spec(root, campaign_id)
    policy = spec.get("cleanup_policy", {})
    out_dir = rel(root, spec["out_dir"])
    queue_dir = out_dir / "default" / "queue"
    minimized_dir = rel(root, policy.get("minimized_corpus_dir", rel(root, spec["work_dir"]) / "corpus-min"))
    active = afl_active(out_dir)
    queue_files = count_files(queue_dir)
    queue_gb = dir_size_gb(queue_dir)
    out_gb = dir_size_gb(out_dir)
    caps = {
        "max_queue_files": int(policy.get("max_queue_files", 50000)),
        "max_queue_gb": float(policy.get("max_queue_gb", 4)),
        "max_out_gb": float(policy.get("max_out_gb", 12)),
    }
    over_cap = (
        queue_files > caps["max_queue_files"]
        or queue_gb > caps["max_queue_gb"]
        or out_gb > caps["max_out_gb"]
    )
    should_archive = archive or compact or over_cap
    archived = archive_preserved(root, spec, "hygiene") if should_archive else None
    pruned = prune_archives(root, spec) if should_archive else []
    compact_result = None
    should_compact = compact or (over_cap and bool(policy.get("cmin_enabled", False)))
    if should_compact:
        if active and not force:
            compact_result = {"ok": False, "reason": "campaign active; not compacting live AFL queue"}
        elif queue_files <= 0:
            compact_result = {"ok": False, "reason": "queue empty"}
        else:
            compact_result = run_cmin(root, spec, queue_dir, minimized_dir)
    return {
        "id": campaign_id,
        "active": active,
        "out_dir": str(out_dir),
        "out_gb": out_gb,
        "queue_dir": str(queue_dir),
        "queue_files": queue_files,
        "queue_gb": queue_gb,
        "caps": caps,
        "over_cap": over_cap,
        "would_archive": should_archive,
        "archived": str(archived) if archived else None,
        "pruned_archives": pruned,
        "compact": compact_result,
    }


def main():
    ap = argparse.ArgumentParser(description="Archive and optionally compact managed campaign artifacts.")
    ap.add_argument("campaign_id")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--compact", action="store_true")
    ap.add_argument("--archive", action="store_true", help="Archive preserved crash/hang/stats artifacts before cleanup work.")
    ap.add_argument("--force", action="store_true", help="Allow compaction even if AFL appears active.")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    result = hygiene(args.root.resolve(), args.campaign_id, args.compact, args.force, args.archive)
    print(json.dumps(result, sort_keys=True) if args.json else result)
    return 0 if not (result.get("compact") or {}).get("reason") else 0


if __name__ == "__main__":
    sys.exit(main())
