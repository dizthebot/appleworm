#!/usr/bin/env python3
"""Host pressure guard for long APPLEWORM jobs."""

import argparse
import json
import os
import signal
import shutil
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(os.environ.get("APPLEWORM_ROOT", Path(__file__).resolve().parents[1])).resolve()
DEFAULT_STATE = ROOT / "data" / "resource_guard.json"
DEFAULT_METRICS = ROOT / "data" / "campaign_metrics.jsonl"
DEFAULT_COOLDOWN = ROOT / "data" / "resource_guard.cooldown.json"


def env_float(name, default):
    try:
        return float(os.environ.get(name, default))
    except Exception:
        return float(default)


PROCESS_SCAN_TIMEOUT = env_float("APPLEWORM_RESOURCE_GUARD_PROCESS_SCAN_TIMEOUT", 5)
RESOURCE_GUARD_PS_PROBES = os.environ.get("APPLEWORM_RESOURCE_GUARD_PS_PROBES", "0").strip().lower() in ("1", "true", "yes", "on")


def run(cmd, timeout=5):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def ps_probes_enabled():
    return RESOURCE_GUARD_PS_PROBES


def bounded_command_output(cmd, timeout=5):
    proc = None
    try:
        proc = subprocess.Popen(
            cmd,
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


def disk_free_gb(path):
    usage = shutil.disk_usage(path)
    return usage.free / (1024 ** 3)


def path_size_gb(path):
    p = Path(path)
    if not p.exists():
        return 0.0
    proc = run(["du", "-sk", str(p)], timeout=30)
    if proc and proc.returncode == 0:
        try:
            return int(proc.stdout.split()[0]) / (1024 ** 2)
        except Exception:
            pass
    total = 0
    for root, _, files in os.walk(p):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except OSError:
                pass
    return total / (1024 ** 3)


def free_memory_gb():
    if sys.platform == "darwin":
        proc = run(["vm_stat"], timeout=5)
        if proc and proc.returncode == 0:
            page_size = 4096
            pages = {}
            for raw in proc.stdout.splitlines():
                if "page size of" in raw:
                    try:
                        page_size = int(raw.split("page size of", 1)[1].split()[0])
                    except Exception:
                        pass
                    continue
                key, sep, val = raw.partition(":")
                if not sep:
                    continue
                try:
                    pages[key.strip()] = int(val.strip().strip("."))
                except Exception:
                    pass
            available = (
                pages.get("Pages free", 0)
                + pages.get("Pages inactive", 0)
                + pages.get("Pages speculative", 0)
            )
            return available * page_size / (1024 ** 3)

    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(errors="replace").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) / (1024 ** 2)
    return 999.0


def ps_rows_from_output(out):
    rows = []
    for raw in (out or "").splitlines():
        parts = raw.strip().split(None, 3)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            rss_kb = int(parts[2])
        except ValueError:
            continue
        rows.append({"pid": pid, "ppid": ppid, "rss_kb": rss_kb, "cmd": parts[3] if len(parts) > 3 else ""})
    return rows


def ps_rows():
    if not ps_probes_enabled():
        return []
    out = bounded_command_output(["ps", "-axo", "pid=,ppid=,rss=,command="], timeout=PROCESS_SCAN_TIMEOUT)
    return ps_rows_from_output(out)


def descendant_pids_from_rows(pid, rows):
    children = {}
    for row in rows:
        children.setdefault(row["ppid"], []).append(row["pid"])
    out = []
    stack = [int(pid)]
    while stack:
        cur = stack.pop()
        if cur in out:
            continue
        out.append(cur)
        stack.extend(children.get(cur, []))
    return out


def child_pids(pid):
    out = bounded_command_output(["pgrep", "-P", str(int(pid))], timeout=PROCESS_SCAN_TIMEOUT)
    pids = []
    for raw in out.splitlines():
        try:
            pids.append(int(raw.strip()))
        except Exception:
            pass
    return pids


def descendant_pids_from_pgrep(pid):
    if not pid:
        return []
    out = []
    stack = [int(pid)]
    while stack:
        cur = stack.pop()
        if cur in out:
            continue
        out.append(cur)
        stack.extend(child_pids(cur))
    return out


def descendant_pids(pid):
    if not pid:
        return []
    rows = ps_rows()
    if rows:
        return descendant_pids_from_rows(pid, rows)
    return descendant_pids_from_pgrep(pid)


def process_tree_rss_gb(pid):
    if not pid:
        return None, []
    rows = ps_rows()
    if not rows:
        pids = descendant_pids_from_pgrep(pid)
        return None, sorted(pids)
    pids = set(descendant_pids_from_rows(pid, rows))
    total = 0
    for row in rows:
        if row["pid"] in pids:
            total += row["rss_kb"]
    return total / (1024 ** 2), sorted(pids)


def pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except PermissionError:
        return True
    except Exception:
        return False


def terminate_tree(pid):
    pids = list(reversed(descendant_pids(pid)))
    sent = False
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for cur in pids:
            try:
                os.kill(cur, sig)
                sent = True
            except Exception:
                pass
        time.sleep(2 if sig == signal.SIGTERM else 0)
    return sent


def load_per_core():
    cores = os.cpu_count() or 1
    try:
        return os.getloadavg()[0] / cores
    except Exception:
        return 0.0


def read_json(path):
    try:
        with Path(path).open() as f:
            return json.load(f)
    except Exception:
        return None


def cooldown_active(path):
    st = read_json(path)
    if not st:
        return None
    until = int(st.get("until", 0) or 0)
    if until > int(time.time()):
        return st
    return None


def write_json(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True) + "\n")
    tmp.replace(path)


def append_metrics(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "ts": payload.get("ts"),
        "label": payload.get("label"),
        "action": payload.get("action"),
        "ok": payload.get("ok"),
        "violations": payload.get("violations", []),
        "free_disk_gb": payload.get("free_disk_gb"),
        "free_memory_gb": payload.get("free_memory_gb"),
        "load_per_core": payload.get("load_per_core"),
        "path_gb": payload.get("path_gb"),
        "pid": payload.get("pid"),
        "process_tree_rss_gb": payload.get("process_tree_rss_gb"),
    }
    with path.open("a") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def check(args):
    tree_rss, tree_pids = process_tree_rss_gb(args.pid) if args.pid else (None, [])
    metrics = {
        "ts": int(time.time()),
        "root": str(args.root),
        "free_disk_gb": disk_free_gb(args.root),
        "free_memory_gb": free_memory_gb(),
        "load_per_core": load_per_core(),
        "path_gb": path_size_gb(args.path) if args.path else 0.0,
        "pid": args.pid,
        "process_tree_pids": tree_pids,
        "process_tree_rss_gb": tree_rss,
    }
    violations = []
    if metrics["free_disk_gb"] < args.min_disk_gb:
        violations.append("disk %.1fGB < %.1fGB" % (metrics["free_disk_gb"], args.min_disk_gb))
    if metrics["free_memory_gb"] < args.min_free_memory_gb:
        violations.append("memory %.1fGB < %.1fGB" % (metrics["free_memory_gb"], args.min_free_memory_gb))
    if metrics["load_per_core"] > args.max_load_per_core:
        violations.append("load/core %.2f > %.2f" % (metrics["load_per_core"], args.max_load_per_core))
    if args.path and metrics["path_gb"] > args.max_path_gb:
        violations.append("path %.1fGB > %.1fGB" % (metrics["path_gb"], args.max_path_gb))
    if args.pid and tree_rss is not None and tree_rss > args.max_process_tree_rss_gb:
        violations.append("process_tree_rss %.1fGB > %.1fGB" % (tree_rss, args.max_process_tree_rss_gb))
    metrics["ok"] = not violations
    metrics["violations"] = violations
    return metrics


def main():
    ap = argparse.ArgumentParser(description="Guard long-running APPLEWORM jobs against host pressure.")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--path", type=Path)
    ap.add_argument("--pid", type=int)
    ap.add_argument("--state", type=Path, default=DEFAULT_STATE)
    ap.add_argument("--metrics", type=Path, default=DEFAULT_METRICS)
    ap.add_argument("--cooldown-file", type=Path, default=DEFAULT_COOLDOWN)
    ap.add_argument("--label", default="appleworm-resource-guard")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--interval", type=float, default=env_float("APPLEWORM_RESOURCE_INTERVAL_SEC", 30))
    ap.add_argument("--trip-count", type=int, default=int(env_float("APPLEWORM_RESOURCE_TRIP_COUNT", 3)))
    ap.add_argument("--cooldown-sec", type=int, default=int(env_float("APPLEWORM_RESOURCE_COOLDOWN_SEC", 900)))
    ap.add_argument("--min-disk-gb", type=float, default=env_float("APPLEWORM_RESOURCE_MIN_DISK_GB", 25))
    ap.add_argument("--min-free-memory-gb", type=float, default=env_float("APPLEWORM_RESOURCE_MIN_FREE_MEM_GB", 2.0))
    ap.add_argument("--max-load-per-core", type=float, default=env_float("APPLEWORM_RESOURCE_MAX_LOAD_PER_CORE", 6.0))
    ap.add_argument("--max-path-gb", type=float, default=env_float("APPLEWORM_RESOURCE_MAX_PATH_GB", 12))
    ap.add_argument("--max-process-tree-rss-gb", type=float, default=env_float("APPLEWORM_RESOURCE_MAX_PROCESS_TREE_RSS_GB", 6))
    args = ap.parse_args()

    args.root = args.root.resolve()
    if args.path:
        args.path = args.path.resolve()

    active_cd = cooldown_active(args.cooldown_file)
    if active_cd:
        payload = {
            "ts": int(time.time()),
            "root": str(args.root),
            "label": args.label,
            "ok": False,
            "action": "cooldown",
            "violations": active_cd.get("violations", ["cooldown active"]),
            "cooldown_until": active_cd.get("until"),
        }
        write_json(args.state, payload)
        append_metrics(args.metrics, payload)
        print(json.dumps(payload, sort_keys=True))
        return 75

    bad = 0
    while True:
        payload = check(args)
        payload["label"] = args.label
        payload["action"] = "watch"
        if payload["ok"]:
            bad = 0
        else:
            bad += 1
        payload["consecutive_violations"] = bad

        if args.once:
            payload["action"] = "preflight"
            write_json(args.state, payload)
            append_metrics(args.metrics, payload)
            print(json.dumps(payload, sort_keys=True))
            return 0 if payload["ok"] else 75

        if args.pid and not pid_alive(args.pid):
            payload["action"] = "pid-exited"
            write_json(args.state, payload)
            append_metrics(args.metrics, payload)
            return 0

        if bad >= max(1, args.trip_count):
            payload["action"] = "terminate"
            payload["cooldown_until"] = int(time.time()) + max(0, args.cooldown_sec)
            if args.pid:
                terminate_tree(args.pid)
            write_json(args.cooldown_file, {
                "ts": payload["ts"],
                "until": payload["cooldown_until"],
                "label": args.label,
                "violations": payload["violations"],
            })
            write_json(args.state, payload)
            append_metrics(args.metrics, payload)
            print(json.dumps(payload, sort_keys=True), file=sys.stderr)
            return 75

        write_json(args.state, payload)
        append_metrics(args.metrics, payload)
        time.sleep(max(1.0, args.interval))


if __name__ == "__main__":
    sys.exit(main())
