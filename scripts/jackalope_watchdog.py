#!/usr/bin/env python3
"""Managed Jackalope/AFL campaign watchdog.

This is a compatibility entry point for canary/self-heal paths. It no longer
owns a separate ~/jackalope-m2 tree; recovery is delegated to the tracked
campaign spec and scratch restager.
"""

import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path


ROOT = Path(os.environ.get("APPLEWORM_ROOT", Path(__file__).resolve().parents[1])).resolve()
DEFAULT_GUI_DOMAIN = f"gui/{os.getuid()}"
DEFAULT_LABEL = f"{DEFAULT_GUI_DOMAIN}/com.appleworm.jackalope"
DEFAULT_CAMPAIGN = os.environ.get("APPLEWORM_JACKALOPE_CAMPAIGN_ID", "coretext-font-afl")
DEFAULT_STATE = ROOT / "data" / "jackalope_watchdog_state.json"
FUZZER_PATTERN = r"(run-afl-frida-parser|afl-fuzz.* -O)"


def run(cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))


def load_spec(campaign_id):
    path = ROOT / "config" / "campaigns" / f"{campaign_id}.json"
    with path.open() as f:
        spec = json.load(f)
    return spec


def rel(path):
    p = Path(path)
    return p if p.is_absolute() else ROOT / p


def read_state(path):
    try:
        with Path(path).open() as f:
            return json.load(f)
    except Exception:
        return {}


def write_state(path, state):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, sort_keys=True) + "\n")
    tmp.replace(path)


def fuzzer_stats(spec):
    stats = rel(spec["out_dir"]) / "default" / "fuzzer_stats"
    kv = {}
    try:
        for line in stats.read_text(errors="replace").splitlines():
            key, sep, value = line.partition(":")
            if sep:
                kv[key.strip()] = value.strip()
    except OSError:
        return {}
    out = {"stats_path": str(stats)}
    for key in ("execs_done", "saved_hangs", "saved_crashes", "corpus_count"):
        try:
            out[key] = int(kv.get(key, "0") or 0)
        except ValueError:
            out[key] = 0
    try:
        out["execs_per_sec"] = float(kv.get("execs_per_sec", "0") or 0)
    except ValueError:
        out["execs_per_sec"] = 0.0
    for key in ("last_find", "start_time", "edges_found", "total_edges"):
        try:
            out[key] = int(kv.get(key, "0") or 0)
        except ValueError:
            out[key] = 0
    cvg_raw = (kv.get("bitmap_cvg", "0") or "0").replace("%", "").strip()
    try:
        out["bitmap_cvg"] = float(cvg_raw)
    except ValueError:
        out["bitmap_cvg"] = 0.0
    return out


def pids_matching(pattern):
    proc = run(["ps", "-axo", "pid=,command="], timeout=10)
    rx = re.compile(pattern)
    out = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        pid_s, _, cmd = line.partition(" ")
        if pid_s.isdigit() and rx.search(cmd) and "jackalope_watchdog.py" not in cmd:
            out.append((int(pid_s), cmd))
    return out


def stage_campaign(campaign_id, tier):
    script = ROOT / "scripts" / "stage-campaign.py"
    proc = run(["python3", str(script), campaign_id, "--tier", tier, "--reuse"], timeout=240)
    detail = (proc.stdout or proc.stderr or "").strip()
    if len(detail) > 400:
        detail = detail[:400] + "..."
    return proc.returncode == 0, detail


def restart_launchagent(label):
    run(["launchctl", "kickstart", "-k", label], timeout=20)
    time.sleep(3)
    proc = run(["launchctl", "print", label], timeout=10)
    text = proc.stdout + proc.stderr
    return proc.returncode == 0 and "state = running" in text, text


def wait_for_progress(spec, before_execs, seconds):
    deadline = time.time() + seconds
    last = before_execs
    while time.time() < deadline:
        time.sleep(5)
        cur = fuzzer_stats(spec).get("execs_done")
        if cur is not None:
            last = cur
            if before_execs is None or cur > before_execs:
                return True, cur
    return False, last


COV_FLOOR_PCT = float(os.environ.get("APPLEWORM_FUZZ_COV_FLOOR_PCT", "5.0"))
MIN_EXECS_JUDGE = int(os.environ.get("APPLEWORM_FUZZ_MIN_EXECS_JUDGE", "5000000"))
STALE_FIND_SEC = int(os.environ.get("APPLEWORM_FUZZ_STALE_FIND_SEC", "21600"))


def campaign_marker_path(spec):
    return rel(spec["out_dir"]).parent / "RETIRED.txt"


def is_retired(spec):
    try:
        if bool(spec.get("retired")):
            return True
        return campaign_marker_path(spec).exists()
    except Exception:
        return False


def unproductive_reason(spec, stats, now):
    # Enforce the campaign's own documented kill rule (campaigns/*/LLM_DISASM_STEERING.md): a
    # coverage-blind run that has had a real chance (many execs) yet stays at the coverage floor
    # with zero crashes and no new edge for a long window is dead -- never keep it on sustained
    # runtime. Conservative: every condition must hold; unknown/zero telemetry defers (returns None).
    crashes = stats.get("saved_crashes")
    execs = stats.get("execs_done")
    cvg = stats.get("bitmap_cvg")
    last_find = stats.get("last_find")
    if not crashes and execs and cvg is not None and last_find:
        if execs > MIN_EXECS_JUDGE and cvg < COV_FLOOR_PCT and (now - last_find) > STALE_FIND_SEC:
            hrs = (now - last_find) // 3600
            return (f"{execs} execs, {cvg:.2f}% coverage, {crashes or 0} crashes, "
                    f"no new edge in {hrs}h (own edges-floor kill rule)")
    return None


def write_retired(spec, reason):
    try:
        p = campaign_marker_path(spec)
        p.parent.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        p.write_text(
            f"retired {stamp}: {reason}. Watchdog will not restage/restart; "
            "redirect compute to disasm-diff/CVE-variant. Delete this file to re-enable.\n"
        )
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description="Recover managed Jackalope/AFL campaign stalls.")
    ap.add_argument("--campaign-id", default=DEFAULT_CAMPAIGN)
    ap.add_argument("--state", default=str(DEFAULT_STATE))
    ap.add_argument("--label", default=DEFAULT_LABEL)
    ap.add_argument("--min-restart-interval", type=int, default=int(os.environ.get("APPLEWORM_JACKALOPE_MIN_RESTART_SEC", "1800")))
    ap.add_argument("--wait", type=int, default=int(os.environ.get("APPLEWORM_JACKALOPE_WAIT_SEC", "45")))
    ap.add_argument("--fix", action="store_true", help="Restage tracked campaign and kickstart LaunchAgent when stalled.")
    ap.add_argument("--force-stalled", action="store_true", help="Treat campaign stalled because caller already proved it.")
    args = ap.parse_args()

    allow_restart = os.environ.get("APPLEWORM_ALLOW_MAPPED_FUZZER_RESTART", "1").lower() not in ("0", "false", "no", "off")
    state_path = Path(args.state)
    state = read_state(state_path)
    spec = load_spec(args.campaign_id)
    stats = fuzzer_stats(spec)
    pids = pids_matching(FUZZER_PATTERN)
    prev_execs = state.get("execs_done")
    execs = stats.get("execs_done")
    execs_s = stats.get("execs_per_sec", 0.0)
    stalled = bool(
        args.force_stalled
        or (
            pids
            and execs is not None
            and prev_execs is not None
            and execs <= prev_execs
            and execs_s <= 0.01
        )
    )
    now = int(time.time())
    result = {
        "campaign_id": args.campaign_id,
        "active": bool(pids),
        "pids": [p[0] for p in pids],
        "execs_done": execs,
        "prev_execs_done": prev_execs,
        "execs_per_sec": execs_s,
        "saved_hangs": stats.get("saved_hangs"),
        "saved_crashes": stats.get("saved_crashes"),
        "stalled": stalled,
        "fixed": False,
    }

    retired_reason = None
    if is_retired(spec):
        retired_reason = "RETIRED.txt present"
    else:
        auto = unproductive_reason(spec, stats, now)
        if auto:
            write_retired(spec, auto)
            retired_reason = "auto-retired: " + auto
    if retired_reason:
        result["retired"] = retired_reason
        if pids and allow_restart:
            run(["launchctl", "bootout", args.label], timeout=20)
            result["stopped_pids"] = [p[0] for p in pids]
        state.update({
            "ts": now,
            "campaign_id": args.campaign_id,
            "execs_done": execs,
            "execs_per_sec": execs_s,
            "active": bool(pids),
            "stalled": stalled,
            "retired": retired_reason,
        })
        write_state(state_path, state)
        print(json.dumps(result, sort_keys=True))
        return 0

    if stalled and args.fix:
        last_restart = int(state.get("last_restart", 0) or 0)
        if not allow_restart:
            result["skipped"] = "restart-disabled"
        elif now - last_restart < args.min_restart_interval:
            result["skipped"] = "restart-rate-limited"
        else:
            ok, detail = stage_campaign(args.campaign_id, "smoke")
            result["stage"] = detail
            if ok:
                restarted, msg = restart_launchagent(args.label)
                result["restarted"] = restarted
                if restarted:
                    progressed, after = wait_for_progress(spec, execs, args.wait)
                    result["fixed"] = progressed
                    result["post_restart_execs"] = after
                    state["last_restart"] = now
                else:
                    result["restart_error"] = msg[-400:]

    state.update({
        "ts": now,
        "campaign_id": args.campaign_id,
        "execs_done": execs,
        "execs_per_sec": execs_s,
        "active": bool(pids),
        "stalled": stalled,
    })
    write_state(state_path, state)
    print(json.dumps(result, sort_keys=True))
    return 0 if not (stalled and args.fix and not result.get("fixed")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
