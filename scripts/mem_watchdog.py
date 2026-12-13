#!/usr/bin/env python3
# APPLEWORM host MEMORY watchdog. INDEPENDENT launchd agent (own plist), so it
# protects the host even if the runner misbehaves or a self-update weakens
# the in-loop ipsw guard. Catches the OOM-livelock CLASS that the
# wedge (CPU/render) watchdog does NOT: an appleworm-spawned `ipsw` parsing a
# dyld_shared_cache balloons past physical RAM (one proc hit ~49 GB on a 32 GB
# box), the VM compressor segment limit hits 100%, the box livelocks, watchdogd
# is starved 93 s, and the kernel AppleARMWatchdogTimer panics.
#
# This watchdog kills the largest-RSS `ipsw` when macOS memory pressure goes
# critical, BEFORE the 93 s kernel watchdog fires. It kills ONLY `ipsw` (cheap,
# re-spawnable hunt work); never the runner, WindowServer, or anything else.
#
# Best-effort: in a hard instant livelock, userspace can be starved too (the same
# reason watchdogd missed its check-in). The real prevention is the in-daemon
# concurrency + per-process RSS cap (Layer 1); this is the independent backstop.
# 2026-06-03.
import subprocess, time, os, signal

_ROOT = os.environ.get("APPLEWORM_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(_ROOT, "logs", "mem-watchdog.log")
INTERVAL = 5          # seconds between polls (the jetsam->panic gap was ~60-90 s)
WARN_STREAK = 2       # warning-level polls in a row before acting
MIN_FREE_GB = 2.0     # absolute free-RAM floor that triggers regardless of level
PAGESIZE = 16384      # refreshed from hw.pagesize at start
PROTECT = ("hunt-orchestrator.mjs", "hunt-claude.mjs", "run-autonomous.sh", "WindowServer", "launchd", "kernel_task", "loginwindow")
TARGET = "ipsw"       # the ONLY process we ever kill


def log(m):
    try:
        with open(LOG, "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + m + "\n")
    except Exception:
        pass


def sysctl_int(name, default=0):
    try:
        out = subprocess.run(["sysctl", "-n", name], capture_output=True,
                             text=True, timeout=5).stdout.strip()
        return int(out)
    except Exception:
        return default


def pressure_level():
    # kern.memorystatus_vm_pressure_level: 1 normal, 2 warning, 4 critical.
    return sysctl_int("kern.memorystatus_vm_pressure_level", 1)


def free_gb():
    # AVAILABLE RAM = free + inactive + speculative + purgeable, via vm_stat (host_statistics).
    # NOT free pages alone: vm.page_inactive_count is an unknown sysctl OID on some builds (25F80),
    # and free pages dip hard the instant a legit `ipsw` extract grabs memory the kernel would reclaim
    # from inactive — the old free+spec calc then tripped MIN_FREE and SIGKILLed the extract in seconds.
    # The kernel's own pressure level (lvl>=4) remains the authoritative critical trigger below.
    try:
        out = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=5).stdout
        ps = PAGESIZE
        tot = 0
        got = False
        for ln in out.splitlines():
            if "page size of" in ln:
                for tok in ln.split():
                    if tok.isdigit():
                        ps = int(tok)
                continue
            if ":" not in ln:
                continue
            k, v = ln.split(":", 1)
            v = v.strip().rstrip(".")
            if v.isdigit() and k.strip() in ("Pages free", "Pages inactive", "Pages speculative", "Pages purgeable"):
                tot += int(v)
                got = True
        if got:
            return tot * ps / (1024.0 ** 3)
    except Exception:
        pass
    pages = sysctl_int("vm.page_free_count", 0) + sysctl_int("vm.page_speculative_count", 0)
    return pages * PAGESIZE / (1024.0 ** 3)


def ipsw_procs():
    # (rss_kb, pid, comm) for TARGET procs, largest RSS first.
    try:
        out = subprocess.run(["ps", "-axo", "pid,rss,comm"], capture_output=True,
                             text=True, timeout=10).stdout
    except Exception:
        return []
    procs = []
    for line in out.splitlines()[1:]:
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        pid_s, rss_s, comm = parts
        if TARGET not in comm or any(p in comm for p in PROTECT):
            continue
        try:
            procs.append((int(rss_s), int(pid_s), comm))
        except ValueError:
            continue
    procs.sort(reverse=True)
    return procs


def kill_largest_ipsw(reason):
    procs = ipsw_procs()
    if not procs:
        log("PRESSURE (%s) but no ipsw to kill — userspace may be starved; "
            "relying on Layer 1 cap" % reason)
        return None
    rss_kb, pid, comm = procs[0]
    try:
        os.kill(pid, signal.SIGKILL)
        log("KILL ipsw pid=%d rss=%.1fGB comm=%s reason=%s (remaining ipsw=%d)" % (
            pid, rss_kb / (1024.0 ** 2), comm, reason, len(procs) - 1))
        return pid
    except Exception as e:
        log("kill pid=%d failed: %s" % (pid, e))
        return None


def main():
    global PAGESIZE
    PAGESIZE = sysctl_int("hw.pagesize", PAGESIZE) or PAGESIZE
    log("mem-watchdog started (interval=%ds warn_streak=%d min_free=%.1fGB pagesize=%d)" % (
        INTERVAL, WARN_STREAK, MIN_FREE_GB, PAGESIZE))
    warn_streak = 0
    while True:
        try:
            lvl = pressure_level()
            fg = free_gb()
            critical = (lvl >= 4) or (fg < MIN_FREE_GB)
            if lvl >= 2 and not critical:
                warn_streak += 1
                log("warn %d/%d level=%d free=%.1fGB" % (warn_streak, WARN_STREAK, lvl, fg))
                if warn_streak >= WARN_STREAK:
                    critical = True
            else:
                warn_streak = 0
            if critical:
                kill_largest_ipsw("level=%d free=%.1fGB" % (lvl, fg))
                time.sleep(INTERVAL)   # let the kernel reclaim, then re-evaluate
                continue
        except Exception as e:
            log("loop error: %s" % e)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
