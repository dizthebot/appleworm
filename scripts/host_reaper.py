#!/usr/bin/env python3
# APPLEWORM host-reaper. INDEPENDENT root LaunchDaemon (com.appleworm.host-reaper), separate from the hunt
# daemon, so it protects the box even when the runner is wedged on a long cycle and cannot run its
# own in-loop reapScratch(). Closes two gaps the existing watchdogs miss:
#
#   1. ORPHAN TREES. A cycle SIGKILL kills the `claude` parent; its descendants (fuzz harnesses,
#      `appleworm-mem verify-gate` runs, `until ... sleep` waiters, and `sudo fs_usage` syscall traces)
#      reparent to launchd (ppid==1) and keep burning CPU/IO for hours. wedge_watchdog only fires on
#      a WindowServer/PerfPowerServices peg, mem_watchdog only kills `ipsw` — neither sees this class.
#      Observed 2026-06-07: a `sudo fs_usage -w -f pathname` ran 1h49m system-wide and an
#      `until ls *arm64e*; sleep 15` loop ran 1d8h, slowing every live cycle into the 20-min cap and
#      cascading timeouts. Runs as ROOT because the runaway fs_usage was root-owned (a user agent
#      gets EPERM). hunt-orchestrator.mjs now also process-group-kills its cycle, but sudo/setsid children
#      escape the group, so this backstop is still required.
#
#   2. DISK. The runner's reapScratch() is file-level + size-triggered and only runs while the loop
#      iterates. It never GCs whole stale work/<dir> trees or old .prev logs, and stops entirely if
#      the runner hangs. This reaper age-GCs work/ + logs every tick and hard-reaps oldest work dirs
#      if free disk falls below FLOOR (set below the runner's CRIT so the runner reacts first).
#
#   3. HOST DISK CENSUS (bottom of file): typed sizes + autonomous reclaim of APPLEWORM-owned waste outside the variant
#      caches (build caches, orphan installers, Tart stubs/unleased guests, logs); `--census [--dry-run]` runs one pass.
#
# Only ever kills parentless (ppid==1) processes matching the appleworm orphan signature, never the live
# node runner / claude cycles (ppid != 1) / the watchdogs / itself. 2026-06-07.
import calendar, ctypes, fcntl, glob, json, os, pwd, re, sys, time, signal, shutil, struct, subprocess, threading

ROOT          = os.environ.get("APPLEWORM_ROOT") or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OWNER_HOME    = os.environ.get("APPLEWORM_OWNER_HOME") or os.path.dirname(os.path.abspath(ROOT))
WORK          = os.path.join(ROOT, "work")
LOGDIR        = os.path.join(ROOT, "logs")
LOG           = os.path.join(LOGDIR, "host-reaper.log")
# Runtime config (renamed from config/m2.yaml in the open-source prep). The ONE definition of its path:
# tart-victim-demand-builder.py reads its launch disk floors through RUNTIME_CFG, so the reaper's reclaim
# floor and the builder's admission floor cannot come from different files again.
RUNTIME_CFG   = os.environ.get("APPLEWORM_RUNTIME_CONFIG", "").strip() or os.path.join(ROOT, "config", "runtime.yaml")
CFG           = RUNTIME_CFG
LAB_RESOURCES_CONFIG = os.environ.get("APPLEWORM_LAB_RESOURCES_CONFIG", "").strip()
VARIANT_TARGETS = os.path.join(ROOT, "data", "intel", "macos_variant_targets.json")
VARIANT_TARGET_FILES = (
    os.path.join(ROOT, "data", "intel", "macos_variant_targets.json"),
    os.path.join(ROOT, "data", "intel", "ios_variant_targets.json"),
    os.path.join(ROOT, "data", "intel", "ipados_variant_targets.json"),
)
VARIANT_COMPLETE_MARKER = os.environ.get(
    "APPLEWORM_VARIANT_COMPLETE_MARKER",
    os.path.join(WORK, ".variant-hunted-complete"),
)
VARIANT_MANAGED_WORK_DIRS = {
    "variant-kernel",
    "variant-kernel-ios",
    "variant-kernel-ipados",
    "variant-diff",
    "variant-diff-ios",
    "variant-diff-ipados",
}

INTERVAL      = int(os.environ.get("APPLEWORM_REAP_INTERVAL", "120"))   # seconds between ticks
ORPHAN_AGE_S  = int(os.environ.get("APPLEWORM_ORPHAN_AGE_S", "600"))    # only reap orphans older than this
# Cost gate for the derived owner-tree orphan rule below: a parentless owner-tree binary is only
# reaped once it has actually burned this much CPU, so a young/idle orphan is never touched.
ORPHAN_CPU_S  = float(os.environ.get("APPLEWORM_ORPHAN_CPU_S", "1800"))  # accumulated CPU seconds
WORK_AGE_H    = float(os.environ.get("APPLEWORM_WORK_AGE_H", "48"))     # age-GC work/<dir> older than this
PREV_AGE_D    = float(os.environ.get("APPLEWORM_PREV_AGE_D", "7"))      # delete logs/*.prev older than this
DISK_FLOOR_GB = float(os.environ.get("APPLEWORM_REAP_FLOOR_GB", "8"))   # below this: hard-reap oldest work dirs
VARIANT_ASSET_GRACE_D = float(os.environ.get("APPLEWORM_VARIANT_ASSET_GRACE_D", "14"))  # grace days before a completed variant asset may be reclaimed
_VARIANT_RECLAIM_FLOOR_OVERRIDE = os.environ.get("APPLEWORM_VARIANT_RECLAIM_FLOOR_GB", "").strip()
VARIANT_RECLAIM_FLOOR_GB = float(_VARIANT_RECLAIM_FLOOR_OVERRIDE or "20")  # reclaim variant assets only below this free-GB
KEEP_WORK     = int(os.environ.get("APPLEWORM_KEEP_WORK", "30"))        # never drop the N most-recent work dirs
HUNTLOG        = os.path.join(ROOT, "hunt.log")                    # launchd StandardOut/Err sink (unbounded)
HUNTLOG_TAIL   = os.environ.get("APPLEWORM_HUNTLOG_TAIL", os.path.join(LOGDIR, "hunt.log.tail"))
HUNTLOG_CAP_MB = int(os.environ.get("APPLEWORM_HUNTLOG_CAP_MB", "512")) # truncate-in-place above this (keeps launchd fd)
CLAUDE_DEBUG_DIR = os.environ.get("APPLEWORM_CLAUDE_DEBUG_DIR", os.path.join(ROOT, "logs", "claude-debug"))
CLAUDE_LEGACY_DEBUG_DIR = os.path.join(OWNER_HOME, ".claude", "debug")
CLAUDE_DEBUG_DIRS = tuple(dict.fromkeys(
    [p for p in os.environ.get("APPLEWORM_CLAUDE_DEBUG_DIRS", "").split(":") if p]
    or [CLAUDE_DEBUG_DIR, CLAUDE_LEGACY_DEBUG_DIR]
))
CLAUDE_DEBUG_AGE_D = float(os.environ.get("APPLEWORM_CLAUDE_DEBUG_AGE_D", "2"))
CLAUDE_DEBUG_KEEP = int(os.environ.get("APPLEWORM_CLAUDE_DEBUG_KEEP", "200"))
CLAUDE_DEBUG_CAP_MB = int(os.environ.get("APPLEWORM_CLAUDE_DEBUG_CAP_MB", "128"))
CORE_DIR = os.environ.get("APPLEWORM_CORE_DIR", "/cores")
CORE_AGE_D = float(os.environ.get("APPLEWORM_CORE_AGE_D", "1")) # old crash dumps are disposable
# `ipsw extract --remote` killed mid-run (cycle deadline, OOM) leaves GB-scale ipsw_extract_* scratch in
# the owner's TMPDIR that no consumer ever reads again (7 dirs / ~26GB on 2026-12-13). Reap once stale.
IPSW_TEMP_AGE_H = float(os.environ.get("APPLEWORM_IPSW_TEMP_AGE_H", "6"))
IPSW_TEMP_ROOT_GLOBS = tuple(p.strip() for p in os.environ.get("APPLEWORM_IPSW_TEMP_ROOT_GLOBS", "/private/var/folders/*/*/T").split(":") if p.strip())
IPSW_TEMP_PREFIX = "ipsw_extract_"
_HEAVY_CACHE_FLOOR_OVERRIDE = os.environ.get("APPLEWORM_HEAVY_CACHE_FLOOR_GB", "").strip()
_HEAVY_CACHE_TARGET_OVERRIDE = os.environ.get("APPLEWORM_HEAVY_CACHE_TARGET_GB", "").strip()
HEAVY_CACHE_FLOOR_GB = float(_HEAVY_CACHE_FLOOR_OVERRIDE or "25")
HEAVY_CACHE_TARGET_GB = float(_HEAVY_CACHE_TARGET_OVERRIDE or "40")
HEAVY_CACHE_AGE_D = float(os.environ.get("APPLEWORM_HEAVY_CACHE_AGE_D", "7"))
HEAVY_CACHE_MIN_GB = float(os.environ.get("APPLEWORM_HEAVY_CACHE_MIN_GB", "0.5"))
HEAVY_CACHE_ROOTS = tuple(p.strip() for p in os.environ.get("APPLEWORM_HEAVY_CACHE_ROOTS", "").split(":") if p.strip())
PROTECTED_TART_BASES = tuple(p.strip() for p in os.environ.get("APPLEWORM_PROTECTED_TART_BASES", "").split(":") if p.strip())
SLACK_THROTTLE_S = float(os.environ.get("APPLEWORM_REAP_SLACK_THROTTLE_S", "1800"))
LAST_SLACK = {}
LAST_VARIANT_PRESSURE_SUMMARY = ""

SELF_PID = os.getpid()


def _owner_uid():
    # Derived, never hardcoded: the uid that owns the APPLEWORM tree is the uid whose leaked children
    # this reaper is responsible for.
    for path in (ROOT, OWNER_HOME):
        try:
            return os.stat(path).st_uid
        except Exception:
            continue
    return -1


OWNER_UID = int(os.environ.get("APPLEWORM_OWNER_UID") or _owner_uid())

# An orphan (ppid==1) is reapable only if its command line matches one of these AND none of the
# protect terms. Kept deliberately tight to avoid ever touching a live process.
ORPHAN_HIT = (
    "shell-snapshots/snapshot-zsh",      # claude tool shells
    "appleworm/work",            # anything spawned inside the scratch tree
    "appleworm/bin/appleworm-mem",    # verify-gate harness runs
    "appleworm-mem verify-gate",
    "fs_usage",                          # claude-spawned syscall traces (incl. `sudo fs_usage`)
    "/usr/sbin/dtrace",
    "ipsw dyld",                         # claude-spawned full-cache disassembly can survive cycle SIGKILL
    "ipsw dsc",                          # `ipsw dsc disass` orphans pin GBs of RSS/load for days
    # 2026-10-27: parentless `grep -r <term> .` (cwd=runtime tree) survived a cycle kill at
    # 65-79% CPU each for hours and pushed 12-core load to ~35, starving the SIP-on Packer
    # boot command (95 min silent on the Setup Assistant language screen). The older absolute
    # path form was caught by "appleworm/work"; the cwd-relative `.` form was not.
    # 2026-10-27: parentless `grep -r <term> .` (cwd=runtime tree) survived a cycle kill at
    # 65-79% CPU each for hours and pushed 12-core load to ~35, starving the SIP-on Packer
    # boot command (95 min silent on the Setup Assistant language screen). The absolute-path
    # form was caught by "appleworm/work"; the cwd-relative `.` / `-rn` form was not.
    "grep -r",                           # banned unbounded recursive grep, any flag bundle (covers -r/-rn/-Rn)
    "grep -R",                           # same class, capital-R flag
    "log stream",                        # lead log-oracles: same observer class as fs_usage/dtrace.
    "log show",                          # Observed 2026-08-27: an orphaned sharingd/AirDrop
                                         # `log stream` ran 20h46m and pinned diagnosticd at 95% CPU.
)
ORPHAN_PROTECT = (
    "host_reaper", "watchdog", "run-autonomous", "hunt-orchestrator.mjs", "hunt-claude.mjs",
    "mem_watchdog", "wedge_watchdog", "improver", "tart-base-refresh",
)


def log(m):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + m
    try:
        os.makedirs(LOGDIR, exist_ok=True)
        with open(LOG, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass
    print(line, flush=True)


def webhook():
    try:
        with open(CFG) as f:
            for ln in f:
                if "slack_webhook" in ln:
                    m = re.search(r'"(https[^"]+)"', ln)
                    return m.group(1) if m else ""
    except Exception:
        pass
    return ""


def slack(text):
    url = webhook()
    if not url:
        return
    try:
        subprocess.run(
            ["curl", "-sS", "-m", "15", "-X", "POST", "-H", "content-type: application/json",
             "--data-binary", "@-", url],
            input=('{"text":%s}' % _json(text)).encode(), timeout=20)
    except Exception:
        pass


def _json(s):
    # minimal JSON string escape (no json import needed for one field)
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _yaml_scalar(s):
    s = s.strip()
    if (len(s) >= 2) and ((s[0] == s[-1] == '"') or (s[0] == s[-1] == "'")):
        return s[1:-1]
    return s


def _yaml_list(path, section, key):
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise RuntimeError("read lab resources %s: %s" % (path, e))

    section_indent = None
    key_indent = None
    values = []
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if section_indent is None:
            if indent == 0 and stripped == section + ":":
                section_indent = indent
            continue
        if indent <= section_indent and not stripped.startswith("- "):
            break
        if key_indent is None:
            if indent > section_indent and stripped == key + ":":
                key_indent = indent
            continue
        if indent <= key_indent and not stripped.startswith("- "):
            break
        if stripped.startswith("- "):
            val = _yaml_scalar(stripped[2:].strip())
            if val:
                values.append(val)
    return values


def _yaml_value(path, section, key):
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    section_indent = None
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if section_indent is None:
            if indent == 0 and stripped == section + ":":
                section_indent = indent
            continue
        if indent <= section_indent:
            break
        prefix = key + ":"
        if stripped.startswith(prefix):
            return _yaml_scalar(stripped[len(prefix):].strip())
    return None


def lab_resources_config():
    path = os.environ.get("APPLEWORM_LAB_RESOURCES_CONFIG", "").strip() or LAB_RESOURCES_CONFIG
    if not path:
        raise RuntimeError("APPLEWORM_LAB_RESOURCES_CONFIG required; no default lab inventory")
    return os.path.abspath(os.path.expanduser(path))


def load_protected_tart_bases(path):
    mem = os.environ.get("APPLEWORM_MEM_BIN", "").strip() or os.path.join(ROOT, "bin", "appleworm-mem")
    if os.path.exists(mem) and os.access(mem, os.X_OK):
        try:
            out = subprocess.run(
                [mem, "lab-resources", "-config", path, "-protected-tart-bases"],
                cwd=ROOT, capture_output=True, text=True, timeout=20,
            )
            if out.returncode == 0:
                bases = tuple(p.strip() for p in out.stdout.split() if p.strip())
                if bases:
                    return bases
        except Exception:
            pass
    protected = tuple(p.strip() for p in _yaml_list(path, "tart", "protected_bases") if p.strip())
    if protected:
        return protected
    raise RuntimeError(
        "tart.protected_bases unresolved in %s; build appleworm-mem so dynamic managed_sip_bases can resolve" % path
    )


def load_host_reaper_config():
    path = lab_resources_config()
    roots = _yaml_list(path, "host_reaper", "reclaim_roots")
    if not roots:
        raise RuntimeError("host_reaper.reclaim_roots required in %s" % path)
    roots = tuple(os.path.expandvars(os.path.expanduser(p)) for p in roots)
    protected = load_protected_tart_bases(path)
    return roots, protected


def configure_host_reaper():
    global HEAVY_CACHE_FLOOR_GB, HEAVY_CACHE_TARGET_GB, HEAVY_CACHE_ROOTS, PROTECTED_TART_BASES, VARIANT_RECLAIM_FLOOR_GB
    if not _HEAVY_CACHE_FLOOR_OVERRIDE:
        configured_floor = _yaml_value(CFG, "resources", "min_free_gb_soft")
        try:
            configured_floor = float(configured_floor)
        except (TypeError, ValueError):
            configured_floor = 0
        if configured_floor > 0:
            HEAVY_CACHE_FLOOR_GB = configured_floor
            if not _VARIANT_RECLAIM_FLOOR_OVERRIDE:
                VARIANT_RECLAIM_FLOOR_GB = max(VARIANT_RECLAIM_FLOOR_GB, configured_floor)
    HEAVY_CACHE_TARGET_GB = max(HEAVY_CACHE_TARGET_GB, HEAVY_CACHE_FLOOR_GB)
    if HEAVY_CACHE_ROOTS and PROTECTED_TART_BASES:
        return
    roots, protected = load_host_reaper_config()
    if not HEAVY_CACHE_ROOTS:
        HEAVY_CACHE_ROOTS = roots
    if not PROTECTED_TART_BASES:
        PROTECTED_TART_BASES = protected


def slack_throttled(key, text, interval=SLACK_THROTTLE_S):
    now = time.time()
    last = LAST_SLACK.get(key, 0)
    if now - last < interval:
        return
    LAST_SLACK[key] = now
    slack(text)


def etime_s(et):
    # ps etime: [[dd-]hh:]mm:ss
    et = et.strip()
    days = 0
    if "-" in et:
        d, et = et.split("-", 1)
        days = int(d)
    parts = [int(x) for x in et.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    h, m, s = parts[-3], parts[-2], parts[-1]
    return days * 86400 + h * 3600 + m * 60 + s


def cputime_s(ct):
    # ps time: [[dd-]hh:]mm:ss[.ss]
    ct = ct.strip()
    days = 0
    if "-" in ct:
        d, ct = ct.split("-", 1)
        days = int(d)
    parts = ct.split(":")
    try:
        vals = [float(x) for x in parts]
    except Exception:
        return 0.0
    while len(vals) < 3:
        vals.insert(0, 0.0)
    h, m, sec = vals[-3], vals[-2], vals[-1]
    return days * 86400 + h * 3600 + m * 60 + sec


def ps_all():
    # returns list of (pid, ppid, etime_s, command, uid, cpu_s)
    try:
        out = subprocess.run(["ps", "-Ao", "pid=,ppid=,etime=,uid=,time=,command="],
                             capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return []
    rows = []
    for ln in out.splitlines():
        p = ln.split(None, 5)
        if len(p) < 6:
            continue
        try:
            rows.append((int(p[0]), int(p[1]), etime_s(p[2]), p[5], int(p[3]), cputime_s(p[4])))
        except Exception:
            continue
    return rows


def descendants(pid, rows):
    kids = {}
    for row in rows:
        kids.setdefault(row[1], []).append(row[0])
    seen, stack = set(), list(kids.get(pid, []))
    while stack:
        x = stack.pop()
        if x in seen:
            continue
        seen.add(x)
        stack.extend(kids.get(x, []))
    return seen


def owner_tree_exec(cmd):
    """True when argv[0] is an absolute path inside the APPLEWORM owner's home tree.

    Structural discriminator, not a target list: a binary under the owner's home is something this
    box built or staged for hunting (harnesses, fuzzer engines, staged tools). System, Apple, and
    package-manager binaries live outside that tree and are never matched, so no OS daemon, GUI
    app, or Homebrew service can be selected by this rule.
    """
    if not OWNER_HOME:
        return False
    exe = cmd.split(None, 1)[0] if cmd else ""
    if not exe.startswith("/"):
        return False           # argv[0] without a path (e.g. "node ...") is never owner-tree proof
    return os.path.realpath(exe).startswith(os.path.realpath(OWNER_HOME) + os.sep)


def appleworm_scratch_reference(cmd):
    """True when a parentless command references APPLEWORM-owned scratch paths."""
    if re.search(r"(^|[\s=:'\"(])(\./)?work/(leads|runs|verify-vm-evidence|tmp)(/|\s|$)", cmd or ""):
        return True
    if re.search(r"(^|\s)(/private)?/tmp/appleworm-[^/\s]+(/|\s|$)", cmd or ""):
        return True
    return False


def orphan_reason(row):
    """Return why this row is a reapable orphan, or "" when it must be left alone.

    Two independent admissions:
      signature  - the historical command-signature class (fs_usage/dtrace/log stream/ipsw/...).
      owner-cost - DERIVED: a parentless owner-tree binary that has already burned real CPU.
                   Added 2026-08-27 after nine parentless `fuzzilli-m2/jsc` REPRL children
                   (9h-30h old, 500-1580 CPU-minutes each) plus an orphaned `log stream` held
                   ~5 of 12 cores for a day. The signature allowlist could not see them because
                   it can only match orphan classes someone already wrote down; the cost rule
                   needs no name and therefore covers future leaked harnesses too.
    """
    pid, ppid, age, cmd = row[0], row[1], row[2], row[3]
    uid = row[4] if len(row) > 4 else None
    cpu = row[5] if len(row) > 5 else 0.0
    if ppid != 1 or pid == SELF_PID or age < ORPHAN_AGE_S:
        return ""
    if any(x in cmd for x in ORPHAN_PROTECT):
        return ""
    if protected_long_running_appleworm_command(cmd):
        return ""
    if any(h in cmd for h in ORPHAN_HIT) or appleworm_scratch_reference(cmd):
        return "signature"
    if uid is not None and OWNER_UID >= 0 and uid == OWNER_UID \
            and cpu >= ORPHAN_CPU_S and owner_tree_exec(cmd):
        return "owner-cost"
    return ""


def protected_long_running_appleworm_command(cmd):
    """Return True for APPLEWORM control-plane jobs that own their own bounded runtime.

    The generic ``appleworm/bin/appleworm-mem`` orphan signature is intentionally broad:
    it catches leaked verify-gate/observer children. It also caught parentless
    ``appleworm-mem yield-plan execute`` CVE variant jobs after their launch wrapper reparented,
    killing the exact deterministic patch-diff work that should emit high-value leads. The
    executor already carries the yield lease/deadline contract, so host-reaper must leave it
    to its own controller instead of treating it as stray scratch.
    """
    text = cmd or ""
    return re.search(r"\bappleworm-mem\s+yield-plan\s+execute\b", text) is not None


def reap_orphans(rows):
    targets = set()
    for row in rows:
        reason = orphan_reason(row)
        if not reason:
            continue
        pid = row[0]
        cpu = row[5] if len(row) > 5 else 0.0
        log("orphan reap pid=%d reason=%s cpu=%.0fs age=%ds cmd=%s"
            % (pid, reason, cpu, row[2], row[3][:120]))
        targets.add(pid)
        targets |= descendants(pid, rows)   # take the whole subtree (sudo -> fs_usage leaf)
    if not targets:
        return 0
    killed = 0
    for pid in sorted(targets):
        if pid == SELF_PID:
            continue
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
        except ProcessLookupError:
            pass
        except Exception as e:
            log("orphan kill pid=%d failed: %s" % (pid, e))
    return killed


def disk_free_gb():
    try:
        out = subprocess.run(["df", "-g", "/System/Volumes/Data"],
                             capture_output=True, text=True, timeout=10).stdout
        return float(out.splitlines()[1].split()[3])
    except Exception:
        return 999.0


_PRESSURE_CACHE = {"t": 0.0, "free": None}


def _pressure_free_gb(ttl=15.0):
    # Cached free-GB for the per-dir variant-pressure gate so scanning hundreds of
    # work dirs in one tick does not run df hundreds of times. The tick's own reclaim
    # loops keep calling disk_free_gb() directly for fresh post-delete readings.
    now = time.time()
    if _PRESSURE_CACHE["free"] is None or (now - _PRESSURE_CACHE["t"]) > ttl:
        _PRESSURE_CACHE["free"] = disk_free_gb()
        _PRESSURE_CACHE["t"] = now
    return _PRESSURE_CACHE["free"]


def variant_hunted_complete():
    try:
        marker_mtime = os.path.getmtime(VARIANT_COMPLETE_MARKER)
    except OSError:
        return False
    try:
        targets_mtime = os.path.getmtime(VARIANT_TARGETS)
    except OSError:
        targets_mtime = 0
    return marker_mtime >= targets_mtime


IN_FLIGHT_DOWNLOAD_SUFFIXES = (".partial",)


def variant_target_ipsw_suffixes():
    names = set()
    for targets in VARIANT_TARGET_FILES:
        try:
            with open(targets) as f:
                rows = json.load(f)
        except Exception:
            continue
        for row in rows:
            version = str(row.get("version", "")).strip()
            build = str(row.get("build", "")).strip()
            if version and build:
                names.add("_%s_%s_Restore.ipsw" % (version, build))
    return names


def variant_managed(path):
    path = os.path.abspath(os.path.expanduser(path))
    try:
        rel = os.path.relpath(path, WORK)
    except ValueError:
        return False
    first = rel.split(os.sep, 1)[0] if rel and not rel.startswith("..") else ""
    return first in VARIANT_MANAGED_WORK_DIRS


def variant_asset_reclaimable(path, free_gb, now):
    # A managed variant asset may be autonomously reclaimed only when ALL hold:
    #   1. it is a managed variant dir,
    #   2. it is NOT a current-target IPSW/build input,
    #   3. the diff campaign for the current target set is complete,
    #   4. disk is under pressure (free below the reclaim floor), and
    #   5. the asset is older than the grace window.
    # Any one false keeps it protected, so the active variant queue and fresh diff
    # output are never reaped -- only superseded, months-old staging is.
    if not variant_managed(path):
        return False
    base = os.path.basename(path)
    if any(base.endswith(suffix) for suffix in variant_target_ipsw_suffixes()):
        return False
    if not variant_hunted_complete():
        return False
    if free_gb >= VARIANT_RECLAIM_FLOOR_GB:
        return False
    try:
        age_days = (now - os.path.getmtime(path)) / 86400.0
    except OSError:
        return False
    return age_days >= VARIANT_ASSET_GRACE_D


def variant_asset_protected(path):
    # Managed variant asset directories hold staged IPSW inputs / extracted
    # kernelcaches / diff artifacts the pipeline relies on, so they are protected
    # by default. They become reclaimable ONLY when the diff campaign is complete,
    # the asset is a superseded non-current target past the grace window, and disk
    # is under pressure (see variant_asset_reclaimable) -- otherwise the box fills
    # with months-old staging the reaper could never clear.
    path = os.path.abspath(os.path.expanduser(path))
    base = os.path.basename(path)
    # The stagers (scripts/variant-stage.sh, scripts/tart-restore-stage.sh) download a target
    # restore image to <name>.partial and rename it on success. Matching only the final name left
    # the in-flight download unprotected, so heavy-cache GC reaped the whole ~/ipsw-macos/<version>
    # dir at age 0.0d mid-download (80 removals, every demanded build re-downloaded and never
    # staged). An in-flight download of a current target is the same asset as its final name.
    for marker in IN_FLIGHT_DOWNLOAD_SUFFIXES:
        if base.endswith(marker):
            base = base[: -len(marker)]
            break
    if any(base.endswith(suffix) for suffix in variant_target_ipsw_suffixes()):
        return True
    # PCC VRE asset cache is staged by an out-of-cycle producer and consumed by
    # the PCC darwin-init cryptex provisioning lane; do not age-reap it.
    try:
        rel = os.path.relpath(path, WORK)
    except ValueError:
        rel = ""
    first = rel.split(os.sep, 1)[0] if rel and not rel.startswith("..") else ""
    if first == "pcc-vre-assets":
        return True
    if not variant_managed(path):
        return False
    return not variant_asset_reclaimable(path, _pressure_free_gb(), time.time())


# Evidence-bearing work roots: ledger rows (outcomes/feedback/false_positives) reference files under them, so the
# whole-dir age/floor GC must never rmtree them (their mtime only moves when a direct child is added, so a quiet
# work/leads looked "stale" and lost every lead's evidence/ and manifest). Per-run tmp reclaim has its own tier.
EVIDENCE_WORK_ROOTS = frozenset({"leads", "verify-vm-evidence"})


def work_dirs_by_mtime():
    # oldest first
    try:
        ents = [(e.path, e.stat().st_mtime) for e in os.scandir(WORK)
                if e.is_dir() and e.name != ".reclaim" and e.name not in EVIDENCE_WORK_ROOTS
                and not variant_asset_protected(e.path)]   # the quarantine has its own TTL purge
    except FileNotFoundError:
        return []
    ents.sort(key=lambda t: t[1])
    return ents


def rmtree(path):
    try:
        shutil.rmtree(path, ignore_errors=True)
        return True
    except Exception:
        return False


def remove_path(path):
    if full_installer_app_root(path) and full_installer_app_in_use(path):
        log("disk heavy-cache-GC: skip active full-installer app %s" % path)
        return False
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            os.remove(path)
        return True
    except FileNotFoundError:
        return False
    except Exception as e:
        log("remove failed %s: %s" % (path, e))
        return False


def path_size(path, size_of=os.path.getsize):
    try:
        if os.path.isfile(path):
            return size_of(path)
    except OSError:
        return 0
    total = 0
    for base, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
        for name in files:
            p = os.path.join(base, name)
            try:
                if not os.path.islink(p):
                    total += size_of(p)
            except OSError:
                pass
    return total


def full_installer_app_root(path):
    path = os.path.abspath(os.path.expanduser(path))
    home = os.path.abspath(OWNER_HOME)
    for parent in ("/Applications", os.path.join(home, "Applications")):
        parent = os.path.abspath(parent)
        try:
            rel = os.path.relpath(path, parent)
        except ValueError:
            continue
        if rel == "." or rel.startswith(".." + os.sep) or rel == "..":
            continue
        first = rel.split(os.sep, 1)[0]
        if first.startswith("Install macOS") and first.endswith(".app"):
            return os.path.join(parent, first)
    return ""


def full_installer_app_in_use(path):
    root = full_installer_app_root(path)
    if not root:
        return False
    lsof = "/usr/sbin/lsof"
    if not os.path.exists(lsof):
        return False
    try:
        out = subprocess.run(
            [lsof, "-nP", "+D", root],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return True
    return out.returncode == 0 and len(out.stdout.splitlines()) > 1


def safe_heavy_cache_root(path):
    path = os.path.abspath(os.path.expanduser(path))
    if variant_asset_protected(path):
        return False
    if full_installer_app_root(path):
        return True
    home = os.path.abspath(OWNER_HOME)
    protected = {"/", home, os.path.abspath(ROOT), os.path.dirname(os.path.abspath(ROOT))}
    if path in protected:
        return False
    if path.startswith(os.path.abspath(ROOT) + os.sep):
        return False
    parts = set(path.split(os.sep))
    if any(base in parts for base in PROTECTED_TART_BASES):
        return False
    return path.startswith(home + os.sep)


def heavy_cache_units(path):
    path = os.path.abspath(path)
    if not safe_heavy_cache_root(path):
        return False, []
    if not os.path.isdir(path) or os.path.islink(path):
        return True, [path]
    try:
        entries = list(os.scandir(path))
    except OSError:
        return False, []
    units = []
    whole_tree_safe = True
    for entry in entries:
        child_safe, child_units = heavy_cache_units(entry.path)
        whole_tree_safe = whole_tree_safe and child_safe
        units.extend(child_units)
    if whole_tree_safe:
        return True, [path]
    return False, units


def reap_cores(now, pressure):
    removed = 0
    removed_bytes = 0
    for path in glob.glob(os.path.join(CORE_DIR, "core.*")):
        try:
            st = os.stat(path)
        except OSError:
            continue
        age = now - st.st_mtime
        if not pressure and age < CORE_AGE_D * 86400:
            continue
        if remove_path(path):
            removed += 1
            removed_bytes += st.st_size
    if removed:
        log("disk core-GC: removed %d core dumps (%.1fGB)" % (removed, removed_bytes / (1024 ** 3)))
    return removed, removed_bytes


def path_held_open(path):
    """True when any process holds a file under path open. Fails closed: an lsof error counts as held."""
    try:
        r = subprocess.run(["lsof", "+D", path], capture_output=True, text=True, timeout=60)
    except Exception:
        return True
    if r.returncode not in (0, 1):
        return True
    return any(line.strip() for line in r.stdout.splitlines()[1:])


def tree_newest_mtime_and_size(path):
    newest, size = 0.0, 0
    for dirpath, _dirs, files in os.walk(path):
        try:
            newest = max(newest, os.lstat(dirpath).st_mtime)
        except OSError:
            pass
        for name in files:
            try:
                st = os.lstat(os.path.join(dirpath, name))
            except OSError:
                continue
            newest = max(newest, st.st_mtime)
            size += st.st_size
    return newest, size


def reap_ipsw_temp(now):
    removed = 0
    removed_bytes = 0
    for root_glob in IPSW_TEMP_ROOT_GLOBS:
        for root in glob.glob(root_glob):
            try:
                entries = list(os.scandir(root))
            except OSError:
                continue
            for e in entries:
                if not e.name.startswith(IPSW_TEMP_PREFIX):
                    continue
                try:
                    if not e.is_dir(follow_symlinks=False) or e.stat(follow_symlinks=False).st_uid != OWNER_UID:
                        continue
                except OSError:
                    continue
                newest, size = tree_newest_mtime_and_size(e.path)
                if now - newest < IPSW_TEMP_AGE_H * 3600:
                    continue
                if path_held_open(e.path):
                    continue
                if remove_path(e.path):
                    removed += 1
                    removed_bytes += size
    if removed:
        log("disk ipsw-temp-GC: removed %d stale ipsw extract dirs (%.1fGB)" % (removed, removed_bytes / (1024 ** 3)))
    return removed, removed_bytes


def heavy_cache_candidates(now, include_young=False):
    seen = set()
    out = []
    min_bytes = HEAVY_CACHE_MIN_GB * (1024 ** 3)
    for pat in HEAVY_CACHE_ROOTS:
        expanded = os.path.expandvars(os.path.expanduser(pat))
        matches = glob.glob(expanded) if glob.has_magic(expanded) else [expanded]
        basename_pattern = os.path.basename(expanded)
        split_wildcard_container = glob.has_magic(basename_pattern) and basename_pattern != "*"
        units = []
        for match in matches:
            roots = [match]
            if (
                split_wildcard_container
                and os.path.isdir(match)
                and not os.path.islink(match)
                and not full_installer_app_root(match)
            ):
                try:
                    roots = [entry.path for entry in os.scandir(match)]
                except OSError:
                    roots = []
            for root in roots:
                _, match_units = heavy_cache_units(root)
                units.extend(match_units)
        for path in units:
            path = os.path.abspath(path)
            if path in seen:
                continue
            seen.add(path)
            try:
                st = os.stat(path)
            except OSError:
                continue
            age = now - st.st_mtime
            if not include_young and age < HEAVY_CACHE_AGE_D * 86400:
                continue
            size = path_size(path)
            if size < min_bytes and not full_installer_app_root(path):
                continue
            out.append((size, st.st_mtime, path, age))
    out.sort(key=lambda t: (-t[0], t[1]))
    return out


def heavy_cache_candidate_diagnostics(now):
    stats = {
        "patterns": 0,
        "unmatched_patterns": 0,
        "matched_roots": 0,
        "empty_roots": 0,
        "unsafe_roots": 0,
        "units": 0,
        "stat_errors": 0,
        "too_small": 0,
        "too_young": 0,
        "stale_eligible": 0,
    }
    seen = set()
    min_bytes = HEAVY_CACHE_MIN_GB * (1024 ** 3)
    min_age = HEAVY_CACHE_AGE_D * 86400
    for pat in HEAVY_CACHE_ROOTS:
        stats["patterns"] += 1
        expanded = os.path.expandvars(os.path.expanduser(pat))
        matches = glob.glob(expanded) if glob.has_magic(expanded) else ([expanded] if os.path.exists(expanded) else [])
        if not matches:
            stats["unmatched_patterns"] += 1
            continue
        basename_pattern = os.path.basename(expanded)
        split_wildcard_container = glob.has_magic(basename_pattern) and basename_pattern != "*"
        for match in matches:
            roots = [match]
            if (
                split_wildcard_container
                and os.path.isdir(match)
                and not os.path.islink(match)
                and not full_installer_app_root(match)
            ):
                try:
                    roots = [entry.path for entry in os.scandir(match)]
                except OSError:
                    roots = []
            for root in roots:
                stats["matched_roots"] += 1
                safe, units = heavy_cache_units(root)
                if not safe:
                    stats["unsafe_roots"] += 1
                    continue
                if not units:
                    stats["empty_roots"] += 1
                for path in units:
                    path = os.path.abspath(path)
                    if path in seen:
                        continue
                    seen.add(path)
                    stats["units"] += 1
                    try:
                        st = os.stat(path)
                    except OSError:
                        stats["stat_errors"] += 1
                        continue
                    size = path_size(path)
                    if size < min_bytes and not full_installer_app_root(path):
                        stats["too_small"] += 1
                        continue
                    age = now - st.st_mtime
                    if age < min_age:
                        stats["too_young"] += 1
                        continue
                    stats["stale_eligible"] += 1
    return stats


def heavy_cache_candidate_diagnostic_text(now):
    stats = heavy_cache_candidate_diagnostics(now)
    return (
        "patterns=%d unmatched=%d matched_roots=%d empty_roots=%d unsafe_roots=%d "
        "units=%d stale=%d young=%d small=%d stat_errors=%d min=%.1fGB age=%.1fd"
        % (
            stats["patterns"],
            stats["unmatched_patterns"],
            stats["matched_roots"],
            stats["empty_roots"],
            stats["unsafe_roots"],
            stats["units"],
            stats["stale_eligible"],
            stats["too_young"],
            stats["too_small"],
            stats["stat_errors"],
            HEAVY_CACHE_MIN_GB,
            HEAVY_CACHE_AGE_D,
        )
    )


def reap_heavy_caches(now, target_gb):
    dropped = 0
    dropped_bytes = 0
    include_young = disk_free_gb() < HEAVY_CACHE_FLOOR_GB
    for size, _, path, age in heavy_cache_candidates(now, include_young=include_young):
        if disk_free_gb() >= target_gb:
            break
        if remove_path(path):
            dropped += 1
            dropped_bytes += size
            log("disk heavy-cache-GC: removed %s age=%.1fd size=%.1fGB" %
                (path, age / 86400.0, size / (1024 ** 3)))
    return dropped, dropped_bytes


def clip(s, n=900):
    if len(s) <= n:
        return s
    return s[: n - 3] + "..."


def reclaim_candidate_summary(now, limit=8):
    rows = []
    for size, _, path, age in heavy_cache_candidates(now, include_young=True)[:limit]:
        rows.append("%s size=%.1fGB age=%.1fd" % (path, size / (1024 ** 3), age / 86400.0))
    if rows:
        return "; ".join(rows)
    diagnostics = heavy_cache_candidate_diagnostic_text(now)
    if LAST_VARIANT_PRESSURE_SUMMARY:
        return clip("no stale configured-root candidates (eligible=0; %s); %s" % (diagnostics, LAST_VARIANT_PRESSURE_SUMMARY), 900)
    return "no configured-root candidates (eligible=0; %s)" % diagnostics


def heavy_cache_floor_waiting_on_variant_producers(now):
    return bool(LAST_VARIANT_PRESSURE_SUMMARY and not heavy_cache_candidates(now, include_young=True))


def variant_pressure_summary(out):
    rows = []
    for line in out.splitlines():
        if "protected current-demand raw IPSWs:" in line or "protected current-demand partial caches:" in line:
            rows.append(line.strip())
    return " | ".join(rows)


def record_disk_floor_feedback(before, after, dropped, now, floor_gb=None, floor_label="hard"):
    mem = os.path.join(ROOT, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        log("disk floor feedback skipped: %s missing" % mem)
        return False
    candidates = reclaim_candidate_summary(now)
    severity = "CRIT" if after < 5 else "WARN"
    floor = float(floor_gb if floor_gb is not None else DISK_FLOOR_GB)
    detail = (
        "disk free %.0fGB below %s floor %.0fGB after host-reaper dropped %d reclaim item(s); "
        "free after local reclaim %.0fGB; configured reclaim candidates: %s"
        % (before, floor_label, floor, dropped, after, candidates)
    )
    roots = ", ".join(HEAVY_CACHE_ROOTS)
    protected = ", ".join(PROTECTED_TART_BASES)
    args = [
        mem, "feedback", "issue",
        "-source", "host-reaper",
        "-severity", severity,
        "-label", "disk floor unresolved after local reclaim",
        "-detail", clip(detail, 1600),
        "-fingerprint", "host-reaper-disk-floor-unresolved",
        "-context", clip(
            "Host reaper exhausted stale work-dir GC while the M2 still lacked enough disk for two Tart VMs. "
            "This blocks autonomous verification, must not be learned as vulnerability signal, and must preserve "
            "configured Tart bases [%s] plus submissions/evidence." % protected,
            1200,
        ),
        "-reproduce", clip(
            "df -g /System/Volumes/Data; tail -n 200 logs/host-reaper.log; "
            "du -sg %s 2>/dev/null | sort -nr | head -20" % roots,
            1200,
        ),
        "-resolver", clip(
            "If the candidate summary names protected current-demand variant IPSWs/caches, repair or run "
            "variant-autostage so kernel/dyld staging completes and cache retention can release raw IPSWs. "
            "If it names stale explicit host_reaper.reclaim_roots artifacts, remove those only. Add another "
            "explicit safe root to config/lab-resources.yaml only when the artifact is APPLEWORM-managed and "
            "reconstructable. Never remove protected Tart bases [%s], data/learning, submissions, or "
            "evidence-bearing reports." % protected,
            1400,
        ),
        "-verify", "./bin/appleworm-mem doctor reports PASS disk free and df -g /System/Volumes/Data is above the floor; host-reaper no longer logs the same floor breach",
        "-evidence", "logs/host-reaper.log; config/lab-resources.yaml host_reaper.reclaim_roots; df -g /System/Volumes/Data",
    ]
    try:
        r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=20)
    except Exception as e:
        log("disk floor feedback failed: %s" % e)
        return False
    if r.returncode != 0:
        log("disk floor feedback failed: %s" % clip((r.stderr or r.stdout).strip(), 500))
        return False
    log("disk floor feedback routed: %s" % (r.stdout.strip() or "ok"))
    return True


def reap_variant_pressure_caches(floor_gb):
    global LAST_VARIANT_PRESSURE_SUMMARY
    script = os.path.join(ROOT, "scripts", "variant-cache-maintenance.py")
    if floor_gb <= 0 or disk_free_gb() >= floor_gb:
        return 0.0
    if not os.path.exists(script):
        log("variant pressure prune skipped: %s missing" % script)
        return 0.0
    before = disk_free_gb()
    floor_arg = ("%.3f" % floor_gb).rstrip("0").rstrip(".")
    cmd = [
        sys.executable,
        script,
        "--pressure-prune-gb",
        floor_arg,
        "--platforms",
        "macos,ios,ipados",
    ]
    try:
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=420)
    except Exception as e:
        log("variant pressure prune failed: %s" % e)
        return 0.0
    out = (r.stdout or r.stderr or "").strip()
    LAST_VARIANT_PRESSURE_SUMMARY = variant_pressure_summary(out)
    if out:
        log("variant pressure prune: %s" % clip(out.replace("\n", " | "), 1400))
    if r.returncode != 0:
        log("variant pressure prune failed rc=%d: %s" % (r.returncode, clip((r.stderr or r.stdout or "").strip(), 600)))
        return 0.0
    after = disk_free_gb()
    reclaimed = max(0.0, after - before)
    if reclaimed > 0:
        log("variant pressure prune raised free disk %.0fGB -> %.0fGB (floor %.0fGB)" % (before, after, floor_gb))
    return reclaimed


def reap_disk():
    now = time.time()
    removed_dirs = removed_prev = 0
    # 1. age-GC stale whole work dirs (well past the 1800s lead-lease TTL, so never an active dir)
    dirs = work_dirs_by_mtime()
    keep_cut = len(dirs) - KEEP_WORK
    for i, (path, mt) in enumerate(dirs):
        if i >= keep_cut:                      # always keep the N most-recent
            break
        if (now - mt) > WORK_AGE_H * 3600:
            if rmtree(path):
                removed_dirs += 1
    # 2. old rotated logs
    try:
        for e in os.scandir(LOGDIR):
            if e.name.endswith(".prev") and (now - e.stat().st_mtime) > PREV_AGE_D * 86400:
                try:
                    os.remove(e.path); removed_prev += 1
                except Exception:
                    pass
    except FileNotFoundError:
        pass
    if removed_dirs or removed_prev:
        log("disk age-GC: %d work dirs, %d .prev logs" % (removed_dirs, removed_prev))

    # 3. hard floor backstop (runner CRIT=10 reacts first; this catches a wedged runner)
    free = disk_free_gb()
    cores, _ = reap_cores(now, free < HEAVY_CACHE_FLOOR_GB)
    if cores:
        free = disk_free_gb()
    ipsw_tmp, _ = reap_ipsw_temp(now)
    if ipsw_tmp:
        free = disk_free_gb()
    if free < VARIANT_RECLAIM_FLOOR_GB:
        if reap_variant_pressure_caches(VARIANT_RECLAIM_FLOOR_GB) > 0:
            free = disk_free_gb()

    if free < HEAVY_CACHE_FLOOR_GB:
        before = free
        dropped, _ = reap_heavy_caches(now, max(HEAVY_CACHE_TARGET_GB, HEAVY_CACHE_FLOOR_GB))
        after = disk_free_gb()
        if dropped:
            slack(":floppy_disk: APPLEWORM host-reaper: disk %.0fGB < heavy-cache floor %.0fGB -> dropped %d cache roots -> %.0fGB free" %
                  (before, HEAVY_CACHE_FLOOR_GB, dropped, after))
        if after < HEAVY_CACHE_FLOOR_GB and after >= DISK_FLOOR_GB:
            if dropped == 0 and heavy_cache_floor_waiting_on_variant_producers(now):
                log(
                    "heavy-cache floor deferred: %.0fGB < %.0fGB but no reclaimable configured-root candidates; waiting on current-demand variant producers: %s"
                    % (after, HEAVY_CACHE_FLOOR_GB, clip(LAST_VARIANT_PRESSURE_SUMMARY, 700))
                )
            else:
                routed = record_disk_floor_feedback(before, after, dropped, now, HEAVY_CACHE_FLOOR_GB, "heavy-cache")
                slack_throttled(
                    "heavy-cache-floor-unresolved",
                    ":floppy_disk: APPLEWORM host-reaper: disk %.0fGB < heavy-cache floor %.0fGB -> dropped %d reclaim item(s) -> %.0fGB free; %s. Top reclaim candidates: %s"
                    % (
                        before,
                        HEAVY_CACHE_FLOOR_GB,
                        dropped,
                        after,
                        "feedback issue routed" if routed else "feedback issue route failed; inspect logs/host-reaper.log",
                        clip(reclaim_candidate_summary(now), 700),
                    ),
                )
        free = after
    if free < DISK_FLOOR_GB:
        before = free
        dropped = 0
        for path, mt in work_dirs_by_mtime():        # oldest first, ignore KEEP under emergency
            if disk_free_gb() >= DISK_FLOOR_GB:
                break
            if rmtree(path):
                dropped += 1
        after = disk_free_gb()
        log("disk FLOOR breach: %.0fGB free -> hard-reaped %d work dirs -> %.0fGB" % (before, dropped, after))
        if after < DISK_FLOOR_GB:
            routed = record_disk_floor_feedback(before, after, dropped, now, DISK_FLOOR_GB, "hard")
            slack_throttled(
                "disk-floor-unresolved",
                ":floppy_disk: APPLEWORM host-reaper: disk %.0fGB < floor %.0fGB -> dropped %d oldest work dirs -> %.0fGB free; %s. Top reclaim candidates: %s"
                % (
                    before,
                    DISK_FLOOR_GB,
                    dropped,
                    after,
                    "feedback issue routed" if routed else "feedback issue route failed; inspect logs/host-reaper.log",
                    clip(reclaim_candidate_summary(now), 700),
                ),
            )
        else:
            slack(":floppy_disk: APPLEWORM host-reaper: disk %.0fGB < floor %.0fGB -> dropped %d oldest work dirs -> %.0fGB free"
                  % (before, DISK_FLOOR_GB, dropped, after))
    return free


def cap_huntlog():
    # launchd appends the runner stdout+stderr to hunt.log forever with no rotation. Renaming would
    # break launchd's open fd (it keeps writing the renamed inode), so truncate IN PLACE: launchd opens
    # the sink O_APPEND, so after ftruncate(0) the next write lands at EOF=0 and the blocks are freed.
    legacy_tail = HUNTLOG + ".tail"
    if os.path.abspath(legacy_tail) != os.path.abspath(HUNTLOG_TAIL):
        try:
            os.unlink(legacy_tail)
        except FileNotFoundError:
            pass
        except Exception:
            pass
    try:
        sz = os.path.getsize(HUNTLOG)
    except OSError:
        return
    if sz <= HUNTLOG_CAP_MB * 1024 * 1024:
        return
    try:                                            # save a 2MB forensic tail before nuking
        with open(HUNTLOG, "rb") as f:
            f.seek(-2 * 1024 * 1024, os.SEEK_END)
            tail = f.read()
        os.makedirs(os.path.dirname(HUNTLOG_TAIL), exist_ok=True)
        with open(HUNTLOG_TAIL, "wb") as t:
            t.write(tail)
    except Exception:
        pass
    try:
        fd = os.open(HUNTLOG, os.O_WRONLY)          # truncate the LIVE inode; do not unlink/rename
        os.ftruncate(fd, 0)
        os.close(fd)
        log("hunt.log capped: %.0fMB -> 0 (tail -> %s)" % (sz / 1048576.0, HUNTLOG_TAIL))
    except Exception as e:
        log("hunt.log cap error: %s" % e)


def reap_claude_debug(now):
    removed_total = 0
    for debug_dir in CLAUDE_DEBUG_DIRS:
        try:
            entries = []
            with os.scandir(debug_dir) as it:
                for e in it:
                    try:
                        if not e.is_file(follow_symlinks=False):
                            continue
                        st = e.stat(follow_symlinks=False)
                        entries.append((e.path, st.st_mtime, st.st_size))
                    except OSError:
                        pass
        except FileNotFoundError:
            continue
        except Exception as e:
            log("claude debug scan error %s: %s" % (debug_dir, e))
            continue

        entries.sort(key=lambda row: row[1], reverse=True)
        total = sum(size for _, _, size in entries)
        cap = CLAUDE_DEBUG_CAP_MB * 1024 * 1024
        removed = 0
        for idx, (path, mt, size) in enumerate(entries):
            old = now - mt > CLAUDE_DEBUG_AGE_D * 86400
            over_keep = idx >= CLAUDE_DEBUG_KEEP
            over_cap = total > cap
            if not (old or over_keep or over_cap):
                continue
            if remove_path(path):
                removed += 1
                total = max(0, total - size)
        if removed:
            log("claude debug reap %s: removed %d file(s), remaining %.0fMB" % (debug_dir, removed, total / 1048576.0))
        removed_total += removed
    return removed_total


# ---------------------------------------------------------------------------------------------
# HOST DISK CENSUS + AUTONOMOUS WASTE RECLAIM (2026-10-17)
#
# Why: the M2 data volume hit 98% (26 GiB free vs the 50 GB staging floor) and variant staging deadlocked. The waste sat
# OUTSIDE the variant caches this reaper manages (23 GB Go build cache, a 15 GB `Install macOS ... .app.bak` the stager
# glob cannot see, Tart stubs, an unleased CVE-victim guest, rotated logs, 83 GB in ~/.Trash) and nothing surfaced it.
# This block sizes those classes (APFS private bytes, so cloned Tart VMs are not counted at their logical size), ACTS on
# the APPLEWORM-owned ones, and publishes data/host_disk_census.json for self_audit.check_host_disk_census. Every verdict keys
# off typed fields (paths, byte counts, `tart list` JSON, lab-resources JSON, PACKAGE_STATUS fields, argv-token
# equality), never prose. APPLEWORM never moves anything into ~/.Trash and never deletes from it.
#   regenerable-cache  go/brew/pip: the tool's own clean command, only when free < floor or the cache > CACHE_CAP_BYTES
#   orphan-installer   `Install macOS*` the stager glob cannot see, not open per lsof: quarantined to work/.reclaim,
#                      purged after RECLAIM_TTL_S
#   tart-stub          ~/.tart/vms dir absent from `tart list`, no disk image, tiny: removed
#   tart-unleased-base unselected cve-victim guest idle > TART_UNLEASED_IDLE_H (tart's own `Accessed` stamp): unclaimed +
#                      re-obtainable => released (lab-resources unregister + tart delete, default ON); claimed by a non-terminal
#                      package => `claim-idle` (never released; self_audit routes that package's VM step so the guest is
#                      USED, not idled); not re-obtainable => `irreversible-keep` (INFO, ipsw_cached=false)
#   rotated-log        `*.rotated-<ts>` / `*.log.<n>` (typed name grammar, never the live file): gzip once idle > 1h and not
#                      open per lsof; delete the .gz past ROTATED_MAX_AGE_S
#   cycle-scratch      work/leads/*/runs/<cycle>/tmp of a finished cycle (no live lease in data/learning/leases.json, no live
#                      process naming it, no feedback row / PACKAGE_STATUS path pointing at it): removed; evidence/ untouched
#   log-bloat / ledger-bloat / trash-pending / tart-vm-in-trash / ipsw-cache / tart-vm: INFO rows only.
# Kill switch (default on): APPLEWORM_HOST_RECLAIM=0 or lab-resources `host_reaper.host_reclaim: off` => every action is `would-act`.
# ---------------------------------------------------------------------------------------------
GIB = 1024 ** 3
CENSUS_INTERVAL_S = 900
CENSUS_FLOOR_GB = float(os.environ.get("APPLEWORM_HOST_CENSUS_FLOOR_GB") or os.environ.get("APPLEWORM_MACOS_STAGE_MIN_FREE_GB") or "50")
CENSUS_SNAPSHOT = os.path.join(ROOT, "data", "host_disk_census.json")
CENSUS_RESULTS = os.path.join(ROOT, "data", "host_reclaim.jsonl")
# The census runs in a child process with a hard wall-clock deadline (2026-10-18): an in-process thread hung for 2h+ with
# no subprocess child, so no snapshot was published AND the reaper could not re-exec onto new source (it waited on the
# thread). The child bounds itself with SIGALRM, the parent kills it at the same deadline, the lock stops overlap after
# a parent re-exec, and the phase file names the step that stalled.
CENSUS_DEADLINE_S = int(os.environ.get("APPLEWORM_HOST_CENSUS_DEADLINE_S") or "1800")
CENSUS_KILL_GRACE_S = 60                     # parent kill = child self-deadline + grace
CENSUS_LOCK = os.path.join(ROOT, "data", ".host_census.lock")
CENSUS_PHASE = os.path.join(ROOT, "data", ".host_census.phase")
RECLAIM_DIR = os.path.join(WORK, ".reclaim")
RECLAIM_MANIFEST = os.path.join(RECLAIM_DIR, "manifest.json")
RECLAIM_TTL_S = 24 * 3600
CACHE_CAP_BYTES = 8 * GIB
CACHE_MIN_CLEAN_BYTES = 64 * 1024 ** 2
INSTALLER_MIN_AGE_S = 6 * 3600
TART_STUB_MAX_BYTES = 64 * 1024 ** 2
TART_STUB_MIN_AGE_S = 3600
TART_UNLEASED_IDLE_H = 48
LOG_BLOAT_BYTES = 64 * 1024 ** 2
ROTATED_MIN_GZIP_BYTES = 1024 ** 2
ROTATED_MAX_AGE_S = 14 * 86400
# A cycle's tmp dir mtime only moves when entries are added/removed, and data/learning/leases.json is not keyed by run
# dir (empty on the M2 2026-10-17), so "no lease" never proves a cycle finished. Age must exceed the hunter's hard
# cycle cap (runner/hunt-orchestrator.mjs CYCLE_TIMEOUT_MS = 4h) with margin before a tmp dir can belong to a dead cycle.
CYCLE_SCRATCH_MIN_AGE_S = 6 * 3600
CYCLE_SCRATCH_MIN_BYTES = 16 * 1024 ** 2    # smaller scratch is not worth an lsof scan
LEDGER_BLOAT_BYTES = 256 * 1024 ** 2
TOOL_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
ACTED = frozenset(("reclaimed", "quarantined", "purged", "removed", "gzipped", "released"))
PENDING = frozenset(("would-act", "needs-privilege", "failed", "blocked-backoff"))
# A package claims a guest only while it is an open blocking hold. Terminal statuses (sent, suppressed, duplicate-*, quarantined,
# non-viable) and finished packages (submit-ready, triage-ready) never pin a guest.
CLAIMING_PACKAGE_STATUS = frozenset(("hold", "not-ready", "draft"))
REGENERABLE_CACHES = (
    {"tool": "go-build", "locate": ["go", "env", "GOCACHE"], "fallback": "Library/Caches/go-build",
     "clean": ["go", "clean", "-cache"], "busy": {"go", "compile", "link", "asm", "cgo"}},
    {"tool": "homebrew", "locate": ["brew", "--cache"], "fallback": "Library/Caches/Homebrew",
     "clean": [], "busy": {"brew", "brew.rb"}},
    {"tool": "pip", "locate": ["pip3", "cache", "dir"], "fallback": "Library/Caches/pip",
     "clean": ["pip3", "cache", "purge"], "busy": {"pip", "pip3"}},
)


def reclaim_enabled():
    off = ("0", "false", "no", "off")
    if os.environ.get("APPLEWORM_HOST_RECLAIM", "").strip().lower() in off:
        return False
    try:
        cfg = lab_resources_config()
    except RuntimeError:
        return True
    return (_yaml_value(cfg, "host_reaper", "host_reclaim") or "on").strip().lower() not in off


def run_cmd(argv, timeout=60, owner=False):
    """The census' one subprocess seam (tests stub it): (rc, stdout, stderr), rc -1 spawn failure, -2 timeout.
    owner=True runs as the APPLEWORM owner with its HOME/PATH: Homebrew refuses root and go/pip/tart state is the owner's."""
    try:
        argv = [str(a) for a in argv]
        if owner:
            argv = ["/usr/bin/env", "HOME=" + OWNER_HOME, "PATH=" + TOOL_PATH, "HOMEBREW_NO_AUTO_UPDATE=1",
                    "APPLEWORM_LAB_RESOURCES_CONFIG=" + lab_config_path()] + argv
            if os.geteuid() == 0 and OWNER_UID > 0:
                argv = ["sudo", "-n", "-u", pwd.getpwuid(OWNER_UID).pw_name] + argv
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           cwd=ROOT if os.path.isdir(ROOT) else None)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -2, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def under(path, root):
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path != root and path.startswith(root + os.sep)


def installer_parents():
    raw = os.environ.get("APPLEWORM_FULL_INSTALLER_APP_DIRS", "").strip()      # the same override variant_full_installer_stage.go honors
    return raw.split(os.pathsep) if raw else ["/Applications", os.path.join(OWNER_HOME, "Applications")]


def path_in_use(path, timeout=30):
    """True unless lsof gives the clean 'nothing has it open' answer (rc 1, no output): unknown means in use."""
    rc, so, _ = run_cmd(["/usr/sbin/lsof", "-nP"] + (["+D", path] if os.path.isdir(path) else ["--", path]), timeout)
    return not (rc == 1 and not so.strip())


def own(path):
    if os.geteuid() == 0 and OWNER_UID > 0:
        try:
            os.chown(path, OWNER_UID, -1)
        except OSError:
            pass


_GETATTRLIST = None


def apfs_private_bytes(path):
    """Bytes freed if this ONE file were deleted (extents shared with an APFS clone excluded), via getattrlist
    ATTR_CMNEXT_PRIVATESIZE; None when the filesystem cannot answer. Tart VM disks are clones of their base, so
    `du`/st_size overstate them (a 93 GB logical VM dir is ~0.4 GB private). Clone pairs inside one tree undercount."""
    global _GETATTRLIST
    try:
        if _GETATTRLIST is None:
            _GETATTRLIST = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True).getattrlist
            _GETATTRLIST.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]
        buf = ctypes.create_string_buffer(32)
        # attrlist{bitmapcount=5, forkattr=ATTR_CMNEXT_PRIVATESIZE}; options FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED
        if _GETATTRLIST(os.fsencode(path), struct.pack("<HHIIIII", 5, 0, 0, 0, 0, 0, 0x8), buf, 32, 0x21) != 0:
            return None
        return struct.unpack_from("<q", buf, 4)[0]
    except Exception:
        return None


def file_bytes(p):
    private = apfs_private_bytes(p)
    return private if private is not None else os.lstat(p).st_blocks * 512


def sized(path):
    return {"bytes": path_size(path, file_bytes), "logical_bytes": path_size(path),
            "size_basis": "apfs-private" if apfs_private_bytes(path) is not None else "allocated"}


def vm_size(path):
    """Size of a LISTED Tart VM from its known files by lstat only: a readdir (os.walk) would refresh the directory atime
    that `tart list` reports as `Accessed`, and the idle test would then measure its own previous scan."""
    files = [p for p in (os.path.join(path, n) for n in ("disk.img", "nvram.bin", "config.json")) if os.path.lexists(p)]
    return {"bytes": sum(map(file_bytes, files)), "logical_bytes": sum(os.lstat(p).st_size for p in files),
            "size_basis": "apfs-private" if files and apfs_private_bytes(files[0]) is not None else "allocated"}


def row(cls, path, action, size=None, **extra):
    r = {"reclaim_class": cls, "path": path, "action": action, "outcome": "pending", "reclaim_bytes": 0, "reason": ""}
    r.update(size or sized(path))
    r.update(extra)
    return r


def settle(r, outcome, reason="", reclaim=None):
    r["outcome"] = outcome
    if reason:
        r["reason"] = reason
    if reclaim is not None:
        r["reclaim_bytes"] = int(reclaim)
    return r


def reportonly(r, reason):
    r["action"] = "none"
    return settle(r, "report-only", reason)


def previous_census_rows():
    try:
        with open(CENSUS_SNAPSHOT) as f:
            previous = json.load(f)
        rows = previous.get("rows") if isinstance(previous, dict) else None
    except (OSError, ValueError):
        return []
    return [r for r in rows if isinstance(r, dict) and isinstance(r.get("path"), str)
            and isinstance(r.get("reclaim_class"), str)] if isinstance(rows, list) else []


def census_caches(free_gb, names, now=None):
    now = time.time() if now is None else now
    previous = {r["path"]: r for r in previous_census_rows() if r["reclaim_class"] == "regenerable-cache"}
    out = []
    for spec in REGENERABLE_CACHES:
        rc, so, _ = run_cmd(spec["locate"], 30, owner=True)
        path = so.strip().splitlines()[0] if rc == 0 and so.strip() else os.path.join(OWNER_HOME, spec["fallback"])
        if not os.path.isdir(path) or not safe_heavy_cache_root(path):
            continue
        r = row("regenerable-cache", path, "auto-clean", tool=spec["tool"], clean_cmd=spec["clean"])
        prior = previous.get(path, {})
        same_action = all(prior.get(k) == r.get(k) for k in ("tool", "action", "clean_cmd", "bytes"))
        retry_at = prior.get("retry_after_unix")
        if same_action and isinstance(retry_at, (int, float)) and not isinstance(retry_at, bool) and 0 < retry_at <= now + 86400:
            r["retry_after_unix"] = retry_at
            r["failure_reason"] = prior.get("failure_reason", prior.get("reason", ""))
        trigger = "below-floor" if free_gb < CENSUS_FLOOR_GB else "over-cap" if r["bytes"] >= CACHE_CAP_BYTES else ""
        if os.path.islink(path) or not under(path, OWNER_HOME):
            settle(r, "skipped-protected", "cache root must be an owned directory, not a symlink")
        elif rc in (-1, 127):
            settle(r, "tool-absent")
        elif not trigger or r["bytes"] < CACHE_MIN_CLEAN_BYTES:
            settle(r, "skipped-above-floor" if not trigger else "skipped-small")
        elif spec["busy"] & names:
            settle(r, "skipped-in-use")
        else:
            r["trigger"], r["reclaim_bytes"] = trigger, r["bytes"]
            if r.get("retry_after_unix", 0) > now:
                settle(r, "blocked-backoff", r.get("failure_reason", ""))
        out.append(r)
    return out


def census_installers(now):
    out = []
    for parent in installer_parents():
        try:
            entries = sorted(os.listdir(parent))
        except OSError:
            continue
        for name in entries:
            path = os.path.join(parent, name)
            if not name.startswith("Install macOS") or name.endswith(".app"):
                continue                        # not an installer, or it matches the stager glob `Install macOS*.app`
            try:
                age = now - os.lstat(path).st_mtime
            except OSError:
                continue
            r = row("orphan-installer", path, "quarantine", age_s=int(age), stager_visible=False)
            if age < INSTALLER_MIN_AGE_S:
                settle(r, "skipped-recent")
            elif path_in_use(path, 90):
                settle(r, "skipped-in-use")
            else:
                r["reclaim_bytes"] = r["bytes"]
            out.append(r)
    return out


def tart_vms_dir():
    return os.environ.get("APPLEWORM_TART_VMS_DIR", "").strip() or os.path.join(OWNER_HOME, ".tart", "vms")


def tart_listing():
    """{name: row} from `tart list --format json`, or None when that answer is not authoritative (callers fail closed)."""
    rc, so, _ = run_cmd(["tart", "list", "--format", "json"], 60, owner=True)
    try:
        data = json.loads(so) if rc == 0 else None
    except ValueError:
        data = None
    if not isinstance(data, list):
        return None
    return {r["Name"]: r for r in data if isinstance(r, dict) and r.get("Name") and r.get("Source", "local") == "local"}


def tart_active_names(procs):
    """Names that are an argv token of a live tart or appleworm-mem process (tart run/clone/exec X, verify-vm -base X)."""
    names = set()
    for p in procs:
        toks = (p[3] or "").split()
        if toks and os.path.basename(toks[0]) in ("tart", "appleworm-mem"):
            names.update(t.split("=", 1)[-1] for t in toks[1:])
    return names


def idle_hours(vm, now):
    try:
        return round((now - calendar.timegm(time.strptime(str(vm.get("Accessed")), "%Y-%m-%dT%H:%M:%SZ"))) / 3600.0, 1)
    except ValueError:
        return None


def package_claims(base_name, build):
    """Non-terminal packages whose typed required_base / required_build names this guest."""
    claims = []
    for path in sorted(glob.glob(os.path.join(ROOT, "submissions", "*", "PACKAGE_STATUS.json"))):
        try:
            with open(path) as f:
                rec = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(rec, dict):
            continue
        status = re.sub(r"[_\s]+", "-", str(rec.get("status") or "").strip().lower())
        want = str(rec.get("required_build") or "").strip().lower()
        if status in CLAIMING_PACKAGE_STATUS and (str(rec.get("required_base") or "").strip() == base_name or (want and want == build.lower())):
            claims.append({"package": os.path.basename(os.path.dirname(path)), "status": status,
                           "blocker_class": str(rec.get("blocker_class") or ""), "owner": str(rec.get("owner") or ""), "next_action": str(rec.get("next_action") or "")[:160]})
    return claims


def reobtainable(version, build):
    """(ok, url): the AppleDB/manifest resolver names a restore image AND the CDN still serves it (seed images get pulled)."""
    rc, so, _ = run_cmd([sys.executable, os.path.join(ROOT, "scripts", "appledb-resolve-ipsw.py"), "--version", version,
                         "--build", build, "--manifest", VARIANT_TARGETS, "--no-persist"], 120, owner=True)
    url = so.strip().split("\t")[0] if rc == 0 else ""
    if not url.startswith("https://"):
        return False, ""
    rc, so, _ = run_cmd(["/usr/bin/curl", "-sSIL", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "20", url], 40)
    return rc == 0 and so.strip() == "200", url


def demanded(base_name, build):
    """Typed lab-base-absent demand naming this guest (what tart-base-refresh.sh's own stale-base reaper honors). None when
    the oracle fails: the caller fails closed. `-base-demand -json` prints `null` when nothing is demanded."""
    rc, so, _ = run_cmd([mem_bin(), "lab-resources", "-base-demand", "-json"], 120, owner=True)
    try:
        rows = (json.loads(so) or []) if rc == 0 else None
    except ValueError:
        rows = None
    if not isinstance(rows, list):
        return None
    return [d for d in rows if isinstance(d, dict) and d.get("typed") and
            (d.get("base") == base_name or str(d.get("build") or "").lower() == build.lower())]


def last_vm_use(name):
    """Newest unix time of a feedback action row whose typed lead is `verify-vm:<name>` (every verify-vm run writes one): a
    second use signal beside tart's own `Accessed` stamp. 0 when none, None when the ledger exists but cannot be read."""
    needle, best = ('"verify-vm:%s"' % name).encode(), 0
    try:
        with open(os.path.join(ROOT, "data", "learning", "feedback.jsonl"), "rb") as f:
            for line in f:
                if needle in line:                                   # cheap prefilter; the verdict below is typed-field equality
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if rec.get("lead") == "verify-vm:" + name:
                        best = max(best, int(rec.get("unix") or 0))
    except FileNotFoundError:
        return 0
    except OSError:
        return None
    return best


def victim_row(name, vm, base, path, now, active):
    """Verdict for one unselected role=cve-victim guest. A claim is a live tart/appleworm-mem process naming it, the VM's own
    Running flag, or a non-terminal package whose typed required_base/required_build names it. `Accessed` is tart's own
    stamp, bumped by every clone/run, so idle > TART_UNLEASED_IDLE_H means nothing has used the guest in that window."""
    version, build, idle = str(base.get("macos_version") or ""), str(base.get("build") or ""), idle_hours(vm, now)
    cached = glob.glob(os.path.join(OWNER_HOME, "ipsw*", "**", "UniversalMac_%s_%s_Restore.ipsw" % (version, build)), recursive=True)
    r = row("tart-unleased-base", path, "release", size=vm_size(path), vm=name, macos_version=version, build=build, idle_hours=idle,
            idle_threshold_hours=TART_UNLEASED_IDLE_H, ipsw_cached=bool(cached), reobtainable=None)
    if vm.get("Running") or name in active:
        return settle(r, "skipped-running")
    if idle is None:
        return settle(r, "skipped-no-access-time")
    if idle < TART_UNLEASED_IDLE_H:
        return settle(r, "kept-recently-accessed")
    used = last_vm_use(name)
    if used is None:
        return settle(r, "skipped-oracle-unavailable", "feedback ledger unreadable; refusing to release without the use history")
    r["last_verify_vm_unix"] = used
    if used and (now - used) / 3600.0 < TART_UNLEASED_IDLE_H:
        return settle(r, "kept-recently-accessed", "a verify-vm run used this guest within the idle window")
    claims = package_claims(name, build)
    if claims:
        r["claims"] = claims
        return settle(r, "claim-idle", "non-terminal package(s) pin this guest but nothing has used it for %.0fh" % idle)
    demand = demanded(name, build)
    if demand is None:
        return settle(r, "skipped-oracle-unavailable", "lab-base-absent demand oracle failed; refusing to release without it")
    if demand:
        return settle(r, "skipped-leased", "typed lab-base-absent demand names this guest")
    ok, url = (True, "") if cached else reobtainable(version, build)
    r["reobtainable"], r["resolver_url"] = ok, url
    if not ok:
        return settle(r, "irreversible-keep", "no cached restore IPSW and no live resolver URL: deleting cannot be undone")
    r["reclaim_bytes"] = r["bytes"]
    return r


def lab_inventory():
    rc, so, _ = run_cmd([mem_bin(), "lab-resources", "-config", lab_config_path(), "-json"], 60, owner=True)
    try:
        data = json.loads(so) if rc == 0 else None
    except ValueError:
        data = None
    return data if isinstance(data, dict) else None


def mem_bin():
    return os.environ.get("APPLEWORM_MEM_BIN", "").strip() or os.path.join(ROOT, "bin", "appleworm-mem")


def lab_config_path():
    try:
        return lab_resources_config()
    except RuntimeError:
        return os.path.join(ROOT, "config", "lab-resources.yaml")


def census_tart(now, procs):
    listed = tart_listing()
    if listed is None:
        return []                               # no authoritative `tart list`: no stub or base verdict at all
    active, vms, out = tart_active_names(procs), tart_vms_dir(), []
    try:
        entries = sorted(os.scandir(vms), key=lambda e: e.name)
    except OSError:
        entries = []
    for e in entries:
        if e.name in listed or not e.is_dir(follow_symlinks=False):
            continue
        age = now - os.lstat(e.path).st_mtime
        r = row("tart-stub", e.path, "remove", vm=e.name, age_s=int(age), has_disk_image=os.path.exists(os.path.join(e.path, "disk.img")))
        if not PROTECTED_TART_BASES:
            settle(r, "skipped-inventory-unavailable")
        elif e.name in PROTECTED_TART_BASES:
            settle(r, "skipped-protected")
        elif e.name in active:
            settle(r, "skipped-running")
        elif r["has_disk_image"]:
            settle(r, "skipped-has-disk-image")
        elif r["bytes"] >= TART_STUB_MAX_BYTES:
            settle(r, "skipped-over-size-cap")
        elif age < TART_STUB_MIN_AGE_S:
            settle(r, "skipped-recent")
        else:
            r["reclaim_bytes"] = r["bytes"]
        out.append(r)
    lab = lab_inventory()
    if lab is None:
        return out
    cfg = lab.get("tart") or {}
    selected = {cfg.get(k) for k in ("sip_on_base", "sip_off_base", "sip_off_fallback_base")}
    bases = {b.get("name"): b for b in cfg.get("bases") or [] if isinstance(b, dict)}
    for name, vm in sorted(listed.items()):
        path, base = os.path.join(vms, name), bases.get(name) or {}
        if base.get("role") == "cve-victim" and name not in selected:
            out.append(victim_row(name, vm, base, path, now, active))
        else:
            out.append(settle(row("tart-vm", path, "none", size=vm_size(path), vm=name, selected=name in selected, running=bool(vm.get("Running")),
                                  idle_hours=idle_hours(vm, now)), "info"))
    return out


ROTATED_LOG_RE = re.compile(r"(\.rotated-\d{8}T\d{6}Z|\.log\.\d+)(\.gz)?$")


def census_logs(now):
    """Rotated logs (typed name grammar; never the live file): gzip once idle and not open, delete the .gz past retention.
    Big live logs are INFO only: they are append sinks with no rotation owner here, so nothing may touch them."""
    out = []
    try:
        entries = sorted(os.scandir(LOGDIR), key=lambda e: e.name)
    except OSError:
        return out
    for e in entries:
        try:
            st = e.stat(follow_symlinks=False)
            if not e.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        size = {"bytes": st.st_blocks * 512, "logical_bytes": st.st_size, "size_basis": "allocated"}
        rot, age = ROTATED_LOG_RE.search(e.name), now - st.st_mtime
        if rot and rot.group(2):
            if age > ROTATED_MAX_AGE_S:
                out.append(row("rotated-log", e.path, "remove", size=size, age_s=int(age), reclaim_bytes=size["bytes"]))
        elif rot and size["bytes"] >= ROTATED_MIN_GZIP_BYTES:
            r = row("rotated-log", e.path, "gzip", size=size, age_s=int(age))
            if age < 3600:
                settle(r, "skipped-recent")
            elif os.path.exists(e.path + ".gz"):
                settle(r, "skipped-gz-exists")
            elif path_in_use(e.path):
                settle(r, "skipped-in-use")
            else:
                r["reclaim_bytes"] = size["bytes"] * 4 // 5        # estimate; the gzipped outcome records the measured saving
            out.append(r)
        elif not rot and size["bytes"] >= LOG_BLOAT_BYTES:
            out.append(reportonly(row("log-bloat", e.path, "none", size=size, age_s=int(age)),
                                  "live append sink with no rotation owner; never touched"))
    return out


def read_leases():
    """{worker: lease expiry unix} from the lead-lease ledger, or None when unreadable (callers fall back to the age backstop)."""
    try:
        with open(os.path.join(ROOT, "data", "learning", "leases.json")) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return {str(v.get("worker")): float(v.get("unix") or 0) + float(v.get("ttl") or 0) for v in data.values() if isinstance(v, dict)}


def referenced_run_dirs():
    """work/leads/<lead>/runs/<cycle> paths a feedback row (input/artifact/target/expected_artifact) or a PACKAGE_STATUS
    (path/json_path) still points at: evidence a later row or package depends on."""
    pat, refs = re.compile(r"work/leads/[^/\s\"']+/runs/[^/\s\"']+"), set()

    def scan(rec, keys):
        if isinstance(rec, dict):
            refs.update(pat.findall(" ".join(str(rec.get(k) or "") for k in keys)))

    for path in glob.glob(os.path.join(ROOT, "submissions", "*", "PACKAGE_STATUS.json")):
        try:
            with open(path) as f:
                scan(json.load(f), ("path", "json_path"))
        except (OSError, ValueError):
            pass
    try:
        with open(os.path.join(ROOT, "data", "learning", "feedback.jsonl"), "rb") as f:
            for line in f:
                if b"/runs/" in line:
                    try:
                        scan(json.loads(line), ("input", "artifact", "target", "expected_artifact"))
                    except ValueError:
                        pass
    except OSError:
        pass
    return refs


def census_cycle_scratch(now, procs):
    """tmp dirs of finished hunter cycles. A cycle is running while its worker id (= the run dir name) holds an unexpired
    lease or a live process names its run dir; its evidence is whatever a feedback row or package still references."""
    tmps = sorted(glob.glob(os.path.join(WORK, "leads", "*", "runs", "*", "tmp")))
    if not tmps:
        return []
    leases, refs = read_leases(), referenced_run_dirs()
    argv = [t for p in procs for t in (p[3] or "").split()]
    out = []
    for tmp in tmps:
        run = os.path.dirname(tmp)
        if os.path.islink(tmp) or not os.path.isdir(tmp):
            continue
        rel, age = os.path.relpath(run, ROOT), now - os.lstat(tmp).st_mtime
        r = row("cycle-scratch", tmp, "remove", lead=os.path.basename(os.path.dirname(os.path.dirname(run))),
                run=os.path.basename(run), age_s=int(age))
        if (leases or {}).get(os.path.basename(run), 0) > now or any(rel in t or run in t for t in argv):
            settle(r, "skipped-running")
        elif rel in refs:
            settle(r, "skipped-referenced")
        elif age < CYCLE_SCRATCH_MIN_AGE_S:
            settle(r, "skipped-recent")
        elif r["bytes"] < CYCLE_SCRATCH_MIN_BYTES:
            settle(r, "skipped-small")
        elif path_in_use(tmp, 90):
            settle(r, "skipped-in-use")
        else:
            r["reclaim_bytes"] = r["bytes"]
        out.append(r)
    return out


def census_ledgers():
    out = []
    for d in (os.path.join(ROOT, "data"), os.path.join(ROOT, "data", "learning")):
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            try:
                big = ".jsonl" in e.name and not e.is_symlink() and e.is_file() and e.stat().st_blocks * 512 >= LEDGER_BLOAT_BYTES
            except OSError:
                continue
            if big:
                out.append(reportonly(row("ledger-bloat", e.path, "none"),
                                      "append-only ledger with readers; no reader-aware rotation exists, so it is never rotated automatically"))
    return out


def census_trash():
    trash = os.path.join(OWNER_HOME, ".Trash")
    try:
        entries = sorted(os.scandir(trash), key=lambda e: e.name)
    except OSError:
        return []
    out = [settle(row("trash-pending", trash, "none", entries=len(entries)), "info", "operator-owned; APPLEWORM never moves artifacts here or empties it")]
    for e in entries:
        if all(os.path.exists(os.path.join(e.path, f)) for f in ("config.json", "disk.img")):
            out.append(settle(row("tart-vm-in-trash", e.path, "none", vm=e.name), "info",
                              "a Tart VM dir was moved here instead of `tart delete`d; the producer should delete, not trash"))
    for root in sorted(glob.glob(os.path.join(OWNER_HOME, "ipsw*"))):
        out.append(settle(row("ipsw-cache", root, "none"), "info", "restore IPSW cache; retention is owned by variant-cache-maintenance"))
    return out


def remove_checked(path):
    """'' on success, else 'needs-privilege' (not root and `sudo -n rm` refused) or 'failed'. Reuses remove_path."""
    remove_path(path)
    if os.path.lexists(path) and os.geteuid() != 0:
        run_cmd(["sudo", "-n", "/bin/rm", "-rf", "--", path], 300)
    return "" if not os.path.lexists(path) else ("needs-privilege" if os.geteuid() != 0 else "failed")


def manifest_load():
    try:
        with open(RECLAIM_MANIFEST) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    return [e for e in data if isinstance(e, dict) and e.get("quarantine_path")] if isinstance(data, list) else []


def manifest_save(entries):
    os.makedirs(RECLAIM_DIR, mode=0o700, exist_ok=True)
    own(RECLAIM_DIR)
    with open(RECLAIM_MANIFEST + ".tmp", "w") as f:
        json.dump(entries, f, indent=1, sort_keys=True)
    os.replace(RECLAIM_MANIFEST + ".tmp", RECLAIM_MANIFEST)
    own(RECLAIM_MANIFEST)


def act_cache(r, now):
    try:
        if r["tool"] == "homebrew":
            cache = r["path"]
            if os.path.islink(cache) or not (safe_heavy_cache_root(cache) and under(cache, OWNER_HOME)):
                return settle(r, "skipped-protected", "cache root must be an owned directory, not a symlink")
            # Pin the directory and unlink symlinks themselves; brew cleanup also removes installed kegs.
            fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            def clear_directory(parent_fd):
                # launchd uses Python 3.9: shutil.rmtree has no dir_fd there.
                with os.scandir(parent_fd) as entries:
                    for entry in entries:
                        if entry.is_dir(follow_symlinks=False):
                            child_fd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
                            try:
                                clear_directory(child_fd)
                            finally:
                                os.close(child_fd)
                            os.rmdir(entry.name, dir_fd=parent_fd)
                        else:
                            os.unlink(entry.name, dir_fd=parent_fd)
            try:
                clear_directory(fd)
            finally:
                os.close(fd)
        else:
            rc, so, se = run_cmd(r["clean_cmd"], 900, owner=True)
            if rc != 0:
                raise RuntimeError("%s rc=%d: %s" % (r["tool"], rc, clip((se or so).strip(), 200)))
    except (OSError, RuntimeError) as e:
        r["retry_after_unix"] = int(now) + 86400
        r["failure_reason"] = str(e)
        return settle(r, "failed", str(e))
    r.pop("retry_after_unix", None)
    r.pop("failure_reason", None)
    return settle(r, "reclaimed", reclaim=max(0, r["bytes"] - path_size(r["path"], file_bytes)))


def act_quarantine(r, now):
    src = r["path"]
    dest = os.path.join(RECLAIM_DIR, "%s.%d" % (re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(src)), int(now)))
    if not os.path.lexists(src):
        return settle(r, "skipped-vanished")
    os.makedirs(RECLAIM_DIR, mode=0o700, exist_ok=True)
    own(RECLAIM_DIR)
    try:
        os.rename(src, dest)
    except OSError as e:
        if os.geteuid() == 0:
            return settle(r, "failed", "rename: %s" % e)
        rc, _, se = run_cmd(["sudo", "-n", "/bin/mv", "--", src, dest], 120)
        if rc != 0 or not os.path.lexists(dest):
            return settle(r, "needs-privilege", "root-owned path and `sudo -n mv` refused: %s" % clip(se.strip(), 160))
    manifest_save(manifest_load() + [{"class": r["reclaim_class"], "path": src, "quarantine_path": dest, "bytes": r["bytes"],
                                      "size_basis": r["size_basis"], "reason": "orphan-installer: invisible to the stager glob",
                                      "moved_unix": int(now), "purge_after_unix": int(now) + RECLAIM_TTL_S}])
    return settle(r, "quarantined", reclaim=r["bytes"])


def act_remove(r, now):
    if not any(under(r["path"], root) for root in (tart_vms_dir(), LOGDIR, os.path.join(WORK, "leads"))):
        return settle(r, "failed", "path outside the reclaim roots")
    err = remove_checked(r["path"])
    return settle(r, err, "could not remove") if err else settle(r, "removed", reclaim=r["bytes"])


def act_gzip(r, now):
    rc, _, se = run_cmd(["/usr/bin/gzip", "-1", "--", r["path"]], 900)           # no -f: an existing .gz is never overwritten
    if rc != 0:
        return settle(r, "failed", "gzip rc=%d: %s" % (rc, clip(se.strip(), 160)))
    return settle(r, "gzipped", reclaim=max(0, r["bytes"] - os.lstat(r["path"] + ".gz").st_blocks * 512))


def read_file(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def act_release(r, now):
    """Un-register the guest from lab-resources FIRST (tart-guard refuses to delete a protected base), then `tart delete`
    through the guard shim. A failed delete puts the registration back, but only if nobody rewrote the file in between."""
    cfg = lab_config_path()
    before = read_file(cfg)
    if before is None:
        return settle(r, "failed", "lab-resources config unreadable")
    rc, so, se = run_cmd([mem_bin(), "lab-resources", "-config", cfg, "-unregister-protected-tart-base", "-base-name", r["vm"]], 60, owner=True)
    if rc != 0:
        return settle(r, "failed", "unregister rc=%d: %s" % (rc, clip((se or so).strip(), 200)))
    after = read_file(cfg)
    shim = os.path.join(OWNER_HOME, ".local", "bin", "tart")
    rc, so, se = run_cmd([shim if os.access(shim, os.X_OK) else "tart", "delete", r["vm"]], 900, owner=True)
    if rc == 0:
        return settle(r, "released", reclaim=r["bytes"])
    restored = after is not None and after != before and read_file(cfg) == after
    if restored:
        with open(cfg, "wb") as f:
            f.write(before)
    return settle(r, "failed", "tart delete rc=%d: %s; lab-resources registration %s" % (
        rc, clip((se or so).strip(), 160), "restored" if restored else "NOT restored"))


ACTIONS = {"auto-clean": act_cache, "quarantine": act_quarantine, "remove": act_remove, "gzip": act_gzip, "release": act_release}


def purge_quarantine(now, live):
    """TTL purge lane: only manifest entries past purge_after_unix, and only paths inside the reclaim dir."""
    keep, out = [], []
    for e in manifest_load():
        if now < int(e.get("purge_after_unix") or 0):
            keep.append(e)
            continue
        q, nbytes = e["quarantine_path"], int(e.get("bytes") or 0)
        r = row(e.get("class", "orphan-installer"), q, "purge", size={"bytes": nbytes, "logical_bytes": nbytes,
                "size_basis": e.get("size_basis", "allocated")}, original_path=e.get("path", ""), purge_after_unix=e["purge_after_unix"])
        if not under(q, RECLAIM_DIR):
            settle(r, "skipped-protected", "manifest path outside the reclaim dir; entry dropped")
        elif not live:
            settle(r, "would-act", reclaim=nbytes)
            keep.append(e)
        else:
            err = remove_checked(q)
            settle(r, err or "purged", reclaim=0 if err else nbytes)
            if err:
                keep.append(e)                  # retried next pass
        out.append(r)
    if live and len(keep) != len(manifest_load()):
        manifest_save(keep)
    return out


def apply_row(r, now, live):
    if not live:
        return settle(r, "would-act")
    try:
        ACTIONS[r["action"]](r, now)
    except Exception as e:
        settle(r, "failed", "%s: %s" % (type(e).__name__, e))
    log("host-reclaim %s %s %s %.2fGB" % (r["reclaim_class"], r["outcome"], r["path"], r["reclaim_bytes"] / float(GIB)))


def run_host_census(now=None, dry_run=False):
    """One pass: purge expired quarantine, enumerate, act (unless dry-run or the kill switch), publish the snapshot.
    dry_run=True performs no mutation and writes nothing."""
    now, free, procs = float(now if now is not None else time.time()), disk_free_gb(), ps_all()
    live = reclaim_enabled() and not dry_run
    names = set()
    for p in procs:
        names.update(os.path.basename(t) for t in (p[3] or "").split()[:4])
    census_phase("purge_quarantine", dry_run)
    rows = purge_quarantine(now, live)
    for fn, args in ((census_caches, (free, names, now)), (census_installers, (now,)), (census_tart, (now, procs)),
                     (census_logs, (now,)), (census_cycle_scratch, (now, procs)), (census_ledgers, ()), (census_trash, ())):
        census_phase(fn.__name__, dry_run)
        try:
            rows += fn(*args)
        except Exception as e:
            log("host census %s failed: %s: %s" % (fn.__name__, type(e).__name__, e))
    for r in rows:
        if r["outcome"] == "pending":
            census_phase("apply_row:%s:%s" % (r["reclaim_class"], r["path"]), dry_run)
            apply_row(r, now, live)
        r["pending"] = r["outcome"] in PENDING
    census_phase("publish", dry_run)
    by_class = {}
    for r in rows:
        d = by_class.setdefault(r["reclaim_class"], {"count": 0, "bytes": 0})
        d["count"] += 1
        d["bytes"] += r["bytes"]
    quarantine = manifest_load()
    snap = {"version": 1, "generated_unix": int(now), "interval_s": CENSUS_INTERVAL_S, "dry_run": bool(dry_run), "enabled": reclaim_enabled(),
            "free_gb_before": free, "free_gb_after": free if not live else disk_free_gb(), "floor_gb": CENSUS_FLOOR_GB, "rows": rows,
            "quarantine": quarantine, "totals": {"waste_pending_bytes": sum(r["reclaim_bytes"] for r in rows if r["pending"]),
                                                 "quarantine_bytes": sum(int(q.get("bytes") or 0) for q in quarantine), "by_class": by_class}}
    if not dry_run:
        write_census_outputs(snap, now)
    return snap


def write_census_outputs(snap, now):
    """Publish the snapshot and append one typed result row per action taken or newly-appeared blocker."""
    seen = {(r["reclaim_class"], r["path"]): r.get("outcome") for r in previous_census_rows()}
    os.makedirs(os.path.dirname(CENSUS_SNAPSHOT), exist_ok=True)
    with open(CENSUS_SNAPSHOT + ".tmp", "w") as f:
        json.dump(snap, f, indent=1, sort_keys=True)
    os.replace(CENSUS_SNAPSHOT + ".tmp", CENSUS_SNAPSHOT)
    own(CENSUS_SNAPSHOT)
    lines = [json.dumps({"unix": int(now), "class": r["reclaim_class"], "path": r["path"], "bytes": r["bytes"], "reclaim_bytes": r["reclaim_bytes"],
                         "size_basis": r["size_basis"], "action": r["action"], "outcome": r["outcome"], "reason": r["reason"],
                         **({"retry_after_unix": r["retry_after_unix"]} if r.get("retry_after_unix") else {})}, sort_keys=True)
             for r in snap["rows"]
             if r["outcome"] in ACTED or (r["outcome"] in PENDING | {"claim-idle", "irreversible-keep"}
                                          and seen.get((r["reclaim_class"], r["path"])) != r["outcome"])]
    if lines:
        with open(CENSUS_RESULTS, "a") as f:
            f.write("\n".join(lines) + "\n")
        own(CENSUS_RESULTS)


def census_phase(name, dry_run=False):
    """Record the census step about to run, so a deadline kill names the step that stalled. Never raises."""
    if dry_run:
        return
    try:
        with open(CENSUS_PHASE, "w") as f:
            f.write("%d %s\n" % (int(time.time()), name))
    except OSError:
        pass


def read_census_phase():
    try:
        with open(CENSUS_PHASE) as f:
            return f.read().strip() or "unknown"
    except OSError:
        return "unknown"


def record_census_run(outcome, reason):
    """Append one typed census-run row (outcome=timeout|unkillable|failed) to the result ledger."""
    try:
        with open(CENSUS_RESULTS, "a") as f:
            f.write(json.dumps({"unix": int(time.time()), "class": "census-run", "path": SOURCE_PATH, "bytes": 0, "reclaim_bytes": 0,
                                "size_basis": "none", "action": "census", "outcome": outcome, "reason": reason,
                                "phase": read_census_phase()}, sort_keys=True) + "\n")
        own(CENSUS_RESULTS)
    except OSError:
        pass


_CENSUS = {"thread": None, "last": 0.0}


def census_thread_alive():
    return _CENSUS["thread"] is not None and _CENSUS["thread"].is_alive()


def census_child_argv():
    return [sys.executable, SOURCE_PATH, "--census", "--quiet"]


def _census_body():
    """Run one census in a child process bounded by CENSUS_DEADLINE_S; a hang is killed and logged, never inherited."""
    try:
        proc = subprocess.Popen(census_child_argv(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, cwd=ROOT if os.path.isdir(ROOT) else None)
    except Exception as e:
        log("host census error: spawn failed: %s: %s" % (type(e).__name__, e))
        record_census_run("failed", "spawn failed: %s" % e)
        return
    try:
        _, err = proc.communicate(timeout=CENSUS_DEADLINE_S + CENSUS_KILL_GRACE_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        phase = read_census_phase()
        try:
            proc.communicate(timeout=30)
            log("host census timeout: killed pid %d after %ds in phase %s" % (proc.pid, CENSUS_DEADLINE_S + CENSUS_KILL_GRACE_S, phase))
            record_census_run("timeout", "killed after %ds" % (CENSUS_DEADLINE_S + CENSUS_KILL_GRACE_S))
        except subprocess.TimeoutExpired:
            log("host census unkillable: pid %d did not exit after SIGKILL in phase %s" % (proc.pid, phase))
            record_census_run("unkillable", "pid %d survived SIGKILL" % proc.pid)
        return
    except Exception as e:
        log("host census error: %s: %s" % (type(e).__name__, e))
        return
    if proc.returncode != 0:
        msg = clip((err or b"").decode("utf-8", "replace").strip(), 300)
        log("host census child rc=%d phase=%s: %s" % (proc.returncode, read_census_phase(), msg))
        record_census_run("failed", "rc=%d: %s" % (proc.returncode, msg))


def _census_alarm(signum, frame):
    log("host census deadline: %ds exceeded in phase %s; exiting" % (CENSUS_DEADLINE_S, read_census_phase()))
    record_census_run("timeout", "self-deadline %ds" % CENSUS_DEADLINE_S)
    os._exit(3)


def maybe_start_host_census(now):
    """Run the census in a daemon thread so a slow walk or `brew cleanup` never delays orphan reaping."""
    if census_thread_alive() or now - _CENSUS["last"] < CENSUS_INTERVAL_S:
        return False
    _CENSUS["last"], _CENSUS["thread"] = now, threading.Thread(target=_census_body, name="host-census", daemon=True)
    _CENSUS["thread"].start()
    return True


def census_cli(argv):
    """`host_reaper.py --census [--dry-run]`: one pass on demand, JSON on stdout. --dry-run mutates and writes nothing."""
    global LOG
    if "--dry-run" in argv:
        LOG = os.devnull
    try:
        configure_host_reaper()
    except Exception as e:
        print("host-reaper configuration warning: %s" % e, file=sys.stderr)
    dry_run = "--dry-run" in argv
    lock = None
    if not dry_run:
        try:
            os.makedirs(os.path.dirname(CENSUS_LOCK), exist_ok=True)
            lock = open(CENSUS_LOCK, "a")
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            log("host census skipped: another census holds %s (%s; phase %s)" % (CENSUS_LOCK, e, read_census_phase()))
            return 4
        if CENSUS_DEADLINE_S > 0:
            signal.signal(signal.SIGALRM, _census_alarm)
            signal.alarm(CENSUS_DEADLINE_S)
    snap = run_host_census(dry_run=dry_run)
    census_phase("done", dry_run)
    if lock is not None:
        signal.alarm(0)
        lock.close()
    if "--quiet" not in argv:
        print(json.dumps(snap, indent=1, sort_keys=True))
    return 0


SOURCE_PATH = os.path.abspath(__file__)


def source_mtime():
    try:
        return os.stat(SOURCE_PATH).st_mtime
    except Exception:
        return 0.0


def reexec_if_source_changed(started_mtime):
    """Reload this daemon in place when its own source changes.

    This is a root LaunchDaemon with KeepAlive, so before this check a fix to the reaper only took
    effect after someone with root ran `launchctl kickstart`. Every reaper repair silently sat
    unapplied until the next reboot/restart, which is the same verifier-drift class the reaper is
    supposed to prevent. Re-exec keeps the launchd job/label/fds identical.
    """
    now = source_mtime()
    if not now or not started_mtime or now == started_mtime:
        return
    log("source changed (mtime %.0f -> %.0f); re-exec to load new code" % (started_mtime, now))
    try:
        os.execv(sys.executable, [sys.executable, SOURCE_PATH])
    except Exception as e:
        log("re-exec failed: %s" % e)


def main():
    started_mtime = source_mtime()
    try:
        configure_host_reaper()
    except Exception as e:
        log("configuration error: %s" % e)
        raise SystemExit(2)
    log("host-reaper started (interval=%ds orphan_age=%ds work_age=%.0fh hard_floor=%.0fGB heavy_floor=%.0fGB heavy_target=%.0fGB variant_reclaim_floor=%.0fGB keep=%d root=%s)"
        % (INTERVAL, ORPHAN_AGE_S, WORK_AGE_H, DISK_FLOOR_GB, HEAVY_CACHE_FLOOR_GB,
           HEAVY_CACHE_TARGET_GB, VARIANT_RECLAIM_FLOOR_GB, KEEP_WORK, os.geteuid() == 0))
    while True:
        try:
            rows = ps_all()
            killed = reap_orphans(rows)
            if killed:
                # Log only — routine orphan-process reaping is not a worthwhile Slack. The disk-floor
                # breach below is the genuine blocker that still alerts.
                log("reaped %d orphaned process(es)" % killed)
            reap_disk()
            cap_huntlog()
            reap_claude_debug(time.time())
            maybe_start_host_census(time.time())
        except Exception as e:
            log("tick error: %s" % e)
        # The census runs in its own self-deadlined child holding CENSUS_LOCK, so re-exec no longer waits on it: a
        # hung census must never pin the reaper on stale source.
        reexec_if_source_changed(started_mtime)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    if "--census" in sys.argv[1:]:
        raise SystemExit(census_cli(sys.argv[1:]))
    main()
