#!/usr/bin/env python3
# APPLEWORM host wedge-watchdog. INDEPENDENT of the daemon binary (own launchd agent),
# so it protects the host even if the daemon misbehaves. Two distinct wedge classes:
#   (A) render storm: WindowServer/PerfPowerServices pegs CPU ~60s -> kill render clients.
#   (B) BLOCKED tool: a qlmanage/QuickLook/mdworker call DEADLOCKS on a malformed file
#       and sits at ~0% CPU forever (no CPU peg, so class-A logic misses it). A worker
#       that ran the call without a timeout wrapper is then wedged indefinitely.
# Class B is handled by an AGE-BASED reaper: any render/thumbnail client older than
# REAP_MAX_AGE seconds is killed regardless of CPU. A legit thumbnail completes in <5s,
# so 180s never false-kills. Added 2026-06-19 after a qlmanage on a malformed .tiff hung
# 49 min at 0% CPU and wedged a hunt worker (no per-cycle watchdog caught it).
import subprocess, time, os
LOG = os.path.expanduser("~/appleworm/logs/wedge-watchdog.log")
THRESH = 60.0        # WindowServer/PerfPowerServices CPU peg threshold (class A)
NEED = 2             # consecutive high-CPU samples before killing (class A)
INTERVAL = 30        # seconds between samples
REAP_MAX_AGE = 180   # seconds; kill any render/thumbnail client older than this (class B)
REAP_PATS = ["qlmanage", "QuickLookSatellite", "QuickLookUIService",
             "ThumbnailsAgent", "usdrecord", "QuickLookThumbnailing"]
# Never reap the hunt fleet runtimes even if a pattern appears in their args/path.
SKIP_COMM = ("claude", "node", "python3", "Python", "ipsw", "bash", "zsh", "sh")

def log(m):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + m + "\n")
    except Exception:
        pass

# Independent recovery for the ONE daemon that cannot fix itself. com.appleworm.overseer is a KeepAlive
# LaunchDaemon, so launchd respawns it after a crash -- but NOT after a deploy-m2 boots it out and
# the bootstrap-back flakes (launchctl "Bootstrap failed: 5: Input/output error", observed
# 2026-10-16: a deploy left the overseer unloaded for ~15 min). When the overseer is down, its own
# self-audit "live overseer singleton" WARN cannot fire -- self-audit runs INSIDE the overseer. This
# watchdog is an independent uid-501 launchd agent with NOPASSWD sudo, so it is the right place to
# re-bootstrap the system job. Only the not-loaded state is a failure; a missing ephemeral hourly
# node pass under a loaded job is normal and is never touched here.
OVERSEER_LABEL = "com.appleworm.overseer"
OVERSEER_PLIST = "/Library/LaunchDaemons/com.appleworm.overseer.plist"
OVERSEER_RECOVER_MIN_INTERVAL = 300  # re-bootstrap at most once per 5 min to avoid thrash
LOCAL_DISABLED = os.path.expanduser("~/appleworm/data/APPLEWORM_LOCAL_DISABLED")
# deploy-m2.sh writes this marker before it boots the overseer out on purpose (source verification, clean reload). Observed
# 2026-10-17: the deploy booted com.appleworm.overseer out at 09:48:48 and this watchdog re-bootstrapped it at 09:48:55, mid-deploy,
# racing the deploy's own reload. Same marker and same grace as the overseer, hunter and doctor use (runner/overseer.mjs
# maintenanceRestartActive), so one deploy window means one thing everywhere.
MAINTENANCE_MARKER = os.path.expanduser("~/appleworm/data/APPLEWORM_MAINTENANCE_RESTART")
MAINTENANCE_GRACE_DEFAULT_SEC = 900

def maintenance_active(marker=MAINTENANCE_MARKER, now=None, env=None):
    env = os.environ if env is None else env
    try:
        grace = float(env.get("APPLEWORM_MAINTENANCE_RESTART_GRACE_SEC", MAINTENANCE_GRACE_DEFAULT_SEC))
        if grace < 0:
            grace = MAINTENANCE_GRACE_DEFAULT_SEC
    except (TypeError, ValueError):
        grace = MAINTENANCE_GRACE_DEFAULT_SEC
    try:
        mtime = os.stat(marker).st_mtime
    except OSError:
        return False
    return max(0.0, (time.time() if now is None else now) - mtime) <= grace

def overseer_job_loaded(run):
    # `launchctl print system/<label>` exits 0 iff the job is loaded in the system domain. On any
    # probe error assume loaded, so a flaky probe never triggers a needless re-bootstrap.
    try:
        return run(["launchctl", "print", "system/" + OVERSEER_LABEL],
                   capture_output=True, text=True, timeout=10).returncode == 0
    except Exception:
        return True

def ensure_overseer_loaded(run, now, state, plist=OVERSEER_PLIST, local_disabled=LOCAL_DISABLED,
                           maintenance_marker=MAINTENANCE_MARKER):
    # Returns a typed reason: loaded | local-disabled | no-plist | maintenance | cooldown | recovered.
    if os.path.exists(local_disabled):
        return "local-disabled"
    if not os.path.exists(plist):
        return "no-plist"
    if overseer_job_loaded(run):
        return "loaded"
    if maintenance_active(maintenance_marker, now):
        # A deploy owns the job's lifecycle; do not spend the cooldown, so recovery is immediate once the window closes.
        return "maintenance"
    if now - state[0] < OVERSEER_RECOVER_MIN_INTERVAL:
        return "cooldown"
    state[0] = now
    for args in (["sudo", "-n", "launchctl", "bootstrap", "system", plist],
                 ["sudo", "-n", "launchctl", "enable", "system/" + OVERSEER_LABEL],
                 ["sudo", "-n", "launchctl", "kickstart", "-k", "system/" + OVERSEER_LABEL]):
        try:
            run(args, capture_output=True, text=True, timeout=20)
        except Exception:
            pass
    return "recovered"


# Independent recovery for the HUNTER, which (unlike the overseer) is a gui/<uid> LaunchAgent, not a
# system daemon. RunAtLoad/KeepAlive only revive it WHILE a GUI/Aqua session is up, so after an
# unattended host auto-update REBOOT the overseer (system LaunchDaemon) resumes but the hunter does
# NOT. Observed 2026-11-12 on the 27.3/26C5035r auto-update: com.appleworm.overseer came back,
# com.appleworm.hunt stayed `state = not running` with the GUI logged in until a manual kickstart. This
# watchdog is installed in the SYSTEM domain too, so it survives the reboot and is the right place to
# kickstart the gui agent once a session exists. host-seed-autoupdate.sh cannot: it execs
# `softwareupdate --restart` and dies in the reboot.
HUNT_LABEL = "com.appleworm.hunt"
HUNT_RECOVER_MIN_INTERVAL = 300  # kickstart at most once per 5 min to avoid thrash

def console_uid(run):
    # uid of the active console/Aqua session owner, or None at the login window. The hunter is a
    # gui/<uid> agent, so None means "no GUI session yet" -- nothing to kickstart, not a failure.
    # uid 0 (root) is NOT a GUI session: at the login window /dev/console is root-owned, and
    # gui/0 never exists (host 2026-11-28: false "recovered" spam every 5 min for hours).
    try:
        out = run(["stat", "-f", "%u", "/dev/console"], capture_output=True, text=True, timeout=10).stdout.strip()
        u = int(out) if out.isdigit() else None
        return None if (u is None or u < 500) else u
    except Exception:
        return None

def hunter_running(run, uid):
    # True iff com.appleworm.hunt is loaded AND running in the user's gui domain. A non-zero `launchctl
    # print` means the agent is not loaded in this session -> it needs a (re)start. On a probe error
    # assume running, so a flaky probe never triggers a needless kickstart (mirrors overseer_job_loaded).
    try:
        r = run(["launchctl", "print", "gui/%d/%s" % (uid, HUNT_LABEL)],
                capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return False
        return "state = running" in r.stdout
    except Exception:
        return True

def ensure_hunter_running(run, now, state, local_disabled=LOCAL_DISABLED,
                          maintenance_marker=MAINTENANCE_MARKER, uid=None):
    # Returns a typed reason: local-disabled | no-gui | running | maintenance | cooldown | recovered.
    # Deliberately kickstart-ONLY (no `launchctl enable`): enabling would override an operator's
    # deliberate `launchctl disable` of the hunter -- the 2026-11-11 re-enable footgun. The canonical
    # stop is the APPLEWORM_LOCAL_DISABLED flag (checked first); a launchctl-disabled job just refuses the
    # kickstart and stays stopped.
    if os.path.exists(local_disabled):
        return "local-disabled"
    u = console_uid(run) if uid is None else uid
    if u is None:
        return "no-gui"
    if hunter_running(run, u):
        return "running"
    if maintenance_active(maintenance_marker, now):
        # A deploy owns the hunter's lifecycle (bootout + kickstart); do not race it or spend the cooldown.
        return "maintenance"
    if now - state[0] < HUNT_RECOVER_MIN_INTERVAL:
        return "cooldown"
    state[0] = now
    try:
        run(["sudo", "-n", "launchctl", "asuser", str(u), "launchctl", "kickstart", "-k",
             "gui/%d/%s" % (u, HUNT_LABEL)], capture_output=True, text=True, timeout=20)
    except Exception:
        pass
    return "recovered"

def peg():
    try:
        out = subprocess.run(["ps", "-Ao", "pcpu,comm"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return 0.0, 0.0
    ws = pp = 0.0
    for line in out.splitlines()[1:]:
        p = line.strip().split(None, 1)
        if len(p) != 2:
            continue
        try:
            c = float(p[0])
        except ValueError:
            continue
        if "WindowServer" in p[1]:
            ws = max(ws, c)
        elif "PerfPowerServices" in p[1]:
            pp = max(pp, c)
    return ws, pp

def _etime_secs(e):
    # macOS ps etime format: [[dd-]hh:]mm:ss -> seconds
    days = 0
    if "-" in e:
        d, e = e.split("-", 1)
        days = int(d)
    parts = [int(x) for x in e.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    h, m, sec = parts
    return days * 86400 + h * 3600 + m * 60 + sec

def reap_aged():
    # Class B: kill render/thumbnail clients older than REAP_MAX_AGE, CPU-independent.
    # Match the EXECUTABLE basename (ps comm), NOT the full command line: a hunt worker
    # runs claude -p with a prompt that MENTIONS qlmanage, so a full-cmdline substring
    # match would reap the workers themselves. comm carries no args, so it is safe.
    try:
        out = subprocess.run(["ps", "-Ao", "pid,etime,comm"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return []
    killed = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 2)
        if len(parts) != 3:
            continue
        pid, etime, comm = parts
        if not pid.isdigit():
            continue
        base = comm.split("/")[-1]
        if base in SKIP_COMM:
            continue
        try:
            age = _etime_secs(etime)
        except Exception:
            continue
        if age < REAP_MAX_AGE:
            continue
        if any(pat in base for pat in REAP_PATS):
            if subprocess.run(["kill", "-9", pid], capture_output=True).returncode == 0:
                killed.append("%s(%ds):%s" % (pid, age, base))
    return killed

def kill_render_clients():
    killed = []
    for pat in REAP_PATS:
        if subprocess.run(["pkill", "-9", "-f", pat], capture_output=True).returncode == 0:
            killed.append(pat)
    try:
        out = subprocess.run(["pgrep", "-fl", "appleworm-verify"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            pid = line.split()[0] if line.split() else ""
            if pid.isdigit():
                subprocess.run(["kill", "-9", pid], capture_output=True)
                killed.append("scratch:" + pid)
    except Exception:
        pass
    return killed

log("watchdog started (thresh=%g need=%d interval=%ds reap_max_age=%ds)" % (THRESH, NEED, INTERVAL, REAP_MAX_AGE))
streak = 0
overseer_recover_state = [0.0]
hunt_recover_state = [0.0]
while True:
    try:
        if ensure_overseer_loaded(subprocess.run, time.time(), overseer_recover_state) == "recovered":
            log("WEDGE -> overseer launchd job was NOT loaded; re-bootstrapped com.appleworm.overseer")
    except Exception as e:
        log("overseer recovery check failed: %s" % e)
    try:
        if ensure_hunter_running(subprocess.run, time.time(), hunt_recover_state) == "recovered":
            log("WEDGE -> hunter (com.appleworm.hunt) down with a live GUI session; kickstarted the gui agent")
    except Exception as e:
        log("hunter recovery check failed: %s" % e)
    aged = reap_aged()
    if aged:
        log("REAP aged render clients (>%ds): %s" % (REAP_MAX_AGE, aged))
    ws, pp = peg()
    if ws > THRESH or pp > THRESH:
        streak += 1
        log("high-cpu %d/%d WindowServer=%.0f PerfPowerServices=%.0f" % (streak, NEED, ws, pp))
        if streak >= NEED:
            killed = kill_render_clients()
            log("WEDGE -> killed render clients: %s" % (killed,))
            streak = 0
            time.sleep(INTERVAL * 2)
            continue
    else:
        streak = 0
    time.sleep(INTERVAL)
