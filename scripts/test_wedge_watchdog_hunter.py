#!/usr/bin/env python3
# ensure_hunter_running revives the gui/<uid> hunter after an unattended host auto-update reboot,
# where the overseer (system LaunchDaemon) resumes via launchd but com.appleworm.hunt (a
# /Library/LaunchAgents gui agent) does not. Regression: 2026-11-12, the 27.3/26C5035r auto-update
# left com.appleworm.hunt state="not running" with the GUI logged in until a manual
# `launchctl kickstart gui/501/com.appleworm.hunt`.
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace


def load():
    path = Path(__file__).with_name("wedge_watchdog.py")
    # The module runs a `while True:` loop at import, so load only its symbols by execing the
    # source up to the loop marker.
    src = path.read_text().split('log("watchdog started')[0]
    ns = {"__name__": "wedge_watchdog_under_test"}
    exec(compile(src, str(path), "exec"), ns)
    mod = SimpleNamespace()
    for k, v in ns.items():
        setattr(mod, k, v)
    return mod


class FakeRun:
    # Serves the three command shapes ensure_hunter_running issues: `stat -f %u /dev/console`
    # (console owner), `launchctl print gui/<uid>/com.appleworm.hunt` (load+run state), and the
    # kickstart action.
    def __init__(self, uid="501", running=True, loaded=True):
        self.uid = uid            # "" models the login window (no Aqua session)
        self.running = running
        self.loaded = loaded
        self.calls = []

    def __call__(self, args, **kw):
        self.calls.append(args)
        if args[:1] == ["stat"]:
            return SimpleNamespace(returncode=0, stdout=(self.uid + "\n" if self.uid else "\n"), stderr="")
        if args[:2] == ["launchctl", "print"]:
            if not self.loaded:
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            return SimpleNamespace(returncode=0,
                                   stdout=("state = running" if self.running else "state = not running"),
                                   stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def actions(self):
        # Only the mutating kickstart counts as an action; the stat/print are read-only probes.
        return [a for a in self.calls if "kickstart" in a]


def main():
    m = load()
    with tempfile.TemporaryDirectory() as d:
        local_disabled = os.path.join(d, "APPLEWORM_LOCAL_DISABLED")
        no_marker = os.path.join(d, "APPLEWORM_MAINTENANCE_RESTART.absent")

        # Running hunter -> no action, cooldown untouched.
        run = FakeRun(uid="501", running=True)
        state = [0.0]
        assert m.ensure_hunter_running(run, 1000.0, state, local_disabled=local_disabled, maintenance_marker=no_marker) == "running"
        assert run.actions() == [], run.actions()
        assert state[0] == 0.0

        # Loaded but NOT running (the reboot case) -> one kickstart, cooldown advances.
        run = FakeRun(uid="501", running=False)
        state = [0.0]
        assert m.ensure_hunter_running(run, 1000.0, state, local_disabled=local_disabled, maintenance_marker=no_marker) == "recovered"
        assert run.actions() == [["sudo", "-n", "launchctl", "asuser", "501", "launchctl",
                                  "kickstart", "-k", "gui/501/com.appleworm.hunt"]], run.actions()
        assert state[0] == 1000.0
        # Kickstart-ONLY: never `enable` (that would override an operator's deliberate launchctl disable).
        assert all("enable" not in a for a in run.calls), run.calls

        # Agent not loaded in the session at all -> still treated as needing a (re)start.
        run = FakeRun(uid="501", loaded=False)
        assert m.ensure_hunter_running(run, 2000.0, [0.0], local_disabled=local_disabled, maintenance_marker=no_marker) == "recovered"
        assert len(run.actions()) == 1

        # Within the cooldown window -> no second kickstart even while still down.
        run = FakeRun(uid="501", running=False)
        state = [1000.0]
        assert m.ensure_hunter_running(run, 1000.0 + m.HUNT_RECOVER_MIN_INTERVAL - 1, state,
                                       local_disabled=local_disabled, maintenance_marker=no_marker) == "cooldown"
        assert run.actions() == []

        # After the cooldown elapses -> it retries.
        run = FakeRun(uid="501", running=False)
        assert m.ensure_hunter_running(run, 1000.0 + m.HUNT_RECOVER_MIN_INTERVAL + 1, state,
                                       local_disabled=local_disabled, maintenance_marker=no_marker) == "recovered"
        assert len(run.actions()) == 1

        # Login window (no console owner) -> nothing to kickstart, not a failure.
        run = FakeRun(uid="", running=False)
        assert m.ensure_hunter_running(run, 9000.0, [0.0], local_disabled=local_disabled, maintenance_marker=no_marker) == "no-gui"
        assert run.actions() == []

        # Locally-disabled checkout -> never manage the hunter.
        Path(local_disabled).write_text("1")
        run = FakeRun(uid="501", running=False)
        assert m.ensure_hunter_running(run, 9000.0, [0.0], local_disabled=local_disabled, maintenance_marker=no_marker) == "local-disabled"
        assert run.actions() == []
        os.remove(local_disabled)

        # A fresh deploy maintenance marker -> stand down; the cooldown must NOT be spent (so recovery
        # is immediate once the deploy window closes), mirroring the overseer path.
        marker = os.path.join(d, "APPLEWORM_MAINTENANCE_RESTART")
        Path(marker).write_text("deploy-m2 runtime restart\n")
        os.utime(marker, (4990.0, 4990.0))
        run = FakeRun(uid="501", running=False)
        state = [0.0]
        assert m.ensure_hunter_running(run, 5000.0, state, local_disabled=local_disabled, maintenance_marker=marker) == "maintenance"
        assert run.actions() == [], run.actions()
        assert state[0] == 0.0, "standing down must not consume the kickstart cooldown"

        # Same marker past its grace no longer blocks recovery (a stuck marker cannot strand the hunter).
        run = FakeRun(uid="501", running=False)
        later = 4990.0 + m.MAINTENANCE_GRACE_DEFAULT_SEC + 1
        assert m.ensure_hunter_running(run, later, state, local_disabled=local_disabled, maintenance_marker=marker) == "recovered"
        assert len(run.actions()) == 1

        # A running hunter during a maintenance window is reported "running", never touched.
        run = FakeRun(uid="501", running=True)
        assert m.ensure_hunter_running(run, 5000.0, [0.0], local_disabled=local_disabled, maintenance_marker=marker) == "running"
        assert run.actions() == []

        # Unit checks on the probes.
        assert m.console_uid(FakeRun(uid="501")) == 501
        assert m.console_uid(FakeRun(uid="")) is None
        # root-owned console at the login window is NOT a GUI session (was the false-recovered spam);
        # regular local users (>=500) remain valid session owners.
        assert m.console_uid(FakeRun(uid="0")) is None
        assert m.console_uid(FakeRun(uid="500")) == 500
        # and a root console owner must yield "no-gui" from ensure_hunter_running, no kickstart.
        assert m.ensure_hunter_running(FakeRun(uid="0", running=False), 9000.0,
                                       [0.0], local_disabled=local_disabled,
                                       maintenance_marker=no_marker) == "no-gui"
        assert m.hunter_running(FakeRun(running=True), 501) is True
        assert m.hunter_running(FakeRun(running=False), 501) is False
        assert m.hunter_running(FakeRun(loaded=False), 501) is False

        # A probe that raises is treated as running (never thrash on a flaky probe).
        def boom(*a, **k):
            raise OSError("launchctl probe failed")
        assert m.hunter_running(boom, 501) is True
        assert m.console_uid(boom) is None

    print("test-wedge-watchdog-hunter: OK")


if __name__ == "__main__":
    main()
