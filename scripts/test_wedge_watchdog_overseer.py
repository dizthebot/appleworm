#!/usr/bin/env python3
# ensure_overseer_loaded is the watchdog's independent recovery for the one daemon that cannot fix
# itself. Regression: 2026-10-16 a deploy booted com.appleworm.overseer out, bootstrap-back flaked
# ("Bootstrap failed: 5: Input/output error"), and nothing reloaded it for ~15 min because
# self-audit runs inside the dead overseer.
import importlib.util
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace


def load():
    path = Path(__file__).with_name("wedge_watchdog.py")
    # The module runs a `while True:` loop at import, so load only its symbols by execing the
    # source up to the loop marker.
    src = path.read_text()
    src = src.split('log("watchdog started')[0]
    mod = SimpleNamespace()
    ns = {"__name__": "wedge_watchdog_under_test"}
    exec(compile(src, str(path), "exec"), ns)
    for k, v in ns.items():
        setattr(mod, k, v)
    return mod


class FakeRun:
    def __init__(self, loaded):
        self.loaded = loaded
        self.calls = []

    def __call__(self, args, **kw):
        self.calls.append(args)
        if args[:2] == ["launchctl", "print"]:
            return SimpleNamespace(returncode=0 if self.loaded else 1, stdout="", stderr="")
        # a bootstrap/enable/kickstart "succeeds"
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def actions(self):
        return [a for a in self.calls if a[:2] != ["launchctl", "print"]]


def main():
    m = load()
    with tempfile.TemporaryDirectory() as d:
        plist = os.path.join(d, "com.appleworm.overseer.plist")
        Path(plist).write_text("x")
        local_disabled = os.path.join(d, "APPLEWORM_LOCAL_DISABLED")
        # Every call names its marker: the module default is the live runtime marker, which a real deploy holds fresh
        # while it runs this very test (deploy-m2 harness preflight, 2026-10-17), flipping "recovered" into "maintenance".
        no_marker = os.path.join(d, "APPLEWORM_MAINTENANCE_RESTART.absent")

        # Loaded job -> no action.
        run = FakeRun(loaded=True)
        state = [0.0]
        assert m.ensure_overseer_loaded(run, 1000.0, state, plist=plist, local_disabled=local_disabled, maintenance_marker=no_marker) == "loaded"
        assert run.actions() == [], run.actions()
        assert state[0] == 0.0

        # Not loaded -> bootstrap + enable + kickstart, and the cooldown timestamp advances.
        run = FakeRun(loaded=False)
        state = [0.0]
        assert m.ensure_overseer_loaded(run, 1000.0, state, plist=plist, local_disabled=local_disabled, maintenance_marker=no_marker) == "recovered"
        verbs = [a[3] if a[:3] == ["sudo", "-n", "launchctl"] else a for a in run.actions()]
        assert verbs == ["bootstrap", "enable", "kickstart"], verbs
        assert state[0] == 1000.0

        # Within the cooldown window -> no second re-bootstrap even while still not loaded.
        run = FakeRun(loaded=False)
        assert m.ensure_overseer_loaded(run, 1000.0 + m.OVERSEER_RECOVER_MIN_INTERVAL - 1, state,
                                        plist=plist, local_disabled=local_disabled, maintenance_marker=no_marker) == "cooldown"
        assert run.actions() == [], run.actions()

        # After the cooldown elapses -> it retries.
        run = FakeRun(loaded=False)
        assert m.ensure_overseer_loaded(run, 1000.0 + m.OVERSEER_RECOVER_MIN_INTERVAL + 1, state,
                                        plist=plist, local_disabled=local_disabled, maintenance_marker=no_marker) == "recovered"
        assert len(run.actions()) == 3

        # Locally-disabled checkout -> never manage the job.
        Path(local_disabled).write_text("1")
        run = FakeRun(loaded=False)
        assert m.ensure_overseer_loaded(run, 9000.0, [0.0], plist=plist, local_disabled=local_disabled, maintenance_marker=no_marker) == "local-disabled"
        assert run.actions() == []
        os.remove(local_disabled)

        # Missing plist -> nothing to bootstrap.
        run = FakeRun(loaded=False)
        assert m.ensure_overseer_loaded(run, 9000.0, [0.0], plist=os.path.join(d, "nope.plist"),
                                        local_disabled=local_disabled, maintenance_marker=no_marker) == "no-plist"
        assert run.actions() == []

        # A fresh deploy maintenance marker -> stand down. 2026-10-17: a deploy booted the overseer out at 09:48:48 and this
        # watchdog re-bootstrapped it at 09:48:55, mid-deploy. The cooldown must not be spent, so recovery is immediate after.
        marker = os.path.join(d, "APPLEWORM_MAINTENANCE_RESTART")
        Path(marker).write_text("deploy-m2 runtime restart\n")
        os.utime(marker, (4990.0, 4990.0))
        run = FakeRun(loaded=False)
        state = [0.0]
        assert m.ensure_overseer_loaded(run, 5000.0, state, plist=plist, local_disabled=local_disabled,
                                        maintenance_marker=marker) == "maintenance"
        assert run.actions() == [], run.actions()
        assert state[0] == 0.0, "standing down must not consume the re-bootstrap cooldown"

        # Opposite edge: the same marker past its grace no longer blocks recovery (a stuck marker cannot strand the overseer).
        run = FakeRun(loaded=False)
        later = 4990.0 + m.MAINTENANCE_GRACE_DEFAULT_SEC + 1
        assert m.ensure_overseer_loaded(run, later, state, plist=plist, local_disabled=local_disabled,
                                        maintenance_marker=marker) == "recovered"
        assert len(run.actions()) == 3

        # No marker at all -> recovery as before; a loaded job is never touched even while a marker is fresh.
        run = FakeRun(loaded=False)
        assert m.ensure_overseer_loaded(run, 99999.0, [0.0], plist=plist, local_disabled=local_disabled,
                                        maintenance_marker=os.path.join(d, "absent")) == "recovered"
        os.utime(marker, (99990.0, 99990.0))
        run = FakeRun(loaded=True)
        assert m.ensure_overseer_loaded(run, 100000.0, [0.0], plist=plist, local_disabled=local_disabled,
                                        maintenance_marker=marker) == "loaded"
        assert run.actions() == []

        # Same grace knob the overseer reads: a zero grace disables the stand-down.
        assert m.maintenance_active(marker, 100000.0, env={"APPLEWORM_MAINTENANCE_RESTART_GRACE_SEC": "0"}) is False
        assert m.maintenance_active(marker, 100000.0, env={"APPLEWORM_MAINTENANCE_RESTART_GRACE_SEC": "bogus"}) is True
        assert m.maintenance_active(os.path.join(d, "absent"), 100000.0) is False

        # A probe that raises is treated as loaded (never thrash on a flaky probe).
        def boom(*a, **k):
            raise OSError("launchctl probe failed")
        assert m.overseer_job_loaded(boom) is True

    print("test-wedge-watchdog-overseer: OK")


if __name__ == "__main__":
    main()
