#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
WATCHDOG="$ROOT/scripts/tart-vm-health-watchdog.sh"
REAPER="$ROOT/scripts/reap-stale-tart-runners.py"

python3 - "$WATCHDOG" "$REAPER" <<'PY'
import pathlib
import re
import subprocess
import sys

text = pathlib.Path(sys.argv[1]).read_text()
reaper = pathlib.Path(sys.argv[2])

if not re.search(r"cleanup_watchdog\(\).*?cleanup_test_vm.*?cleanup_lock", text, re.S):
    raise SystemExit("watchdog exit cleanup must delete the current probe before releasing the store lock")
if "trap cleanup_watchdog EXIT INT TERM" not in text:
    raise SystemExit("all watchdog exits must use the combined probe-and-lock cleanup trap")
if not re.search(r"reap_stale_test_vms\(\).*?startswith\(\"appleworm-tart-health-test-\"\)", text, re.S):
    raise SystemExit("watchdog must reap stale probe clones by the exact probe prefix")
if not re.search(r"reap_stale_test_vms\s*\n", text):
    raise SystemExit("watchdog must invoke stale probe cleanup while holding the Tart store lock")

system_limit = re.search(
    r'if \[ -f "\$run_log" \].*?SYSTEM_LIMIT:.*?return 2',
    text,
    re.S,
) or re.search(
    r'echo "\$out" \| grep -qiE ".*?(?:system limit|exceeds the system limit|run-slot contention|fleet full|fleet capacity)".*?SYSTEM_LIMIT base=\$b: deferring health check.*?return 2',
    text,
    re.S,
)
if not system_limit:
    raise SystemExit("system-limit opposite edge must remain a typed defer return")

if not reaper.is_file():
    raise SystemExit("routine unmanaged Tart runner reaper is missing")
if not re.search(r"reap_stale_unmanaged_runners\s*\n", text):
    raise SystemExit("watchdog must reap stale unmanaged runners on every locked tick")
if not re.search(r'reap_stale_unmanaged_runners\(\).*?kill_pg "\$orphan_pid"', text, re.S):
    raise SystemExit("watchdog must terminate the selected stale Tart process group/tree")

# verify-vm owns the same non-reentrant store lock. The watchdog must finish
# its direct Tart cleanup and release that lock before invoking the first smoke
# run, otherwise parent and child deadlock until the feedback watchdog fires.
smoke_loop = text.find('for b in "${bases[@]}"; do')
lock_release = text.find("cleanup_lock", text.find("reap_stale_unmanaged_runners\n"))
if smoke_loop < 0 or lock_release < 0 or lock_release > smoke_loop:
    raise SystemExit("watchdog must release the Tart store lock before the first verify-vm smoke loop")

# run_smoke_test already uses verify-vm and records the doctor observation.
# A second all-base pass doubles VM work and can recreate pairing debt.
if "record_verify_vm_smoke_observations" in text:
    raise SystemExit("watchdog must not run a redundant second verify-vm smoke pass")

no_reboot = re.search(r'if \[ "\$NO_REBOOT" = "1" \]; then(?P<body>.*?)\nfi\n\nlog "RECOVER:', text, re.S)
if not no_reboot:
    raise SystemExit("watchdog NO_REBOOT alert block is missing")
no_reboot_body = no_reboot.group("body")
if not re.search(r'alert_id="tart-vm-health-watchdog-no-reboot-\$\(date -u \+%Y%m%dT%H%M%SZ\)"', no_reboot_body):
    raise SystemExit("NO_REBOOT feedback path must use an explicit id for action/observation pairing")
if not re.search(r'feedback action[\s\S]*-id "\$alert_id"[\s\S]*-loop-kind proactive[\s\S]*-loop-trigger schedule[\s\S]*-progress-marker', no_reboot_body):
    raise SystemExit("NO_REBOOT feedback action must declare proactive scheduled loop shape and a progress marker")
if not re.search(r'feedback observation[\s\S]*-id "\$alert_id"[\s\S]*-failure-class transient-infra[\s\S]*-failure-subtype tart-vm[\s\S]*-next-action retry-later', no_reboot_body):
    raise SystemExit("NO_REBOOT feedback action must be paired with a typed tart-vm retry-later observation")
if "appleworm-mem intervene -tier loop -scope tart-vm-health-watchdog" not in no_reboot_body:
    raise SystemExit("NO_REBOOT feedback observation must carry a structured memory command")

# The health watchdog is itself a recovery boundary. Its verify-vm child must
# have an outer deadline so an internal store-lock, clone, boot, or guest-agent
# wedge cannot monopolize the global verify-vm run slot until an operator kills
# the watchdog. The shared wrapper also reaps descendants on timeout.
if 'APPLEWORM_TART_HEALTH_SMOKE_TIMEOUT_SECONDS' not in text:
    raise SystemExit("watchdog smoke deadline must be configurable for deterministic testing")
if not re.search(
    r'bounded-command\.sh"\s+--deadline\s+"\$SMOKE_TIMEOUT_SECONDS"\s+--.*?verify-vm\s+-smoke',
    text,
    re.S,
):
    raise SystemExit("every watchdog verify-vm smoke must use the shared descendant-killing deadline")
if not re.search(r'DEADLINE_EXCEEDED=1.*?UNHEALTHY', text, re.S):
    raise SystemExit("a watchdog smoke deadline must be classified as unhealthy, not fleet contention")

# Periodic health probes must not manufacture verify-vm feedback failures when
# the single Tart fleet slot is already occupied. The watchdog must check the
# current fleet before invoking the feedback-producing verify-vm command; the
# verifier's own admission remains the race-safe second line of defense.
if not re.search(
    r'tart_fleet_has_capacity\(\).*?tart list --format json.*?APPLEWORM_VERIFY_VM_MAX_CONCURRENT',
    text,
    re.S,
):
    raise SystemExit("watchdog must derive fleet availability from live Tart inventory and the configured cap")
# The whole script runs under `set -e`, so a bare failing function call aborts the
# tick. Every smoke invocation must capture its status through `||`; written as
# `run_smoke_test "$b"` + `rc=$?` the recovery ladder, the failure counter, the
# state file, the reboot/alert escalation, and every later base become
# unreachable while this contract still passes (runtime-host.example, 2026-09-03).
if re.search(r'run_smoke_test\s+"\$b"\s*\n\s*(?:local\s+)?rc=\$\?', text):
    raise SystemExit("smoke status must be captured with `|| rc=$?`; a bare call exits the tick under set -e")
if len(re.findall(r'run_smoke_test\s+"\$b"\s*\|\|\s*rc=\$\?', text)) != 2:
    raise SystemExit("both the first-pass and the post-cleanup retry smoke must capture status set -e-safely")

run_smoke = re.search(r'run_smoke_test\(\)\s*\{(?P<body>.*?)\n\}', text, re.S)
if not run_smoke:
    raise SystemExit("could not locate run_smoke_test")
body = run_smoke.group("body")
capacity = body.find("tart_fleet_has_capacity")
verify_vm = body.find('"$MEM" verify-vm')
if capacity < 0 or verify_vm < 0 or capacity > verify_vm:
    raise SystemExit("watchdog must defer on a full fleet before invoking verify-vm")
if not re.search(r'if ! tart_fleet_has_capacity; then.*?return 2', body, re.S):
    raise SystemExit("full-fleet preflight must use the existing typed defer return")

ps_fixture = """\
101 1 00:06:01 tart run appleworm-vm-orphan --no-graphics
102 77 00:20:00 tart run appleworm-vm-parent-owned --no-graphics
103 1 00:02:00 tart run appleworm-vm-young --no-graphics
104 1 01:00:00 tart run macos-26.6-25g72-sipon --no-graphics
105 1 01:00:00 tart run appleworm-vm-protected --no-graphics
106 1 01:00:00 tart run unrelated-vm --no-graphics
"""
result = subprocess.run(
    [sys.executable, str(reaper), "--protected", "appleworm-vm-protected", "--min-age-seconds", "300"],
    input=ps_fixture,
    text=True,
    capture_output=True,
    check=True,
)
if result.stdout.split() != ["101", "104"]:
    raise SystemExit(f"reaper selected unsafe or incomplete PID set: {result.stdout!r}")

exec_fixture = """\
201 1 01:04:26 /opt/homebrew/bin/tart exec macos-27.0-26a5388g-sipon /bin/sh -c sudo /bin/zsh /tmp/vp.zsh
202 77 01:04:26 /opt/homebrew/bin/tart exec macos-27.0-26a5388g-sipon /bin/sh -c live
203 1 00:02:00 /opt/homebrew/bin/tart exec macos-27.0-26a5388g-sipon /bin/sh -c young
204 201 01:04:26 /opt/homebrew/bin/tart run macos-27.0-26a5388g-sipon --no-graphics
205 1 01:04:26 /opt/homebrew/bin/tart exec unrelated-vm /bin/sh -c raw
"""
result = subprocess.run(
    [sys.executable, str(reaper), "--protected", "macos-27.0-26a5388g-sipon", "--min-age-seconds", "300"],
    input=exec_fixture,
    text=True,
    capture_output=True,
    check=True,
)
if result.stdout.split() != ["201"]:
    raise SystemExit(f"reaper must select only stale orphaned tart exec parents, got: {result.stdout!r}")

protected_live_fixture = """\
301 1 01:04:26 /opt/homebrew/bin/tart run macos-27.0-26a5388g-sipon --no-graphics
302 77 01:04:26 /opt/homebrew/bin/tart exec macos-27.0-26a5388g-sipon /bin/sh -c live
"""
result = subprocess.run(
    [sys.executable, str(reaper), "--protected", "macos-27.0-26a5388g-sipon", "--min-age-seconds", "300"],
    input=protected_live_fixture,
    text=True,
    capture_output=True,
    check=True,
)
if result.stdout.split() != []:
    raise SystemExit(f"reaper must not stop a protected base while a live exec targets it, got: {result.stdout!r}")

# A generated multiline/heredoc shell can become the PPID-1 owner of Tart exec.
# Its unmatched quoting makes shlex parsing fail, so selection must follow the
# process ancestry to the descendant exec and also release the detached run.
heredoc_tree_fixture = """\
401 1 01:04:26 zsh -c "V=macos-27.0-26a5388g-sipon; cat heredoc
402 401 01:04:25 /opt/homebrew/bin/tart exec macos-27.0-26a5388g-sipon /bin/sh -c live
403 1 01:04:24 /opt/homebrew/bin/tart run macos-27.0-26a5388g-sipon --no-graphics
"""
result = subprocess.run(
    [sys.executable, str(reaper), "--protected", "macos-27.0-26a5388g-sipon", "--min-age-seconds", "300"],
    input=heredoc_tree_fixture,
    text=True,
    capture_output=True,
    check=True,
)
if result.stdout.split() != ["401", "403"]:
    raise SystemExit(f"reaper must select the stale heredoc Tart tree, got: {result.stdout!r}")

clone_prefix_fixture = """\
501 1 01:00:00 tart run avhs-vm-4242 --no-graphics
502 1 01:00:00 tart run avhs-vm-retained-guest --no-graphics
503 1 01:00:00 /opt/homebrew/bin/tart exec avhs-vm-4242 /bin/sh -c stale
504 77 01:00:00 tart run avhs-vm-5151 --no-graphics
"""
result = subprocess.run(
    [sys.executable, str(reaper), "--protected", "macos-27.0-26a5388g-sipon", "--clone-prefix", "avhs-vm", "--min-age-seconds", "300"],
    input=clone_prefix_fixture,
    text=True,
    capture_output=True,
    check=True,
)
if result.stdout.split() != ["501", "503"]:
    raise SystemExit(f"reaper must reap orphaned configured-prefix clones and their stale exec only, got: {result.stdout!r}")
result = subprocess.run(
    [sys.executable, str(reaper), "--protected", "macos-27.0-26a5388g-sipon", "--min-age-seconds", "300"],
    input=clone_prefix_fixture,
    text=True,
    capture_output=True,
    check=True,
)
if result.stdout.split() != []:
    raise SystemExit(f"without --clone-prefix the configured-prefix clones are not owned, got: {result.stdout!r}")

young_heredoc_tree_fixture = """\
411 1 00:02:00 zsh -c "V=macos-27.0-26a5388g-sipon; cat heredoc
412 411 00:01:59 /opt/homebrew/bin/tart exec macos-27.0-26a5388g-sipon /bin/sh -c live
413 1 00:01:58 /opt/homebrew/bin/tart run macos-27.0-26a5388g-sipon --no-graphics
"""
result = subprocess.run(
    [sys.executable, str(reaper), "--protected", "macos-27.0-26a5388g-sipon", "--min-age-seconds", "300"],
    input=young_heredoc_tree_fixture,
    text=True,
    capture_output=True,
    check=True,
)
if result.stdout.split() != []:
    raise SystemExit(f"reaper must preserve a young heredoc Tart tree, got: {result.stdout!r}")
PY

echo "tart watchdog cleanup contract: PASS"
