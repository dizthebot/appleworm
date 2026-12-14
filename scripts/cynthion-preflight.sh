#!/bin/zsh -l
# Deterministic Cynthion r1.4 preflight for APPLEWORM autonomous USB work.
#
# Checks physical enumeration, Python toolchain, Apollo control plane,
# and Facedancer/Moondancer backend readiness. Exits cleanly only when
# the board can be driven in software without human action.
#
# Exit codes:
#   0  board is ready for autonomous Cynthion work
#   1  transient infrastructure blocker (replug/PROGRAM button/separate host needed)
#   2  bad environment / missing tools
#   3  unexpected error
#
# Usage:
#   scripts/cynthion-preflight.sh [--brief]
#
# Test hooks (override individual probes without changing the script):
#   APPLEWORM_CYNTHION_PY      path to python interpreter (default: /usr/bin/python3)
#   APPLEWORM_CYNTHION_IOREG   command that prints ioreg-style USB output
#   APPLEWORM_CYNTHION_APOLLO  command that prints apollo info output
#   APPLEWORM_CYNTHION_PROBE   command that prints supports_moondancer/backend_cynthion_ok lines
set -u

export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${APPLEWORM_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
BRIEF=0
[[ "${1:-}" == "--brief" ]] && BRIEF=1

PY="${APPLEWORM_CYNTHION_PY:-/usr/bin/python3}"
IOREG_CMD="${APPLEWORM_CYNTHION_IOREG:-ioreg -p IOUSB -l -w0}"
APOLLO_CMD="${APPLEWORM_CYNTHION_APOLLO:-apollo info}"
PROBE_CMD="${APPLEWORM_CYNTHION_PROBE:-$PY -}"

REQUIRED_PYTHON_MODULES=(cynthion facedancer apollo_fpga)
CYNTHION_VID="1d50"
CYNTHION_PID="615b"
CYNTHION_SERIAL="276585df30c460de"

log() {
  if [[ $BRIEF -eq 0 ]]; then
    echo "[cynthion-preflight] $*" >&2
  fi
}

fail_env() {
  echo "ENV_FAIL: $*" >&2
  exit 2
}

fail_infra() {
  echo "INFRA_FAIL: $*" >&2
  exit 1
}

[[ -x "$PY" ]] || fail_env "$PY not executable"

for mod in "${REQUIRED_PYTHON_MODULES[@]}"; do
  "$PY" -c "import $mod" 2>/dev/null || fail_env "python module $mod missing in $PY"
done

# 1. Physical enumeration. A missing device is the most common failure mode
#    after a hung emulation session; it cannot be fixed in software.
#    Match the product string, vendor string, or explicit VID:PID forms.
#    Avoid matching bare PID fragments in unrelated metadata.
IOREG_OUT=$(bash -c "$IOREG_CMD" 2>/dev/null)
if ! echo "$IOREG_OUT" | grep -qiE "Facedancer|Cynthion Project|1d50:615b|1d50[[:space:]]+615b|0x1d50[^a-zA-Z0-9]*0x615b"; then
  fail_infra "Cynthion not enumerated on USB (expected VID:$CYNTHION_VID PID:$CYNTHION_PID serial:$CYNTHION_SERIAL). Physical replug, PROGRAM-button reset, or separate control host required."
fi

log "USB enumeration OK"

# 2. Apollo control plane. This must answer quickly; a hung Apollo stub means
#    the board is in an unrecoverable-from-software state.
#    Use the `apollo` binary (Homebrew Python) rather than /usr/bin/python3 -m apollo,
#    because the latter resolves to Xcode python which lacks the apollo CLI module.
APOLLO_OUT=$(timeout 15 bash -c "$APOLLO_CMD" 2>&1) || \
  fail_infra "apollo info timed out or failed: $APOLLO_OUT"
log "apollo info OK"

# 3. cynthion.Cynthion() must open without LIBUSB_ERROR_OTHER / no-langid.
if [[ -n "${APPLEWORM_CYNTHION_PROBE:-}" ]]; then
  CYNTHION_CHECK=$(timeout 15 bash -c "$PROBE_CMD" 2>&1) || fail_infra "cynthion.Cynthion() probe timed out"
else
  CYNTHION_CHECK=$(timeout 15 "$PY" - <<'PY' 2>&1
import signal, sys
signal.alarm(10)
import cynthion
from facedancer.backends.moondancer import MoondancerApp
try:
    d = cynthion.Cynthion()
except Exception as e:
    print(f"CYNTHION_OPEN_FAIL:{type(e).__name__}:{e}")
    sys.exit(0)
print("supports_moondancer", d.supports_api("moondancer"))
print("backend_cynthion_ok", MoondancerApp.appropriate_for_environment("cynthion"))
PY
) || fail_infra "cynthion.Cynthion() probe timed out"
fi

if echo "$CYNTHION_CHECK" | grep -q "CYNTHION_OPEN_FAIL"; then
  fail_infra "cynthion.Cynthion() control-plane failure: $(echo "$CYNTHION_CHECK" | grep "CYNTHION_OPEN_FAIL")"
fi

if ! echo "$CYNTHION_CHECK" | grep -q "supports_moondancer.*True"; then
  fail_infra "Cynthion Moondancer API not available"
fi

if ! echo "$CYNTHION_CHECK" | grep -q "backend_cynthion_ok.*True"; then
  fail_infra "BACKEND=cynthion not appropriate for this environment"
fi

log "control plane OK"

# 4. Configure path (deep, opt-in). Liveness (steps 1-3) does NOT prove the
#    board is drivable: the SET_CONFIGURATION zero-length status-stage ACK
#    (control_send to Moondancer) can time out while descriptor reads still
#    work, so macOS instantiates ZERO IOUSBHostInterface children. This is the
#    gap that let a degraded board report CYNTHION_READY. It connects a benign
#    gadget (~11s), so it is opt-in: callers gating a real gadget lease, and
#    cynthion-auto-recover, set APPLEWORM_CYNTHION_DEEP=1.
if [[ "${APPLEWORM_CYNTHION_DEEP:-0}" == "1" ]]; then
  CONFIGURE_PROBE_CMD="${APPLEWORM_CYNTHION_CONFIGURE_PROBE:-$PY $ROOT/scripts/cynthion-configure-probe.py}"
  PROBE_OUT=$(timeout 40 bash -c "$CONFIGURE_PROBE_CMD" 2>&1)
  PROBE_RC=$?
  if [[ $PROBE_RC -ne 0 ]]; then
    fail_infra "configure path broken, not just liveness: ${PROBE_OUT}. Software resets (pyusb dev.reset, apollo reconfigure, cynthion.reset) do NOT clear this -- needs a VBUS power-cycle: physical unplug/replug, or 'uhubctl -a cycle' if the board is on a per-port-power-switching hub."
  fi
  log "configure path OK (SET_CONFIGURATION ACK completes)"
fi

echo "CYNTHION_READY"
exit 0
