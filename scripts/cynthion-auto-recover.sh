#!/bin/zsh -l
# Bounded software-only auto-recovery for the Cynthion r1.4 on M2.
#
# Runs the full safe reset escalation (none require human hands), re-checking
# the CONFIGURE path (not just liveness) after each step, because a board can
# open its control plane yet still time out the SET_CONFIGURATION status-stage
# ACK (control_send), leaving macOS with ZERO IOUSBHostInterface children:
#   1. Reap stale user-space processes holding the device.
#   2. apollo force-offline  (promote a hung Apollo stub).
#   3. apollo reconfigure    (reload the ECP5 FPGA from SPI flash; = PROGRAM btn).
#   4. cynthion.reset()      (SoC reset verb over libgreat).
#   5. pyusb dev.reset()     (USB bus reset to the specific Cynthion).
#   6. uhubctl VBUS cycle    (ONLY if on a per-port-power-switching (PPPS) hub).
#
# Success requires APPLEWORM_CYNTHION_DEEP=1 preflight (liveness + a real
# control_send configure probe), so a degraded-but-alive board is NEVER
# reported RECOVERED/ALREADY_OK -- that false-green (liveness mistaken for
# drivable) is what let a wedged board get parked and rot. If this script
# exits non-zero, the wedge survives every software reset and needs a VBUS
# power-cycle; macOS has no per-port USB power control without a PPPS hub, so
# that is a physical unplug/replug. Do NOT reset the whole USB bus or unload
# kernel drivers on the live M2; that would drop other devices.
#
# Exit codes:
#   0  recovery succeeded; deep preflight now passes
#   1  software recovery exhausted; physical VBUS power-cycle required
#   2  environment broken
#
# Usage:
#   scripts/cynthion-auto-recover.sh [--dry-run]
set -u

export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${APPLEWORM_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

PY="/usr/bin/python3"
PREFLIGHT="$ROOT/scripts/cynthion-preflight.sh"
CYNTHION_VID=0x1d50
CYNTHION_PID=0x615b

# All human-readable diagnostics go to stderr; stdout is reserved for the
# final machine-readable result.
log() { echo "[cynthion-auto-recover] $*" >&2; }
emit() { echo "$*"; }

[[ -x "$PY" ]] || { log "$PY missing"; exit 2; }
[[ -x "$PREFLIGHT" ]] || { log "$PREFLIGHT missing"; exit 2; }

# drivable: the ONLY success oracle. Deep preflight runs liveness (steps 1-3)
# then the control_send configure probe; preflight exits before the ~11s probe
# if the board is not even alive, so the probe runs only when it could succeed.
# Overridable for tests via APPLEWORM_CYNTHION_DRIVABLE (0|1).
drivable() {
  if [[ -n "${APPLEWORM_CYNTHION_DRIVABLE:-}" ]]; then
    [[ "$APPLEWORM_CYNTHION_DRIVABLE" == "1" ]]; return
  fi
  APPLEWORM_CYNTHION_DEEP=1 "$PREFLIGHT" --brief >/dev/null 2>&1
}

enumerate() {
  ioreg -p IOUSB -l -w0 2>/dev/null | grep -qiE "Facedancer|Cynthion Project|1d50:615b|1d50[[:space:]]+615b|0x1d50[^a-zA-Z0-9]*0x615b"
}

# Fast path: if the configure path already works, do nothing.
if drivable; then
  log "deep preflight already passes (configure path OK); no recovery needed"
  emit "ALREADY_OK"
  exit 0
fi

# Step 1: reap any stale Python/facedancer/apollo processes that may hold the
# USB device open. Safe; often fixes a hung emulation session.
log "reaping stale Cynthion-related processes"
if [[ $DRY_RUN -eq 0 ]]; then
  for sig in TERM KILL; do
    pgrep -f 'usb_desc_fuzz|facedancer|apollo|cynthion' 2>/dev/null | while read -r pid; do
      # Never kill the APPLEWORM overseer/hunter or our own shell.
      if [[ "$pid" != "$$" ]] && ! ps -p "$pid" -o command= | grep -qE 'overseer|hunt-(orchestrator|claude)|hunt-codex|canary-restart|cynthion-auto-recover'; then
        kill -$sig "$pid" 2>/dev/null || true
      fi
    done
    sleep 1
  done
else
  log "dry-run: would send TERM then KILL to stale usb_desc_fuzz/facedancer/apollo/cynthion processes"
fi
if drivable; then log "recovered after process reap"; emit "RECOVERED_BY_REAP"; exit 0; fi

# Step 2: apollo force-offline. Promotes a hung Apollo stub. Do not retry.
log "attempting apollo force-offline (bounded 15s)"
if [[ $DRY_RUN -eq 0 ]]; then
  timeout 15 apollo force-offline 2>/dev/null || log "apollo force-offline failed/timed out"
else
  log "dry-run: would run 'timeout 15 apollo force-offline'"
fi
if drivable; then log "recovered after apollo force-offline"; emit "RECOVERED_BY_APOLLO_FORCE_OFFLINE"; exit 0; fi

# Step 3: apollo reconfigure. Reloads the ECP5 FPGA from SPI flash -- the
# software equivalent of a PROGRAM-button press. Clears wedged FPGA gateware.
if enumerate; then
  log "attempting apollo reconfigure (bounded 25s)"
  if [[ $DRY_RUN -eq 0 ]]; then
    timeout 25 apollo reconfigure 2>/dev/null || log "apollo reconfigure failed/timed out"
    sleep 3
  else
    log "dry-run: would run 'timeout 25 apollo reconfigure'"
  fi
  if drivable; then log "recovered after apollo reconfigure"; emit "RECOVERED_BY_APOLLO_RECONFIGURE"; exit 0; fi
fi

# Step 4: cynthion.reset() SoC reset verb (reboots the device microcontroller
# over libgreat, when the command transport is responsive).
if enumerate; then
  log "attempting cynthion.reset() SoC verb (bounded 15s)"
  if [[ $DRY_RUN -eq 0 ]]; then
    timeout 15 "$PY" - <<'PY' 2>/dev/null || log "cynthion.reset() failed/timed out/rejected"
import cynthion, sys
try:
    cynthion.Cynthion().reset()
except Exception:
    sys.exit(1)
PY
    sleep 3
  else
    log "dry-run: would run cynthion.Cynthion().reset()"
  fi
  if drivable; then log "recovered after cynthion.reset()"; emit "RECOVERED_BY_CYNTHION_RESET"; exit 0; fi
fi

# Step 5: USB device reset via pyusb (bus reset to the specific Cynthion).
# Only works when the device is still enumerated.
if enumerate; then
  log "attempting pyusb dev.reset() on 1d50:615b (bounded 15s)"
  if [[ $DRY_RUN -eq 0 ]]; then
    timeout 15 "$PY" - <<PY 2>/dev/null || log "pyusb reset failed/timed out"
import usb.core, sys
dev = usb.core.find(idVendor=${CYNTHION_VID}, idProduct=${CYNTHION_PID})
if dev is None:
    sys.exit(1)
dev.reset()
PY
    sleep 2
  else
    log "dry-run: would run pyusb dev.reset() on idVendor=${CYNTHION_VID} idProduct=${CYNTHION_PID}"
  fi
  if drivable; then log "recovered after pyusb device reset"; emit "RECOVERED_BY_USB_DEVICE_RESET"; exit 0; fi
else
  log "Cynthion not enumerated; skipping pyusb device reset (no device to reset)"
fi

# Step 6: VBUS power-cycle via uhubctl -- the only reset that cycles the SoC
# power domain, and the one that makes recovery fully autonomous. Works ONLY if
# the Cynthion is on a per-port-power-switching (PPPS) hub. On hubs without PPPS
# (the M2's internal hubs) uhubctl reports no compatible devices and this is a
# no-op + guidance. We cycle ONLY the Cynthion's own port, never a whole hub
# blindly (that would drop other devices), and only when exactly one port maps
# to the Cynthion. (Port-cycle path is pending validation on a real PPPS hub.)
if command -v uhubctl >/dev/null 2>&1 && uhubctl 2>/dev/null | grep -qiE 'Current status for hub'; then
  MAP=$(uhubctl 2>/dev/null | awk '
    /^Current status for hub/ { loc=$5; sub(/[:,]$/,"",loc) }
    tolower($0) ~ /port[ ]*[0-9]+:/ && /1d50:615b/ { p=$2; gsub(/[^0-9]/,"",p); print loc, p }
  ')
  NMATCH=$(printf "%s\n" "$MAP" | grep -c '[0-9]')
  if [[ "$NMATCH" == "1" ]]; then
    HUB_LOC=$(printf "%s\n" "$MAP" | awk '{print $1}')
    HUB_PORT=$(printf "%s\n" "$MAP" | awk '{print $2}')
    log "attempting uhubctl VBUS power-cycle: hub $HUB_LOC port $HUB_PORT (PPPS hub detected)"
    if [[ $DRY_RUN -eq 0 ]]; then
      timeout 20 uhubctl -l "$HUB_LOC" -p "$HUB_PORT" -a cycle -d 2 2>/dev/null || log "uhubctl cycle failed"
      sleep 3
    else
      log "dry-run: would run uhubctl -l $HUB_LOC -p $HUB_PORT -a cycle"
    fi
    if drivable; then log "recovered after uhubctl VBUS power-cycle"; emit "RECOVERED_BY_VBUS_POWERCYCLE"; exit 0; fi
  else
    log "PPPS hub present but Cynthion port mapping ambiguous ($NMATCH matches); not cycling"
  fi
else
  log "no PPPS hub for the Cynthion; software VBUS power-cycle unavailable -- put the board on a per-port-power hub to make recovery fully autonomous"
fi

# All software resets exhausted. The configure-path wedge (SET_CONFIGURATION
# control_send timeout) survives process reap, FPGA reconfigure, SoC reset, and
# USB bus reset; only removing VBUS resets it. macOS has no per-port USB power
# control without a PPPS hub, so this is a physical action.
log "software recovery exhausted; configure path still wedged"
emit "NEEDS_PHYSICAL_RECOVERY: unplug/replug the Cynthion (VBUS power-cycle), or move it onto a per-port-power (PPPS) hub so uhubctl can cycle it autonomously"
exit 1
