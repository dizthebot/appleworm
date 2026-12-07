#!/bin/zsh -l
# Bounded software-only auto-recovery for the Cynthion r1.4 on M2.
#
# Tries the safe control-plane resets that do not require human hands:
#   1. Reap stale user-space processes holding the device.
#   2. Apollo force-offline to promote a hung Apollo stub.
#   3. USB device reset via pyusb (a bus reset to the specific Cynthion).
#
# If this script exits non-zero, the board needs physical replug/PROGRAM
# button reset or a separate control host. Do NOT reset the whole USB bus
# or unload kernel drivers on the live M2; that would drop other devices.
#
# Exit codes:
#   0  recovery succeeded; preflight should now pass
#   1  software recovery exhausted; physical action required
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

# Fast path: if it already works, do nothing.
if "$PREFLIGHT" --brief >/dev/null 2>&1; then
  log "preflight already passes; no recovery needed"
  emit "ALREADY_OK"
  exit 0
fi

enumerate() {
  ioreg -p IOUSB -l -w0 2>/dev/null | grep -qiE "Facedancer|Cynthion Project|1d50:615b|1d50[[:space:]]+615b|0x1d50[^a-zA-Z0-9]*0x615b"
}

# Step 1: reap any stale Python/facedancer/apollo processes that may hold
# the USB device open. This is safe and often fixes a hung emulation session.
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

if "$PREFLIGHT" --brief >/dev/null 2>&1; then
  log "preflight passes after process reap"
  emit "RECOVERED_BY_REAP"
  exit 0
fi

# Step 2: try apollo force-offline with a tight timeout. This promotes a
# hung Apollo stub to full control. Do not retry; if it hangs once it will
# hang again.
log "attempting apollo force-offline (bounded 15s)"
if [[ $DRY_RUN -eq 0 ]]; then
  timeout 15 apollo force-offline 2>/dev/null || log "apollo force-offline failed/timed out"
else
  log "dry-run: would run 'timeout 15 apollo force-offline'"
fi

if "$PREFLIGHT" --brief >/dev/null 2>&1; then
  log "preflight passes after apollo force-offline"
  emit "RECOVERED_BY_APOLLO_FORCE_OFFLINE"
  exit 0
fi

# Step 3: USB device reset via pyusb. This sends a USB bus reset to the
# specific Cynthion device. It only works when the device is still enumerated;
# if ioreg shows nothing, there is nothing to reset in software.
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
  else
    log "dry-run: would run pyusb dev.reset() on idVendor=${CYNTHION_VID} idProduct=${CYNTHION_PID}"
  fi

  if "$PREFLIGHT" --brief >/dev/null 2>&1; then
    log "preflight passes after pyusb device reset"
    emit "RECOVERED_BY_USB_DEVICE_RESET"
    exit 0
  fi
else
  log "Cynthion not enumerated; skipping pyusb device reset (no device to reset)"
fi

# Software-only recovery is exhausted. Do not touch kernel drivers or power
# rails on the live M2; that is a human/separate-host action.
log "software recovery exhausted"
emit "NEEDS_PHYSICAL_RECOVERY"
exit 1
