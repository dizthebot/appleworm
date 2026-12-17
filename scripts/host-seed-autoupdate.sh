#!/bin/bash
# Keep the APPLEWORM runtime host on the newest build its enrolled macOS seed offers.
#
# Operator policy 2026-11-12: the runtime host ALWAYS tracks the latest seed so variant hunting
# and the Tart SIP-base rebuilds run against the newest shipping/beta code. This SUPERSEDES the
# earlier "the host version is an operator decision" stance for the RUNTIME host. The Tart SIP
# bases keep tracking whatever build the host lands on (com.appleworm.tart-base-refresh rebuilds them;
# doctor red until those bases exist is EXPECTED on a build bump, not a reason to re-pin).
#
# Apple Silicon auth (IMPORTANT): applying a macOS system update on Apple Silicon must be
# authenticated by a Secure Token volume owner -- passwordless sudo is NOT enough. An unattended
# install therefore needs `--user <owner> --stdinpass` with a volume-owner password. Provision it
# once (operator action), both readable only by the launchd job's user:
#   APPLEWORM_HOST_AUTOUPDATE_USER      volume-owner admin short name (default: the launchd UserName)
#   APPLEWORM_HOST_AUTOUPDATE_PASS_FILE file with that user's password, chmod 600 (default: data/host_autoupdate_cred)
# Without the credential the download still completes and stages, but the install fails
# "Failed to authenticate" -- so on Apple Silicon this script logs the exact prerequisite and
# exits WITHOUT a doomed attempt (the sustained host-seed WARN then flags it to the operator).
#
# Safety model:
# - read-only `softwareupdate --list` first (via self_audit's single-source parser); acts ONLY
#   when a macOS OS update is actually offered -- never a Command Line Tools / non-OS payload;
# - kill switch APPLEWORM_HOST_AUTOUPDATE=0 disables it with no code change;
# - launchd owns the long foreground install, so there is no detached child to be reaped, and
#   launchd does not start a second instance while this one runs through the reboot;
# - softwareupdate owns the forced update restart so loginwindow performs the post-logout handoff
#   that loads the prepared update's boot state; APPLEWORM resumes via the RunAtLoad/KeepAlive launchd
#   jobs (com.appleworm.hunt, com.appleworm.overseer, com.appleworm.selfaudit, ...);
# - a failed/bad-label/unauthenticated install exits WITHOUT rebooting, so it can never loop the
#   host -- it just retries next interval, logged.
set -euo pipefail

ROOT="${APPLEWORM_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
cd "$ROOT"
LOG="$ROOT/logs/host-seed-autoupdate.log"
mkdir -p "$ROOT/logs"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >>"$LOG"; }

ENABLED="${APPLEWORM_HOST_AUTOUPDATE:-1}"
if [ "$ENABLED" != "1" ] && [ "$ENABLED" != "true" ]; then
  log "disabled (APPLEWORM_HOST_AUTOUPDATE=$ENABLED); no-op"
  exit 0
fi

host_v="$(sw_vers -productVersion 2>/dev/null || true)"
host_b="$(sw_vers -buildVersion 2>/dev/null || true)"

# Single source of truth for "which macOS build is offered": self_audit's parser (Python). The
# actuator never re-implements the softwareupdate-catalog parse -- it consumes the one definition.
if label="$(python3 "$ROOT/scripts/self_audit.py" --host-seed-offer-label 2>>"$LOG")"; then
  :
else
  scan_rc=$?
  log "host $host_v/$host_b update scan failed (rc=$scan_rc); seed status unknown; no install or restart attempted"
  exit "$scan_rc"
fi

if [ -z "$label" ]; then
  log "host $host_v/$host_b is current with its enrolled seed; nothing to install"
  exit 0
fi

# Failure backoff: softwareupdate can report "Downloaded / Restarting..." yet the host never
# advances -- macOS reverts a beta install, or the offered build has no Tart base source so
# advancing would strand SIP-on verification. Without this the job re-downloads ~6 GB EVERY hour
# forever (observed: 26C5047e, 14+ futile cycles). Track the last attempted label + host build; if
# the same label was attempted and the host build did not change, it failed -- fall back from
# hourly to daily retries. A new offer or an advanced host resets the cycle; rm the state to force.
STATE_FILE="$ROOT/data/host_autoupdate_state"
MAX_FAILS="${APPLEWORM_HOST_AUTOUPDATE_MAX_FAILS:-2}"
BACKOFF_SEC="${APPLEWORM_HOST_AUTOUPDATE_BACKOFF_SEC:-86400}"
prev_label=""; prev_build=""; fails=0; last_ts=0
[ -r "$STATE_FILE" ] && . "$STATE_FILE" 2>/dev/null || true
now_ts="$(date +%s)"
if [ "$prev_label" = "$label" ] && [ "$prev_build" = "$host_b" ]; then
  fails=$((fails + 1))
else
  fails=0
fi
if [ "$fails" -ge "$MAX_FAILS" ] && [ $((now_ts - last_ts)) -lt "$BACKOFF_SEC" ]; then
  log "BACKOFF host $host_v/$host_b: '$label' did not advance the host after $fails failed attempt(s); backing off to $((BACKOFF_SEC/3600))h (likely no Tart base source for this build, or macOS is reverting the install). rm $STATE_FILE to force a retry."
  exit 0
fi

if [ "${APPLEWORM_HOST_AUTOUPDATE_DRY_RUN:-0}" = "1" ]; then
  log "DRY_RUN=1: host $host_v/$host_b would install '$label' + restart"
  exit 0
fi

# A restart without auto-login leaves no Aqua session after the reboot, which strands every Tart
# VM (tart create / verify-vm fail pre-boot). Require auto-login before restarting.
if [ "${APPLEWORM_HOST_AUTOUPDATE_REQUIRE_AUTOLOGIN:-1}" = "1" ]; then
  autologin_state="${APPLEWORM_HOST_AUTOUPDATE_AUTOLOGIN_PROBE:-}"
  if [ -z "$autologin_state" ]; then
    if [ -e /etc/kcpassword ] && /usr/sbin/sysadminctl -autologin status 2>&1 | grep -qi 'enabled\|is on'; then
      autologin_state=on
    else
      autologin_state=off
    fi
  fi
  if [ "$autologin_state" != "on" ]; then
    log "GUI_SESSION_PREREQUISITE_MISSING host $host_v/$host_b behind ('$label') but auto-login is off (no /etc/kcpassword); restart would strand the Tart fleet without an Aqua session; skipping install+restart (external prerequisite: enable auto-login or log in at console)"
    exit 0
  fi
fi

if ! sudo -n true 2>/dev/null; then
  log "host $host_v/$host_b behind ('$label') but passwordless sudo unavailable; cannot auto-install"
  exit 1
fi

owner_user="${APPLEWORM_HOST_AUTOUPDATE_USER:-$(id -un)}"
pass_file="${APPLEWORM_HOST_AUTOUPDATE_PASS_FILE:-$ROOT/data/host_autoupdate_cred}"
arch="$(uname -m 2>/dev/null || true)"

install_then_restart() {
  # Record only an installation that is about to be invoked. Dry runs and
  # failed sudo/credential prerequisites must not consume the retry budget.
  attempt_ts="$(date +%s)"
  { printf 'prev_label=%q\n' "$label"; printf 'prev_build=%q\n' "$host_b"; printf 'fails=%s\n' "$fails"; printf 'last_ts=%s\n' "$attempt_ts"; } > "$STATE_FILE"
  if "$@"; then
    # A plain shutdown here bypasses loginwindow's software-update logout and
    # boots the old snapshot. --force makes softwareupdate own that handoff.
    log "softwareupdate completed the forced update-restart handoff for '$label'"
    return 0
  else
    install_rc=$?
    log "softwareupdate failed for '$label' (rc=$install_rc); not rebooting"
    return "$install_rc"
  fi
}

# A major-version seed bump (26.x -> 27.x) forces the per-user Setup Assistant ("What's New",
# Apple Intelligence, Lockdown Mode, ...) on first post-update login. Auto-login logs the user in,
# but that assistant sits on top of the Aqua session waiting for a physical click, which strands
# the Tart-driving gui/501 hunter -- this took the host fully down for ~1 day on the 26->27 bump
# (2026-12-16). Pre-seed the assistant as "seen" for the auto-login user at the CURRENT product
# version so the first post-reboot login goes straight to the desktop. Idempotent + best-effort:
# never block or fail the update on this (software-only resilience fix, 2026-12-17).
suppress_setup_assistant() {
  local su pv k; local -a run
  su="${APPLEWORM_HOST_AUTOUPDATE_AUTOLOGIN_USER:-}"
  [ -z "$su" ] && su="$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null || true)"
  [ -z "$su" ] && su="$(id -un)"
  pv="$(sw_vers -productVersion 2>/dev/null || echo 0)"
  if [ "$(id -un)" = "$su" ]; then run=(defaults); else run=(sudo -u "$su" defaults); fi
  "${run[@]}" write com.apple.SetupAssistant DidSeeNewFeaturesProductVersion -string "$pv" 2>>"$LOG" || true
  for k in DidSeeIntelligence DidSeeLockdownMode DidSeeAppStore DidSeeAvatarSetup DidSeeCloudSetup \
           DidSeeSiriSetup DidSeePrivacy DidSeeTrueTone DidSeeTouchIDSetup DidSeeSyncSetup2 \
           SkipFirstLoginOptimization; do
    "${run[@]}" write com.apple.SetupAssistant "$k" -bool true 2>>"$LOG" || true
  done
  log "pre-seeded Setup Assistant as seen for '$su' at product version $pv (post-update first-login screen suppressed)"
}
suppress_setup_assistant

if [ "$arch" = "arm64" ]; then
  # Apple Silicon: the install MUST be authenticated by a Secure Token volume owner.
  if [ ! -r "$pass_file" ]; then
    log "PREREQUISITE host $host_v/$host_b behind ('$label'): Apple Silicon install needs a volume-owner credential. Provision $pass_file (chmod 600, that user's password) and set APPLEWORM_HOST_AUTOUPDATE_USER=$owner_user. The seed download still stages; install is held until the credential exists."
    exit 2
  fi
  log "host $host_v/$host_b behind; installing '$label' + restart as volume owner '$owner_user' (foreground, launchd-owned)"
  install_then_restart sudo -n /usr/sbin/softwareupdate -i "$label" --restart --force --agree-to-license --user "$owner_user" --stdinpass <"$pass_file"
fi

# Non-Apple-Silicon (or a host where sudo alone authorizes the install).
log "host $host_v/$host_b behind; installing '$label' + restart (foreground, launchd-owned)"
install_then_restart sudo -n /usr/sbin/softwareupdate -i "$label" --restart --force --agree-to-license
