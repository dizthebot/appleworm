#!/bin/bash
# Sourced helper (not executed): the ONE place that runs `packer build` for the SIP-on Setup
# Assistant template (scripts/tart-sipon-ipsw.pkr.hcl) with a VNC-stall guard.
#
# Failure this closes: the template's boot_command waits on OCR text. When the VZ VNC server stops
# delivering frames the plugin logs only `Framebuffer update timed out ...` / `Requesting full frame
# buffer update ...` pairs forever, the guest sits idle, and the build holds one of the two macOS VM
# slots until the multi-hour bounded-command deadline. Process liveness is not progress: the build
# is killed once the Packer log gains no line OTHER than those two noise lines for
# PACKER_VNC_STALL_SEC seconds, the half-built VM is removed via the caller's cleanup hook, and the
# build is retried PACKER_VNC_STALL_RETRIES times.
#
# Callers (tart-cve-victim-stage.sh, tart-base-refresh.sh) must set ROOT, and may define:
#   log()                      -- logger (falls back to echo)
#   PACKER_STALL_CLEANUP_FN    -- name of a function called with the VM name to delete the half-built VM
#
# Tunables (read ONLY here):
#   APPLEWORM_PACKER_VNC_STALL_SEC      stall window, default 900 (a 27.3 build recovered after exactly 600s of noise-only lines)
#   APPLEWORM_PACKER_VNC_STALL_RETRIES  rebuilds after a stall, default 1

PACKER_VNC_STALL_EXIT=123
PACKER_VNC_STALL_SEC="${APPLEWORM_PACKER_VNC_STALL_SEC:-900}"
PACKER_VNC_STALL_RETRIES="${APPLEWORM_PACKER_VNC_STALL_RETRIES:-1}"
# Only the plugin's framebuffer-timeout and full-frame-request lines are noise; anything else counts as progress.
PACKER_VNC_STALL_IGNORE_REGEX='Framebuffer update timed out after [0-9]+s\. (Moving mouse to trigger update|Switching to full)|Requesting full frame buffer update for [0-9]+x[0-9]+'

packer_stall_log() {
	if declare -F log >/dev/null 2>&1; then log "$*"; else echo "$*"; fi
}

# run_sipon_packer_guarded <deadline-sec> <packer-log> <vm-name> <output-log> <packer build args...>
# rc = rc of the final attempt (PACKER_VNC_STALL_EXIT when it stalled). Sets PACKER_STALL_ATTEMPTS.
run_sipon_packer_guarded() {
	psg_deadline="$1"; psg_plog="$2"; psg_vm="$3"; psg_out="$4"
	shift 4
	case "$psg_deadline" in
		""|*[!0-9]*|0) psg_deadline=31536000 ;;
	esac
	case "$PACKER_VNC_STALL_RETRIES" in ""|*[!0-9]*) PACKER_VNC_STALL_RETRIES=1 ;; esac
	case "$PACKER_VNC_STALL_SEC" in ""|*[!0-9]*|0) PACKER_VNC_STALL_SEC=900 ;; esac
	if [ ! -x "$ROOT/scripts/bounded-command.sh" ]; then
		PACKER_STALL_ATTEMPTS=1
		PACKER_LOG=1 PACKER_LOG_PATH="$psg_plog" packer build "$@" >>"$psg_out" 2>&1
		return $?
	fi
	PACKER_STALL_ATTEMPTS=0
	while :; do
		PACKER_STALL_ATTEMPTS=$((PACKER_STALL_ATTEMPTS + 1))
		PACKER_LOG=1 PACKER_LOG_PATH="$psg_plog" "$ROOT/scripts/bounded-command.sh" --deadline "$psg_deadline" \
			--stall-log "$psg_plog" --stall-seconds "$PACKER_VNC_STALL_SEC" \
			--stall-ignore "$PACKER_VNC_STALL_IGNORE_REGEX" -- packer build "$@" >>"$psg_out" 2>&1
		psg_rc=$?
		[ "$psg_rc" -eq "$PACKER_VNC_STALL_EXIT" ] || return "$psg_rc"
		packer_stall_log "VNC_STALL: packer build for $psg_vm made no progress for ${PACKER_VNC_STALL_SEC}s (attempt $PACKER_STALL_ATTEMPTS of $((PACKER_VNC_STALL_RETRIES + 1))); log=$psg_plog"
		# The wrapper's TERM/KILL may not give Packer time to run its own cleanup; remove the half-built VM
		# so the retry (and any later RESUME probe) cannot pick it up.
		if [ -n "${PACKER_STALL_CLEANUP_FN:-}" ] && declare -F "$PACKER_STALL_CLEANUP_FN" >/dev/null 2>&1; then
			"$PACKER_STALL_CLEANUP_FN" "$psg_vm" || true
		fi
		[ "$PACKER_STALL_ATTEMPTS" -le "$PACKER_VNC_STALL_RETRIES" ] || return "$psg_rc"
	done
}
