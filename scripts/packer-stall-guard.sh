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
# A stall is NOT always host-side: when Setup Assistant shows a screen the template's OCR step does not
# expect, the plugin waits forever on a static screen, which the VNC server also stops updating. Before any
# retry the attempt's log (Packer truncates it per attempt) is classified by scripts/packer_stall_evidence.py;
# a `setup-screen-drift` is not retried (same template = same hang) and the caller gets PACKER_STALL_KIND /
# PACKER_STALL_EVIDENCE_JSON so it can file a template-repair blocker instead of a retryable VNC one.
#
# Callers (tart-cve-victim-stage.sh, tart-base-refresh.sh) must set ROOT, and may define:
#   log()                      -- logger (falls back to echo)
#   PACKER_STALL_CLEANUP_FN    -- name of a function called with the VM name to delete the half-built VM
#
# Tunables (read ONLY here):
#   APPLEWORM_PACKER_VNC_STALL_SEC      stall window, default 900 (a 27.3 build recovered after exactly 600s of noise-only lines)
#   APPLEWORM_PACKER_VNC_STALL_RETRIES  rebuilds after a stall, default 1
#   APPLEWORM_PACKER_STALL_PROBE_INTERVAL_SEC  how often the stuck-screen probe runs, default 30

PACKER_VNC_STALL_EXIT=123
PACKER_VNC_STALL_SEC="${APPLEWORM_PACKER_VNC_STALL_SEC:-900}"
PACKER_VNC_STALL_RETRIES="${APPLEWORM_PACKER_VNC_STALL_RETRIES:-1}"
# Only the plugin's framebuffer-timeout and full-frame-request lines are noise; anything else counts as progress.
PACKER_VNC_STALL_IGNORE_REGEX='Framebuffer update timed out after [0-9]+s\. (Moving mouse to trigger update|Switching to full)|Requesting full frame buffer update for [0-9]+x[0-9]+'

packer_stall_log() {
	if declare -F log >/dev/null 2>&1; then log "$*"; else echo "$*"; fi
}

# run_sipon_packer_guarded <deadline-sec> <packer-log> <vm-name> <output-log> <packer build args...>
# rc = rc of the final attempt (PACKER_VNC_STALL_EXIT when it stalled). Sets PACKER_STALL_ATTEMPTS and,
# on a stall, exports PACKER_STALL_KIND (vnc-stall|setup-screen-drift) and PACKER_STALL_EVIDENCE_JSON.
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
	# A stuck Setup Assistant screen keeps producing frames while the menu-bar clock ticks, so the noise-only
	# window never elapses (live 26.5 build: Siri re-observed every minute); the probe ends a build stuck on
	# one screen after a click for the same window.
	psg_probe=()
	if [ -f "$ROOT/scripts/packer_stall_evidence.py" ]; then
		psg_probe=(--stall-probe "python3 '$ROOT/scripts/packer_stall_evidence.py' --stuck-seconds '$PACKER_VNC_STALL_SEC' '$psg_plog'"
			--stall-probe-interval "${APPLEWORM_PACKER_STALL_PROBE_INTERVAL_SEC:-30}")
	fi
	PACKER_STALL_ATTEMPTS=0
	PACKER_STALL_KIND=""
	PACKER_STALL_EVIDENCE_JSON=""
	export PACKER_STALL_KIND PACKER_STALL_EVIDENCE_JSON
	while :; do
		PACKER_STALL_ATTEMPTS=$((PACKER_STALL_ATTEMPTS + 1))
		PACKER_LOG=1 PACKER_LOG_PATH="$psg_plog" "$ROOT/scripts/bounded-command.sh" --deadline "$psg_deadline" \
			--stall-log "$psg_plog" --stall-seconds "$PACKER_VNC_STALL_SEC" \
			--stall-ignore "$PACKER_VNC_STALL_IGNORE_REGEX" ${psg_probe[@]+"${psg_probe[@]}"} -- packer build "$@" >>"$psg_out" 2>&1
		psg_rc=$?
		[ "$psg_rc" -eq "$PACKER_VNC_STALL_EXIT" ] || return "$psg_rc"
		PACKER_STALL_KIND="vnc-stall"
		PACKER_STALL_EVIDENCE_JSON=""
		if [ -f "$ROOT/scripts/packer_stall_evidence.py" ]; then
			psg_evidence="$(python3 "$ROOT/scripts/packer_stall_evidence.py" "$psg_plog" 2>/dev/null | head -n 1)" || psg_evidence=""
			if [ -n "$psg_evidence" ]; then
				PACKER_STALL_EVIDENCE_JSON="$psg_evidence"
				psg_kind="$(printf '%s' "$psg_evidence" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("kind",""))' 2>/dev/null)" || psg_kind=""
				[ "$psg_kind" = "setup-screen-drift" ] && PACKER_STALL_KIND="setup-screen-drift"
			fi
		fi
		psg_click="$(printf '%s' "$PACKER_STALL_EVIDENCE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("last_click") or "")' 2>/dev/null)" || psg_click=""
		packer_stall_log "VNC_STALL: packer build for $psg_vm made no progress for ${PACKER_VNC_STALL_SEC}s (attempt $PACKER_STALL_ATTEMPTS of $((PACKER_VNC_STALL_RETRIES + 1))) kind=$PACKER_STALL_KIND last_click=${psg_click:-none}; log=$psg_plog"
		# The wrapper's TERM/KILL may not give Packer time to run its own cleanup; remove the half-built VM
		# so the retry (and any later RESUME probe) cannot pick it up.
		if [ -n "${PACKER_STALL_CLEANUP_FN:-}" ] && declare -F "$PACKER_STALL_CLEANUP_FN" >/dev/null 2>&1; then
			"$PACKER_STALL_CLEANUP_FN" "$psg_vm" || true
		fi
		# Drift is deterministic: the same template hangs on the same screen, so a retry only burns a VM slot.
		[ "$PACKER_STALL_KIND" != "setup-screen-drift" ] || return "$psg_rc"
		[ "$PACKER_STALL_ATTEMPTS" -le "$PACKER_VNC_STALL_RETRIES" ] || return "$psg_rc"
	done
}
