#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

awk '
  /^softwareupdate_failure_blocker_class\(\)/ { copy = 1 }
  /^create_sipon_candidate\(\)/ { copy = 0 }
  copy { print }
' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/functions.sh"

source "$TMP/functions.sh"

[ "$(softwareupdate_failure_blocker_class 2)" = softwareupdate-host-build-unavailable ]
[ "$(softwareupdate_failure_blocker_class 3)" = softwareupdate-host-install-failed ]
[ "$(softwareupdate_failure_blocker_class 1)" = softwareupdate-host-refresh-failed ]

[ "$(softwareupdate_failure_next_action 2)" = "implement automated first-boot IPSW Guest Agent provisioning, or publish/configure an immutable host-exact guest-agent Tart source" ]
[ "$(softwareupdate_failure_next_action 3)" = "inspect the softwareupdate/startosinstall failure in the refresh log; repair PreflightPersonalize/SFR recovery state, or provision from the exact IPSW" ]

# Packer VNC-stall exit (123): classified by the stall evidence the guard exports. A plain stall stays the
# retryable `-vnc-stall`; a Setup Assistant drift (stable screen after the last click) is a template defect.
unset PACKER_STALL_KIND
[ "$(packer_failure_class "" sipon-ipsw-packer-failed 123)" = sipon-ipsw-vnc-stall ]
PACKER_STALL_KIND=vnc-stall
[ "$(packer_failure_class "" sipon-ipsw-packer-failed 123)" = sipon-ipsw-vnc-stall ]
PACKER_STALL_KIND=setup-screen-drift
[ "$(packer_failure_class "" sipon-ipsw-packer-failed 123)" = sipon-ipsw-setup-screen-drift ]
[ "$(packer_failure_class "" sipoff-recovery-packer-failed 123)" = sipoff-recovery-setup-screen-drift ]
# a drift kind never leaks into a non-stall exit code
[ "$(packer_failure_class "" sipon-ipsw-packer-failed 1)" = sipon-ipsw-packer-failed ]
unset PACKER_STALL_KIND

drift_next="$(packer_failure_next_action sipon-ipsw-setup-screen-drift sipon-ipsw-packer-failed scripts/tart-sipon-ipsw.pkr.hcl "durable")"
case "$drift_next" in *"Setup Assistant drift"*"scripts/tart-sipon-ipsw.pkr.hcl"*) ;; *) echo "drift next_action must direct a template edit: $drift_next" >&2; exit 1 ;; esac
case "$drift_next" in *"do NOT edit"*|*"Do NOT edit"*) echo "drift next_action must not forbid the template edit: $drift_next" >&2; exit 1 ;; esac
vnc_next="$(packer_failure_next_action sipon-ipsw-vnc-stall sipon-ipsw-packer-failed scripts/tart-sipon-ipsw.pkr.hcl "durable")"
case "$vnc_next" in *"Do NOT edit"*|*"do NOT edit"*) echo "vnc-stall next_action must not forbid template edits unconditionally: $vnc_next" >&2; exit 1 ;; esac
case "$vnc_next" in *setup-screen-drift*) ;; *) echo "vnc-stall next_action must point at the drift class for template edits: $vnc_next" >&2; exit 1 ;; esac
# interrupted keeps its "do not edit" guidance
int_next="$(packer_failure_next_action sipon-ipsw-packer-interrupted sipon-ipsw-packer-failed scripts/tart-sipon-ipsw.pkr.hcl "durable")"
case "$int_next" in *"do NOT edit"*) ;; *) echo "interrupted next_action lost its do-not-edit guidance: $int_next" >&2; exit 1 ;; esac

echo "tart base refresh failure classification tests passed"
