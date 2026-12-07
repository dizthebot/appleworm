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

echo "tart base refresh failure classification tests passed"
