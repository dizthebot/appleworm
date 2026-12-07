#!/bin/bash
# iOS Simulator readiness probe for APPLEWORM lab resources.
# Emits structured JSON describing whether the iOS Simulator runtime is
# installed, whether a device can be booted, and what failure class applies.
# Intended to be called by the overseer/runner before using the simulator as a
# no-hardware producer/consumer for bridge-ipsw, remote-zero-click, or BlastDoor
# leads.

set -euo pipefail

JSON=false
ACTION="probe"
while [[ $# -gt 0 ]]; do
  case "$1" in
    -json) JSON=true; shift ;;
    -boot-smoke) ACTION="boot-smoke"; shift ;;
    *) shift ;;
  esac
done

now_epoch() { date +%s; }

status="unknown"
failure_class="none"
failure_subtype=""
runtimes_json="[]"
devices_json="[]"
boot_result="not_attempted"
error=""

if ! command -v xcrun >/dev/null 2>&1; then
  status="unavailable"
  failure_class="transient-infra"
  failure_subtype="missing-toolchain"
  error="xcrun not found; Xcode command line tools missing"
elif ! xcrun --find simctl >/dev/null 2>&1; then
  status="unavailable"
  failure_class="transient-infra"
  failure_subtype="missing-toolchain"
  error="simctl not found"
else
  # Capture runtime list. xcrun simctl list runtimes attempts to install missing
  # packages and may print "Authorization is required to install the packages."
  rt_output=$(xcrun simctl list runtimes --json 2>&1) || true
  if [[ "$rt_output" == *"Authorization is required to install the packages"* ]]; then
    status="auth-required"
    failure_class="transient-infra"
    failure_subtype="external-admission"
    error="macOS install authorization required to download iOS Simulator runtime"
  elif echo "$rt_output" | jq -e '.runtimes | length > 0' >/dev/null 2>&1; then
    runtimes_json=$(echo "$rt_output" | jq '[.runtimes[] | {name, version, build, identifier}]')
    if echo "$rt_output" | jq -e '[.runtimes[] | select(.platform == "iOS")] | length > 0' >/dev/null 2>&1; then
      status="available"
    else
      status="no-ios-runtime"
      failure_class="transient-infra"
      failure_subtype="missing-runtime"
      error="simulator runtimes installed but none are iOS"
    fi
  else
    status="unavailable"
    failure_class="transient-infra"
    failure_subtype="missing-runtime"
    error="no simulator runtimes installed"
  fi
fi

if [[ "$status" == "available" ]]; then
  dev_output=$(xcrun simctl list devices --json 2>&1) || true
  if echo "$dev_output" | jq -e '.devices | length > 0' >/dev/null 2>&1; then
    devices_json=$(echo "$dev_output" | jq '[.devices | to_entries[] as $entry | $entry.value[] | select(.isAvailable == true) | {udid, name, state, runtime: $entry.key}]')
  fi
fi

if [[ "$ACTION" == "boot-smoke" && "$status" == "available" ]]; then
  # Pick the first available iPhone device for a no-op boot smoke test.
  udid=$(echo "$devices_json" | jq -r '[.[] | select((.runtime // "") | contains("iOS"))][0].udid // empty')
  if [[ -n "$udid" ]]; then
    boot_result=$(xcrun simctl boot "$udid" 2>&1) && boot_result="boot_ok" || boot_result="boot_failed:${boot_result}"
    xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
  else
    boot_result="no_eligible_device"
  fi
fi

out=$(jq -n \
  --arg unix "$(now_epoch)" \
  --arg status "$status" \
  --arg failure_class "$failure_class" \
  --arg failure_subtype "$failure_subtype" \
  --arg error "$error" \
  --arg boot_result "$boot_result" \
  --argjson runtimes "$runtimes_json" \
  --argjson devices "$devices_json" \
  '{
    unix: ($unix | tonumber),
    status: $status,
    failure_class: $failure_class,
    failure_subtype: $failure_subtype,
    error: $error,
    runtimes: $runtimes,
    devices: $devices,
    boot_result: $boot_result,
    capability: "ios-simulator-producer",
    autonomy: "autonomous once runtime installed and device boots without GUI consent; assisted only for first install authorization, pairing, or GUI consent"
  }')

if $JSON; then
  echo "$out"
else
  echo "ios-simulator-readiness: status=$status failure_class=$failure_class failure_subtype=$failure_subtype boot_result=$boot_result error=$error"
fi
