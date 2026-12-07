#!/bin/bash
# agx-dropmdsid-race: compile + run the AGX DropMDSID cross-queue TOCTOU harness.
#
# Public MTLResidencySet API (macOS 15+), unprivileged, no entitlement. It holds
# >256 resident resource groups across multiple command queues (queue cap = 32
# residency sets) to saturate the <=256 global mdsid namespace, then churns
# whole-set teardowns so the framework must recycle/drop mdsids. Concurrent
# teardowns race AGXCommandQueue::processKernelCommand's DropMDSID (type 0x10002)
# check(unlocked valid/hwdsid)/use(locked, stale w20)/clear(unlocked) window.
#
# PANIC-CLASS when the DropMDSID path is live. Run ONLY on a SIP-off sacrificial
# host (never the SIP-on primary workstation; a panic reboots the box).
#
# On the current train the path is DEAD CODE (isHWDSIDAvailable == const-false;
# see data/learning/symbol_census.jsonl and `appleworm-mem symbol-census reopen-check
# -symbol __ZN14AGXAccelerator17isHWDSIDAvailableEh`). Only run the race for real
# if that re-open trigger fires on some build/device.
#
# Usage: run.sh [threads] [queues] [sets-per-queue<=32] [churn] [wait 0|1]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN="${TMPDIR:-/tmp}/agx_dropmdsid_race"
xcrun clang -fobjc-arc -O2 -framework Metal -framework Foundation -o "$BIN" "$ROOT/dropmdsid_race.m"
echo "built $BIN"
exec "$BIN" "${1:-8}" "${2:-6}" "${3:-28}" "${4:-20000}" "${5:-0}"
