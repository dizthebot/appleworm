#!/bin/bash
# Create and select refreshed Tart SIP bases for the current host build.
#
# Safety model:
# - never deletes or rewrites the current selected/protected bases;
# - deletes stale previously selected APPLEWORM-managed bases only after the new host-build bases verify;
# - creates new host-build names only;
# - uses the shared APPLEWORM Tart lifecycle lock for store mutations;
# - switches config/lab-resources.yaml only after both SIP modes pass a direct Tart guest smoke.
set -euo pipefail

# Base maintenance boots and stops protected bases on purpose; tart-guard
# refuses both to everything else, which must run a clone.
export APPLEWORM_TART_BASE_MAINTENANCE=1

ROOT="${APPLEWORM_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
cd "$ROOT"
if [ -f "$ROOT/scripts/dyld-cache-lib.sh" ]; then
  . "$ROOT/scripts/dyld-cache-lib.sh"
fi

MEM="${APPLEWORM_MEM_BIN:-$ROOT/bin/appleworm-mem}"
LAB_CONFIG="${APPLEWORM_LAB_RESOURCES_CONFIG:-config/lab-resources.yaml}"
DEST_ROOT="${APPLEWORM_MACOS_IPSW_ROOT:-$HOME/ipsw-macos}"
REGISTRY_SOURCE="${APPLEWORM_TART_BASE_REFRESH_REGISTRY_SOURCE:-}"
REGISTRY_SOURCES="${APPLEWORM_TART_BASE_REFRESH_REGISTRY_SOURCES:-}"
REGISTRY_REPO="${APPLEWORM_TART_BASE_REFRESH_REGISTRY_REPO:-ghcr.io/cirruslabs/macos-tahoe-base}"
ALLOW_LATEST_REGISTRY="${APPLEWORM_TART_BASE_REFRESH_ALLOW_LATEST:-1}"
# Raw `tart create --from-ipsw` produces a VM with no Tart Guest Agent, so it is
# not headless tart-exec verifiable; it stays opt-in. The Packer rung installs
# the Guest Agent at first boot and is verified before promotion, so it is on.
ALLOW_IPSW_CREATE="${APPLEWORM_TART_BASE_REFRESH_ALLOW_IPSW_CREATE:-0}"
ALLOW_IPSW_PACKER="${APPLEWORM_TART_BASE_REFRESH_IPSW_PACKER:-1}"
PACKER_BUILD_TIMEOUT_SEC="${APPLEWORM_TART_BASE_REFRESH_PACKER_TIMEOUT_SEC:-7200}"
IPSW_PACKER_TIMEOUT_SEC="${APPLEWORM_TART_BASE_REFRESH_IPSW_PACKER_TIMEOUT_SEC:-$PACKER_BUILD_TIMEOUT_SEC}"
SIPOFF_PACKER_TIMEOUT_SEC="${APPLEWORM_TART_BASE_REFRESH_SIPOFF_PACKER_TIMEOUT_SEC:-$PACKER_BUILD_TIMEOUT_SEC}"
ALLOW_SOFTWAREUPDATE="${APPLEWORM_TART_BASE_REFRESH_ALLOW_SOFTWAREUPDATE:-1}"
SOFTWAREUPDATE_TIMEOUT_SEC="${APPLEWORM_TART_BASE_REFRESH_SOFTWAREUPDATE_TIMEOUT_SEC:-7200}"
SOFTWAREUPDATE_BOOT_WAIT_SEC="${APPLEWORM_TART_BASE_REFRESH_SOFTWAREUPDATE_BOOT_WAIT_SEC:-2400}"
SOFTWAREUPDATE_OWNER_USER="${APPLEWORM_TART_BASE_REFRESH_OWNER_USER:-admin}"
SOFTWAREUPDATE_OWNER_PASSWORD="${APPLEWORM_TART_BASE_REFRESH_OWNER_PASSWORD:-admin}"
# Seed program to enroll the guest in before softwareupdate scans for beta builds.
# "none" disables enrollment. PublicSeed matches the public 2026SummerSeed CDN.
SEED_PROGRAM="${APPLEWORM_TART_BASE_REFRESH_SEED_PROGRAM:-PublicSeed}"
LOG="$ROOT/logs/tart-base-refresh.log"
LAST="$ROOT/work/tart-base-refresh.last"
BLOCKER="$ROOT/work/tart-base-refresh.blocker.json"
COOLDOWN_SEC="${APPLEWORM_TART_BASE_REFRESH_COOLDOWN_SEC:-21600}"
# 180GB was sized for creating a base from a full IPSW restore alongside the
# existing fleet. The seed/softwareupdate path is far cheaper: a 17GB OTA plus
# the blocks each candidate clone dirties while it upgrades, so ~80GB worst case
# for a SIP-on + SIP-off pair. 180 blocked the refresh on a host with 143GB free
# and no safely-reclaimable space left -- every remaining IPSW tree is a live
# work/variant-diff input. Operator lowered it 2026-08-07.
MIN_FREE_DISK_GB="${APPLEWORM_TART_BASE_REFRESH_MIN_FREE_GB:-100}"
AUTO_COMMIT="${APPLEWORM_TART_BASE_REFRESH_AUTO_COMMIT:-1}"
FORCE=0

for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    *) echo "usage: $0 [--force]" >&2; exit 2 ;;
  esac
done

mkdir -p "$ROOT/work" "$ROOT/logs"

log() {
  echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"
}

write_blocker() {
  class="$1"
  reason="$2"
  next="$3"
  version="${4:-}"
  build="${5:-}"
  ipsw="${6:-}"
  source="${7:-}"
  rungs="${8:-}"
  blocked_source="${9:-}"
  python3 - "$BLOCKER" "$class" "$reason" "$next" "$version" "$build" "$ipsw" "$source" "$rungs" "$blocked_source" <<'PY'
import json, os, sys, time
path, cls, reason, next_action, version, build, ipsw, source, rungs, blocked_source = sys.argv[1:11]
os.makedirs(os.path.dirname(path), exist_ok=True)
tmp = f"{path}.tmp"
payload = {
    "class": cls,
    "reason": reason,
    "next_action": next_action,
    "host_version": version,
    "host_build": build,
    "exact_ipsw_path": ipsw,
    "unix": int(time.time()),
}
if source:
    payload["registry_source"] = source
if rungs:
    payload["rungs_attempted"] = rungs
# Provisioning memory survives a routing-class change: a precondition deferral must be able
# to publish the LIVE gate without making the loop forget which registry source already
# failed guest-agent verification for this host build.
if blocked_source:
    payload["blocked_registry_source"] = blocked_source
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(tmp, path)
PY
}

clear_blocker() {
  rm -f "$BLOCKER" 2>/dev/null || true
}

# carried_blocked_registry_source prints the registry source already known bad for this host
# build, from either the dedicated verify-failure blocker or a carried-forward field.
carried_blocked_registry_source() {
  version="$1"
  build="$2"
  [ -f "$BLOCKER" ] || return 0
  python3 - "$BLOCKER" "$version" "$build" <<'PY'
import json, sys
path, version, build = sys.argv[1:4]
try:
    data = json.load(open(path))
except Exception:
    raise SystemExit(0)
if data.get("host_version") and data.get("host_version") != version:
    raise SystemExit(0)
if data.get("host_build") and data.get("host_build") != build:
    raise SystemExit(0)
carried = data.get("blocked_registry_source") or ""
if not carried and data.get("class") == "host-exact-guest-agent-source-verify-failed":
    carried = data.get("registry_source") or ""
if carried:
    print(carried)
PY
}

# defer_precondition publishes the LIVE reason a refresh cannot start as a typed blocker and
# exits 0 WITHOUT stamping the cooldown.
#
# A precondition deferral does zero provisioning work, so consuming the 6h retry window is a
# pure loss, and exiting silently leaves the routing layer (cmd/appleworm-mem/doctor_tart.go,
# runner/pipeline-metrics.mjs) reporting whatever stale blocker the last real attempt wrote.
# Both defects together are a silent permanent deadlock: observed on M2 2026-08-25, where
# "DEFER: free 95GB below disk floor 100GB" stamped the cooldown and published nothing, so
# every subsequent cycle logged "cooldown active ... no-op" while doctor kept surfacing a
# 7h-stale host-exact-guest-agent-source-verify-failed registry blocker. Disk was never named
# anywhere in the control plane and 101 Tart-gated queue rows stayed blocked
# on a cause no consumer could see.
#
# Class invariant: a precondition gate must publish its own gate as a typed blocker, must
# preserve provisioning memory, and must not consume the retry cooldown.
defer_precondition() {
  cls="$1"
  reason="$2"
  next="$3"
  version="${4:-}"
  build="${5:-}"
  ipsw="${6:-}"
  carried="$(carried_blocked_registry_source "$version" "$build")"
  log "DEFER: $reason"
  write_blocker "$cls" "$reason" "$next" "$version" "$build" "$ipsw" "" "" "$carried"
  exit 0
}

# defer_precondition_preserving is the variant for a precondition gate whose trigger IS the
# current typed blocker. Re-routing the class through write_blocker would destroy the very
# record the gate keys off, so the gate would stop firing on the next run instead of holding.
# It obeys the same class invariant otherwise: zero provisioning work, no cooldown stamp, and
# provisioning memory left byte-intact.
defer_precondition_preserving() {
  log "DEFER: $1"
  exit 0
}

TART="$(command -v tart 2>/dev/null || true)"
if [ -z "$TART" ]; then
  log "ABORT: tart binary missing"
  exit 1
fi
if [ ! -x "$MEM" ]; then
  log "ABORT: missing appleworm-mem at $MEM"
  exit 1
fi
LOCKROOT="${APPLEWORM_TART_LOCK_ROOT:-/tmp/appleworm-tart-$(id -u)}"
STORE_LOCKDIR="${APPLEWORM_TART_LOCKDIR:-$LOCKROOT/appleworm-tart-store.lock.d}"
RUNTIME_LOCKDIR="${APPLEWORM_TART_RUNTIME_LOCKDIR:-$LOCKROOT/appleworm-tart-runtime.lock.d}"
RUN_LOCKDIR="${APPLEWORM_TART_BASE_REFRESH_RUN_LOCKDIR:-$LOCKROOT/appleworm-tart-base-refresh.lock.d}"
LOCK_HELD=0
RUNTIME_LOCK_HELD=0
RUN_LOCK_HELD=0
ACTIVE_CANDIDATE=""
TART_VM_MEMORY_MB="${APPLEWORM_TART_VM_MEMORY_MB:-4096}"
TART_STOP_TIMEOUT_SEC="${APPLEWORM_TART_BASE_REFRESH_TART_STOP_TIMEOUT_SEC:-120}"
TART_DELETE_TIMEOUT_SEC="${APPLEWORM_TART_BASE_REFRESH_TART_DELETE_TIMEOUT_SEC:-300}"
VERIFY_VM_SMOKE_TIMEOUT_SEC="${APPLEWORM_TART_BASE_REFRESH_VERIFY_VM_SMOKE_TIMEOUT_SEC:-1200}"
VERIFY_VM_ENV_PROOF_TIMEOUT="${APPLEWORM_TART_BASE_REFRESH_VERIFY_VM_ENV_PROOF_TIMEOUT:-${APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT:-4m}}"

# Base builds rank below hunter verify-vm: a live waiter marker (written by verify-vm while it
# queues for a run slot) means a conversion is waiting, so defer the multi-hour rebuild.
defer_for_verify_vm_waiter() {
  local dir="${APPLEWORM_VERIFY_VM_WAITER_DIR:-$LOCKROOT/appleworm-verify-vm-waiters}" w wpid
  [ -d "$dir" ] || return 0
  for w in "$dir"/*.waiting; do
    [ -e "$w" ] || continue
    wpid="$(cat "$w" 2>/dev/null || true)"
    if [ -n "$wpid" ] && kill -0 "$wpid" 2>/dev/null; then
      log "WAIT: verify-vm pid $wpid is queued for a run slot; deferring base refresh"
      return 75
    fi
    rm -f "$w" 2>/dev/null || true
  done
  return 0
}

acquire_run_lock() {
  mkdir -p "$(dirname "$RUN_LOCKDIR")"
  if ! mkdir "$RUN_LOCKDIR" 2>/dev/null; then
    owner="$(cat "$RUN_LOCKDIR/owner.pid" 2>/dev/null || true)"
    if [ -n "$owner" ] && kill -0 "$owner" 2>/dev/null; then
      log "BUSY: Tart base refresh already owned by pid=$owner"
      return 75
    fi
    rm -f "$RUN_LOCKDIR/owner.pid" 2>/dev/null || true
    rmdir "$RUN_LOCKDIR" 2>/dev/null || true
    if ! mkdir "$RUN_LOCKDIR" 2>/dev/null; then
      log "BUSY: Tart base refresh lock could not be reclaimed: $RUN_LOCKDIR"
      return 75
    fi
  fi
  printf '%s\n' "$$" >"$RUN_LOCKDIR/owner.pid"
  RUN_LOCK_HELD=1
}

release_run_lock() {
  if [ "$RUN_LOCK_HELD" -eq 1 ]; then
    rm -f "$RUN_LOCKDIR/owner.pid" 2>/dev/null || true
    rmdir "$RUN_LOCKDIR" 2>/dev/null || true
    RUN_LOCK_HELD=0
  fi
}

acquire_runtime_lock() {
  mkdir -p "$LOCKROOT"
  while ! mkdir "$RUNTIME_LOCKDIR" 2>/dev/null; do
    owner="$(cat "$RUNTIME_LOCKDIR/owner.pid" 2>/dev/null || true)"
    if [ -n "$owner" ] && kill -0 "$owner" 2>/dev/null; then
      sleep 1
      continue
    fi
    rm -f "$RUNTIME_LOCKDIR/owner.pid" 2>/dev/null || true
    rmdir "$RUNTIME_LOCKDIR" 2>/dev/null || true
  done
  echo "$$" > "$RUNTIME_LOCKDIR/owner.pid"
  RUNTIME_LOCK_HELD=1
}

release_runtime_lock() {
  if [ "$RUNTIME_LOCK_HELD" -eq 1 ]; then
    rm -f "$RUNTIME_LOCKDIR/owner.pid" 2>/dev/null || true
    rmdir "$RUNTIME_LOCKDIR" 2>/dev/null || true
    RUNTIME_LOCK_HELD=0
  fi
}

acquire_store_lock() {
  mkdir -p "$LOCKROOT"
  while ! mkdir "$STORE_LOCKDIR" 2>/dev/null; do
    owner="$(cat "$STORE_LOCKDIR/owner.pid" 2>/dev/null || true)"
    if [ -n "$owner" ] && kill -0 "$owner" 2>/dev/null; then
      sleep 1
      continue
    fi
    rm -f "$STORE_LOCKDIR/owner.pid" 2>/dev/null || true
    rmdir "$STORE_LOCKDIR" 2>/dev/null || true
  done
  echo "$$" > "$STORE_LOCKDIR/owner.pid"
  export APPLEWORM_TART_LOCKDIR="$STORE_LOCKDIR"
  export APPLEWORM_TART_LIFECYCLE_LOCK_HELD=1
  LOCK_HELD=1
}

release_store_lock() {
  if [ "$LOCK_HELD" -eq 1 ]; then
    rm -f "$STORE_LOCKDIR/owner.pid" 2>/dev/null || true
    rmdir "$STORE_LOCKDIR" 2>/dev/null || true
    LOCK_HELD=0
    unset APPLEWORM_TART_LIFECYCLE_LOCK_HELD
  fi
}

cleanup() {
  # A signal can interrupt a store-locked operation. Candidate cleanup acquires
  # that same non-reentrant lock, so drop our ownership before starting it.
  release_store_lock
  if [ -n "$ACTIVE_CANDIDATE" ] && declare -F safe_delete_candidate >/dev/null 2>&1; then
    safe_delete_candidate "$ACTIVE_CANDIDATE"
    ACTIVE_CANDIDATE=""
  fi
  release_store_lock
  release_runtime_lock
  release_run_lock
}
trap cleanup EXIT INT TERM

run_tart_locked() {
  acquire_store_lock
  set +e
  "$TART" "$@" >>"$LOG" 2>&1
  rc=$?
  set -e
  release_store_lock
  return "$rc"
}

run_tart_locked_bounded() {
  deadline="$1"
  shift
  acquire_store_lock
  set +e
  if [ -x "$ROOT/scripts/bounded-command.sh" ] && [ -n "$deadline" ] && [ "$deadline" -gt 0 ] 2>/dev/null; then
    "$ROOT/scripts/bounded-command.sh" --deadline "$deadline" -- "$TART" "$@" >>"$LOG" 2>&1
  else
    "$TART" "$@" >>"$LOG" 2>&1
  fi
  rc=$?
  set -e
  release_store_lock
  if [ "$rc" -eq 124 ]; then
    log "TART_COMMAND_TIMEOUT: tart $* deadline=${deadline}s"
  fi
  return "$rc"
}

tart_network_preflight() {
  if [ "${APPLEWORM_TART_NETWORK_PREFLIGHT:-1}" = "0" ]; then
    return 0
  fi
  if [ -x "$ROOT/scripts/tart-network-preflight.sh" ]; then
    "$ROOT/scripts/tart-network-preflight.sh" >>"$LOG" 2>&1 || true
  fi
}

tart_exists() {
  "$TART" get "$1" >/dev/null 2>&1
}

safe_delete_candidate() {
  name="$1"
  case "$name" in
    macos-*-sipoff.candidate.*|macos-*-sipon.candidate.*|appleworm-refresh-macos-*-sipoff.*|appleworm-refresh-macos-*-sipon.*)
      run_tart_locked_bounded "$TART_STOP_TIMEOUT_SEC" stop "$name" >/dev/null 2>&1 || true
      run_tart_locked_bounded "$TART_DELETE_TIMEOUT_SEC" delete "$name" >/dev/null 2>&1 || true
      ;;
  esac
}

refresh_candidate_name() {
  target="$1"
  printf 'appleworm-refresh-%s.%s\n' "$target" "$$"
}

delete_stale_selected_base() {
  stale="$1"
  selected_on="$2"
  selected_off="$3"
  [ -n "$stale" ] || return 0
  [ "$stale" != "$selected_on" ] || return 0
  [ "$stale" != "$selected_off" ] || return 0
  case "$stale" in
    macos-*-sipon|macos-*-sipoff) ;;
    *)
      log "SKIP_DELETE_STALE: $stale is not an APPLEWORM-managed macOS SIP base name"
      return 0
      ;;
  esac
  if tart_exists "$stale"; then
    log "DELETE_STALE_UNSELECTED: $stale"
    run_tart_locked_bounded "$TART_STOP_TIMEOUT_SEC" stop "$stale" >/dev/null 2>&1 || true
    run_tart_locked_bounded "$TART_DELETE_TIMEOUT_SEC" delete "$stale"
  fi
}

delete_stale_managed_bases() {
  selected_on="$1"
  selected_off="$2"
  shift 2
  # Extra protected names (e.g. role=cve-victim bases listed in tart.protected_bases).
  protected_extra="$*"
  # Typed lab-base-absent demand also protects a base. Config membership alone is not
  # enough: on 2026-10-09 a stale auto-commit (c598826e) dropped the verified
  # macos-27.0-26a5388g-sipon cve-victim registration and this function deleted the
  # 30GB guest four leads were waiting on. A guest whose build is demanded is an
  # unregistered victim to re-offer to -register-protected-tart-base, never drift to
  # reap. If the demand oracle cannot answer, fail closed and delete nothing.
  local demand_raw demand_builds
  if ! demand_raw="$("$MEM" lab-resources -base-demand 2>/dev/null)"; then
    log "SKIP_DELETE_STALE_MANAGED: base-demand oracle failed; refusing to reap without demand evidence"
    return 0
  fi
  demand_builds="$(printf '%s\n' "$demand_raw" | awk '$1 != "" && $1 != "UNTYPED" { print tolower($1) }' | sort -u | tr '\n' ' ')"
  "$TART" list --format json 2>/dev/null | python3 -c '
import json
import re
import sys

selected = {sys.argv[1], sys.argv[2]}
protected = set(sys.argv[3].split()) if len(sys.argv) > 3 else set()
demanded = set(sys.argv[4].split()) if len(sys.argv) > 4 else set()
try:
    rows = json.load(sys.stdin)
except Exception:
    rows = []
if not isinstance(rows, list):
    rows = []
for row in rows:
    name = str(row.get("Name") or row.get("name") or "").strip()
    if not name or name in selected or name in protected:
        continue
    exact = re.match(r"^macos-[^-]+-([^-]+)-sip(?:on|off)$", name)
    if exact and exact.group(1).lower() in demanded:
        print("KEEP " + name + " " + exact.group(1).lower())
        continue
    if re.match(r"^(?:macos-.*-sip(?:on|off)(?:\.candidate\..*)?|appleworm-refresh-macos-.*-sip(?:on|off)\..*)$", name):
        print("DELETE " + name)
  ' "$selected_on" "$selected_off" "$protected_extra" "$demand_builds" | while IFS=' ' read -r verdict stale demanded_build; do
    if [ "$verdict" = "KEEP" ]; then
      log "KEEP_DEMANDED_STALE_MANAGED: $stale build=$demanded_build has typed lab-base-absent demand; register it via lab-resources -register-protected-tart-base instead of deleting"
      continue
    fi
    [ "$verdict" = "DELETE" ] || continue
    log "DELETE_STALE_MANAGED: $stale"
    run_tart_locked_bounded "$TART_STOP_TIMEOUT_SEC" stop "$stale" >/dev/null 2>&1 || true
    run_tart_locked_bounded "$TART_DELETE_TIMEOUT_SEC" delete "$stale"
  done
}

find_ipsw() {
  local version="$1"
  local build="$2"
  local filename="UniversalMac_${version}_${build}_Restore.ipsw"
  local base candidate
  shopt -s nullglob
  for base in "$DEST_ROOT" "$DEST_ROOT/$version" "$DEST_ROOT/$build" "$HOME"/ipsw* "$HOME"/ipsw*/"$version" "$HOME"/ipsw*/"$build"; do
    [ -e "$base" ] || continue
    candidate="$base/$filename"
    if [ -f "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

stage_live_host_dyld_cache_for_reclaim() {
  local target_version="$1"
  local target_build="$2"
  local live_version live_build host_cache work_dir filename ipsw_path extracted size

  live_version="$(sw_vers -productVersion 2>/dev/null || true)"
  live_build="$(sw_vers -buildVersion 2>/dev/null || true)"
  host_cache="${APPLEWORM_MACOS_HOST_DYLD_CACHE:-/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e}"
  work_dir="$ROOT/work/variant-diff"
  filename="UniversalMac_${target_version}_${target_build}_Restore.ipsw"
  ipsw_path="$DEST_ROOT/$target_version/$filename"
  extracted=""
  size=""

  if [ "$target_version" != "$live_version" ] || [ "$target_build" != "$live_build" ]; then
    log "SKIP_LIVE_DYLD_STAGE: target $target_version/$target_build is not live host $live_version/$live_build"
    return 0
  fi
  if ! type appleworm_dyld_cache_looks_complete >/dev/null 2>&1 ||
     ! type appleworm_find_complete_extracted_dyld_cache >/dev/null 2>&1 ||
     ! type appleworm_stage_live_dyld_cache >/dev/null 2>&1; then
    log "SKIP_LIVE_DYLD_STAGE: dyld-cache helpers unavailable"
    return 0
  fi
  if ! appleworm_dyld_cache_looks_complete "$host_cache"; then
    log "WARN: live host dyld cache is incomplete or missing at $host_cache; keeping $filename"
    return 0
  fi

  extracted="$(appleworm_find_complete_extracted_dyld_cache "$work_dir" "$target_build" || true)"
  if [ -n "$extracted" ]; then
    log "LIVE_DYLD_STAGE: $target_version ($target_build) already staged at $(dirname "$extracted")"
  elif extracted="$(appleworm_stage_live_dyld_cache "$host_cache" "$work_dir" "$target_build" "MacOS" 2>>"$LOG")"; then
    log "LIVE_DYLD_STAGE: staged live host dyld cache for $target_version ($target_build) at $(dirname "$extracted")"
  else
    log "WARN: failed to stage live host dyld cache for $target_version ($target_build); keeping $filename"
    return 0
  fi

  extracted="$(appleworm_find_complete_extracted_dyld_cache "$work_dir" "$target_build" || true)"
  if [ -z "$extracted" ]; then
    log "WARN: staged dyld cache for $target_version ($target_build) did not pass completeness check; keeping $filename"
    return 0
  fi
  if [ -f "$ipsw_path" ]; then
    size="$(du -sh "$ipsw_path" 2>/dev/null | awk '{print $1}')"
    rm -f "$ipsw_path" || {
      log "WARN: failed to remove current restore IPSW $ipsw_path after dyld staging"
      return 0
    }
    log "RECLAIM_CURRENT_RESTORE: removed $target_version ($target_build) restore IPSW $ipsw_path${size:+ (was $size)}; dyld cache staged complete under $(dirname "$extracted")"
  fi
}

registry_manifest_exists() {
	source="$1"
	case "$source" in
	*/*:*) ;;
	*) return 1 ;;
	esac
	registry="${source%%/*}"
	repo_tag="${source#*/}"
	repo="${repo_tag%:*}"
	tag="${repo_tag##*:}"
	if [ -z "$registry" ] || [ -z "$repo" ] || [ -z "$tag" ] || [ "$repo" = "$tag" ]; then
		return 1
	fi
	if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
		return 1
	fi
	token="$(curl -fsSL "https://${registry}/token?service=${registry}&scope=repository:${repo}:pull" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null || true)"
	if [ -z "$token" ]; then
		return 1
	fi
	curl -fsSI \
		-H "Authorization: Bearer $token" \
		-H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json' \
		"https://${registry}/v2/${repo}/manifests/${tag}" >/dev/null 2>&1
}

split_registry_sources() {
	printf '%s\n' "$1" | tr ', ' '\n\n' | awk 'NF { print }'
}

registry_source_allowed() {
	source="$1"
	case "$source" in
	*:latest)
		if [ "$ALLOW_LATEST_REGISTRY" != "1" ]; then
			log "SKIP_REGISTRY_SOURCE: $source uses mutable :latest; set APPLEWORM_TART_BASE_REFRESH_ALLOW_LATEST=1 to pull and verify it against host sw_vers before promotion"
			return 1
		fi
		# A mutable :latest tag is a gamble: it is pulled (tens of GB) and only then verified
		# host-exact, and for a brand-new beta it is usually NOT the host build, so the cycle is
		# wasted before the refresh descends to the packer rung. When a host-exact IPSW for the
		# target build is already present, the packer rung has a deterministic source, so skip the
		# :latest gamble entirely. version/build are set by the resolve_sip{on,off}_registry_source
		# callers; if unset this degrades to the prior behaviour (no skip).
		if [ -n "${version:-}" ] && [ -n "${build:-}" ] && find_ipsw "$version" "$build" >/dev/null 2>&1; then
			log "SKIP_REGISTRY_SOURCE: $source is the mutable :latest tag and a host-exact IPSW for $version/$build is present; preferring the deterministic ipsw-packer rung over pulling and re-verifying :latest"
			return 1
		fi
		;;
	esac
	return 0
}

pull_registry_source() {
	source="$1"
	[ -n "$source" ] || return 0
	log "PULL_REGISTRY_SOURCE: $source"
	run_tart_locked pull "$source"
}

resolve_sipon_registry_source() {
	version="$1"
	build="$2"
	build_lc="$3"
	SIPON_REGISTRY_SOURCE=""

	if [ -n "$REGISTRY_SOURCE" ]; then
		if registry_source_allowed "$REGISTRY_SOURCE"; then
			SIPON_REGISTRY_SOURCE="$REGISTRY_SOURCE"
			return 0
		fi
		return 1
	fi

	if [ -n "$REGISTRY_SOURCES" ]; then
		while IFS= read -r source; do
			[ -n "$source" ] || continue
			if registry_source_allowed "$source"; then
				SIPON_REGISTRY_SOURCE="$source"
				return 0
			fi
		done <<EOF
$(split_registry_sources "$REGISTRY_SOURCES")
EOF
		return 1
	fi

	if [ -z "$REGISTRY_REPO" ]; then
		return 1
	fi

	for tag in "${version}-${build}" "${version}-${build_lc}" "$build" "$build_lc" "$version" "latest"; do
		source="${REGISTRY_REPO}:${tag}"
		if registry_manifest_exists "$source"; then
			if registry_source_allowed "$source"; then
				log "OK_REGISTRY_SOURCE: $source manifest exists"
				SIPON_REGISTRY_SOURCE="$source"
				return 0
			fi
			continue
		fi
		log "SKIP_REGISTRY_SOURCE: $source manifest unavailable"
	done
	return 1
}

blocked_registry_source_matches() {
	version="$1"
	build="$2"
	source="$3"
	[ -f "$BLOCKER" ] || return 1
	python3 - "$BLOCKER" "$version" "$build" "$source" <<'PY'
import json
import sys

path, version, build, source = sys.argv[1:5]
try:
    data = json.load(open(path))
except Exception:
    sys.exit(1)
if data.get("host_version") and data.get("host_version") != version:
    sys.exit(1)
if data.get("host_build") and data.get("host_build") != build:
    sys.exit(1)
known = set()
if data.get("class") == "host-exact-guest-agent-source-verify-failed" and data.get("registry_source"):
    known.add(data["registry_source"])
# A precondition deferral re-routes the blocker class but carries the failed source forward,
# so the loop must not re-attempt a ~40min registry pull it already proved bad.
if data.get("blocked_registry_source"):
    known.add(data["blocked_registry_source"])
sys.exit(0 if source in known else 1)
PY
}

sipoff_guest_agent_blocker_current() {
	version="$1"
	build="$2"
	[ -f "$BLOCKER" ] || return 1
	python3 - "$BLOCKER" "$ROOT/scripts/tart-base-refresh.sh" "$version" "$build" <<'PY'
import json
import os
import sys

path, script_path, version, build = sys.argv[1:5]
try:
    data = json.load(open(path, encoding="utf-8"))
except Exception:
    sys.exit(1)
if data.get("class") != "sipoff-guest-agent-verify-failed":
    sys.exit(1)
if data.get("host_version") and data.get("host_version") != version:
    sys.exit(1)
if data.get("host_build") and data.get("host_build") != build:
    sys.exit(1)
try:
    blocker_unix = int(data.get("unix") or 0)
except Exception:
    blocker_unix = 0
try:
    script_mtime = int(os.stat(script_path).st_mtime)
except Exception:
    sys.exit(1)
sys.exit(0 if blocker_unix >= script_mtime else 1)
PY
}

verify_base() {
  base="$1"
  want_sip="$2"
  version="$3"
  build="$4"
  run_cmd='set -e; printf "APPLEWORM_TART_BASE_VERIFY\n"; sudo -k; sudo -n true; printf "APPLEWORM_TART_SUDO_READY\n"; sw_vers -productVersion; sw_vers -buildVersion; csrutil status'
  log "VERIFY: $base expects SIP $want_sip macOS $version/$build"
  VERIFY_MISMATCH_DETAIL=""
  proof="$ROOT/work/tart-base-refresh-${base//[^A-Za-z0-9_.-]/_}.$$.proof"
  rm -f "$proof"
  stop_timeout="${TART_STOP_TIMEOUT_SEC:-120}"
  tart_network_preflight
  acquire_runtime_lock
  acquire_store_lock
  set +e
  "$TART" run "$base" --no-graphics >>"$LOG" 2>&1 &
  run_pid=$!
  set -e
  ok=1
  run_output=""
  for attempt in $(seq 1 20); do
    if ! kill -0 "$run_pid" 2>/dev/null; then
      log "VERIFY_FAIL: $base tart run exited before proof attempt $attempt"
      break
    fi
    rm -f "$proof"
    set +e
    "$TART" exec "$base" sh -lc "$run_cmd" >"$proof" 2>&1 &
    exec_pid=$!
    for _ in $(seq 1 30); do
      if ! kill -0 "$exec_pid" 2>/dev/null; then
        break
      fi
      sleep 1
    done
    if kill -0 "$exec_pid" 2>/dev/null; then
      kill "$exec_pid" 2>/dev/null || true
      wait "$exec_pid" >/dev/null 2>&1 || true
      rc=124
    else
      wait "$exec_pid" >/dev/null 2>&1
      rc=$?
    fi
    set -e
    run_output="$(cat "$proof" 2>/dev/null || true)"
    printf '%s\n' "$run_output" >>"$LOG"
    if printf '%s\n' "$run_output" | grep -Eqi 'sudoers\.d/[^ ]+-nopasswd is owned by uid [1-9][0-9]*, should be 0'; then
      log "VERIFY_REPAIR: $base restoring root ownership on the APPLEWORM sudoers drop-in"
      set +e
      "$TART" exec "$base" sh -c \
        'printf "%s\n" "$1" | sudo -S sh -c '\''file="/etc/sudoers.d/$1-nopasswd"; chown root:wheel "$file"; chmod 0440 "$file"; visudo -cf "$file" >/dev/null'\'' sh "$2"' \
        sh "$SOFTWAREUPDATE_OWNER_PASSWORD" "$SOFTWAREUPDATE_OWNER_USER" >>"$LOG" 2>&1
      repair_rc=$?
      set -e
      if [ "$repair_rc" -eq 0 ]; then
        log "VERIFY_REPAIR_OK: $base sudoers ownership restored"
        sleep 1
        continue
      fi
      log "VERIFY_REPAIR_FAIL: $base sudoers ownership repair rc=$repair_rc"
    fi
    if printf '%s\n' "$run_output" | grep -Eqi 'Tart Guest Agent running|GRPCConnectionPoolError|control socket'; then
      log "VERIFY_RETRY: $base Tart Guest Agent unavailable on attempt $attempt"
      sleep 5
      continue
    fi
    if [ "$rc" -eq 0 ]; then
      identity="$(verify_base_identity "$run_output")"
      if [ -n "$identity" ]; then
        obs_version="${identity%% *}"
        obs_build="${identity##* }"
        if [ "$obs_version" != "$version" ] || [ "$obs_build" != "$build" ]; then
          # A complete proof block means the guest booted and answered. The image's
          # macOS identity cannot change across retries of the same VM, so this is a
          # TERMINAL wrong-image verdict, not a retryable boot race. Retrying it
          # burns the refresh window and makes a wrong source look like flaky infra.
          VERIFY_MISMATCH_DETAIL="observed=$obs_version/$obs_build target=$version/$build"
          log "VERIFY_TERMINAL: $base image reports macOS $obs_version/$obs_build, target $version/$build; image identity cannot change across retries"
          break
        fi
      fi
    fi
    if [ "$rc" -eq 0 ] && verify_base_output "$base" "$want_sip" "$version" "$build" "$run_output"; then
      ok=0
      break
    fi
    sleep 5
  done
  set +e
  "$TART" stop "$base" >>"$LOG" 2>&1 &
  stop_pid=$!
  set -e
  wait_pid_bounded "$stop_pid" "$stop_timeout" "tart stop $base" || true
  set +e
  if kill -0 "$run_pid" 2>/dev/null; then
    kill "$run_pid" 2>/dev/null || true
    sleep 1
    kill -KILL "$run_pid" 2>/dev/null || true
  fi
  set -e
  wait_pid_bounded "$run_pid" "$stop_timeout" "tart run $base" || true
  set +e
  set -e
  release_store_lock
  release_runtime_lock
  rm -f "$proof"
  if [ "$ok" -ne 0 ]; then
    log "VERIFY_FAIL: $base did not produce required proof"
    return 1
  fi
  log "VERIFY_OK: $base SIP $want_sip macOS $version/$build"
  return 0
}

wait_pid_bounded() {
  pid="$1"
  deadline="$2"
  label="$3"
  waited=0
  while kill -0 "$pid" 2>/dev/null; do
    state="$(ps -p "$pid" -o state= 2>/dev/null | tr -d '[:space:]' || true)"
    case "$state" in
      ""|Z*)
        wait "$pid" >/dev/null 2>&1 || true
        return 0
        ;;
    esac
    if [ "$waited" -ge "$deadline" ] 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      sleep 1
      kill -KILL "$pid" 2>/dev/null || true
      log "PROCESS_WAIT_TIMEOUT: $label pid=$pid deadline=${deadline}s"
      return 124
    fi
    sleep 1
    waited=$((waited + 1))
  done
  wait "$pid" >/dev/null 2>&1 || true
  return 0
}

verify_base_output() {
  base="$1"
  want_sip="$2"
  version="$3"
  build="$4"
  run_output="$5"
  if ! printf '%s\n' "$run_output" | grep -Fqx "$version"; then
    log "VERIFY_FAIL: $base did not report macOS version $version"
    return 1
  fi
  if ! printf '%s\n' "$run_output" | grep -Fqx "$build"; then
    log "VERIFY_FAIL: $base did not report build $build"
    return 1
  fi
  if ! printf '%s\n' "$run_output" | grep -Fqx "APPLEWORM_TART_SUDO_READY"; then
    log "VERIFY_FAIL: $base did not prove non-interactive sudo readiness"
    return 1
  fi
  case "$want_sip" in
    on)
      printf '%s\n' "$run_output" | grep -qi 'System Integrity Protection status: enabled' || {
        log "VERIFY_FAIL: $base did not report SIP enabled"
        return 1
      }
      ;;
    off)
      printf '%s\n' "$run_output" | grep -qi 'System Integrity Protection status: disabled' || {
        log "VERIFY_FAIL: $base did not report SIP disabled"
        return 1
      }
      ;;
    *) log "VERIFY_FAIL: bad wanted SIP state $want_sip"; return 1 ;;
	esac
	return 0
}

# Echo "<productVersion> <buildVersion>" from a COMPLETE verify proof block, or
# nothing when the guest never got far enough to print one. Anchored on the
# APPLEWORM_TART_SUDO_READY marker rather than fixed line offsets so extra sudo/agent
# chatter above it cannot shift the fields.
verify_base_identity() {
	printf '%s\n' "$1" | awk '
		/^APPLEWORM_TART_BASE_VERIFY$/ { seen_head = 1 }
		seen_head && /^APPLEWORM_TART_SUDO_READY$/ { marker = NR; next }
		marker && NR == marker + 1 { v = $0; next }
		marker && NR == marker + 2 { print v, $0; exit }
	'
}

verify_vm_smoke() {
  want_sip="$1"
  case "$want_sip" in
    on) flag="-sip-on" ;;
    off) flag="-sip-off" ;;
    *) log "VERIFY_VM_SMOKE_FAIL: bad wanted SIP state $want_sip"; return 1 ;;
  esac
  log "VERIFY_VM_SMOKE: SIP $want_sip via appleworm-mem verify-vm"
  set +e
  if [ -x "$ROOT/scripts/bounded-command.sh" ] && [ "$VERIFY_VM_SMOKE_TIMEOUT_SEC" -gt 0 ] 2>/dev/null; then
    env APPLEWORM_LAB_RESOURCES_CONFIG="$LAB_CONFIG" APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT="$VERIFY_VM_ENV_PROOF_TIMEOUT" \
      "$ROOT/scripts/bounded-command.sh" --deadline "$VERIFY_VM_SMOKE_TIMEOUT_SEC" -- \
      "$MEM" verify-vm -lab-config "$LAB_CONFIG" "$flag" -smoke >>"$LOG" 2>&1
  else
    env APPLEWORM_LAB_RESOURCES_CONFIG="$LAB_CONFIG" APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT="$VERIFY_VM_ENV_PROOF_TIMEOUT" \
      "$MEM" verify-vm -lab-config "$LAB_CONFIG" "$flag" -smoke >>"$LOG" 2>&1
  fi
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    log "VERIFY_VM_SMOKE_FAIL: SIP $want_sip rc=$rc"
    return "$rc"
  fi
  log "VERIFY_VM_SMOKE_OK: SIP $want_sip"
  return 0
}

timeout_bin() {
	command -v timeout 2>/dev/null || command -v gtimeout 2>/dev/null || true
}

# Expand a Tart VM's APFS container to fill the virtual disk.
# Cloned bases often carry a small APFS container with a trailing Recovery
# partition; macOS updates need ~19 GB free, so we reclaim that space on the
# host before booting into the update.
expand_tart_apfs_container() {
	base="$1"
	disk_img="$HOME/.tart/vms/$base/disk.img"
	if [ ! -f "$disk_img" ]; then
		log "EXPAND_FAIL: disk image missing for $base"
		return 1
	fi

	log "EXPAND: $base disk image $disk_img"
	run_tart_locked stop "$base" >/dev/null 2>&1 || true

	python3 - "$disk_img" <<'PY' >/tmp/appleworm-expand-result.$$ 2>&1
import re, subprocess, sys, time

def run(cmd, check=True):
    out = subprocess.run(cmd, capture_output=True, text=True)
    if check and out.returncode != 0:
        sys.stderr.write(f"cmd failed rc={out.returncode}: {' '.join(cmd)}\nstdout={out.stdout}\nstderr={out.stderr}\n")
        sys.exit(1)
    return out

def attach(img):
    out = run(["hdiutil", "attach", "-nomount", img])
    for line in out.stdout.splitlines():
        m = re.match(r"^(\S+)\s+GUID_partition_scheme", line)
        if m:
            return m.group(1)
    # Fallback: first standalone /dev/diskN line.
    for line in out.stdout.splitlines():
        m = re.match(r"^(\S+)$", line.strip())
        if m and re.match(r"^/dev/disk\d+$", m.group(1)):
            return m.group(1)
    sys.stderr.write("no parent disk found\n")
    sys.exit(1)

def detach(dev):
    subprocess.run(["hdiutil", "detach", dev], capture_output=True)

def apfs_container_for(parent):
    out = run(["diskutil", "list", parent])
    for line in out.stdout.splitlines():
        m = re.search(r"Apple_APFS Container (disk\d+)", line)
        if m:
            return m.group(1)
    sys.stderr.write("no APFS container found\n")
    sys.exit(1)

disk_img = sys.argv[1]
parent = attach(disk_img)
print(f"PARENT={parent}")

# Parse GPT to find APFS container and trailing Recovery partition.
sgdisk_out = run(["sgdisk", "-p", parent])
apfs_idx = None
recovery_idx = None
for line in sgdisk_out.stdout.splitlines():
    parts = line.split()
    if not parts or not re.match(r"^\d+$", parts[0]):
        continue
    idx = int(parts[0])
    code = parts[5] if len(parts) > 5 else ""
    name = " ".join(parts[6:]) if len(parts) > 6 else ""
    if code == "AF0A" and apfs_idx is None:
        apfs_idx = idx
    if code == "AF0C" or "52637672-7900-11AA-AA11-00306543ECAC" in line or "Apple_APFS_Recovery" in name:
        recovery_idx = idx

if apfs_idx and recovery_idx and recovery_idx > apfs_idx:
    print(f"REMOVE_RECOVERY={recovery_idx}")
    run(["diskutil", "unmountDisk", parent], check=False)
    rm = run(["sgdisk", "-d", str(recovery_idx), parent])
    print(rm.stdout)
else:
    print("NO_RECOVERY_TO_REMOVE")

detach(parent)
time.sleep(1)
parent = attach(disk_img)
print(f"PARENT_AFTER={parent}")
container = apfs_container_for(parent)
print(f"CONTAINER={container}")
resize = run(["diskutil", "apfs", "resizeContainer", f"/dev/{container}", "0"])
print(resize.stdout)
detach(parent)
print("OK")
PY
	rc=0
	if grep -q "^OK$" /tmp/appleworm-expand-result.$$ 2>/dev/null; then
		log "EXPAND_OK: $base"
	else
		log "EXPAND_FAIL: $base"
		cat /tmp/appleworm-expand-result.$$ >>"$LOG"
		rc=1
	fi
	rm -f /tmp/appleworm-expand-result.$$
	return "$rc"
}

tart_running() {
	base="$1"
	"$TART" list --format json 2>/dev/null | python3 - "$base" <<'PY'
import json
import sys

name = sys.argv[1]
try:
    rows = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if not isinstance(rows, list):
    sys.exit(1)
for row in rows:
    if row.get("Name") == name or row.get("name") == name:
        running = bool(row.get("Running")) or str(row.get("State") or "").lower() == "running"
        sys.exit(0 if running else 1)
sys.exit(1)
PY
}

ensure_tart_running() {
	base="$1"
	if tart_running "$base"; then
		return 0
	fi
	tart_network_preflight
	acquire_store_lock
	set +e
	"$TART" run "$base" --no-graphics >>"$LOG" 2>&1 &
	set -e
	release_store_lock
	sleep 8
}

wait_guest_agent() {
	base="$1"
	max_sec="$2"
	deadline=$(($(date +%s) + max_sec))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		ensure_tart_running "$base"
		if "$TART" exec "$base" sh -lc 'printf "APPLEWORM_GUEST_READY\n"; sw_vers -productVersion; sw_vers -buildVersion' >>"$LOG" 2>&1; then
			return 0
		fi
		sleep 10
	done
	return 1
}

candidate_reports_host_build() {
	base="$1"
	version="$2"
	build="$3"
	out="$("$TART" exec "$base" sh -lc 'sw_vers -productVersion; sw_vers -buildVersion' 2>/dev/null || true)"
	printf '%s\n' "$out" >>"$LOG"
	printf '%s\n' "$out" | grep -Fqx "$version" && printf '%s\n' "$out" | grep -Fqx "$build"
}

softwareupdate_label_for_host() {
	base="$1"
	version="$2"
	build="$3"
	list_out="$("$TART" exec "$base" softwareupdate -l 2>&1 || true)"
	printf '%s\n' "$list_out" >>"$LOG"
	printf '%s\n' "$list_out" | awk -v version="$version" -v build="$build" '
		/^\* Label:/ {
			label=$0
			sub(/^\* Label:[[:space:]]*/, "", label)
			if (index(label, version) && index(label, build)) {
				print label
				exit
			}
		}
	'
}

softwareupdate_recent_failure() {
	base="$1"
	"$TART" exec "$base" sh -lc "tail -240 /var/log/install.log | egrep -i 'PreflightPersonalizeFailed|Failed to find SFR recovery volume|SUMacControllerError|MobileSoftwareUpdateErrorDomain' | tail -12" 2>/dev/null || true
}

disable_vm_auto_updates() {
	base="$1"
	log "DISABLE_VM_AUTO_UPDATES: $base"
	"$TART" exec "$base" sudo -n sh -lc '
		defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool false
		defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool false
		defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool false
		defaults write /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall -bool false
		# Stop the VM update daemon from initiating competing scans during our install.
		# --no-scan below also tells softwareupdate not to trigger a new catalog scan.
		launchctl unload -w /System/Library/LaunchDaemons/com.apple.softwareupdated.plist 2>/dev/null || true
		launchctl unload -w /System/Library/LaunchDaemons/com.apple.MobileSoftwareUpdate.VerifyBrainService.plist 2>/dev/null || true
		launchctl unload -w /System/Library/LaunchDaemons/com.apple.mobile.softwareupdated.plist 2>/dev/null || true
		killall -9 softwareupdated mobilesoftwareupdate 2>/dev/null || true
		sleep 2
	' >>"$LOG" 2>&1 || true
}

enroll_seed_program() {
	base="$1"
	if [ -z "$SEED_PROGRAM" ] || [ "$SEED_PROGRAM" = "none" ]; then
		log "SEED_ENROLL_SKIP: $base (no program configured)"
		return 0
	fi
	# seedutil enrollment is deprecated on recent macOS. Point softwareupdate at
	# the live host's beta catalog instead; this is the same catalog a beta host
	# uses and does not require an Apple ID or profile.
	log "SEED_ENROLL: $base program=$SEED_PROGRAM (via host beta catalog)"
	host_catalog="$(defaults read /Library/Preferences/com.apple.SoftwareUpdate CatalogURL 2>/dev/null || true)"
	if [ -z "$host_catalog" ]; then
		host_catalog="https://swscan.apple.com/content/catalogs/others/index-27seed-27-26-15-14-13-12-10.16-10.15-10.14-10.13-10.12-10.11-10.10-10.9-mountainlion-lion-snowleopard-leopard.merged-1.sucatalog.gz"
	fi
	set +e
	"$TART" exec "$base" sudo -n sh -lc "
		defaults write /Library/Preferences/com.apple.SoftwareUpdate CatalogURL \"$host_catalog\"
		defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true
		launchctl kickstart -k system/com.apple.softwareupdated 2>/dev/null || true
		launchctl kickstart -k system/com.apple.mobile.softwareupdated 2>/dev/null || true
		sleep 5
	" >>"$LOG" 2>&1
	rc=$?
	set -e
	log "SEED_ENROLL_RC: $base rc=$rc catalog=$host_catalog"
	if [ "$rc" -ne 0 ]; then
		log "SEED_ENROLL_FAIL: $base could not set beta catalog"
		return 1
	fi
	return 0
}

softwareupdate_candidate_to_host() {
	base="$1"
	version="$2"
	build="$3"
	log "SOFTWAREUPDATE_START: $base -> $version/$build"
	if ! wait_guest_agent "$base" 900; then
		log "SOFTWAREUPDATE_FAIL: $base Guest Agent did not become ready before update"
		return 1
	fi
	if candidate_reports_host_build "$base" "$version" "$build"; then
		log "SOFTWAREUPDATE_OK: $base already reports $version/$build"
		return 0
	fi
	if ! enroll_seed_program "$base"; then
		log "SOFTWAREUPDATE_FAIL: $base seed enrollment failed for $SEED_PROGRAM"
		return 2
	fi
	label=""
	for attempt in 1 2 3 4 5 6; do
		label="$(softwareupdate_label_for_host "$base" "$version" "$build" | tail -1)"
		[ -n "$label" ] && break
		log "SOFTWAREUPDATE_LABEL_WAIT: $base attempt $attempt, waiting for seed catalog"
		sleep 30
	done
	if [ -z "$label" ]; then
		log "SOFTWAREUPDATE_FAIL: no update label for $version/$build inside $base"
		return 2
	fi
	disable_vm_auto_updates "$base"
	log "SOFTWAREUPDATE_INSTALL: $base label=$label"
	# softwareupdate --install consistently races with the VM's own update daemon and
	# fails with SUMacControllerErrorAccessLost. Use the full installer + startosinstall
	# instead; it handles its own reboot and is not subject to the same daemon contention.
	log "FETCH_FULL_INSTALLER: $base version=$version"
	set +e
	printf '%s\n' "$SOFTWAREUPDATE_OWNER_PASSWORD" | "$TART" exec "$base" softwareupdate --fetch-full-installer --full-installer-version "$version" --user "$SOFTWAREUPDATE_OWNER_USER" --stdinpass >>"$LOG" 2>&1
	fetch_rc=$?
	set -e
	log "FETCH_FULL_INSTALLER_RC: $base rc=$fetch_rc"
	installer_app="$("$TART" exec "$base" sh -lc 'ls -d /Applications/Install*.app 2>/dev/null | head -1' 2>/dev/null || true)"
	if [ -z "$installer_app" ]; then
		log "SOFTWAREUPDATE_FAIL: no Install macOS app found after fetch-full-installer"
		return 3
	fi
	log "STARTOSINSTALL: $base installer=$installer_app"
	set +e
	printf '%s\n' "$SOFTWAREUPDATE_OWNER_PASSWORD" | "$TART" exec "$base" sh -lc "\"$installer_app/Contents/Resources/startosinstall\" --agreetolicense --nointeraction --stdinpass --user \"$SOFTWAREUPDATE_OWNER_USER\"" >>"$LOG" 2>&1
	start_rc=$?
	set -e
	log "STARTOSINSTALL_RC: $base rc=$start_rc"
	failure="$(softwareupdate_recent_failure "$base")"
	if [ -n "$failure" ]; then
		log "SOFTWAREUPDATE_FAIL_LOG: $failure"
		return 3
	fi
	# startosinstall reboots the guest; give it a head start before polling.
	sleep 60
	deadline=$(($(date +%s) + SOFTWAREUPDATE_BOOT_WAIT_SEC))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		ensure_tart_running "$base"
		if candidate_reports_host_build "$base" "$version" "$build"; then
			log "SOFTWAREUPDATE_OK: $base reports $version/$build"
			return 0
		fi
		failure="$(softwareupdate_recent_failure "$base")"
		if [ -n "$failure" ]; then
			log "SOFTWAREUPDATE_FAIL_LOG: $failure"
			return 3
		fi
		sleep 20
	done
	log "SOFTWAREUPDATE_FAIL: $base did not report $version/$build after update"
	return 1
}

softwareupdate_failure_blocker_class() {
	case "${1:-1}" in
		2) printf '%s\n' softwareupdate-host-build-unavailable ;;
		3) printf '%s\n' softwareupdate-host-install-failed ;;
		*) printf '%s\n' softwareupdate-host-refresh-failed ;;
	esac
}

softwareupdate_failure_next_action() {
	case "${1:-1}" in
		2) printf '%s\n' 'implement automated first-boot IPSW Guest Agent provisioning, or publish/configure an immutable host-exact guest-agent Tart source' ;;
		3) printf '%s\n' 'inspect the softwareupdate/startosinstall failure in the refresh log; repair PreflightPersonalize/SFR recovery state, or provision from the exact IPSW' ;;
		*) printf '%s\n' 'inspect the refresh log for Guest Agent or reboot failure; repair that runtime path, or provision from the exact IPSW' ;;
	esac
}

# SIP-on provisioning ladder.
#
# Each rung is a self-contained way to produce a host-exact SIP-on candidate.
# A rung that fails records a typed blocker into SIPON_RUNG_* and the ladder
# DESCENDS to the next available rung; only exhaustion of every available rung
# is terminal. Rungs must never `exit`: a higher rung's failure must not mask a
# lower rung that can still produce a host-exact base. (Before this ladder the
# rungs were an exclusive if/else chain whose every failure was `exit 1`, so a
# permanently-wrong registry source made the staged-IPSW rung unreachable.)
SIPON_RUNG_CLASS=""
SIPON_RUNG_REASON=""
SIPON_RUNG_NEXT=""
SIPON_RUNG_SOURCE=""
SIPON_BLOCKED_REGISTRY_SOURCE=""
SIPON_RUNGS_ATTEMPTED=""

record_sipon_rung_failure() {
	SIPON_RUNG_CLASS="$1"
	SIPON_RUNG_REASON="$2"
	SIPON_RUNG_NEXT="$3"
	SIPON_RUNG_SOURCE="${4:-}"
	if [ "$SIPON_RUNG_CLASS" = "host-exact-guest-agent-source-verify-failed" ] && [ -n "$SIPON_RUNG_SOURCE" ]; then
		SIPON_BLOCKED_REGISTRY_SOURCE="$SIPON_RUNG_SOURCE"
	fi
}

# A non-zero `packer` rc is NOT by itself evidence that the Packer template is
# wrong. Packer exits non-zero when it is cancelled by an external
# SIGTERM/SIGINT (deploy, launchd job replacement, resource guard, host
# contention) and logs `Cancelling build after receiving terminated|interrupt`
# before any provisioning step ran. Collapsing that into the durable
# `*-packer-failed` class told the overseer/operator to "repair the .pkr.hcl
# boot_command", declared the SIP-on ladder exhausted, and suppressed the retry
# that actually fixes it.
#
# Measured on this host 2026-08-25: 5 of 12 recorded packer runs carry the
# cancellation signature while the identical template succeeded 6 times,
# including run 13953 which completed 43 minutes after run 11260 was recorded
# as a durable template defect. Classify from the log's terminal signature so a
# transient cancellation stays retryable and only a real build failure routes a
# source repair. Shared by every packer-driven rung so a new rung cannot
# reintroduce the collapse.
PACKER_INTERRUPT_SIGNATURE='Cancelling build after receiving (terminated|interrupt)|VM terminated by user action|Failed to run the boot command: write tcp .*use of closed network connection'

# console_keybag_locked: VZ installs need the user keybag (HostKey keygen,
# errSecInteractionNotAllowed -25308). After a reboot with nobody logged in,
# /dev/console is owned by root (loginwindow) and every `tart create
# --from-ipsw` fails in ~1s. That is a missing GUI session, not a Packer
# template defect. APPLEWORM_TART_CONSOLE_USER overrides the probe for tests.
console_keybag_locked() {
	console_user="${APPLEWORM_TART_CONSOLE_USER:-$(stat -f %Su /dev/console 2>/dev/null || true)}"
	case "$console_user" in
		root|"") return 0 ;;
	esac
	return 1
}

# packer_failure_class <log> <durable-class> [rc]
# -> <durable-class> with its trailing `-failed` swapped for `-interrupted`
#    when the log shows an external cancellation or the bounded wrapper timed
#    out, else <durable-class>.
packer_failure_class() {
	packer_failure_log="${1:-}"
	packer_failure_durable="${2:-}"
	packer_failure_rc="${3:-}"
	if [ "$packer_failure_rc" = "${PACKER_VNC_STALL_EXIT:-123}" ]; then
		# packer-stall-guard.sh classifies the stall from the attempt's log. A stable Setup Assistant screen
		# (setup-screen-drift) is a template defect that needs a version-flow edit; anything else is host-side
		# VNC flakiness, retryable once retries are spent.
		if [ "${PACKER_STALL_KIND:-}" = "setup-screen-drift" ]; then
			printf '%s\n' "${packer_failure_durable%-packer-failed}-setup-screen-drift"
		else
			printf '%s\n' "${packer_failure_durable%-packer-failed}-vnc-stall"
		fi
		return 0
	fi
	if [ "$packer_failure_rc" = "124" ]; then
		printf '%s-interrupted\n' "${packer_failure_durable%-failed}"
		return 0
	fi
	if [ -n "$packer_failure_log" ] && [ -f "$packer_failure_log" ] &&
		grep -qE "$PACKER_INTERRUPT_SIGNATURE" "$packer_failure_log" 2>/dev/null; then
		printf '%s-interrupted\n' "${packer_failure_durable%-failed}"
		return 0
	fi
	printf '%s\n' "$packer_failure_durable"
}

# packer_failure_next_action <class> <durable-class> <template> <durable-next-action>
packer_failure_next_action() {
	case "${1:-}" in
	*-setup-screen-drift)
		printf 'Setup Assistant drift on this macOS version: the build stalled on a stable screen (see stall_evidence in the reason: last_screen) lacking the next boot step target after last_click; adjust the version-selected flow in %s (local.setup_assistant_*_steps, selected from host_version) to the observed text and extend the packer-console flow pin in scripts/test-tart-sipon-ipsw-packer.sh; the refresh retries once the template changes\n' "${3:-the Packer template}"
		return 0
		;;
	*-vnc-stall)
		printf 'retry this packer rung; the VZ VNC server stopped delivering frames (host-side) and the stall did not match the Setup Assistant drift signature; edit %s only for a setup-screen-drift blocker\n' "${3:-the Packer template}"
		return 0
		;;
	esac
	if [ "${1:-}" = "${2:-}" ]; then
		printf '%s\n' "${4:-}"
		return 0
	fi
	printf 'retry this packer rung; the build timed out or was cancelled before it could fail on its own, so do NOT edit %s from this run; serialize the refresh against deploys/resource pressure if it keeps being cancelled\n' "${3:-the Packer template}"
}

# Shared SIP-on stall-guarded Packer runner (single source of truth with tart-cve-victim-stage.sh).
# shellcheck source=packer-stall-guard.sh
. "$ROOT/scripts/packer-stall-guard.sh"
PACKER_STALL_CLEANUP_FN=safe_delete_candidate

run_packer_build_bounded() {
	packer_timeout_sec="$1"
	shift
	case "$packer_timeout_sec" in
		""|*[!0-9]*|0)
			packer build "$@"
			return $?
			;;
	esac
	if [ -x "$ROOT/scripts/bounded-command.sh" ]; then
		"$ROOT/scripts/bounded-command.sh" --deadline "$packer_timeout_sec" -- packer build "$@"
		return $?
	fi
	packer build "$@"
}

note_sipon_rung_attempt() {
	if [ -z "$SIPON_RUNGS_ATTEMPTED" ]; then
		SIPON_RUNGS_ATTEMPTED="$1"
	else
		SIPON_RUNGS_ATTEMPTED="$SIPON_RUNGS_ATTEMPTED,$1"
	fi
}

# Ordered rungs that are actually usable for this run, derived from the resolved
# inputs and the ALLOW_* gates. `ipsw-packer` provisions the Tart Guest Agent at
# first boot and is verified before promotion, so it is allowed by default;
# `ipsw-raw` produces a VM that is NOT headless tart-exec verifiable and stays
# behind APPLEWORM_TART_BASE_REFRESH_ALLOW_IPSW_CREATE=1.
sipon_available_rungs() {
	rung_source="${1:-}"
	rung_fallback="${2:-}"
	rung_ipsw="${3:-}"
	rung_version="${4:-}"
	rung_build="${5:-}"
	rungs=""
	if [ -n "$rung_source" ]; then
		rungs="$rungs registry"
	fi
	if [ "$ALLOW_SOFTWAREUPDATE" = "1" ] && [ -n "$rung_fallback" ] && ! stale_managed_softwareupdate_fallback "$rung_fallback" "$rung_version" "$rung_build" && tart_exists "$rung_fallback"; then
		rungs="$rungs softwareupdate"
	fi
	if [ "$ALLOW_IPSW_PACKER" = "1" ] && [ -f "$ROOT/scripts/tart-sipon-ipsw.pkr.hcl" ] && command -v packer >/dev/null 2>&1; then
		if { [ -n "$rung_ipsw" ] && [ -f "$rung_ipsw" ]; } || [ "${APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL:-0}" = "1" ]; then
			rungs="$rungs ipsw-packer"
		fi
	fi
	if [ -n "$rung_ipsw" ] && [ -f "$rung_ipsw" ]; then
		if [ "$ALLOW_IPSW_CREATE" = "1" ]; then
			rungs="$rungs ipsw-raw"
		fi
	fi
	printf '%s\n' "${rungs# }"
}

stale_managed_softwareupdate_fallback() {
	fallback="${1:-}"
	version="${2:-}"
	build="${3:-}"
	[ -n "$fallback" ] || return 1
	case "$fallback" in
		macos-*-sipon|macos-*-sipoff) ;;
		*) return 1 ;;
	esac
	build_lc="$(printf '%s' "$build" | tr '[:upper:]' '[:lower:]')"
	[ -n "$version" ] && [ -n "$build_lc" ] || return 0
	[ "$fallback" != "macos-${version}-${build_lc}-sipon" ]
}

sipon_set_candidate_resources() {
	tmp="$1"
	# The fallback base may already be larger than 100 GB; do not try to shrink it.
	current_disk_size="$("$TART" get "$tmp" --format json 2>/dev/null | python3 -c 'import json, sys
try:
    print(json.load(sys.stdin).get("Disk", 0))
except Exception:
    print(0)' 2>/dev/null || true)"
	if [ -n "$current_disk_size" ] && [ "$current_disk_size" -ge 100 ] 2>/dev/null; then
		run_tart_locked set "$tmp" --cpu 4 --memory "$TART_VM_MEMORY_MB"
	else
		run_tart_locked set "$tmp" --cpu 4 --memory "$TART_VM_MEMORY_MB" --disk-size 100
	fi
}

sipon_rung_verify_failure() {
	rung="$1"
	version="$2"
	build="$3"
	source="$4"
	fallback_base="$5"
	case "$rung" in
		registry)
			record_sipon_rung_failure "host-exact-guest-agent-source-verify-failed" \
				"candidate cloned from configured Tart source did not verify as $version/$build with SIP on; source=$source${VERIFY_MISMATCH_DETAIL:+; $VERIFY_MISMATCH_DETAIL}" \
				"do not retry this source for $version/$build; publish or configure a source that verifies sw_vers build $build and Tart Guest Agent, or implement first-boot IPSW guest-agent provisioning" \
				"$source"
			;;
		softwareupdate)
			record_sipon_rung_failure "$(softwareupdate_failure_blocker_class 1)" \
				"candidate cloned from fallback guest-agent base $fallback_base updated but did not verify as $version/$build with SIP on${VERIFY_MISMATCH_DETAIL:+; $VERIFY_MISMATCH_DETAIL}" \
				"$(softwareupdate_failure_next_action 1)"
			;;
		ipsw-packer)
			# The Packer rung ALREADY provisions the Tart Guest Agent at first boot
			# (scripts/tart-guest-bootstrap.sh, injected by scripts/tart-sipon-ipsw.pkr.hcl).
			# Routing its verify failure through the raw-IPSW class told the overseer to
			# "implement automated first-boot IPSW provisioning" that this rung implements,
			# hiding the real repair target (the bootstrap/verify path) and burning passes.
			record_sipon_rung_failure "sipon-ipsw-packer-verify-failed" \
				"SIP-on IPSW Packer build completed but the candidate did not verify as $version/$build with SIP on or did not expose Tart Guest Agent${VERIFY_MISMATCH_DETAIL:+; $VERIFY_MISMATCH_DETAIL}" \
				"first-boot guest-agent provisioning already ran for this rung; read the verify failure in $LOG and repair scripts/tart-guest-bootstrap.sh (guest-agent install/launchd) or the sw_vers/csrutil expectations, then rebuild; do NOT re-implement IPSW provisioning"
			;;
		ipsw-raw)
			record_sipon_rung_failure "ipsw-created-guest-agent-verify-failed" \
				"candidate created from staged IPSW with raw tart create did not verify as $version/$build with SIP on or did not expose Tart Guest Agent${VERIFY_MISMATCH_DETAIL:+; $VERIFY_MISMATCH_DETAIL}" \
				"implement automated first-boot IPSW provisioning that installs Tart Guest Agent and verifies sw_vers/csrutil before promotion"
			;;
		*)
			# Structural guard: a rung added to sipon_available_rungs() without its own
			# branch must NOT inherit another rung's class and remediation. Derive a
			# rung-specific class so the gap is visible instead of misrouting the fix.
			record_sipon_rung_failure "sipon-rung-${rung}-verify-failed" \
				"candidate built by unclassified SIP-on rung '$rung' did not verify as $version/$build with SIP on${VERIFY_MISMATCH_DETAIL:+; $VERIFY_MISMATCH_DETAIL}" \
				"add an explicit verify-failure branch for rung '$rung' in sipon_rung_verify_failure() (scripts/tart-base-refresh.sh) and route its class in TART_DURABLE_PROVISIONING_BLOCKER_CLASSES (runner/adaptive-control.mjs)"
			;;
	esac
}

# Build one candidate with one rung. Returns 0 when the candidate exists and is
# ready for verification, 1 after recording a typed rung failure.
build_sipon_candidate_rung() {
	rung="$1"
	tmp="$2"
	version="$3"
	build="$4"
	ipsw="$5"
	source="$6"
	fallback_base="$7"
	safe_delete_candidate "$tmp"
	case "$rung" in
		registry)
			pull_registry_source "$source"
			log "CREATE_CANDIDATE: $tmp cloned from guest-agent source $source"
			if ! run_tart_locked clone "$source" "$tmp"; then
				record_sipon_rung_failure "host-exact-guest-agent-source-verify-failed" \
					"candidate could not be cloned from configured Tart source for $version/$build; source=$source" \
					"do not retry this source for $version/$build; publish or configure a source that verifies sw_vers build $build and Tart Guest Agent, or implement first-boot IPSW guest-agent provisioning" \
					"$source"
				return 1
			fi
			;;
		softwareupdate)
			log "CREATE_CANDIDATE: $tmp cloned from fallback guest-agent base $fallback_base for softwareupdate"
			if ! run_tart_locked clone "$fallback_base" "$tmp"; then
				record_sipon_rung_failure "$(softwareupdate_failure_blocker_class 1)" \
					"candidate could not be cloned from fallback guest-agent base $fallback_base for $version/$build" \
					"$(softwareupdate_failure_next_action 1)"
				return 1
			fi
			;;
	ipsw-packer)
		sipon_packer="$ROOT/scripts/tart-sipon-ipsw.pkr.hcl"
		sipon_bootstrap="$ROOT/scripts/tart-guest-bootstrap.sh"
		if [ -z "$ipsw" ] || [ ! -f "$ipsw" ]; then
			log "IPSW_AUTO_STAGE: ipsw-packer selected without a staged exact restore IPSW; deriving $version/$build through scripts/tart-restore-stage.sh"
			set +e
			bash "$ROOT/scripts/tart-restore-stage.sh" --force --version "$version" --build "$build" >>"$LOG" 2>&1
			stage_rc=$?
			set -e
			ipsw="$(find_ipsw "$version" "$build" || true)"
			if [ -z "$ipsw" ] || [ ! -f "$ipsw" ]; then
				record_sipon_rung_failure "host-exact-restore-ipsw-missing" \
					"SIP-on IPSW Packer rung could not stage the exact restore IPSW for $version/$build; restore_stage_rc=$stage_rc" \
					"inspect logs/tart-restore-stage.log and repair the dynamic Apple restore-image resolver or host disk/network state; do not pin tart.verification_target or hardcode a CDN URL"
				return 1
			fi
			log "IPSW_AUTO_STAGE_OK: exact restore IPSW staged at $ipsw"
		fi
		log "CREATE_CANDIDATE: $tmp from $ipsw via Setup Assistant Packer"
		packer_log="$ROOT/logs/tart-sipon-ipsw-${tmp//[^A-Za-z0-9_.-]/_}.$$.log"
			if console_keybag_locked; then
				record_sipon_rung_failure "sipon-host-keybag-locked" \
					"no console user (session-absent): user keybag locked, VZ HostKey generation fails with errSecInteractionNotAllowed; packer not invoked for $tmp" \
					"operator: log in once on the runtime host console to unlock the user keybag (gui-session prerequisite); the refresh retries automatically. Do NOT edit scripts/tart-sipon-ipsw.pkr.hcl"
				return 1
			fi
			if [ ! -f "$sipon_bootstrap" ]; then
				record_sipon_rung_failure "sipon-guest-bootstrap-missing" \
					"version-controlled guest bootstrap missing at $sipon_bootstrap" \
					"restore scripts/tart-guest-bootstrap.sh before retrying the IPSW Packer rung"
				return 1
			fi
			sipon_bootstrap_base64="$(base64 <"$sipon_bootstrap" | tr -d '\n')"
			set +e
			PACKER_LOG=1 PACKER_LOG_PATH="$packer_log" packer validate -syntax-only "$sipon_packer" >>"$LOG" 2>&1
			validate_rc=$?
			if [ "$validate_rc" -ne 0 ]; then
				packer_rc=$validate_rc
				sipon_durable_class="sipon-ipsw-packer-template-invalid"
			else
				PACKER_LOG=1 PACKER_LOG_PATH="$packer_log" packer init "$sipon_packer" >>"$LOG" 2>&1
				init_rc=$?
			fi
			if [ "$validate_rc" -eq 0 ] && [ "$init_rc" -eq 0 ]; then
				run_sipon_packer_guarded "$IPSW_PACKER_TIMEOUT_SEC" "$packer_log" "$tmp" "$LOG" -force \
					-var "host_version=$version" \
					-var "host_build=$build" \
					-var "ipsw_path=$ipsw" \
					-var "vm_name=$tmp" \
					-var "disk_size_gb=${APPLEWORM_TART_BASE_REFRESH_SIPON_DISK_GB:-100}" \
					-var "bootstrap_script_base64=$sipon_bootstrap_base64" \
					"$sipon_packer"
				packer_rc=$?
			elif [ "$validate_rc" -eq 0 ]; then
				packer_rc=$init_rc
			fi
			set -e
			if [ "$packer_rc" -ne 0 ]; then
				sipon_durable_class="${sipon_durable_class:-sipon-ipsw-packer-failed}"
				sipon_failure_class="$(packer_failure_class "$packer_log" "$sipon_durable_class" "$packer_rc")"
				record_sipon_rung_failure "$sipon_failure_class" \
					"SIP-on IPSW Packer build failed for $tmp from $ipsw; packer_rc=$packer_rc timeout=${IPSW_PACKER_TIMEOUT_SEC}s log=$packer_log${PACKER_STALL_EVIDENCE_JSON:+ stall_evidence=$PACKER_STALL_EVIDENCE_JSON}" \
					"$(packer_failure_next_action "$sipon_failure_class" "$sipon_durable_class" "$sipon_packer" \
						"inspect the Setup Assistant Packer log and repair scripts/tart-sipon-ipsw.pkr.hcl boot_command or guest-agent provisioning; keep old configured bases")"
				return 1
			fi
			;;
		ipsw-raw)
			log "CREATE_CANDIDATE: $tmp from $ipsw via raw tart create"
			if ! run_tart_locked create "$tmp" --from-ipsw "$ipsw"; then
				record_sipon_rung_failure "ipsw-created-guest-agent-verify-failed" \
					"raw tart create from staged IPSW $ipsw failed for $version/$build" \
					"implement automated first-boot IPSW provisioning that installs Tart Guest Agent and verifies sw_vers/csrutil before promotion"
				return 1
			fi
			;;
	esac
	sipon_set_candidate_resources "$tmp"
	if [ "$rung" = "softwareupdate" ]; then
		# softwareupdate needs ~19 GB free inside the VM; expand only for OTA fallback.
		# Exact IPSW/Packer bases keep Recovery so SIP-off derivation can use it.
		if ! expand_tart_apfs_container "$tmp" >>"$LOG" 2>&1; then
			record_sipon_rung_failure "disk-expand-failed" \
				"candidate $tmp disk expansion failed; APFS container could not grow to fill the virtual disk" \
				"inspect $LOG for hdiutil/sgdisk/diskutil errors; ensure sgdisk is installed and the disk image is not in use"
			return 1
		fi
		set +e
		softwareupdate_candidate_to_host "$tmp" "$version" "$build"
		update_rc=$?
		set -e
		if [ "$update_rc" -ne 0 ]; then
			record_sipon_rung_failure "$(softwareupdate_failure_blocker_class "$update_rc")" \
				"candidate cloned from fallback guest-agent base $fallback_base did not softwareupdate to $version/$build; softwareupdate_failure_code=$update_rc" \
				"$(softwareupdate_failure_next_action "$update_rc")"
			return 1
		fi
	fi
	return 0
}

create_sipon_candidate() {
	target="$1"
	version="$2"
	build="$3"
	ipsw="$4"
	source="${5:-}"
	fallback_base="${6:-}"

	SIPON_RUNG_CLASS=""
	SIPON_RUNG_REASON=""
	SIPON_RUNG_NEXT=""
	SIPON_RUNG_SOURCE=""
	SIPON_BLOCKED_REGISTRY_SOURCE="$(carried_blocked_registry_source "$version" "$build")"
	SIPON_RUNGS_ATTEMPTED=""

	rungs="$(sipon_available_rungs "$source" "$fallback_base" "$ipsw" "$version" "$build")"
	if [ -z "$rungs" ]; then
		write_blocker "no-host-exact-guest-agent-source" \
			"no host-exact guest-agent Tart registry source resolved for $version/$build; vanilla IPSW-created VMs are not headless tart-exec verifiable and softwareupdate fallback unavailable fallback=$fallback_base" \
			"publish or configure a host-exact guest-agent Tart source, enable clone softwareupdate fallback, or implement automated IPSW first-boot provisioning that installs Tart Guest Agent before promotion" \
			"$version" "$build" "$ipsw" "" "" "$SIPON_BLOCKED_REGISTRY_SOURCE"
		log "ABORT: no SIP-on provisioning rung available for $version/$build; staged IPSW $ipsw not usable (packer/guest-agent provisioning unavailable)."
		exit 1
	fi
	log "SIPON_LADDER: rungs=$rungs"

	for rung in $rungs; do
		tmp="$(refresh_candidate_name "$target")"
		ACTIVE_CANDIDATE="$tmp"
		note_sipon_rung_attempt "$rung"
		log "SIPON_RUNG_START: rung=$rung candidate=$tmp"
		if ! build_sipon_candidate_rung "$rung" "$tmp" "$version" "$build" "$ipsw" "$source" "$fallback_base"; then
			safe_delete_candidate "$tmp"
			ACTIVE_CANDIDATE=""
			log "SIPON_RUNG_FAILED: rung=$rung class=$SIPON_RUNG_CLASS; descending to next rung"
			continue
		fi
		if ! verify_base "$tmp" on "$version" "$build"; then
			safe_delete_candidate "$tmp"
			ACTIVE_CANDIDATE=""
			sipon_rung_verify_failure "$rung" "$version" "$build" "$source" "$fallback_base"
			log "SIPON_RUNG_FAILED: rung=$rung class=$SIPON_RUNG_CLASS (verification); descending to next rung"
			continue
		fi
		log "PROMOTE: $tmp -> $target (rung=$rung)"
		if tart_exists "$target"; then
			log "REPLACE_EXISTING: $target after verified SIP-on candidate"
			run_tart_locked stop "$target" >/dev/null 2>&1 || true
			run_tart_locked delete "$target"
		fi
		run_tart_locked rename "$tmp" "$target"
		ACTIVE_CANDIDATE=""
		return 0
	done

	final_blocked_registry_source="$SIPON_BLOCKED_REGISTRY_SOURCE"
	if [ "$final_blocked_registry_source" = "$SIPON_RUNG_SOURCE" ]; then
		final_blocked_registry_source=""
	fi
	write_blocker "$SIPON_RUNG_CLASS" \
		"$SIPON_RUNG_REASON" \
		"$SIPON_RUNG_NEXT" \
		"$version" "$build" "$ipsw" "$SIPON_RUNG_SOURCE" "$SIPON_RUNGS_ATTEMPTED" "$final_blocked_registry_source"
	log "ABORT: SIP-on ladder exhausted rungs=$SIPON_RUNGS_ATTEMPTED last_class=$SIPON_RUNG_CLASS; kept old configured bases"
	exit 1
}

create_sipoff_candidate() {
  target="$1"
  sipon="$2"
  version="$3"
  build="$4"
  old_sipoff="$5"
  tmp="$(refresh_candidate_name "$target")"
  ACTIVE_CANDIDATE="$tmp"
  safe_delete_candidate "$tmp"
  sipoff_packer="$ROOT/scripts/tart-sipoff-recovery.pkr.hcl"
  if [ "${APPLEWORM_TART_BASE_REFRESH_SIPOFF_PACKER:-1}" = "1" ] && [ -f "$sipoff_packer" ] && command -v packer >/dev/null 2>&1; then
    log "CREATE_CANDIDATE: $tmp cloned from $sipon via recovery csrutil disable"
    packer_log="$ROOT/logs/tart-sipoff-recovery-${tmp//[^A-Za-z0-9_.-]/_}.$$.log"
    set +e
    PACKER_LOG=1 PACKER_LOG_PATH="$packer_log" packer init "$sipoff_packer" >>"$LOG" 2>&1
    init_rc=$?
    if [ "$init_rc" -eq 0 ]; then
      PACKER_LOG=1 PACKER_LOG_PATH="$packer_log" run_packer_build_bounded "$SIPOFF_PACKER_TIMEOUT_SEC" -force \
        -var "host_version=$version" \
        -var "host_build=$build" \
        -var "vm_name=$tmp" \
        -var "disk_size_gb=${APPLEWORM_TART_BASE_REFRESH_SIPOFF_DISK_GB:-100}" \
        "$sipoff_packer" >>"$LOG" 2>&1
      packer_rc=$?
    else
      packer_rc=$init_rc
    fi
    set -e
    if [ "$packer_rc" -ne 0 ]; then
      safe_delete_candidate "$tmp"
      sipoff_durable_class="sipoff-recovery-packer-failed"
      sipoff_failure_class="$(packer_failure_class "$packer_log" "$sipoff_durable_class" "$packer_rc")"
      write_blocker "$sipoff_failure_class" \
        "SIP-off recovery Packer build failed for $tmp from verified SIP-on base $sipon; packer_rc=$packer_rc timeout=${SIPOFF_PACKER_TIMEOUT_SEC}s log=$packer_log" \
        "$(packer_failure_next_action "$sipoff_failure_class" "$sipoff_durable_class" "$sipoff_packer" \
          "inspect the recovery Packer log and repair scripts/tart-sipoff-recovery.pkr.hcl boot_command or recovery prerequisites; do not fall back to whole old-NVRAM copy on $version/$build")" \
        "$version" "$build"
      log "ABORT: SIP-off recovery Packer build failed rc=$packer_rc; kept old configured bases"
      exit 1
    fi
  else
    old_nvram="$HOME/.tart/vms/$old_sipoff/nvram.bin"
    if [ ! -f "$old_nvram" ]; then
      log "ABORT: old SIP-off NVRAM seed missing at $old_nvram"
      exit 1
    fi
    log "CREATE_CANDIDATE: $tmp cloned from $sipon with SIP-off NVRAM seed $old_sipoff"
    run_tart_locked clone "$sipon" "$tmp"
    run_tart_locked stop "$tmp" >/dev/null 2>&1 || true
    cp "$old_nvram" "$HOME/.tart/vms/$tmp/nvram.bin"
  fi
  if ! verify_base "$tmp" off "$version" "$build"; then
    safe_delete_candidate "$tmp"
    write_blocker "sipoff-guest-agent-verify-failed" \
      "SIP-off candidate cloned from verified SIP-on base $sipon with NVRAM seed $old_sipoff did not verify as $version/$build with SIP off or did not expose Tart Guest Agent" \
      "repair SIP-off derivation so the guest preserves Tart Guest Agent while csrutil reports SIP disabled; then verify sw_vers/csrutil before promotion" \
      "$version" "$build"
    log "ABORT: SIP-off candidate failed verification; kept old configured bases"
    exit 1
  fi
  log "PROMOTE: $tmp -> $target"
  if tart_exists "$target"; then
    log "REPLACE_EXISTING: $target after verified SIP-off candidate"
    run_tart_locked stop "$target" >/dev/null 2>&1 || true
    run_tart_locked delete "$target"
  fi
  run_tart_locked rename "$tmp" "$target"
  ACTIVE_CANDIDATE=""
}

acquire_run_lock || exit $?
if ! defer_for_verify_vm_waiter; then release_run_lock; exit 0; fi
now="$(date +%s)"
last="$(cat "$LAST" 2>/dev/null || echo 0)"
if [ "$FORCE" != "1" ] && [ "$last" -gt 0 ] && [ $((now - last)) -lt "$COOLDOWN_SEC" ]; then
  log "cooldown active: last=${last} age=$((now - last))s floor=${COOLDOWN_SEC}s; no-op."
  exit 0
fi

# Build bases for the configured verification target, not blindly for the live host. A
# host staged onto a developer beta for variant diffing must not cause a refresh into
# beta bases: bounty evidence has to stay on shipping software.
target_pin="$("$MEM" lab-resources -config "$LAB_CONFIG" -verification-target 2>/dev/null || true)"
version="$(printf '%s\n' "$target_pin" | awk 'NR==1{print $1}')"
build="$(printf '%s\n' "$target_pin" | awk 'NR==1{print $2}')"
if [ -z "$version" ] || [ -z "$build" ]; then
  version="$(sw_vers -productVersion)"
  build="$(sw_vers -buildVersion)"
else
  log "TARGET_PIN: building bases for pinned verification target $version/$build (live host $(sw_vers -productVersion)/$(sw_vers -buildVersion))"
fi
build_lc="$(printf '%s' "$build" | tr '[:upper:]' '[:lower:]')"
sipon="macos-${version}-${build_lc}-sipon"
sipoff="macos-${version}-${build_lc}-sipoff"
old_sipoff="$("$MEM" lab-resources -config "$LAB_CONFIG" -sip-off-base)"
old_sipon="$("$MEM" lab-resources -config "$LAB_CONFIG" -sip-on-base)"
protected_bases="$("$MEM" lab-resources -config "$LAB_CONFIG" -protected-tart-bases 2>/dev/null || true)"
log "START: host=$version/$build target_sipon=$sipon target_sipoff=$sipoff old_sipon=$old_sipon old_sipoff=$old_sipoff protected=$protected_bases"

# Reclaim any unselected/stale APPLEWORM-managed SIP base BEFORE the disk-floor precondition gate.
# Pruning only DELETES disk, it never builds, so a disk-starved host (free < floor) can still
# clear stale-base drift and recover the space the deferred build needs. Without this, a stale
# non-host-exact managed base and the refresh that would prune it (end-of-run, line ~1753)
# deadlock behind the same disk floor, leaving doctor Tart VM health RED indefinitely with no
# actuator. Idempotent: a no-op when no managed base other than the host-exact pair exists.
# Protected bases (including role=cve-victim guests) are never reclaimed here.
delete_stale_managed_bases "$sipon" "$sipoff" $protected_bases

# PRECONDITION GATES. These do zero provisioning work, so they run BEFORE the cooldown is
# stamped and BEFORE the multi-GB restore-IPSW staging below: deferring here must neither
# burn the 6h retry window nor trigger a ~22GB download that cannot be used anyway.
free_gb="$(df -g /System/Volumes/Data | tail -1 | awk '{print $4}')"
if [ "${free_gb:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
  defer_precondition "host-free-disk-below-floor" \
    "free ${free_gb}GB below disk floor ${MIN_FREE_DISK_GB}GB; cannot build $sipon/$sipoff" \
    "reclaim host disk (orphaned Tart clones, stale IPSW trees) or lower APPLEWORM_TART_BASE_REFRESH_MIN_FREE_GB" \
    "$version" "$build" ""
fi

# The SIP-off guest-agent blocker records a failure of the refresh SOURCE, so rerunning the
# same source before it changes is zero provisioning work. This gate used to sit below the
# cooldown stamp and below the restore-IPSW staging, so it burned the 6h retry window and
# could pull ~22GB it never used. It preserves its own trigger blocker rather than re-routing
# the class, because that blocker is what makes the gate fire.
if sipoff_guest_agent_blocker_current "$version" "$build"; then
  defer_precondition_preserving "current SIP-off guest-agent blocker already records the live $version/$build failure; waiting for a source change before rerunning the same refresh source"
fi

# From here on the run does real, expensive provisioning work, so it owns the cooldown.
printf '%s\n' "$now" > "$LAST"

ipsw="$(find_ipsw "$version" "$build" || true)"
if [ -z "$ipsw" ]; then
  if [ "${APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL:-0}" = "1" ]; then
    log "IPSW optional mode: continuing without a staged restore IPSW"
  else
    log "IPSW missing; invoking scripts/tart-restore-stage.sh --force"
    bash scripts/tart-restore-stage.sh --force
    ipsw="$(find_ipsw "$version" "$build" || true)"
  fi
fi
if [ -z "$ipsw" ] && [ "${APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL:-0}" != "1" ]; then
  log "ABORT: exact host restore IPSW still missing for $version/$build"
  write_blocker "host-exact-restore-ipsw-missing" \
    "exact restore IPSW for $version/$build not staged after scripts/tart-restore-stage.sh --force" \
    "stage the exact $version/$build restore IPSW, or set APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL=1 to build from registry/softwareupdate only" \
    "$version" "$build" "" "" "" "$(carried_blocked_registry_source "$version" "$build")"
  exit 1
fi

SIPON_REGISTRY_SOURCE=""
if resolve_sipon_registry_source "$version" "$build" "$build_lc"; then
  sipon_source="$SIPON_REGISTRY_SOURCE"
else
  sipon_source=""
fi
if [ -n "$sipon_source" ]; then
  if blocked_registry_source_matches "$version" "$build" "$sipon_source"; then
    log "SKIP_REGISTRY_SOURCE: $sipon_source already failed verification for $version/$build; using softwareupdate fallback if available"
    sipon_source=""
  fi
fi
if [ -n "$sipon_source" ]; then
  log "SELECT_REGISTRY_SOURCE: $sipon_source"
else
  log "NO_REGISTRY_SOURCE: no host-exact guest-agent registry source resolved for $version/$build"
fi

if tart_exists "$sipon"; then
  log "OK: SIP-on target already exists: $sipon"
  if ! verify_base "$sipon" on "$version" "$build"; then
    log "REPLACE_FAILED_SIPON: $sipon failed verification; building verified replacement before deleting selected base"
    create_sipon_candidate "$sipon" "$version" "$build" "$ipsw" "$sipon_source" "$old_sipon"
  fi
else
  create_sipon_candidate "$sipon" "$version" "$build" "$ipsw" "$sipon_source" "$old_sipon"
fi

if tart_exists "$sipoff"; then
  log "OK: SIP-off target already exists: $sipoff"
  if ! verify_base "$sipoff" off "$version" "$build"; then
    log "REPLACE_FAILED_SIPOFF: $sipoff failed verification; building verified replacement before deleting selected base"
    create_sipoff_candidate "$sipoff" "$sipon" "$version" "$build" "$old_sipoff"
  fi
fi

if ! tart_exists "$sipoff"; then
  create_sipoff_candidate "$sipoff" "$sipon" "$version" "$build" "$old_sipoff"
fi
verify_base "$sipoff" off "$version" "$build"

log "UPDATE_CONFIG: $LAB_CONFIG -> $sipon / $sipoff"
"$MEM" lab-resources -config "$LAB_CONFIG" -refresh-tart-bases -macos-version "$version" -build "$build" -refresh-sip-off-base "$sipoff" -refresh-sip-on-base "$sipon" >>"$LOG"

verify_base "$("$MEM" lab-resources -config "$LAB_CONFIG" -sip-on-base)" on "$version" "$build"
verify_base "$("$MEM" lab-resources -config "$LAB_CONFIG" -sip-off-base)" off "$version" "$build"

delete_stale_managed_bases "$sipon" "$sipoff" $protected_bases
delete_stale_selected_base "$old_sipon" "$sipon" "$sipoff"
delete_stale_selected_base "$old_sipoff" "$sipon" "$sipoff"

verify_vm_smoke on
verify_vm_smoke off
clear_blocker
stage_live_host_dyld_cache_for_reclaim "$version" "$build"

# Post-refresh doctor. The bases were already verified above (VERIFY_OK + VERIFY_VM_SMOKE_OK), so a doctor
# that only found the doctor lock held by an overlapping run (EX_TEMPFAIL 75, sysexits(3); appleworm-mem
# doctorLockHeldExitCode) is not a failed refresh. Wait for the lock first; a still-held lock is DOCTOR_SKIPPED
# and the config auto-commit + DONE still run. Only a real doctor failure aborts.
post_refresh_doctor() {
  local rc=0
  "$MEM" doctor -wait-lock "${APPLEWORM_TART_REFRESH_DOCTOR_WAIT_LOCK_SEC:-900}" >>"$LOG" 2>&1 || rc=$?
  case "$rc" in
    0) log "DOCTOR_OK after Tart base refresh"; return 0 ;;
    75) log "DOCTOR_SKIPPED: doctor lock still held after wait; bases already verified (VERIFY_OK + VERIFY_VM_SMOKE_OK)"; return 0 ;;
    *) log "ABORT: doctor failed after Tart base refresh (rc=$rc); inspect $LOG"; return 1 ;;
  esac
}

post_refresh_doctor || exit 1

if [ "$AUTO_COMMIT" = "1" ] && ! git diff --quiet -- "$LAB_CONFIG"; then
  if ! git diff --name-only -- "$LAB_CONFIG" | grep -Fxq "$LAB_CONFIG"; then
    log "ABORT: expected diff not limited to $LAB_CONFIG"
    exit 1
  fi
  log "GIT: committing $LAB_CONFIG"
  git add "$LAB_CONFIG"
  git commit -m "Refresh Tart lab bases for $build" >>"$LOG" 2>&1
  branch="$(git branch --show-current)"
  if [ -n "$branch" ]; then
    git push origin "$branch" >>"$LOG" 2>&1 || log "WARN: git push failed; committed config remains unpushed"
  fi
fi

log "DONE: refreshed Tart bases selected for $version/$build"
