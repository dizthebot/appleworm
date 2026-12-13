#!/bin/sh
# tart-guard: transparent `tart` shim installed earlier in PATH than real tart.
#
# Serializes store-mutating Tart operations and refuses destructive operations on
# protected base VMs listed in config/lab-resources.yaml. No VM names are baked
# into this script: if inventory cannot be read, mutating operations fail.

REAL_TART="${APPLEWORM_REAL_TART:-/opt/homebrew/bin/tart}"
[ -x "$REAL_TART" ] || REAL_TART="$(PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin command -v tart 2>/dev/null)"

if [ -n "$APPLEWORM_TART_LOCK_ROOT" ]; then
  LOCKROOT="$APPLEWORM_TART_LOCK_ROOT"
else
  LOCKROOT="/tmp/appleworm-tart-$(id -u)"
fi
LOCKDIR="${APPLEWORM_TART_LOCKDIR:-$LOCKROOT/appleworm-tart-store.lock.d}"

GUARD_ROOT="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)"
op="${1:-}"
target="${2:-}"

find_mem_bin() {
  if [ -n "$APPLEWORM_MEM_BIN" ] && [ -x "$APPLEWORM_MEM_BIN" ]; then
    printf '%s\n' "$APPLEWORM_MEM_BIN"
    return 0
  fi
  for p in "$PWD/bin/appleworm-mem" "${APPLEWORM_ROOT:-$PWD}/bin/appleworm-mem" "$GUARD_ROOT/bin/appleworm-mem"; do
    if [ -x "$p" ]; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 1
}

find_lab_config() {
  if [ -n "$APPLEWORM_LAB_RESOURCES_CONFIG" ] && [ -f "$APPLEWORM_LAB_RESOURCES_CONFIG" ]; then
    printf '%s\n' "$APPLEWORM_LAB_RESOURCES_CONFIG"
    return 0
  fi
  for p in "$PWD/config/lab-resources.yaml" "${APPLEWORM_ROOT:-$PWD}/config/lab-resources.yaml" "$GUARD_ROOT/config/lab-resources.yaml"; do
    if [ -f "$p" ]; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 1
}

load_protected_bases() {
  if [ -n "$APPLEWORM_PROTECTED_BASES" ]; then
    printf '%s\n' "$APPLEWORM_PROTECTED_BASES"
    return 0
  fi
  mem_bin="$(find_mem_bin)" || return 1
  lab_config="$(find_lab_config)" || return 1
  "$mem_bin" lab-resources -config "$lab_config" -protected-tart-bases 2>/dev/null
}

is_protected() {
  for b in $PROTECTED_BASES; do
    [ "$1" = "$b" ] && return 0
  done
  return 1
}

load_protected_cve_victim_bases() {
  if [ -n "${APPLEWORM_PROTECTED_CVE_VICTIM_BASES+x}" ]; then
    printf '%s\n' "$APPLEWORM_PROTECTED_CVE_VICTIM_BASES"
    return 0
  fi
  mem_bin="$(find_mem_bin)" || return 1
  lab_config="$(find_lab_config)" || return 1
  "$mem_bin" lab-resources -config "$lab_config" -protected-cve-victim-tart-bases 2>/dev/null
}

is_protected_cve_victim() {
  for b in $PROTECTED_CVE_VICTIM_BASES; do
    [ "$1" = "$b" ] && return 0
  done
  return 1
}

# protected_base_unowned succeeds when no live process owns a `tart run` of the
# base: no such process exists, or it was reparented to launchd (ppid 1) because
# its creator exited. Same rule as unownedRunningGuests in cmd/appleworm-mem/verifyvm.go.
# The executable token must be the tart binary, so a hunter whose argv merely
# contains the text "tart run <base>" is never mistaken for an owner. A failed
# process listing proves nothing, so it counts as owned.
protected_base_unowned() {
  ps_out="$(ps -axo pid=,ppid=,command= 2>/dev/null)" || return 1
  [ -n "$ps_out" ] || return 1
  owner_ppids="$(printf '%s\n' "$ps_out" | awk -v name="$1" '
    {
      exe = $3
      if (exe != "tart" && exe !~ /\/tart$/) next
      if ($4 != "run") next
      for (i = 5; i <= NF; i++) {
        if ($i ~ /^-/) continue
        if ($i == name) print $2
        break
      }
    }')"
  for p in $owner_ppids; do
    [ "$p" -gt 1 ] 2>/dev/null && return 1
  done
  return 0
}

# run_protected_base_target prints the protected base a `tart run` would boot.
# Flags are skipped, so `run --no-graphics <base>` and `run <base> --no-graphics`
# both resolve to the base.
run_protected_base_target() {
  shift
  for a in "$@"; do
    case "$a" in -*) continue ;; esac
    if is_protected "$a"; then
      printf '%s\n' "$a"
      return 0
    fi
  done
  return 1
}

is_managed_macos_sip_base() {
  case "$1" in
    macos-*-sipon|macos-*-sipoff|macos-*-sipon.candidate.*|macos-*-sipoff.candidate.*) return 0 ;;
    *) return 1 ;;
  esac
}

# load_verification_target prints "<version> <build>" for the pinned SIP-base target, or
# nothing when unpinned. The pin exists because the runtime host is not always the bounty
# target: a host staged onto a developer beta for variant diffing must not drag runtime
# evidence off shipping software with it. No VM names are baked in here either.
load_verification_target() {
  if [ -n "$APPLEWORM_VERIFICATION_TARGET" ]; then
    printf '%s\n' "$APPLEWORM_VERIFICATION_TARGET"
    return 0
  fi
  mem_bin="$(find_mem_bin)" || return 1
  lab_config="$(find_lab_config)" || return 1
  "$mem_bin" lab-resources -config "$lab_config" -verification-target 2>/dev/null
}

# host_exact_exemption_active returns 0 when lab resources explicitly exempt the live
# host version/build from the host-exact Tart SIP-base requirement. This is used when
# the runtime host is on a developer beta with no public IPSW, so bases stay pinned to
# a shipping build and the host itself is the preferred capture target.
host_exact_exemption_active() {
  mem_bin="$(find_mem_bin)" || return 1
  lab_config="$(find_lab_config)" || return 1
  "$mem_bin" lab-resources -config "$lab_config" -host-exact-exemption-active 2>/dev/null
}

# is_target_exact_macos_sip_base accepts a managed base only when it names the configured
# verification target, falling back to the live host when no pin is configured (the
# original host-exact behaviour).
is_target_exact_macos_sip_base() {
  target="$(load_verification_target 2>/dev/null || true)"
  target_version="$(printf '%s\n' "$target" | awk 'NR==1{print $1}')"
  target_build="$(printf '%s\n' "$target" | awk 'NR==1{print $2}' | tr '[:upper:]' '[:lower:]')"
  if [ -z "$target_version" ] || [ -z "$target_build" ]; then
    target_version="$(sw_vers -productVersion 2>/dev/null || true)"
    target_build="$(sw_vers -buildVersion 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  fi
  [ -n "$target_version" ] && [ -n "$target_build" ] || return 1
  case "$1" in
    "macos-${target_version}-${target_build}-sipon"|"macos-${target_version}-${target_build}-sipoff"|\
    "macos-${target_version}-${target_build}-sipon.candidate."*|"macos-${target_version}-${target_build}-sipoff.candidate."*) return 0 ;;
    *) return 1 ;;
  esac
}

refuse_non_host_exact_managed_base() {
  name="$1"
  role="$2"
  [ -n "$name" ] || return 0
  if is_managed_macos_sip_base "$name" && ! is_target_exact_macos_sip_base "$name"; then
    if host_exact_exemption_active >/dev/null 2>&1; then
      return 0
    fi
    refuse_target="$(load_verification_target 2>/dev/null || true)"
    if [ -n "$(printf '%s\n' "$refuse_target" | awk 'NR==1{print $2}')" ]; then
      refuse_desc="pinned verification target $(printf '%s\n' "$refuse_target" | awk 'NR==1{print $1"/"$2}') (live host $(sw_vers -productVersion 2>/dev/null || echo unknown)/$(sw_vers -buildVersion 2>/dev/null || echo unknown))"
    else
      refuse_desc="live host $(sw_vers -productVersion 2>/dev/null || echo unknown)/$(sw_vers -buildVersion 2>/dev/null || echo unknown)"
    fi
    echo "tart-guard: REFUSING '$op' $role '$name' - APPLEWORM managed macOS SIP bases must match $refuse_desc" >&2
    exit 4
  fi
}

# A protected base only boots for base maintenance (refresh, CVE-victim staging),
# which sets APPLEWORM_TART_BASE_MAINTENANCE=1. Everything else runs a clone, so cycle
# leftovers never land on a base disk and stopped bases hold no RAM.
if [ "$op" = "run" ] && [ "${APPLEWORM_TART_BASE_MAINTENANCE:-0}" != "1" ]; then
  PROTECTED_BASES="$(load_protected_bases)" || {
    echo "tart-guard: lab resources unavailable; refusing 'run' because the target may be a protected base" >&2
    exit 2
  }
  if run_base="$(run_protected_base_target "$@")"; then
    echo "tart-guard: REFUSING 'run $run_base' - protected base; clone it (tart clone $run_base <name>) and run the clone" >&2
    exit 3
  fi
fi

case "$op" in
  clone|create|delete|pull|import|prune|rename|set|stop|suspend)
    PROTECTED_BASES="$(load_protected_bases)" || {
      echo "tart-guard: lab resources unavailable; refusing mutating tart operation '$op'" >&2
      exit 2
    }
    [ -n "$PROTECTED_BASES" ] || {
      echo "tart-guard: no protected bases in lab resources; refusing mutating tart operation '$op'" >&2
      exit 2
    }

    case "$op" in
      delete|rename|create|set|suspend|stop)
        if is_protected "$target"; then
          # Base maintenance stops what it booted. Otherwise an unowned running base
          # holds a fleet slot that nothing else can free, and stop leaves its disk
          # intact, so stop alone is allowed for it.
          if [ "$op" = "stop" ] && [ "${APPLEWORM_TART_BASE_MAINTENANCE:-0}" = "1" ]; then
            echo "tart-guard: allowing 'stop $target' - base maintenance" >&2
          elif [ "$op" = "stop" ] && protected_base_unowned "$target"; then
            echo "tart-guard: allowing 'stop $target' - protected base has no live tart run owner" >&2
          else
            echo "tart-guard: REFUSING '$op $target' - protected base VM in lab resources" >&2
            exit 3
          fi
        fi
        ;;
    esac
    if [ "$op" = "clone" ] && is_protected "${3:-}"; then
      echo "tart-guard: REFUSING 'clone -> ${3:-}' - would overwrite protected base VM" >&2
      exit 3
    fi
    case "$op" in
      clone)
        PROTECTED_CVE_VICTIM_BASES="$(load_protected_cve_victim_bases)" || {
          echo "tart-guard: typed CVE-victim base inventory unavailable; refusing clone" >&2
          exit 2
        }
        if ! is_protected_cve_victim "${2:-}"; then
          refuse_non_host_exact_managed_base "${2:-}" "source"
        fi
        refuse_non_host_exact_managed_base "${3:-}" "destination"
        ;;
      create|import)
        refuse_non_host_exact_managed_base "${2:-}" "target"
        ;;
      rename)
        refuse_non_host_exact_managed_base "${2:-}" "source"
        refuse_non_host_exact_managed_base "${3:-}" "destination"
        ;;
    esac

    mkdir -p "$HOME/.tart" "$LOCKROOT" 2>/dev/null
    acquired=0
    if [ "${APPLEWORM_TART_LIFECYCLE_LOCK_HELD:-0}" != 1 ]; then
      while ! mkdir "$LOCKDIR" 2>/dev/null; do
        owner="$(cat "$LOCKDIR/owner.pid" 2>/dev/null || echo 0)"
        if [ "$owner" -gt 0 ] 2>/dev/null && kill -0 "$owner" 2>/dev/null; then
          sleep 1
          continue
        fi
        rm -f "$LOCKDIR/owner.pid" 2>/dev/null
        rmdir "$LOCKDIR" 2>/dev/null
      done
      printf '%s\n' "$$" > "$LOCKDIR/owner.pid"
      acquired=1
    fi

    trap '[ "$acquired" -eq 0 ] || { rm -f "$LOCKDIR/owner.pid"; rmdir "$LOCKDIR"; }' EXIT INT TERM
    "$REAL_TART" "$@"
    rc=$?
    if [ "$acquired" -eq 1 ]; then
      rm -f "$LOCKDIR/owner.pid"
      rmdir "$LOCKDIR" 2>/dev/null
    fi
    trap - EXIT INT TERM
    exit $rc
    ;;
  *)
    exec "$REAL_TART" "$@"
    ;;
esac
