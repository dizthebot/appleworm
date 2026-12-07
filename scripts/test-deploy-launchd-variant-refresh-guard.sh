#!/bin/zsh
# A deploy must not bootout com.appleworm.variant-refresh while variant-autostage.sh
# owns work/variant-autostage.lock (live pid); a stale/dead owner must not block reload.
set -euo pipefail

root="${0:A:h:h}"
tmp="$(mktemp -d /tmp/appleworm-vr-guard.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
source <(sed -n '/^variant_refresh_active()/,/^skip_reload_self_host_overseer()/p' "$root/scripts/deploy-launchd.sh" | sed '$d')
source <(sed -n '/^bootout_local()/,/^deploy_remote()/p' "$root/scripts/deploy-launchd.sh" | sed '$d')
skip_reload_self_host_overseer() { return 1; }
skip_reload_active_tart_base_refresh() { return 1; }
sudo() { "$@"; }
sleep() { return 0; }
typeset -a booted=()
typeset -A lc_loaded=()
launchctl() {
  case "$1" in
    bootout) booted+=("$2"); lc_loaded[$2]=0; return 0 ;;
    print) [[ "${lc_loaded[$2]:-0}" == 1 ]] && return 0; return 1 ;;
    bootstrap) lc_loaded[$2/$(basename "$3" .plist)]=1; return 0 ;;
  esac
  return 2
}
TARGET_ROOT="$tmp"
mkdir -p "$tmp/work/variant-autostage.lock"

# Live owner: bootout of variant-refresh is skipped, sibling label still reloads.
zsh -c 'sleep 30' & live=$!
print -r -- "$live" > "$tmp/work/variant-autostage.lock/owner.pid"
bootout_local system com.appleworm.variant-refresh com.appleworm.selfaudit 2>/dev/null
if (( ${booted[(Ie)system/com.appleworm.variant-refresh]} )); then echo 'FAIL: live owner was booted out' >&2; exit 1; fi
(( ${booted[(Ie)system/com.appleworm.selfaudit]} )) || { echo 'FAIL: sibling label not booted out' >&2; exit 1; }
bootstrap_local system /tmp/com.appleworm.variant-refresh.plist 2>/dev/null
[[ "${lc_loaded[system/com.appleworm.variant-refresh]:-0}" == 0 ]] || { echo 'FAIL: bootstrap ran while owner live' >&2; exit 1; }
kill "$live" 2>/dev/null || true; wait "$live" 2>/dev/null || true

# Dead owner pid: reload proceeds.
booted=()
print -r -- "$live" > "$tmp/work/variant-autostage.lock/owner.pid"
bootout_local system com.appleworm.variant-refresh
(( ${booted[(Ie)system/com.appleworm.variant-refresh]} )) || { echo 'FAIL: dead owner blocked bootout' >&2; exit 1; }
bootstrap_local system /tmp/com.appleworm.variant-refresh.plist
[[ "${lc_loaded[system/com.appleworm.variant-refresh]:-0}" == 1 ]] || { echo 'FAIL: dead owner blocked bootstrap' >&2; exit 1; }

# No lock / non-numeric owner: reload proceeds.
booted=()
print -r -- "garbage" > "$tmp/work/variant-autostage.lock/owner.pid"
bootout_local system com.appleworm.variant-refresh
(( ${booted[(Ie)system/com.appleworm.variant-refresh]} )) || { echo 'FAIL: garbage owner blocked bootout' >&2; exit 1; }

# Remote heredoc carries the same guard.
grep -q 'skipping com.appleworm.variant-refresh reload while variant-autostage owns its lock' <(sed -n '/^deploy_remote()/,/^EOF$/p' "$root/scripts/deploy-launchd.sh") || { echo 'FAIL: remote path missing guard' >&2; exit 1; }
echo 'deploy-launchd variant-refresh live-owner guard: PASS'
