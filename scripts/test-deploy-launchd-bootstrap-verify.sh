#!/bin/zsh
set -euo pipefail

root="${0:A:h:h}"
source <(sed -n '/^bootout_local()/,/^deploy_remote()/p' "$root/scripts/deploy-launchd.sh" | sed '$d')
skip_reload_self_host_overseer() { return 1; }
skip_reload_active_tart_base_refresh() { return 1; }
skip_reload_active_variant_refresh() { return 1; }
sudo() { "$@"; }

typeset -i bootstraps=0 prints=0
launchctl() {
  case "$1" in
    bootout) return 0 ;;
    print) prints=$((prints + 1)); if (( bootstraps >= 3 )); then return 0; fi; return 1 ;;
    bootstrap)
      bootstraps=$((bootstraps + 1))
      if (( bootstraps < 3 )); then return 5; fi
      return 0 ;;
    load) return 5 ;;
  esac
  return 2
}
bootout_local gui/501 com.appleworm.test
if ! bootstrap_local gui/501 /tmp/com.appleworm.test.plist; then
  echo "transient failure was not recovered: bootstraps=$bootstraps prints=$prints" >&2
  exit 1
fi
(( bootstraps == 3 && prints > 0 )) || { echo 'retry/verification missing' >&2; exit 1; }

bootstraps=0 prints=0
launchctl() {
  case "$1" in
    bootstrap|load) bootstraps=$((bootstraps + 1)); return 5 ;;
    print) prints=$((prints + 1)); return 1 ;;
  esac
  return 2
}
if bootstrap_local gui/501 /tmp/com.appleworm.test.plist; then
  echo 'permanent launchctl failure was accepted' >&2
  exit 1
fi
(( prints > 0 )) || { echo 'permanent failure did not verify label' >&2; exit 1; }

sleep() { return 0; }
launchctl() {
  case "$1" in
    bootout|print) return 0 ;;
  esac
  return 2
}
if bootout_local gui/501 com.appleworm.test; then
  echo 'bootout accepted a label that never unloaded' >&2
  exit 1
fi
echo 'deploy-launchd bootstrap verification: PASS'
