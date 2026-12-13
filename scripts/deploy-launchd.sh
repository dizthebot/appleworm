#!/bin/zsh
# Deploy APPLEWORM launchd artifacts to the current machine or a remote host.
#
# Usage:
#   scripts/deploy-launchd.sh /path/to/root
#   scripts/deploy-launchd.sh /path/to/root user@host
#   scripts/deploy-launchd.sh --stage-only /path/to/root
#
# The helper renders the checked-in plist templates for the chosen root,
# then installs the user agents and system daemons into launchd domains.

set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

STAGE_ONLY=0
if [[ "${1:-}" == "--stage-only" ]]; then
  STAGE_ONLY=1
  shift
fi

TARGET_ROOT="${1:-${APPLEWORM_ROOT:-$REPO_ROOT}}"
REMOTE="${2:-}"

if [[ -n "${3:-}" ]]; then
  STAGE_DIR="$3"
  CLEANUP_STAGE_DIR=0
else
  STAGE_DIR="$(mktemp -d /tmp/appleworm-launchd.XXXXXX)"
  CLEANUP_STAGE_DIR=$(( STAGE_ONLY ? 0 : 1 ))
fi

UID_STR="${APPLEWORM_DEPLOY_UID:-$(id -u)}"

cleanup() {
  if (( CLEANUP_STAGE_DIR )) && [[ -n "${STAGE_DIR:-}" ]] && [[ -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup EXIT

"$SCRIPT_DIR/install-launchd.sh" "$TARGET_ROOT" "$STAGE_DIR" >/dev/null

AGENT_FILES=(
  "com.appleworm.hunt.plist"
  "com.appleworm.headroom.plist"
  "com.appleworm.headroom-k3.plist"
  "com.appleworm.jackalope.plist"
  "com.appleworm.mlx-ondemand.plist"
  "com.appleworm.wedge-watchdog.plist"
  "com.appleworm.fuzz-slo.plist"
  "com.appleworm.fuzzilli.plist"
  "com.appleworm.admission-watch.plist"
  "com.appleworm.agentd.plist"
)
DAEMON_FILES=(
  "com.appleworm.host-reaper.plist"
  "com.appleworm.iogpu-wired-limit.plist"
  "com.appleworm.overseer.plist"
  "com.appleworm.pcc-vre-asset-refresh.plist"
  "com.appleworm.tart-base-refresh.plist"
  "com.appleworm.tart-vm-health-watchdog.plist"
  "com.appleworm.operator-review.plist"
  "com.appleworm.selfaudit.plist"
  "com.appleworm.variant-refresh.plist"
  "com.appleworm.host-autoupdate.plist"
)

if (( STAGE_ONLY )); then
  echo "$STAGE_DIR"
  exit 0
fi

install_local() {
  local dest_dir="$1"
  shift
  local file

  sudo mkdir -p "$dest_dir"
  for file in "$@"; do
    sudo install -m 644 "$STAGE_DIR/$file" "$dest_dir/$file"
  done
}

tart_base_refresh_active() {
  ps -axo command= | awk '/scripts\/tart-base-refresh\.sh/ && !/awk/ { found=1 } END { exit found ? 0 : 1 }'
}

skip_reload_active_tart_base_refresh() {
  local item="$1"
  local label="${item:t}"
  label="${label%.plist}"
  [[ "$label" == "com.appleworm.tart-base-refresh" ]] && tart_base_refresh_active
}

# variant-autostage.sh (com.appleworm.variant-refresh, RunAtLoad) holds
# $root/work/variant-autostage.lock/owner.pid for a multi-hour pass. A bootout
# SIGTERMs the pass, and RunAtLoad restarts it from the top, so with overseer
# deploys landing several times per hour the macOS restore/full-installer
# stages and over-cap drains never complete (variant demand never shrinks).
# Liveness test matches variant-autostage.sh: owner.pid names a live pid.
variant_refresh_active() {
  local root="${1:-$TARGET_ROOT}"
  local owner_pid
  owner_pid="$(cat "$root/work/variant-autostage.lock/owner.pid" 2>/dev/null || true)"
  [[ "$owner_pid" == <-> ]] && kill -0 "$owner_pid" 2>/dev/null
}

skip_reload_active_variant_refresh() {
  local item="$1"
  local label="${item:t}"
  label="${label%.plist}"
  [[ "$label" == "com.appleworm.variant-refresh" ]] && variant_refresh_active
}

skip_reload_self_host_overseer() {
  local item="$1"
  local label="${item:t}"
  label="${label%.plist}"
  [[ "${APPLEWORM_DEPLOY_LAUNCHD_SKIP_OVERSEER:-0}" == "1" && "$label" == "com.appleworm.overseer" ]]
}

bootout_local() {
  local domain="$1"
  shift
  local label

for label in "$@"; do
if skip_reload_self_host_overseer "$label"; then
echo "deploy-launchd: skipping com.appleworm.overseer reload for self-host overseer deploy" >&2
continue
fi
if skip_reload_active_tart_base_refresh "$label"; then
echo "deploy-launchd: skipping com.appleworm.tart-base-refresh reload while tart-base-refresh.sh is active" >&2
continue
fi
if skip_reload_active_variant_refresh "$label"; then
echo "deploy-launchd: skipping com.appleworm.variant-refresh reload while variant-autostage owns its lock" >&2
continue
fi
if [[ "$domain" == "system" ]]; then
sudo launchctl bootout "$domain/$label" 2>/dev/null || true
else
launchctl bootout "$domain/$label" 2>/dev/null || true
fi
local attempt
for attempt in {1..30}; do
if [[ "$domain" == "system" ]]; then
sudo launchctl print "$domain/$label" >/dev/null 2>&1 || break
else
launchctl print "$domain/$label" >/dev/null 2>&1 || break
fi
sleep 1
done
if [[ "$domain" == "system" ]]; then
if sudo launchctl print "$domain/$label" >/dev/null 2>&1; then
echo "deploy-launchd: FAIL still loaded after bootout: $domain/$label" >&2
return 1
fi
else
if launchctl print "$domain/$label" >/dev/null 2>&1; then
echo "deploy-launchd: FAIL still loaded after bootout: $domain/$label" >&2
return 1
fi
fi
done
}

# launchd only re-reads EnvironmentVariables on bootout+bootstrap, and a freshly
# bootstrapped RunAtLoad/KeepAlive job can sit "not running" until it is kicked
# (observed 2026-12-13 after the stale HOME=<scrub placeholder> outage). So after a
# bootstrap, start the job if its plist wants it running and it is not.
plist_wants_running() {
  local file="$1" key v
  for key in RunAtLoad KeepAlive; do
    v="$(/usr/bin/plutil -extract "$key" raw -o - "$file" 2>/dev/null)" || continue
    [[ -n "$v" && "$v" != false && "$v" != 0 ]] && return 0
  done
  return 1
}

label_running() {
  local domain="$1" label="$2"
  if [[ "$domain" == "system" ]]; then
    sudo launchctl print "$domain/$label" 2>/dev/null | grep -q 'state = running'
  else
    launchctl print "$domain/$label" 2>/dev/null | grep -q 'state = running'
  fi
}

kickstart_if_not_running() {
  local domain="$1" file="$2" label="${2:t:r}"
  plist_wants_running "$file" || return 0
  label_running "$domain" "$label" && return 0
  if [[ "$domain" == "system" ]]; then
    sudo launchctl kickstart "$domain/$label" || true
  else
    launchctl kickstart "$domain/$label" || true
  fi
}

bootstrap_local() {
  local domain="$1"
  shift
  local file label attempt loaded

for file in "$@"; do
if skip_reload_self_host_overseer "$file"; then
echo "deploy-launchd: skipping com.appleworm.overseer bootstrap for self-host overseer deploy" >&2
continue
fi
if skip_reload_active_tart_base_refresh "$file"; then
echo "deploy-launchd: skipping com.appleworm.tart-base-refresh reload while tart-base-refresh.sh is active" >&2
continue
fi
if skip_reload_active_variant_refresh "$file"; then
echo "deploy-launchd: skipping com.appleworm.variant-refresh bootstrap while variant-autostage owns its lock" >&2
continue
fi
label="${file:t:r}"
loaded=0
for attempt in {1..5}; do
if [[ "$domain" == "system" ]]; then
sudo launchctl bootstrap "$domain" "$file" || sudo launchctl load -w "$file" || true
if sudo launchctl print "$domain/$label" >/dev/null 2>&1; then loaded=1; break; fi
else
launchctl bootstrap "$domain" "$file" || launchctl load -w "$file" || true
if launchctl print "$domain/$label" >/dev/null 2>&1; then loaded=1; break; fi
fi
if (( attempt < 5 )); then sleep 2; fi
done
if (( ! loaded )); then
echo "deploy-launchd: FAIL not loaded: $domain/$label" >&2
return 1
fi
kickstart_if_not_running "$domain" "$file"
done
}

deploy_remote() {
  local remote="$1"
  local remote_uid

  remote_uid="$(ssh "$remote" 'id -u')"
  ssh "$remote" 'mkdir -p /var/tmp/appleworm-launchd'
  rsync -a --delete "$STAGE_DIR"/ "$remote:/var/tmp/appleworm-launchd/"
  ssh "$remote" /bin/zsh -s -- "$remote_uid" <<EOF
set -euo pipefail
DAEMON_FILES=(${DAEMON_FILES[@]})
AGENT_FILES=(${AGENT_FILES[@]})
remote_uid="$1"
sudo mkdir -p /Library/LaunchDaemons /Library/LaunchAgents
tart_base_refresh_active() {
  ps -axo command= | awk '/scripts\/tart-base-refresh\.sh/ && !/awk/ { found=1 } END { exit found ? 0 : 1 }'
}
# After a bootstrap, start RunAtLoad/KeepAlive jobs that are not running (plain kickstart, no -k).
kick_if_idle() {
  local domain="\$1" plist="\$2" label="\$3" key v wants=0
  for key in RunAtLoad KeepAlive; do
    v="\$(/usr/bin/plutil -extract "\$key" raw -o - "\$plist" 2>/dev/null)" || continue
    [[ -n "\$v" && "\$v" != false && "\$v" != 0 ]] && wants=1
  done
  (( wants )) || return 0
  if [[ "\$domain" == system ]]; then
    sudo launchctl print "\$domain/\$label" 2>/dev/null | grep -q 'state = running' || sudo launchctl kickstart "\$domain/\$label" || true
  else
    launchctl print "\$domain/\$label" 2>/dev/null | grep -q 'state = running' || launchctl kickstart "\$domain/\$label" || true
  fi
}
for f in "\${AGENT_FILES[@]}"; do
  rm -f "\$HOME/Library/LaunchAgents/\$f" 2>/dev/null || true
done
for label in com.appleworm.selfaudit com.appleworm.variant-refresh; do
  launchctl bootout "gui/$remote_uid/\$label" 2>/dev/null || true
  sudo launchctl bootout "gui/$remote_uid/\$label" 2>/dev/null || true
  sudo rm -f "/Library/LaunchAgents/\$label.plist"
  rm -f "\$HOME/Library/LaunchAgents/\$label.plist" 2>/dev/null || true
done
for f in "\${DAEMON_FILES[@]}"; do
  sudo install -m 644 "/var/tmp/appleworm-launchd/\$f" "/Library/LaunchDaemons/\$f"
done
for f in "\${AGENT_FILES[@]}"; do
  sudo install -m 644 "/var/tmp/appleworm-launchd/\$f" "/Library/LaunchAgents/\$f"
done
for f in "\${DAEMON_FILES[@]}"; do
  label="\${f%.plist}"
  if [[ "\$label" == "com.appleworm.tart-base-refresh" ]] && tart_base_refresh_active; then
    echo "deploy-launchd: skipping com.appleworm.tart-base-refresh reload while tart-base-refresh.sh is active" >&2
    continue
  fi
  if [[ "\$label" == "com.appleworm.variant-refresh" ]]; then
    vr_pid="\$(cat "$TARGET_ROOT/work/variant-autostage.lock/owner.pid" 2>/dev/null || true)"
    if [[ "\$vr_pid" == <-> ]] && kill -0 "\$vr_pid" 2>/dev/null; then
      echo "deploy-launchd: skipping com.appleworm.variant-refresh reload while variant-autostage owns its lock" >&2
      continue
    fi
  fi
  sudo launchctl bootout "system/\$label" 2>/dev/null || true
  for attempt in {1..30}; do
    sudo launchctl print "system/\$label" >/dev/null 2>&1 || break
    sleep 1
  done
  if sudo launchctl print "system/\$label" >/dev/null 2>&1; then
    echo "deploy-launchd: FAIL still loaded after bootout: system/\$label" >&2; exit 1
  fi
  loaded=0
  for attempt in {1..5}; do
    sudo launchctl bootstrap system "/Library/LaunchDaemons/\$f" || sudo launchctl load -w "/Library/LaunchDaemons/\$f" || true
    if sudo launchctl print "system/\$label" >/dev/null 2>&1; then loaded=1; break; fi
    if (( attempt < 5 )); then sleep 2; fi
  done
  if (( ! loaded )); then echo "deploy-launchd: FAIL not loaded: system/\$label" >&2; exit 1; fi
  kick_if_idle system "/Library/LaunchDaemons/\$f" "\$label"
done
for f in "\${AGENT_FILES[@]}"; do
  label="\${f%.plist}"
  launchctl bootout "gui/\$remote_uid/\$label" 2>/dev/null || true
  for attempt in {1..30}; do
    launchctl print "gui/\$remote_uid/\$label" >/dev/null 2>&1 || break
    sleep 1
  done
  if launchctl print "gui/\$remote_uid/\$label" >/dev/null 2>&1; then
    echo "deploy-launchd: FAIL still loaded after bootout: gui/\$remote_uid/\$label" >&2; exit 1
  fi
  loaded=0
  for attempt in {1..5}; do
    launchctl bootstrap "gui/\$remote_uid" "/Library/LaunchAgents/\$f" || launchctl load -w "/Library/LaunchAgents/\$f" || true
    if launchctl print "gui/\$remote_uid/\$label" >/dev/null 2>&1; then loaded=1; break; fi
    if (( attempt < 5 )); then sleep 2; fi
  done
  if (( ! loaded )); then echo "deploy-launchd: FAIL not loaded: gui/\$remote_uid/\$label" >&2; exit 1; fi
  kick_if_idle "gui/\$remote_uid" "/Library/LaunchAgents/\$f" "\$label"
done
EOF
}

# Migrate legacy com.appleworm.fuzzilli LaunchDaemon to LaunchAgent. A daemon with the
# same label blocks the agent from loading and cannot be steered/audited.
migrate_fuzzilli_daemon_to_agent() {
  local daemon_file="/Library/LaunchDaemons/com.appleworm.fuzzilli.plist"
  if [[ -f "$daemon_file" ]]; then
    if [[ -n "$REMOTE" ]]; then
      ssh "$REMOTE" 'sudo launchctl bootout system/com.appleworm.fuzzilli 2>/dev/null || true; sudo rm -f /Library/LaunchDaemons/com.appleworm.fuzzilli.plist' 2>/dev/null || true
    else
      sudo launchctl bootout system/com.appleworm.fuzzilli 2>/dev/null || true
      sudo rm -f "$daemon_file"
    fi
  fi
}

# Self-audit and variant-refresh are daemon-owned periodic jobs. Older deploys
# installed GUI/user copies; remove them so only the daemon launchd domain fires.
migrate_agent_labels_to_daemons() {
  local label

  for label in com.appleworm.selfaudit com.appleworm.variant-refresh; do
    launchctl bootout "gui/$UID_STR/$label" 2>/dev/null || true
    if sudo -n true 2>/dev/null; then
      sudo -n launchctl bootout "gui/$UID_STR/$label" 2>/dev/null || true
      sudo -n rm -f "/Library/LaunchAgents/$label.plist"
    else
      rm -f "/Library/LaunchAgents/$label.plist" 2>/dev/null || true
    fi
    rm -f "$HOME/Library/LaunchAgents/$label.plist" 2>/dev/null || true
  done
}

remove_stale_home_agent_copies() {
  local file

  for file in "${AGENT_FILES[@]}"; do
    rm -f "$HOME/Library/LaunchAgents/$file" 2>/dev/null || true
  done
}

migrate_fuzzilli_daemon_to_agent

if [[ -n "$REMOTE" ]]; then
  deploy_remote "$REMOTE"
else
  migrate_agent_labels_to_daemons
  remove_stale_home_agent_copies
  install_local /Library/LaunchDaemons "${DAEMON_FILES[@]}"
  install_local /Library/LaunchAgents "${AGENT_FILES[@]}"
  bootout_local system com.appleworm.host-reaper com.appleworm.iogpu-wired-limit com.appleworm.overseer com.appleworm.operator-review com.appleworm.pcc-vre-asset-refresh com.appleworm.selfaudit com.appleworm.tart-base-refresh com.appleworm.tart-vm-health-watchdog com.appleworm.variant-refresh com.appleworm.wedge-watchdog
  bootout_local gui/"$UID_STR" com.appleworm.hunt com.appleworm.headroom com.appleworm.headroom-k3 com.appleworm.jackalope com.appleworm.mlx-ondemand com.appleworm.selfaudit com.appleworm.variant-refresh com.appleworm.wedge-watchdog com.appleworm.fuzz-slo com.appleworm.fuzzilli com.appleworm.admission-watch com.appleworm.agentd
  bootstrap_local system \
    /Library/LaunchDaemons/com.appleworm.host-reaper.plist \
    /Library/LaunchDaemons/com.appleworm.iogpu-wired-limit.plist \
    /Library/LaunchDaemons/com.appleworm.overseer.plist \
    /Library/LaunchDaemons/com.appleworm.operator-review.plist \
    /Library/LaunchDaemons/com.appleworm.pcc-vre-asset-refresh.plist \
    /Library/LaunchDaemons/com.appleworm.selfaudit.plist \
    /Library/LaunchDaemons/com.appleworm.tart-base-refresh.plist \
    /Library/LaunchDaemons/com.appleworm.tart-vm-health-watchdog.plist \
    /Library/LaunchDaemons/com.appleworm.variant-refresh.plist
  bootstrap_local gui/"$UID_STR" \
    /Library/LaunchAgents/com.appleworm.hunt.plist \
    /Library/LaunchAgents/com.appleworm.headroom.plist \
    /Library/LaunchAgents/com.appleworm.headroom-k3.plist \
    /Library/LaunchAgents/com.appleworm.jackalope.plist \
    /Library/LaunchAgents/com.appleworm.mlx-ondemand.plist \
    /Library/LaunchAgents/com.appleworm.wedge-watchdog.plist \
    /Library/LaunchAgents/com.appleworm.fuzz-slo.plist \
    /Library/LaunchAgents/com.appleworm.fuzzilli.plist \
    /Library/LaunchAgents/com.appleworm.admission-watch.plist \
    /Library/LaunchAgents/com.appleworm.agentd.plist
fi
