#!/bin/bash
# Guest-side bootstrap for APPLEWORM Tart SIP-on bases.
#
# Run from the freshly-created macOS VM's admin desktop session. It avoids Packer
# SSH dependence: Setup Assistant creates the admin user, Terminal runs this
# script, and the host verifies Tart Guest Agent afterward with tart exec.
set -Eeuo pipefail

# Packer uses communicator=none for this path, so guest stdout/stderr is easy to
# lose. Keep markers and a guest-side log, but do not enable xtrace: argv carries
# the admin password.
BOOTSTRAP_LOG=/tmp/appleworm-tart-guest-bootstrap.log
: >"$BOOTSTRAP_LOG" 2>/dev/null || BOOTSTRAP_LOG="/tmp/appleworm-tart-guest-bootstrap.$$.log"
touch /tmp/appleworm-tart-guest-bootstrap.started 2>/dev/null || true
exec > >(tee -a "$BOOTSTRAP_LOG") 2>&1

bootstrap_failed() {
  rc=$?
  printf '[appleworm-tart-guest-bootstrap] failed rc=%s line=%s\n' "$rc" "${BASH_LINENO[0]:-unknown}"
  touch /tmp/appleworm-tart-guest-bootstrap.failed 2>/dev/null || true
  exit "$rc"
}
trap bootstrap_failed ERR

want_version="${1:?macOS version required}"
want_build="${2:?macOS build required}"
admin_user="${3:-admin}"
admin_password="${4:-admin}"
agent_url="${APPLEWORM_TART_GUEST_AGENT_URL:-https://github.com/cirruslabs/tart-guest-agent/releases/download/v0.10.0/tart-guest-agent-darwin-all.tar.gz}"
agent_sha256="${APPLEWORM_TART_GUEST_AGENT_SHA256:-303a50d452753e36776ce8775e243be580bb3fc3ec8efde154320c37fd65b1a7}"

log() {
  printf '[appleworm-tart-guest-bootstrap] %s\n' "$*"
}

# `sudo -S` reads the password from STDIN, so a helper that pipes the password
# into sudo also REPLACES the stdin of the command it runs. Every call site that
# pipes data through such a helper silently loses that data and hands sudo's
# password line to the command instead. That is the exact defect that wrote a
# 0-byte /etc/kcpassword and left every SIP-on base without an Aqua session.
#
# Keep the stdin-consuming form for the ONE call that must run before the
# NOPASSWD drop-in exists, and make the helper every later call site uses
# stdin-transparent so the class cannot come back at a new call site.
sudo_bootstrap_password() {
  printf '%s\n' "$admin_password" | sudo -S "$@"
}

sudo_with_password() {
  sudo -n "$@"
}

log "start expected=${want_version}/${want_build} user=${admin_user}"
sw_vers -productVersion | grep -Fx "$want_version"
sw_vers -buildVersion | grep -Fx "$want_build"
csrutil status | grep -qi 'enabled'

sudo_bootstrap_password sh -c "mkdir -p /etc/sudoers.d; printf '%s\n' '${admin_user} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/${admin_user}-nopasswd; chown root:wheel /etc/sudoers.d/${admin_user}-nopasswd; chmod 0440 /etc/sudoers.d/${admin_user}-nopasswd; visudo -cf /etc/sudoers.d/${admin_user}-nopasswd >/dev/null"
sudo -k
sudo -n true
# --- kcpassword (auto-login blob) ---
# 12 obfuscated bytes. Written through a temp file so the hex never competes
# with sudo for stdin, then installed 0600 root:wheel because loginwindow
# ignores /etc/kcpassword at any other mode. The size assertion is the point:
# a base whose auto-login silently never runs is worse than a bootstrap that
# fails loudly here.
kcpassword_tmp="$(mktemp /tmp/appleworm-kcpassword.XXXXXX)"
printf '00000000: 1ced 3f4a bcbc ba2c caca 4e82\n' | xxd -r - "$kcpassword_tmp"
sudo_with_password install -m 0600 -o root -g wheel "$kcpassword_tmp" /etc/kcpassword
rm -f "$kcpassword_tmp"
kcpassword_size="$(sudo_with_password stat -f %z /etc/kcpassword)"
if [ "$kcpassword_size" != "12" ]; then
  log "FATAL: /etc/kcpassword is ${kcpassword_size} bytes, expected 12; auto-login would never run"
  exit 1
fi
log "kcpassword installed size=${kcpassword_size} mode=$(sudo_with_password stat -f %Lp /etc/kcpassword)"
# --- end kcpassword ---
sudo_with_password defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser "$admin_user"
sudo_with_password defaults write /Library/Preferences/com.apple.screensaver loginWindowIdleTime 0
defaults -currentHost write com.apple.screensaver idleTime 0 || true
sudo_with_password systemsetup -setsleep Off 2>/dev/null || true
sudo_with_password spctl --global-disable || true
sysadminctl -screenLock off -password "$admin_password" || true

log "installing Tart Guest Agent"
curl -fsSL -o /tmp/tart-guest-agent.tar.gz "$agent_url"
printf '%s  %s\n' "$agent_sha256" /tmp/tart-guest-agent.tar.gz | shasum -a 256 -c -
tar -xzf /tmp/tart-guest-agent.tar.gz -C /tmp tart-guest-agent
sudo_with_password mkdir -p /opt/homebrew/bin
sudo_with_password install -m 0755 /tmp/tart-guest-agent /opt/homebrew/bin/tart-guest-agent

daemon_plist="/Library/LaunchDaemons/org.cirruslabs.tart-guest-daemon.plist"
daemon_tmp="$(mktemp /tmp/appleworm-tart-guest-daemon.XXXXXX.plist)"
agent_plist="/Library/LaunchAgents/org.cirruslabs.tart-guest-agent.plist"
agent_tmp="$(mktemp /tmp/appleworm-tart-guest-agent.XXXXXX.plist)"
sudo_with_password mkdir -p /Library/LaunchDaemons /Library/LaunchAgents

cat >"$daemon_tmp" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>org.cirruslabs.tart-guest-daemon</string>
    <key>ProgramArguments</key>
    <array>
      <string>/opt/homebrew/bin/tart-guest-agent</string>
      <string>--run-daemon</string>
      <string>--run-rpc</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>PATH</key>
      <string>/bin:/usr/bin:/usr/sbin:/usr/local/bin:/opt/homebrew/bin</string>
    </dict>
    <key>WorkingDirectory</key>
    <string>/var/empty</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/tart-guest-daemon.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/tart-guest-daemon.log</string>
  </dict>
</plist>
PLIST
sudo_with_password install -m 0644 -o root -g wheel "$daemon_tmp" "$daemon_plist"
rm -f "$daemon_tmp"

cat >"$agent_tmp" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>org.cirruslabs.tart-guest-agent</string>
    <key>ProgramArguments</key>
    <array>
      <string>/opt/homebrew/bin/tart-guest-agent</string>
      <string>--run-vdagent</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>PATH</key>
      <string>/bin:/usr/bin:/usr/sbin:/usr/local/bin:/opt/homebrew/bin</string>
      <key>TERM</key>
      <string>xterm-256color</string>
    </dict>
    <key>WorkingDirectory</key>
    <string>/Users/${admin_user}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/tart-guest-agent.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/tart-guest-agent.log</string>
  </dict>
</plist>
PLIST
sudo_with_password install -m 0644 -o root -g wheel "$agent_tmp" "$agent_plist"
rm -f "$agent_tmp"

sudo_with_password chown root:wheel "$daemon_plist"
sudo_with_password chmod 0644 "$daemon_plist"
sudo_with_password launchctl bootstrap system "$daemon_plist" 2>/dev/null || sudo_with_password launchctl kickstart -kp system/org.cirruslabs.tart-guest-daemon
launchctl bootstrap "gui/$(id -u)" "$agent_plist" 2>/dev/null || launchctl kickstart -kp "gui/$(id -u)/org.cirruslabs.tart-guest-agent"

# Packer has no SSH communicator on the SIP-on IPSW path. These launchd
# readbacks are therefore the guest-side checker: a typed command and elapsed
# time cannot promote an image whose daemon or GUI bridge never loaded.
sudo_with_password launchctl print system/org.cirruslabs.tart-guest-daemon >/dev/null
launchctl print "gui/$(id -u)/org.cirruslabs.tart-guest-agent" >/dev/null

test -x /opt/homebrew/bin/tart-guest-agent
touch /tmp/appleworm-tart-guest-bootstrap.done
log "done"
