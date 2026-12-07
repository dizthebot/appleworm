#!/bin/zsh
# Paired adversarial coverage for headless-domain hunter/overseer recovery in scripts/deploy-m2.sh.
#
# RED (2026-10-28): remote_recover_hunter_on_failed_restart and recover_hunter_launchd both
# bootstrapped the hunt LaunchAgent ONLY into gui/"$uid". The runtime M2 sits at the login
# window with no Aqua session (ConsoleUser=root, kCGSessionLoginDoneKey=FALSE), so
# `launchctl bootstrap gui/501` returns EIO and the job lands NOWHERE. A deploy that stopped
# the overseer for pre-test verification therefore left the host with NO hunter and NO
# overseer, and the deploy printed "FAILED to recover M2 hunter/overseer" while exiting 0
# through the EXIT trap -- a silent strand. The same host must recover via a bootstrapped
# domain that actually exists (user/<uid>, or system for a LaunchDaemon-shaped plist).
#
# GREEN: domain selection probes for a live domain and falls through gui -> user -> system,
# so a headless host still recovers, while an Aqua host keeps using gui (KeepAlive semantics
# unchanged there).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
DEPLOY="$ROOT/scripts/deploy-m2.sh"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok - $*"; }

# Pull the domain-resolution helper out of the real script so the test drives shipped text.
extract() { /usr/bin/awk -v name="$1" '$0 ~ "^"name"\\(\\) \\{" {f=1} f {print} f && /^}/ {exit}' "$DEPLOY"; }
fns="$(extract appleworm_bootstrapped_agent_domain)"
[[ -n "$fns" ]] && ok "domain helper present in deploy-m2.sh" || { fail "appleworm_bootstrapped_agent_domain missing"; exit 1; }
eval "$fns"

# --- headless host: gui domain absent, user domain present -> must pick user/<uid> ---
domains_present="user/501"
launchctl() {
  case "$1" in
    print)
      case "$2" in
        gui/501) return 1 ;;
        user/501|system) return 0 ;;
      esac ;;
  esac
  return 1
}
got="$(appleworm_bootstrapped_agent_domain 501 2>/dev/null || true)"
[[ "$got" == "user/501" ]] && ok "headless host resolves to user/501" || fail "headless host resolved '$got', want user/501"

# --- Aqua host: gui domain present -> gui wins (KeepAlive semantics unchanged) ---
launchctl() {
  case "$1" in
    print)
      case "$2" in
        gui/501|user/501|system) return 0 ;;
      esac ;;
  esac
  return 1
}
got="$(appleworm_bootstrapped_agent_domain 501 2>/dev/null || true)"
[[ "$got" == "gui/501" ]] && ok "Aqua host still prefers gui/501" || fail "Aqua host resolved '$got', want gui/501"

# --- nothing bootstrapped: must still return a usable default, never empty ---
launchctl() { return 1; }
got="$(appleworm_bootstrapped_agent_domain 501 2>/dev/null || true)"
[[ -n "$got" ]] && ok "no-domain fallback non-empty ($got)" || fail "no-domain fallback empty (empty domain silently strands the job)"

# --- the recovery block must USE the helper, not hardcode gui/ ---
rec="$(extract remote_recover_hunter_on_failed_restart)"
[[ "$rec" == *"appleworm_bootstrapped_agent_domain"* ]] && ok "recovery uses the helper" || fail "recovery still hardcodes a domain"
[[ "$rec" != *'bootstrap "gui/$uid"'* ]] && ok "recovery no longer hardcodes gui bootstrap" || fail "recovery still hardcodes gui/\$uid bootstrap"

rec2="$(extract recover_hunter_launchd)"
[[ "$rec2" == *"appleworm_bootstrapped_agent_domain"* ]] && ok "recover_hunter_launchd uses the helper" || fail "recover_hunter_launchd still hardcodes a domain"

(( FAIL == 0 )) && echo "deploy-headless-hunter-recovery: PASS"
exit $FAIL
