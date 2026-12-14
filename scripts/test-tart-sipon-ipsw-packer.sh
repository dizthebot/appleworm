#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PACKER="$ROOT/scripts/tart-sipon-ipsw.pkr.hcl"
BOOTSTRAP="$ROOT/scripts/tart-guest-bootstrap.sh"

grep -q "<click 'Full Name'>Managed via Tart<tab>\${var.admin_user}<tab>\${var.admin_password}<tab>\${var.admin_password}\"" "$PACKER" || {
  echo "sipon packer must finish account fields without tabbing past the password confirmation" >&2
  exit 1
}

grep -q "<wait10s><click 'Continue'>" "$PACKER" || {
  echo "sipon packer must submit the account form with an explicit Continue click" >&2
  exit 1
}

grep -q 'variable "bootstrap_script_base64"' "$PACKER" || {
  echo "sipon packer must accept the version-controlled guest bootstrap bytes from the refresh producer" >&2
  exit 1
}

grep -Fq 'http_content = {' "$PACKER" || {
  echo "sipon packer must serve the exact local bootstrap bytes through Packer HTTP" >&2
  exit 1
}

grep -Fq '"/appleworm-tart-guest-bootstrap.sh" = base64decode(var.bootstrap_script_base64)' "$PACKER" || {
  echo "sipon packer HTTP content must come from the version-controlled guest bootstrap bytes" >&2
  exit 1
}

grep -Fq 'curl -fsSL http://{{ .HTTPIP }}:{{ .HTTPPort }}/appleworm-tart-guest-bootstrap.sh -o /tmp/appleworm-tart-guest-bootstrap.sh' "$PACKER" || {
  echo "sipon packer must fetch the guest bootstrap from Packer HTTP inside the guest" >&2
  exit 1
}

if grep -Fq 'printf %s ${var.bootstrap_script_base64}' "$PACKER"; then
  echo "sipon packer must not type the bootstrap payload over VNC" >&2
  exit 1
fi

# Terminal is opened from Finder (Go > Utilities, type-select, Open), never Spotlight: on 27.2 (26B118, 26B123)
# the Spotlight "Terminal<enter>" did not open Terminal, so the bootstrap was typed into the Spotlight field,
# never ran, and the build waited forever for APPLEWORM_TART_BOOTSTRAP_DONE.
FINDER_TERMINAL="<leftShiftOn><leftCommandOn>u<leftCommandOff><leftShiftOff><wait10s>Terminal<wait3s><leftCommandOn>o<leftCommandOff>"
grep -Fq "$FINDER_TERMINAL" "$PACKER" || {
  echo "sipon packer must launch Terminal from Finder Go>Utilities (Cmd-Shift-U, type-select Terminal, Cmd-O)" >&2
  exit 1
}
if grep -Fq "<leftCommandOn><spacebar><leftCommandOff>Terminal" "$PACKER"; then
  echo "sipon packer must not launch Terminal via Spotlight; on 27.2 it leaves the bootstrap typed into the Spotlight field" >&2
  exit 1
fi
grep -A1 -F "$FINDER_TERMINAL" "$PACKER" | grep -Fq "<wait 'Shell'>" || {
  echo "sipon packer must wait for Terminal's Shell menu before typing anything into Terminal" >&2
  exit 1
}

grep -Fq "headless     = true" "$PACKER" || {
  echo "sipon packer must run Tart headless while retaining VNC to avoid host graphics shutdown wedges" >&2
  exit 1
}

if grep -Fq "<leftAltOn><spacebar><leftAltOff>Terminal" "$PACKER"; then
  echo "sipon packer must not use Option-Space for Terminal launch; it leaves the bootstrap typed into Setup Assistant" >&2
  exit 1
fi

grep -Fq "APPLEWORM_TART_BOOTSTRAP_DONE" "$PACKER" || {
  echo "sipon packer must wait for an explicit guest-bootstrap completion marker" >&2
  exit 1
}

grep -Fq "<wait 'APPLEWORM_TART_BOOTSTRAP_DONE'>" "$PACKER" || {
  echo "sipon packer must not accept a time-only guest-bootstrap success" >&2
  exit 1
}

grep -Fq "<wait 'APPLEWORM_TART_BOOTSTRAP_DONE'>sudo -n launchctl reboot halt<enter><wait" "$PACKER" || {
  echo "sipon packer must ask guest launchd to halt after bootstrap so Tart exits before Packer cleanup" >&2
  exit 1
}

if grep -Fq "<wait 'APPLEWORM_TART_BOOTSTRAP_DONE'><leftCommandOn>q<leftCommandOff>" "$PACKER"; then
  echo "sipon packer must not use host-side Command-Q shutdown after bootstrap; it can wedge Tart before promotion" >&2
  exit 1
fi

if grep -Fq "sudo -n shutdown -h now" "$PACKER"; then
  echo "sipon packer must not use shutdown -h after bootstrap; it did not make Tart exit on 27.0/26A5421a" >&2
  exit 1
fi

python3 - "$PACKER" <<'PY'
import re
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()
wait = "<wait 'APPLEWORM_TART_BOOTSTRAP_DONE'>"
idx = text.find(wait)
if idx < 0:
    print("sipon packer must wait for the bootstrap marker", file=sys.stderr)
    sys.exit(1)
emits_split_marker = False
for literal in re.findall(r'"((?:[^"\\]|\\.)*)"', text[:idx], flags=re.S):
    if "APPLEWORM_TART_BOOTSTRAP_DONE" in literal:
        print("sipon packer must not type the full bootstrap marker before waiting for it", file=sys.stderr)
        sys.exit(1)
    if re.search(r"bash /tmp/appleworm-tart-guest-bootstrap\.sh\b.*&&\s*printf\b.*APPLEWORM_.*TART_.*BOOTSTRAP_.*DONE<enter>", literal):
        emits_split_marker = True
if not emits_split_marker:
    print("sipon packer must emit the bootstrap marker by joining fragments after guest bootstrap succeeds", file=sys.stderr)
    sys.exit(1)
PY

if grep -q 'raw.githubusercontent.com/.*/scripts/tart-guest-bootstrap.sh' "$PACKER"; then
  echo "sipon packer must not fetch mutable bootstrap source from a remote branch during provisioning" >&2
  exit 1
fi

if grep -q "<tab><tab><spacebar>" "$PACKER"; then
  echo "sipon packer must not submit account creation via tab/tab/spacebar" >&2
  exit 1
fi

if grep -q "<click 'Skip'>" "$PACKER"; then
  echo "sipon packer must not depend on the localized/unstable Skip button after Apple ID opt-out" >&2
  exit 1
fi

if grep -Fq "united states<leftShiftOn><tab><leftShiftOff><spacebar>" "$PACKER"; then
  echo "sipon packer must not type a region into an unfocused country list" >&2
  exit 1
fi

grep -q 'variable "setup_country"' "$PACKER" || {
  echo "sipon packer must keep the setup country configurable for locale drift" >&2
  exit 1
}

grep -Fq "<wait60s><wait '\${var.setup_country}'><click '\${var.setup_country}'>" "$PACKER" || {
  echo "sipon packer must wait for and select the configured country row before Continue" >&2
  exit 1
}

grep -A3 "<click '\${var.setup_country}'>" "$PACKER" | grep -Fq "<wait10s><wait 'Transfer Your Data to This Mac'><click 'Set up as new'>" || {
  echo "sipon packer must select Set up as new on the Transfer Your Data screen before input/language settings" >&2
  exit 1
}

grep -A2 "<wait 'Transfer Your Data to This Mac'>" "$PACKER" | grep -Fq "<wait10s><click '^Continue$'>" || {
  echo "sipon packer must submit the Transfer Your Data screen before waiting for Input Sources" >&2
  exit 1
}

grep -A5 "<click '\${var.setup_country}'>" "$PACKER" | grep -Fq "<wait10s><wait 'Input Sources'><click '^Continue$'>" || {
  echo "sipon packer must wait for Input Sources before advancing to language settings" >&2
  exit 1
}

grep -A6 "<click '\${var.setup_country}'>" "$PACKER" | grep -Fq "<wait10s><wait 'Written and Spoken Languages'><click '^Continue$'>" || {
  echo "sipon packer must wait for the Written and Spoken Languages screen before clicking Continue" >&2
  exit 1
}

grep -A2 "<wait 'Written and Spoken Languages'>" "$PACKER" | grep -Fq "<wait10s><wait 'Data & Privacy'><click '^Continue$'>" || {
  echo "sipon packer must advance Data & Privacy before waiting for the next Not Now screen" >&2
  exit 1
}

grep -A2 "<wait 'Data & Privacy'>" "$PACKER" | grep -Fq "<wait30s><wait 'Create a Mac Account'><click 'Full Name'>Managed via Tart" || {
  echo "sipon packer must wait for Create a Mac Account after Data & Privacy before filling the user form" >&2
  exit 1
}

grep -q "<wait10s><click 'Sign In Later in Settings'>" "$PACKER" || {
  echo "sipon packer must still choose Sign In Later in Settings" >&2
  exit 1
}

# The Setup Assistant flow is selected inside the template from var.host_version (single source):
# callers must not pass a separate flow flag that can drift from the restore image they build.
if grep -q 'variable "setup_has_appearance_pane"' "$PACKER"; then
  echo "sipon packer must derive the Setup Assistant flow from host_version, not a caller-passed setup_has_appearance_pane flag" >&2
  exit 1
fi
grep -Fq 'setup_assistant_major  = parseint(regex("^[0-9]+", var.host_version), 10)' "$PACKER" || {
  echo "sipon packer must derive the Setup Assistant major version from var.host_version with parseint (Packer has no tonumber; can(tonumber()) silently selects a flow)" >&2
  exit 1
}

grep -A3 "setup_assistant_appearance_steps = " "$PACKER" | grep -Fq "<wait10s><wait 'Choose Your Look'><click 'Continue'>" || {
  echo "sipon packer must keep the modern Choose Your Look step in the conditional appearance-pane block" >&2
  exit 1
}

grep -A8 "<click 'Adult'>" "$PACKER" | grep -Fq "local.setup_assistant_appearance_steps" || {
  echo "sipon packer must insert the optional appearance-pane block after the age-range Continue click" >&2
  exit 1
}

grep -A4 "local.setup_assistant_appearance_steps" "$PACKER" | grep -Fq "<wait30s><wait 'Location Services'><click '^Use Location Services$'>" || {
  echo "sipon packer must resolve Location Services immediately after the optional appearance-pane block" >&2
  exit 1
}

grep -A2 "<wait 'Location Services'>" "$PACKER" | grep -Fq "<wait10s><wait 'Analytics'><click '^Continue$'>" || {
  echo "sipon packer must clear Analytics after Location Services before waiting for Finder" >&2
  exit 1
}

grep -A2 "<wait 'Analytics'>" "$PACKER" | grep -Fq "<wait10s><wait 'Screen Time'><click '^Set Up Later$'>" || {
  echo "sipon packer must clear Screen Time after Analytics before waiting for Finder" >&2
  exit 1
}

grep -A1 "<wait 'Screen Time'>" "$PACKER" | grep -Fq "], local.setup_assistant_late_steps, [" || {
  echo "sipon packer must splice the version-selected late Setup Assistant steps right after Screen Time" >&2
  exit 1
}

grep -A1 -F "], local.setup_assistant_late_steps, [" "$PACKER" | grep -Fq "<wait60s><wait 'Finder'>" || {
  echo "sipon packer must wait for the desktop right after the late Setup Assistant steps" >&2
  exit 1
}

if grep -Fq "<leftAltOn><f5><leftAltOff>" "$PACKER"; then
  echo "sipon packer must not press Option-F5; it enables VoiceOver and blocks bootstrap marker detection" >&2
  exit 1
fi

grep -A1 "<wait60s><wait 'Finder'>" "$PACKER" | grep -Fq "$FINDER_TERMINAL" || {
  echo "sipon packer must launch Terminal only after Finder appears" >&2
  exit 1
}

# Semantic pin of the version-selected flow (evaluated, not grepped). macOS 26 and earlier show a
# pre-checked "Enable Ask Siri" checkbox with only Continue (no Set Up Later; live OCR 26.5/25F71
# hung forever on the modern step) and Choose Your Look after the FileVault opt-out.
if command -v packer >/dev/null 2>&1; then
  pc_eval() {
    printf '%s\n' "jsonencode($2)" | packer console -var "host_version=$1" -var host_build=TEST \
      -var ipsw_path=/nonexistent.ipsw -var vm_name=test -var bootstrap_script_base64=eA== "$PACKER" 2>/dev/null | tail -1
  }
  python3 - "$(pc_eval 27.2 local.setup_assistant_late_steps)" "$(pc_eval 27.2 local.setup_assistant_appearance_steps)" \
    "$(pc_eval 26.5 local.setup_assistant_late_steps)" "$(pc_eval 26.5 local.setup_assistant_appearance_steps)" \
    "$(pc_eval 15.7.8 local.setup_assistant_appearance_steps)" "$(pc_eval garbage local.setup_assistant_modern || true)" <<'PY' || exit 1
import json, sys
def load(i):
    try:
        return json.loads(sys.argv[i])
    except Exception:
        sys.exit(f"sipon packer: packer console did not evaluate the Setup Assistant flow (arg {i}: {sys.argv[i]!r})")
modern_late = [
    "<wait60s><wait 'Siri'><click '^Set Up Later$'>",
    "<wait60s><wait 'FileVault'><click '^Not Now$'>",
    "<wait10s><wait 'without FileVault'><click '^Continue$'>",
    "<wait10s><wait 'Update Mac Automatically'><click '^Only Download Automatically$'>",
    "<wait10s><wait 'Liquid Glass'><click '^Continue$'>",
    "<wait60s><wait 'Get Started'><click '^Get Started$'><wait5s><enter>",
]
legacy_late = [
    "<wait60s><wait 'Enable Ask Siri'><click 'Enable Ask Siri'>",
    "<wait5s><click '^Continue$'>",
    "<wait60s><wait 'FileVault'><click '^Not Now$'>",
    "<wait10s><wait 'Securely Encrypted'><click '^Continue$'>",
    "<wait10s><wait 'Choose Your Look'><click '^Continue$'>",
    "<wait10s><wait 'Update Mac Automatically'><click '^Only Download Automatically$'>",
    "<wait60s><wait 'elcome'><enter><wait5s><enter>",
]
problems = []
if load(1) != modern_late: problems.append(f"27.x late steps changed: {load(1)}")
if load(2) != ["<wait10s><wait 'Choose Your Look'><click 'Continue'>"]: problems.append(f"27.x appearance steps changed: {load(2)}")
if load(3) != legacy_late: problems.append(f"26.x late steps wrong: {load(3)}")
if load(4) != []: problems.append(f"26.x must not wait for the early Choose Your Look pane: {load(4)}")
if load(5) != []: problems.append(f"15.x must not wait for the early Choose Your Look pane: {load(5)}")
if sys.argv[6].strip() in ("true", "false"): problems.append("a non-numeric host_version must fail, not silently select a flow")
if problems:
    sys.exit("sipon packer Setup Assistant flow: " + "; ".join(problems))
PY
else
  echo "SKIP: packer not installed; Setup Assistant flow semantic pin not evaluated" >&2
fi

# Pin the CONTRACT, not the wait duration: the post-Apple-ID dialog must be
# confirmed by the keyboard default action. Commits e5d8445b/b37e39e5 retimed
# this step from wait20s to wait10s and the literal pin went red for days while
# the boot command was in fact correct.
grep -qE "<wait[0-9]+s><enter>" "$PACKER" || {
  echo "sipon packer must confirm the first post-Apple-ID dialog by keyboard default action" >&2
  exit 1
}

# Adversarial edge: the confirmation must FOLLOW the Sign In Later step, not
# float anywhere in the file, and must not regress to a localized button click.
grep -A2 "<click 'Sign In Later in Settings'>" "$PACKER" | grep -qE "<wait[0-9]+s><enter>" || {
  echo "sipon packer must confirm the dialog immediately after Sign In Later in Settings" >&2
  exit 1
}

grep -Fq 'chown root:wheel /etc/sudoers.d/${admin_user}-nopasswd' "$BOOTSTRAP" || {
  echo "guest bootstrap must make the sudoers drop-in root-owned" >&2
  exit 1
}

grep -Fq 'visudo -cf /etc/sudoers.d/${admin_user}-nopasswd' "$BOOTSTRAP" || {
  echo "guest bootstrap must validate the sudoers drop-in" >&2
  exit 1
}

grep -Fq 'sudo -k' "$BOOTSTRAP" || {
  echo "guest bootstrap must invalidate cached sudo credentials before readiness proof" >&2
  exit 1
}

grep -Fq 'sudo -n true' "$BOOTSTRAP" || {
  echo "guest bootstrap must prove non-interactive sudo readiness" >&2
  exit 1
}

grep -Fq 'BOOTSTRAP_LOG=/tmp/appleworm-tart-guest-bootstrap.log' "$BOOTSTRAP" || {
  echo "guest bootstrap must persist a guest-side diagnostic log" >&2
  exit 1
}

grep -Fq 'touch /tmp/appleworm-tart-guest-bootstrap.started' "$BOOTSTRAP" || {
  echo "guest bootstrap must mark when execution starts" >&2
  exit 1
}

grep -Fq 'trap bootstrap_failed ERR' "$BOOTSTRAP" || {
  echo "guest bootstrap must trap failures into a diagnostic marker" >&2
  exit 1
}

grep -Fq 'touch /tmp/appleworm-tart-guest-bootstrap.failed' "$BOOTSTRAP" || {
  echo "guest bootstrap must mark guest-side failure explicitly" >&2
  exit 1
}

if grep -Eq '^set -[^[:space:]]*x|[[:space:]]set -x([[:space:]]|$)' "$BOOTSTRAP"; then
  echo "guest bootstrap must not enable shell xtrace because arguments include admin password" >&2
  exit 1
fi

grep -Fq 'daemon_tmp="$(mktemp /tmp/appleworm-tart-guest-daemon.XXXXXX.plist)"' "$BOOTSTRAP" || {
  echo "guest bootstrap must stage the root LaunchDaemon plist through a temp file" >&2
  exit 1
}

grep -Fq '<string>--run-daemon</string>' "$BOOTSTRAP" || {
  echo "guest bootstrap must keep the Tart daemon component in the LaunchDaemon" >&2
  exit 1
}

grep -Fq '<string>--run-rpc</string>' "$BOOTSTRAP" || {
  echo "guest bootstrap must run Tart RPC from the LaunchDaemon so headless verify can use tart exec after reboot" >&2
  exit 1
}

grep -Fq 'sudo_with_password install -m 0644 -o root -g wheel "$daemon_tmp" "$daemon_plist"' "$BOOTSTRAP" || {
  echo "guest bootstrap must install the root LaunchDaemon plist with sudo install" >&2
  exit 1
}

if grep -Fq 'sudo_with_password tee "$daemon_plist"' "$BOOTSTRAP"; then
  echo "guest bootstrap must not write LaunchDaemon heredocs through sudo_with_password tee; password pipe drops the plist body" >&2
  exit 1
fi

grep -Fq 'agent_plist="/Library/LaunchAgents/org.cirruslabs.tart-guest-agent.plist"' "$BOOTSTRAP" || {
  echo "guest bootstrap must install the Tart GUI agent as a global LaunchAgent" >&2
  exit 1
}

grep -Fq 'agent_tmp="$(mktemp /tmp/appleworm-tart-guest-agent.XXXXXX.plist)"' "$BOOTSTRAP" || {
  echo "guest bootstrap must stage the global LaunchAgent plist through a temp file" >&2
  exit 1
}

grep -Fq 'sudo_with_password install -m 0644 -o root -g wheel "$agent_tmp" "$agent_plist"' "$BOOTSTRAP" || {
  echo "guest bootstrap must install the global LaunchAgent plist with sudo install" >&2
  exit 1
}

grep -Fq '<string>--run-vdagent</string>' "$BOOTSTRAP" || {
  echo "guest bootstrap must keep vdagent in the GUI LaunchAgent" >&2
  exit 1
}

if grep -Fq '<string>--run-agent</string>' "$BOOTSTRAP"; then
  echo "guest bootstrap must not run RPC from the GUI LaunchAgent; headless verify needs RPC in the LaunchDaemon" >&2
  exit 1
fi

if grep -Fq '/Users/${admin_user}/Library/LaunchAgents/org.cirruslabs.tart-guest-agent.plist' "$BOOTSTRAP"; then
  echo "guest bootstrap must not hide Tart RPC behind a per-user LaunchAgent that is absent on headless verify boot" >&2
  exit 1
fi

if grep -Fq 'launchctl kickstart -kp system/org.cirruslabs.tart-guest-daemon || true' "$BOOTSTRAP"; then
  echo "guest bootstrap must not swallow daemon launch failures" >&2
  exit 1
fi

if grep -Fq 'launchctl kickstart -kp "gui/$(id -u)/org.cirruslabs.tart-guest-agent" || true' "$BOOTSTRAP"; then
  echo "guest bootstrap must not swallow GUI-agent launch failures" >&2
  exit 1
fi

# scripts/packer_stall_evidence.py classifies a stall as Setup Assistant drift only while the desktop
# text has never been OCR'd; that boundary is this template's own `<wait 'Finder'>` step.
EVIDENCE_PY="$ROOT/scripts/packer_stall_evidence.py"
desktop_marker="$(sed -n 's/^DESKTOP_MARKER = "\(.*\)"$/\1/p' "$EVIDENCE_PY")"
[ -n "$desktop_marker" ] && grep -Fq "<wait '$desktop_marker'>" "$PACKER" || {
  echo "packer_stall_evidence.py DESKTOP_MARKER ('$desktop_marker') must match a <wait '...'> desktop-boundary step in the sipon template" >&2
  exit 1
}

echo "tart sip-on IPSW Packer boot command tests passed"
