#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export APPLEWORM_HOST_AUTOUPDATE_AUTOLOGIN_PROBE=on

make_fixture() {
  local name="$1"
  local fixture="$TMP/$name"
  mkdir -p "$fixture/root/scripts" "$fixture/root/data" "$fixture/root/logs" "$fixture/fakebin"
  cp "$ROOT/scripts/host-seed-autoupdate.sh" "$fixture/root/scripts/host-seed-autoupdate.sh"
  printf 'volume-owner-password\n' > "$fixture/root/data/host_autoupdate_cred"
  chmod 600 "$fixture/root/data/host_autoupdate_cred"

  cat > "$fixture/fakebin/sw_vers" <<'SH'
#!/bin/bash
case "${1:-}" in
  -productVersion) printf '%s\n' '27.3' ;;
  -buildVersion) printf '%s\n' '26C5035r' ;;
  *) exit 2 ;;
esac
SH
  cat > "$fixture/fakebin/python3" <<'SH'
#!/bin/bash
if [ "${APPLEWORM_TEST_SCAN_RC:-0}" != 0 ]; then
  echo 'softwareupdate scan unavailable' >&2
  exit "$APPLEWORM_TEST_SCAN_RC"
fi
printf '%s\n' 'macOS 27.3 Beta 2-26C5047e'
SH
  cat > "$fixture/fakebin/uname" <<'SH'
#!/bin/bash
[ "${1:-}" = '-m' ] || exit 2
printf '%s\n' 'arm64'
SH
  cat > "$fixture/fakebin/id" <<'SH'
#!/bin/bash
[ "${1:-}" = '-un' ] || exit 2
printf '%s\n' 'user'
SH
  cat > "$fixture/fakebin/sudo" <<'SH'
#!/bin/bash
printf '%s\n' "$*" >> "$APPLEWORM_TEST_SUDO_LOG"
if [ "${1:-}" = '-n' ] && [ "${2:-}" = 'true' ]; then
  exit "${APPLEWORM_TEST_SUDO_PREFLIGHT_RC:-0}"
fi
if [ "${1:-}" = '-n' ] && [ "${2:-}" = '/usr/sbin/softwareupdate' ]; then
  exit "${APPLEWORM_TEST_SOFTWAREUPDATE_RC:-0}"
fi
if [ "${1:-}" = '-n' ] && [ "${2:-}" = '/sbin/shutdown' ]; then
  exit 0
fi
exit 99
SH
  chmod +x "$fixture/fakebin/"*
  printf '%s\n' "$fixture"
}

success_fixture="$(make_fixture success)"
success_log="$success_fixture/sudo.log"
PATH="$success_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$success_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$success_log" \
  APPLEWORM_TEST_SOFTWAREUPDATE_RC=0 \
  bash "$success_fixture/root/scripts/host-seed-autoupdate.sh"
grep -q -- '/usr/sbin/softwareupdate .*--restart .*--force' "$success_log" || {
  echo 'softwareupdate did not request its forced update-aware restart' >&2
  cat "$success_log" >&2
  exit 1
}
if grep -q -- '/sbin/shutdown' "$success_log"; then
  echo 'successful softwareupdate incorrectly triggered a plain shutdown fallback' >&2
  cat "$success_log" >&2
  exit 1
fi

failure_fixture="$(make_fixture failure)"
failure_log="$failure_fixture/sudo.log"
set +e
PATH="$failure_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$failure_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$failure_log" \
  APPLEWORM_TEST_SOFTWAREUPDATE_RC=42 \
  bash "$failure_fixture/root/scripts/host-seed-autoupdate.sh"
failure_rc=$?
set -e
[ "$failure_rc" = 42 ] || {
  echo "failed softwareupdate returned $failure_rc, want 42" >&2
  exit 1
}
grep -q -- '/usr/sbin/softwareupdate .*--restart' "$failure_log"
if grep -q -- '/sbin/shutdown' "$failure_log"; then
  echo 'failed softwareupdate incorrectly triggered shutdown' >&2
  cat "$failure_log" >&2
  exit 1
fi

# Repeated observations that cannot invoke softwareupdate are not attempts.
# They must neither consume the retry budget nor suppress the first real run.
dry_fixture="$(make_fixture dry-run)"
dry_log="$dry_fixture/sudo.log"
for _ in 1 2; do
  PATH="$dry_fixture/fakebin:/usr/bin:/bin" \
    APPLEWORM_ROOT="$dry_fixture/root" \
    APPLEWORM_TEST_SUDO_LOG="$dry_log" \
    APPLEWORM_HOST_AUTOUPDATE_DRY_RUN=1 \
    bash "$dry_fixture/root/scripts/host-seed-autoupdate.sh"
done
[ ! -e "$dry_fixture/root/data/host_autoupdate_state" ] || {
  echo 'dry runs created autoupdate attempt state' >&2
  cat "$dry_fixture/root/data/host_autoupdate_state" >&2
  exit 1
}
PATH="$dry_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$dry_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$dry_log" \
  bash "$dry_fixture/root/scripts/host-seed-autoupdate.sh"
grep -q -- '/usr/sbin/softwareupdate .*--restart .*--force' "$dry_log"
if grep -q -- '/sbin/shutdown' "$dry_log"; then
  echo 'first real run after dry runs incorrectly triggered a plain shutdown fallback' >&2
  exit 1
fi

sudo_fixture="$(make_fixture sudo-prerequisite)"
sudo_log="$sudo_fixture/sudo.log"
for _ in 1 2; do
  set +e
  PATH="$sudo_fixture/fakebin:/usr/bin:/bin" \
    APPLEWORM_ROOT="$sudo_fixture/root" \
    APPLEWORM_TEST_SUDO_LOG="$sudo_log" \
    APPLEWORM_TEST_SUDO_PREFLIGHT_RC=1 \
    bash "$sudo_fixture/root/scripts/host-seed-autoupdate.sh"
  sudo_rc=$?
  set -e
  [ "$sudo_rc" = 1 ] || {
    echo "sudo prerequisite failure returned $sudo_rc, want 1" >&2
    exit 1
  }
done
[ ! -e "$sudo_fixture/root/data/host_autoupdate_state" ] || {
  echo 'sudo prerequisite failures created autoupdate attempt state' >&2
  cat "$sudo_fixture/root/data/host_autoupdate_state" >&2
  exit 1
}
PATH="$sudo_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$sudo_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$sudo_log" \
  bash "$sudo_fixture/root/scripts/host-seed-autoupdate.sh"
grep -q -- '/usr/sbin/softwareupdate .*--restart .*--force' "$sudo_log"
if grep -q -- '/sbin/shutdown' "$sudo_log"; then
  echo 'first real run after sudo recovery incorrectly triggered a plain shutdown fallback' >&2
  exit 1
fi

credential_fixture="$(make_fixture credential-prerequisite)"
credential_log="$credential_fixture/sudo.log"
credential_state="$credential_fixture/root/data/host_autoupdate_state"
rm "$credential_fixture/root/data/host_autoupdate_cred"
cat > "$credential_state" <<'STATE'
prev_label=macOS\ 27.3\ Beta\ 2-26C5047e
prev_build=26C5035r
fails=0
last_ts=0
STATE
cp "$credential_state" "$credential_state.before"
for _ in 1 2; do
  set +e
  PATH="$credential_fixture/fakebin:/usr/bin:/bin" \
    APPLEWORM_ROOT="$credential_fixture/root" \
    APPLEWORM_TEST_SUDO_LOG="$credential_log" \
    bash "$credential_fixture/root/scripts/host-seed-autoupdate.sh"
  credential_rc=$?
  set -e
  [ "$credential_rc" = 2 ] || {
    echo "credential prerequisite failure returned $credential_rc, want 2" >&2
    exit 1
  }
done
cmp -s "$credential_state.before" "$credential_state" || {
  echo 'credential prerequisite failures incremented autoupdate attempt state' >&2
  diff -u "$credential_state.before" "$credential_state" >&2 || true
  exit 1
}
printf 'volume-owner-password\n' > "$credential_fixture/root/data/host_autoupdate_cred"
chmod 600 "$credential_fixture/root/data/host_autoupdate_cred"
PATH="$credential_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$credential_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$credential_log" \
  bash "$credential_fixture/root/scripts/host-seed-autoupdate.sh"
grep -q -- '/usr/sbin/softwareupdate .*--restart .*--force' "$credential_log"
if grep -q -- '/sbin/shutdown' "$credential_log"; then
  echo 'first real run after credential recovery incorrectly triggered a plain shutdown fallback' >&2
  exit 1
fi

scan_fixture="$(make_fixture scan-failure)"
scan_log="$scan_fixture/sudo.log"
set +e
PATH="$scan_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$scan_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$scan_log" \
  APPLEWORM_TEST_SCAN_RC=70 \
  bash "$scan_fixture/root/scripts/host-seed-autoupdate.sh"
scan_rc=$?
set -e
[ "$scan_rc" = 70 ] || {
  echo "failed update scan returned $scan_rc, want 70" >&2
  exit 1
}
[ ! -e "$scan_log" ] || { echo 'failed scan reached a privileged command' >&2; exit 1; }
[ ! -e "$scan_fixture/root/data/host_autoupdate_state" ] || { echo 'failed scan created attempt state' >&2; exit 1; }
grep -q 'scan failed' "$scan_fixture/root/logs/host-seed-autoupdate.log"
if grep -q 'is current' "$scan_fixture/root/logs/host-seed-autoupdate.log"; then
  echo 'failed scan was falsely reported as a current host' >&2
  exit 1
fi

scan_fixture="$(make_fixture scan-failure)"
scan_log="$scan_fixture/sudo.log"
set +e
PATH="$scan_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$scan_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$scan_log" \
  APPLEWORM_TEST_SCAN_RC=70 \
  bash "$scan_fixture/root/scripts/host-seed-autoupdate.sh"
scan_rc=$?
set -e
[ "$scan_rc" = 70 ] || {
  echo "failed update scan returned $scan_rc, want 70" >&2
  exit 1
}
[ ! -e "$scan_log" ] || { echo 'failed scan reached a privileged command' >&2; exit 1; }
[ ! -e "$scan_fixture/root/data/host_autoupdate_state" ] || { echo 'failed scan created attempt state' >&2; exit 1; }
grep -q 'scan failed' "$scan_fixture/root/logs/host-seed-autoupdate.log"
if grep -q 'is current' "$scan_fixture/root/logs/host-seed-autoupdate.log"; then
  echo 'failed scan was falsely reported as a current host' >&2
  exit 1
fi

al_fixture="$(make_fixture autologin-off)"
al_log="$al_fixture/sudo.log"
PATH="$al_fixture/fakebin:/usr/bin:/bin" \
  APPLEWORM_ROOT="$al_fixture/root" \
  APPLEWORM_TEST_SUDO_LOG="$al_log" \
  APPLEWORM_HOST_AUTOUPDATE_AUTOLOGIN_PROBE=off \
  bash "$al_fixture/root/scripts/host-seed-autoupdate.sh"
[ ! -e "$al_log" ] || { echo 'autologin-off host reached a privileged command' >&2; exit 1; }
grep -q 'GUI_SESSION_PREREQUISITE_MISSING' "$al_fixture/root/logs/host-seed-autoupdate.log"

echo 'PASS scripts/test-host-seed-autoupdate.sh
'
