#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/work"

awk '
  /^verify_base\(\)/ { copy = 1 }
  /^timeout_bin\(\)/ { copy = 0 }
  copy { print }
' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/verify-functions.sh"

cat >"$TMP/tart" <<'EOF'
#!/bin/bash
set -euo pipefail
cmd="${1:-}"
case "$cmd" in
  run)
    trap 'exit 0' TERM INT
    while [ -e "$APPLEWORM_TEST_RUN_MARKER" ]; do /bin/sleep 0.05; done
    ;;
  exec)
    cmdline="$*"
    count="$(cat "$APPLEWORM_TEST_EXEC_COUNT" 2>/dev/null || echo 0)"
    count=$((count + 1))
    printf '%s\n' "$count" >"$APPLEWORM_TEST_EXEC_COUNT"
    if [ "$APPLEWORM_TEST_MODE" = requires_sudo_probe ]; then
      case "$cmdline" in
        *"sudo -k"*"sudo -n true"*)
          printf '%s\n' APPLEWORM_TART_BASE_VERIFY APPLEWORM_TART_SUDO_READY 26.5.2 25F84 'System Integrity Protection status: enabled.'
          exit 0
          ;;
        *)
          printf '%s\n' 'missing sudo readiness probe'
          exit 9
          ;;
      esac
    fi
    if [ "$APPLEWORM_TEST_MODE" = repair_sudoers_owner ]; then
      if echo "$cmdline" | grep -q 'printf "%s\\n".*sudo -S sh -c.*admin'; then
        : >"$APPLEWORM_TEST_SUDOERS_REPAIRED"
        printf '%s\n' APPLEWORM_TART_SUDOERS_REPAIRED
        exit 0
      fi
      if [ -f "$APPLEWORM_TEST_SUDOERS_REPAIRED" ]; then
        printf '%s\n' APPLEWORM_TART_BASE_VERIFY APPLEWORM_TART_SUDO_READY 26.5.2 25F84 'System Integrity Protection status: enabled.'
        exit 0
      fi
      printf '%s\n' 'sudo: /private/etc/sudoers.d/admin-nopasswd is owned by uid 99, should be 0' 'sudo: a password is required'
      exit 1
    fi
    if [ "$APPLEWORM_TEST_MODE" = image_mismatch ]; then
      # Guest booted and answered completely, but the image is a DIFFERENT macOS
      # build than the refresh target (the real ghcr :latest 26.6.2/25G83 vs a
      # 27.0 host). Identity cannot change across retries.
      printf '%s\n' APPLEWORM_TART_BASE_VERIFY APPLEWORM_TART_SUDO_READY 26.6.2 25G83 'System Integrity Protection status: enabled.'
      exit 0
    fi
    if [ "$APPLEWORM_TEST_MODE" = sip_mismatch ]; then
      # Opposite edge: right image, wrong SIP state. SIP is what the refresh
      # itself toggles/reboots, so this MUST stay retryable.
      printf '%s\n' APPLEWORM_TART_BASE_VERIFY APPLEWORM_TART_SUDO_READY 26.5.2 25F84 'System Integrity Protection status: disabled.'
      exit 0
    fi
    if [ "$APPLEWORM_TEST_MODE" = recover ] && [ "$count" -ge 2 ]; then
      printf '%s\n' APPLEWORM_TART_BASE_VERIFY APPLEWORM_TART_SUDO_READY 26.5.2 25F84 'System Integrity Protection status: enabled.'
      exit 0
    fi
    printf '%s\n' 'GRPCConnectionPoolError: Tart Guest Agent running but control socket unavailable'
    exit 1
    ;;
  stop)
    rm -f "$APPLEWORM_TEST_RUN_MARKER"
    ;;
esac
EOF
chmod +x "$TMP/tart"

run_case() {
  mode="$1"
  expected_rc="$2"
  expected_calls="$3"
  case_root="$TMP/$mode"
  mkdir -p "$case_root/work"
  : >"$case_root/log"
  : >"$case_root/run.marker"
  : >"$case_root/runtime.lock.log"
  rm -f "$case_root/sudoers.repaired"
  printf '%s\n' 0 >"$case_root/exec.count"
  set +e
  (
    ROOT="$case_root"
    LOG="$case_root/log"
    TART="$TMP/tart"
    STORE_LOCKDIR="$case_root/store.lock"
    RUNTIME_LOCKDIR="$case_root/runtime.lock"
    LOCKROOT="$case_root"
    LOCK_HELD=0
    RUNTIME_LOCK_HELD=0
    SOFTWAREUPDATE_OWNER_USER=admin
    SOFTWAREUPDATE_OWNER_PASSWORD=admin
    export APPLEWORM_TEST_MODE="$mode"
    export APPLEWORM_TEST_RUN_MARKER="$case_root/run.marker"
    export APPLEWORM_TEST_EXEC_COUNT="$case_root/exec.count"
    export APPLEWORM_TEST_SUDOERS_REPAIRED="$case_root/sudoers.repaired"
    log() { printf '%s\n' "$*" >>"$LOG"; }
    acquire_store_lock() { LOCK_HELD=1; }
    release_store_lock() { LOCK_HELD=0; }
    # verify_base serializes on the runtime lock (running VMs) as well as the store lock.
    # Both are exercised by the tart-guard lock contract, so stub them here — but record
    # the acquire/release order, because an unstubbed collaborator previously turned this
    # suite into a "command not found" rc=127 failure that read like a real regression.
    acquire_runtime_lock() { RUNTIME_LOCK_HELD=1; printf 'acquire\n' >>"$case_root/runtime.lock.log"; }
    release_runtime_lock() { RUNTIME_LOCK_HELD=0; printf 'release\n' >>"$case_root/runtime.lock.log"; }
    tart_network_preflight() { :; }
    sleep() { /bin/sleep 0.01; }
    source "$TMP/verify-functions.sh"
    verify_base test-base on 26.5.2 25F84
  )
  rc=$?
  set -e
  [ "$rc" -eq "$expected_rc" ] || {
    echo "$mode: expected rc=$expected_rc, got rc=$rc" >&2
    exit 1
  }
  calls="$(cat "$case_root/exec.count")"
  [ "$calls" -eq "$expected_calls" ] || {
    echo "$mode: expected exec calls=$expected_calls, got $calls" >&2
    exit 1
  }
  # verify_base has one exit path and releases both locks before it returns, on the
  # success and the give-up path alike. Assert the balance so a future early return
  # cannot leak the runtime lock and wedge the fleet.
  acquires="$(grep -c '^acquire$' "$case_root/runtime.lock.log" 2>/dev/null || true)"
  [ "${acquires:-0}" -ge 1 ] || {
    echo "$mode: verify_base never took the runtime lock" >&2
    exit 1
  }
  [ "$(tail -n 1 "$case_root/runtime.lock.log" 2>/dev/null)" = release ] || {
    echo "$mode: verify_base returned with the runtime lock still held" >&2
    exit 1
  }
}

assert_log() {
  mode="$1"
  needle="$2"
  grep -Fq "$needle" "$TMP/$mode/log" || {
    echo "$mode: expected log line containing: $needle" >&2
    exit 1
  }
}

assert_no_log() {
  mode="$1"
  needle="$2"
  if grep -Fq "$needle" "$TMP/$mode/log"; then
    echo "$mode: log must NOT contain: $needle" >&2
    exit 1
  fi
}

run_case recover 0 2
run_case requires_sudo_probe 0 1
run_case repair_sudoers_owner 0 3
run_case persistent 1 20
# Terminal wrong-image verdict: one probe, no retry storm.
run_case image_mismatch 1 1
assert_log image_mismatch 'VERIFY_TERMINAL: test-base image reports macOS 26.6.2/25G83'
# Opposite edge: neighbouring verify failures stay retryable.
run_case sip_mismatch 1 20
assert_no_log sip_mismatch VERIFY_TERMINAL
assert_no_log persistent VERIFY_TERMINAL
echo "tart base refresh verifier retry tests passed"
